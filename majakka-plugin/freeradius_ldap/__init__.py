"""FreeRADIUS with LDAP: controls deployments of docker-freeradius-ldap, alone or in clusters.

It signs in to the Docker hosts over SSH and asks the management tool in the radius-admin
container, see remote.py, whether its web panel is on or off. Saving and applying are two steps, as
in that panel. What is saved can have RADIUS secrets in it, so that is done at once from a drawer:
the inputs of a job are logged.
Applying, copying, restarting and upgrading are jobs, one member of a cluster at a time.
"""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from time import monotonic
from typing import Any

from majakka.core.models import Host
from majakka.core.plugins import (
    ActionResult,
    ActionSpec,
    Button,
    Capability,
    Change,
    DrawerContent,
    DrawerGroup,
    DrawerSpec,
    Fields,
    FieldType,
    InputField,
    PanelContent,
    PanelSpec,
    Plugin,
    PluginContext,
    PluginManifest,
    PluginTier,
    Question,
    RefreshSpec,
    Suggest,
    Suggestion,
    WidgetSpec,
    WidgetValue,
)
from pydantic import ValidationError

from . import drawers, pages
from .remote import OLDEST, Remote, RemoteError, parse_version
from .state import (
    Group,
    HaltedError,
    Instance,
    Item,
    Kind,
    Status,
    Turns,
    groups_of,
    items_of,
    turn_of,
    what_changes,
)

_GROUPS = "groups"  # in the store: the names of groups that users gave to hosts
_APPLY_TIME = 150  # seconds: a restart, and another one if the change is rolled back
_HEALTHY_TIME = 90  # seconds after an upgrade
_MAX_OPENED = 200
_MAX_LOGS = 50
_VERSION = InputField(
    name="version",
    label="Version",
    placeholder="1.8.0",
    required=True,
    max_length=20,
    help="A release of docker-freeradius-ldap, 1.8.0 or newer.",
)
_KINDS: tuple[Kind, ...] = ("clients", "rules")  # clients first: rules refer to their names


class FreeradiusLdapPlugin(Plugin):
    manifest = PluginManifest(
        id=pages.ID,
        short_name="freeradius",
        long_name="FreeRADIUS",
        # After the octopus of the FreeRADIUS project: a head with one eye, and seven arms.
        icon='<path fill="currentColor" stroke="none" fill-rule="evenodd" d="M4.7 8.7a7.3 7.3 0 0 1'
        ' 14.6 0V17H4.7zM8.2 9.2a3.8 3.8 0 0 0 7.6 0a3.8 3.8 0 0 0-7.6 0z"/>'
        '<circle cx="13.2" cy="9.1" r="2" fill="currentColor" stroke="none"/>'
        '<path stroke-width="2.8" d="M6.2 9.8a3.6 3.6 0 0 1-3.6 3.6M17.8 9.8a3.6 3.6 0 0 0 3.6 3.6'
        "M6.4 14.4a3.7 3.7 0 0 1-3.7 3.7M17.6 14.4a3.7 3.7 0 0 0 3.7 3.7"
        'M8.1 16v4.6M12 16v5.4M15.9 16v4.6"/>',
        version="1.8.1",
        api_version="9.17",
        description="Controls deployments of docker-freeradius-ldap, alone or in clusters: their "
        "RADIUS clients and attribute rules, restarts, upgrades and logs.",
        author="jburanen",
        homepage="https://github.com/jburanen/docker-freeradius-ldap",
        source_url="https://github.com/jburanen/docker-freeradius-ldap/tree/main/majakka-plugin/"
        "freeradius_ldap",
        tier=PluginTier.MODULAR,
        capabilities=[Capability.AUTHENTICATION, Capability.CONTAINERS],
        uses_hosts=True,
        default_tag="freeradius",
        refresh=RefreshSpec(action="refresh"),
        sidebar=True,
        actions=[
            ActionSpec(
                short_name="refresh",
                name="Read deployments",
                description="Read the clients, rules and state of the deployment on each host.",
                uses_hosts=True,
                workflow=True,
                reads_only=True,
                timeout_seconds=180,
            ),
            ActionSpec(
                short_name="apply_clients",
                name="Apply client profiles",
                description="Put the saved client profiles into effect. That restarts RADIUS for "
                "a second or two, one member of a cluster at a time. If it does not start with "
                "them, those of before are put back.",
                uses_hosts=True,
                workflow=True,
            ),
            ActionSpec(
                short_name="apply_rules",
                name="Apply attribute rules",
                description="Put the saved attribute rules into effect, without a restart.",
                uses_hosts=True,
                workflow=True,
            ),
            ActionSpec(
                short_name="copy",
                name="Copy a configuration",
                description="Replace all client profiles or attribute rules with those of another "
                "instance.",
                uses_hosts=True,
                workflow=True,
                inputs=[
                    InputField(
                        name="source",
                        label="Copy from",
                        required=True,
                        suggest=Suggest.PLUGIN,
                        help="The name of the host with the instance to copy.",
                    ),
                    InputField(
                        name="clients", label="Client profiles", type=FieldType.BOOL, default=True
                    ),
                    InputField(
                        name="rules", label="Attribute rules", type=FieldType.BOOL, default=True
                    ),
                    InputField(
                        name="apply", label="Apply them too", type=FieldType.BOOL, default=True
                    ),
                ],
            ),
            ActionSpec(
                short_name="restart",
                name="Restart RADIUS",
                description="Restart the RADIUS server, not its container, one member of a "
                "cluster at a time.",
                uses_hosts=True,
                workflow=True,
            ),
            ActionSpec(
                short_name="upgrade",
                name="Set the version",
                description="Pull a release and create the containers again, one member of a "
                "cluster at a time. If RADIUS does not run after it, the version of before is "
                "put back.",
                uses_hosts=True,
                workflow=True,
                inputs=[_VERSION],
                patches=True,
                timeout_seconds=7200,
            ),
            ActionSpec(short_name="read_log", name="Read a log", reads_only=True),
            ActionSpec(short_name="save_client", name="Save a client profile"),
            ActionSpec(short_name="delete_client", name="Delete a client profile"),
            ActionSpec(short_name="save_rule", name="Save an attribute rule"),
            ActionSpec(short_name="delete_rule", name="Delete an attribute rule"),
            ActionSpec(short_name="save_host", name="Save the settings of a host"),
        ],
        panels=[
            PanelSpec(
                id="instances",
                title="Instances",
                description="Each deployment, whether RADIUS runs, and what is not applied yet or "
                "differs in its cluster.",
                width=12,
                height=7,
                min_width=600,
                refresh_seconds=60,
                actions=[
                    "refresh",
                    "apply_clients",
                    "apply_rules",
                    "copy",
                    "restart",
                    "upgrade",
                ],
                shares=["group"],
                kind="table",
            ),
            PanelSpec(
                id="clients",
                title="Client profiles",
                description="The devices that may ask RADIUS, on all instances.",
                width=12,
                height=6,
                min_width=480,
                shares=["group"],
                kind="table",
            ),
            PanelSpec(
                id="rules",
                title="Attribute rules",
                description="What members of a group get from RADIUS, on all instances.",
                width=12,
                height=6,
                min_width=480,
                shares=["group"],
                kind="table",
            ),
            PanelSpec(
                id="host",
                title="Deployment",
                per_host=True,
                width=12,
                height=6,
                actions=["refresh", "apply_clients", "apply_rules", "restart"],
                kind="text",
            ),
            PanelSpec(
                id="log",
                title="Logs",
                per_host=True,
                width=12,
                height=9,
                actions=["read_log"],
                kind="text",
            ),
        ],
        drawers=[
            DrawerSpec(
                id="add_client",
                title="Add a client profile",
                columns=2,
                button="Add Client Profile",
                actions=["save_client"],
            ),
            DrawerSpec(
                id="add_rule",
                title="Add an attribute rule",
                columns=2,
                button="Add Rule",
                actions=["save_rule"],
            ),
            DrawerSpec(
                id="client",
                title="Client profile",
                columns=2,
                actions=["save_client", "delete_client"],
            ),
            DrawerSpec(
                id="rule",
                title="Attribute rule",
                columns=2,
                actions=["save_rule", "delete_rule"],
            ),
            DrawerSpec(id="settings", title="Settings", actions=["save_host"], host_settings=True),
        ],
        widgets=[
            WidgetSpec(
                id="down",
                title="RADIUS down",
                description="Instances where RADIUS does not run, or that could not be read.",
                usual=True,
            ),
            WidgetSpec(
                id="pending",
                title="Not applied",
                description="Instances with saved changes that are not applied.",
                usual=True,
            ),
        ],
    )

    def __init__(self, ctx: PluginContext) -> None:
        super().__init__(ctx)
        self._seen: dict[str, Instance] = {}
        self._turns = Turns()
        self._reading = asyncio.Lock()
        # What a drawer showed: by a token, the item on each host as it was then. Its revisions
        # are made with secrets, so the browser only gets the token.
        self._opened: dict[str, dict[str, dict[str, Any]]] = {}
        self._logs: dict[tuple[str, str], tuple[datetime, str]] = {}

    # ------------------------------------------------------------------ what is known
    def _instances(self) -> dict[str, Instance]:
        """Of the hosts that the plugin is to use now, by the names they have now."""
        out = {}
        for host in sorted(self.ctx.hosts(), key=lambda h: h.name.lower()):
            one = self._seen.setdefault(host.id, Instance(host.id, host.name))
            one.name = host.name
            out[host.id] = one
        for gone in self._seen.keys() - out.keys():
            del self._seen[gone]
        return out

    async def _chosen(self) -> dict[str, str]:
        entry = await self.ctx.store.get(_GROUPS)
        value = entry.value if entry else None
        return {str(k): str(v) for k, v in value.items()} if isinstance(value, dict) else {}

    async def _groups(self) -> list[Group]:
        return groups_of(list(self._instances().values()), await self._chosen())

    async def _group(self, host: Host) -> Group:
        return next(g for g in await self._groups() if host.id in g.members)

    async def _turn(self, host: Host) -> Group:
        groups = await self._groups()
        group = next(g for g in groups if host.id in g.members)
        return turn_of(group, groups, self._instances())

    def _by(self) -> str:
        """For the log of the instance, which cuts it off after 100 characters."""
        return f"{self.ctx.current_user()[:80]} (Majakka)"

    def _host(self, host_id: str) -> Host:
        for host in self.ctx.hosts():
            if host.id == host_id:
                return host
        raise ValueError("The plugin does not use this host.")

    # ------------------------------------------------------------------ reading
    async def _with[T](self, host: Host, work: Callable[[Remote], Awaitable[T]]) -> T:
        """Raises RemoteError, with a message for the user, whatever is wrong."""
        try:
            async with await self.ctx.transports.open(host) as t:
                return await work(Remote(t))
        except TimeoutError as exc:
            raise RemoteError("The host did not answer in time.") from exc
        except (OSError, ValueError, RuntimeError) as exc:
            raise RemoteError(str(exc)[:300] or type(exc).__name__) from exc

    async def _take_in(self, host: Host, remote: Remote) -> Instance:
        one = self._seen.setdefault(host.id, Instance(host.id, host.name))
        try:
            status = Status.model_validate(await remote.ctl("status"))
            items = await remote.ctl("export")
            one.items = {"rules": list(items["rules"]), "clients": list(items["clients"])}
            one.status, one.problem, one.read_at = status, "", datetime.now(UTC)
        except (ValidationError, KeyError, TypeError) as exc:
            raise RemoteError(
                "The instance answered something that this plugin cannot read."
            ) from exc
        return one

    async def _read(self, host: Host) -> Instance:
        """Raises RemoteError. What was known before stays, with the problem."""
        try:
            return await self._with(host, lambda r: self._take_in(host, r))
        except RemoteError as exc:
            one = self._seen.setdefault(host.id, Instance(host.id, host.name))
            one.problem = str(exc)
            raise

    async def _try_read(self, host: Host) -> None:
        try:
            await self._read(host)
        except RemoteError as exc:
            self.ctx.logger.info("freeradius_ldap.not_read", host=host.id, error=str(exc))

    async def _read_missing(self) -> None:
        """Which hosts form a cluster has to be known before one of them is restarted."""
        async with self._reading:
            known = self._instances()
            waiting = [
                h for h in self.ctx.hosts() if not known[h.id].status and not known[h.id].problem
            ]
            await asyncio.gather(*(self._try_read(h) for h in waiting))

    async def _read_first(self, host: Host) -> None:
        """Before a change that has to wait for its turn. The host itself is read again: it can have
        become headless since. Raises RemoteError if it is not known what it is."""
        one = self._instances()[host.id]
        again = bool(one.status or one.problem)
        await self._read_missing()
        if again:
            await self._try_read(host)
        if one.status is None:
            raise RemoteError(one.problem or "It could not be read.")

    # ------------------------------------------------------------------ jobs
    async def run_action(
        self, action: str, host: Host | None, inputs: dict[str, Any]
    ) -> ActionResult:
        if host is None:
            raise ValueError("This action needs a host.")
        began = monotonic()
        try:
            if action == "refresh":
                one = await self._read(host)
                assert one.status is not None
                state = "runs" if one.status.running else "does not run"
                return ActionResult(message=f"RADIUS {state}, version {one.status.version}.")
            if action == "apply_rules":
                return await self._change(host, lambda r: self._apply(r, "rules"))
            work: Callable[[Remote], Awaitable[ActionResult]]
            if action == "apply_clients":
                work = lambda r: self._apply(r, "clients")  # noqa: E731
            elif action == "restart":
                work = self._restart
            elif action == "copy":
                source = self._source(str(inputs.get("source", "")))
                if source.id == host.id:
                    return ActionResult(message="This is the instance to copy from.", changed=False)
                kinds = [k for k in _KINDS if inputs.get(k, True)]
                if not kinds:
                    raise ValueError("Choose client profiles, attribute rules or both.")
                apply = bool(inputs.get("apply", True))
                work = lambda r: self._copy(r, source, kinds, apply)  # noqa: E731
            elif action == "upgrade":
                version = ".".join(map(str, parse_version(str(inputs.get("version", "")))))
                if parse_version(version) < OLDEST:
                    raise ValueError("Majakka can only work with version 1.8.0 and newer.")
                work = lambda r: self._upgrade(r, version)  # noqa: E731
            else:
                raise ValueError(f"There is no action {action}.")
            await self._read_first(host)
            async with self._turns.take(await self._turn(host), action, host.name, began):
                return await self._change(host, work)
        except (RemoteError, HaltedError, ValueError) as exc:
            return ActionResult(ok=False, message=str(exc))

    async def _change(
        self, host: Host, work: Callable[[Remote], Awaitable[ActionResult]]
    ) -> ActionResult:
        try:
            return await self._with(host, work)
        finally:
            await self._try_read(host)

    async def _apply(self, remote: Remote, kind: Kind) -> ActionResult:
        said = await remote.ctl("apply", _APPLY_TIME, kind=kind, by=self._by())
        return ActionResult(message=_sentence(said["message"]))

    async def _restart(self, remote: Remote) -> ActionResult:
        said = await remote.ctl("restart", _APPLY_TIME, by=self._by())
        return ActionResult(message=_sentence(said["message"]))

    def _source(self, name: str) -> Host:
        """By its id, or by its name, as in a workflow."""
        for host in self.ctx.hosts():
            if name and name in (host.id, host.name):
                return host
        raise ValueError(f"The plugin uses no host {name[:80]!r} to copy from.")

    async def _copy(
        self, remote: Remote, source: Host, kinds: Sequence[Kind], apply: bool
    ) -> ActionResult:
        try:
            # With the secrets: they are only here, between one instance and the other.
            given = await self._with(source, lambda r: r.ctl("export", secrets=True))
        except RemoteError as exc:
            raise RemoteError(f"{source.name} could not be read: {exc}") from exc
        said = []
        for kind in kinds:
            what = "client profiles" if kind == "clients" else "attribute rules"
            done = await remote.ctl("replace", kind=kind, items=given[kind], by=self._by())
            text = f"The {what} are those of {source.name} now"
            if not done["changed"]:
                text = f"The {what} were the same already"
            if apply:
                try:
                    result = await remote.ctl("apply", _APPLY_TIME, kind=kind, by=self._by())
                except RemoteError as exc:
                    raise RemoteError(f"{text}, but were not applied: {exc}") from exc
                text += f": {result['message']}"
            said.append(f"{text}.")
        return ActionResult(message=" ".join(said))

    async def _upgrade(self, remote: Remote, version: str) -> ActionResult:
        before = Status.model_validate(await remote.ctl("status"))
        if before.version == version and before.running:
            return ActionResult(message=f"It runs {version} already.", changed=False)
        output = await remote.set_version(version)
        problem = await self._wait_for(remote, version)
        if not problem:
            return ActionResult(message=f"From {before.version} to {version}.", output=output)
        output += "\n" + await remote.undo_version()
        again = await self._wait_for(remote, before.version)
        now = f"{before.version} runs again." if not again else f"Going back failed too: {again}"
        return _fail(f"{version} did not work: {problem} {now}", output)

    async def _wait_for(self, remote: Remote, version: str) -> str:
        """What is wrong, or "" once RADIUS runs in that version."""
        problem = "It did not answer."
        try:
            async with asyncio.timeout(_HEALTHY_TIME):
                while True:
                    try:
                        status = Status.model_validate(await remote.ctl("status"))
                        if status.running and status.version == version:
                            return ""
                        problem = (
                            f"RADIUS runs in version {status.version}."
                            if status.running
                            else "RADIUS does not run."
                        )
                    except RemoteError as exc:  # the container starts
                        problem = str(exc)
                    await asyncio.sleep(2)
        except TimeoutError:
            return problem

    async def suggestions(self, action: str, field: str, hosts: Sequence[Host]) -> list[Suggestion]:
        return [Suggestion(value=h.name) for h in self.ctx.hosts()] if field == "source" else []

    # ------------------------------------------------------------------ panels
    async def panel_view(self, panel_id: str, view: dict[str, str]) -> PanelContent:
        instances, groups = self._instances(), await self._groups()
        if panel_id == "instances":
            return pages.instances_panel(instances, groups, view)
        if panel_id in ("clients", "rules"):
            kind: Kind = "clients" if panel_id == "clients" else "rules"
            return pages.items_panel(kind, instances, groups, view)
        host = self._host(view.get("host", ""))
        if panel_id == "host":
            return pages.host_panel(instances[host.id], await self._group(host), instances)
        log = view.get("log") if view.get("log") in pages.LOGS else "auth"
        assert log is not None
        return pages.log_panel(host.id, log, self._logs.get((host.id, log)))

    async def panel_action(
        self, panel_id: str, action: str, params: dict[str, str]
    ) -> ActionResult:
        if action == "read_log":
            return await self._read_log(params)
        if params.get("host"):
            hosts = [self._host(params["host"])]
        elif "selected" in params:
            hosts = [self._host(i) for i in params["selected"].splitlines() if i]
        elif action == "refresh":
            hosts = self.ctx.hosts()
        else:
            hosts = []
        if not hosts:
            return ActionResult(ok=False, message="Select at least one instance.")
        inputs: dict[str, Any] = {}
        if action == "upgrade":
            version = ".".join(map(str, parse_version(params.get("version", ""))))
            if parse_version(version) < OLDEST:
                return ActionResult(ok=False, message="Choose version 1.8.0 or newer.")
            if params.get("confirmed") != "true":
                return self._ask_upgrade(hosts, version)
            inputs = {"version": version}
        elif action == "copy":
            if not params.get("source"):
                return ActionResult(ok=False, message="Choose the instance to copy from.")
            source = self._host(params["source"])
            hosts = [h for h in hosts if h.id != source.id]
            if not hosts:
                return ActionResult(ok=False, message="Select other instances to copy to.")
            if params.get("confirmed") != "true":
                return self._ask_copy(source, hosts)
            inputs = {"source": source.id}
            inputs |= {k: params.get(k) == "true" for k in ("clients", "rules", "apply")}
            if not inputs["clients"] and not inputs["rules"]:
                return ActionResult(ok=False, message="Nothing was chosen to copy.")
        job = await self.ctx.start_job(action, hosts, inputs)
        return ActionResult(message=f"Started for {_names(hosts)}.", job_id=job)

    def _ask_upgrade(self, hosts: Sequence[Host], version: str) -> ActionResult:
        known = self._instances()
        changes = [
            Change(
                name=h.name, before=s.version if (s := known[h.id].status) else "?", after=version
            )
            for h in hosts
        ]
        return ActionResult(
            message="",
            ask=Question(
                text="Create the containers again with this version? RADIUS stops for a few "
                "seconds on each, one at a time in a group.",
                columns=("Instance", "Version"),
                changes=changes,
            ),
        )

    def _ask_copy(self, source: Host, hosts: Sequence[Host]) -> ActionResult:
        known = self._instances()
        if known[source.id].status is None:
            return ActionResult(ok=False, message=f"{source.name} was not read yet. Read it first.")
        changes = []
        for host in hosts:
            for kind, what in (("clients", "Client profiles"), ("rules", "Attribute rules")):
                k: Kind = "clients" if kind == "clients" else "rules"
                one = known[host.id]
                after = (
                    what_changes(k, known[source.id], one) if one.status else "it was not read yet"
                )
                changes.append(
                    Change(
                        name=host.name,
                        detail=what,
                        before=f"{len(one.items[k])} now",
                        after=after,
                    )
                )
        return ActionResult(
            message="",
            ask=Question(
                text=f"Replace the configuration with that of {source.name}? What only the "
                "selected instances have is deleted there.",
                columns=("Instance", "Changes"),
                changes=changes,
                note=f"As they were last read. The secrets of {source.name} are copied too.",
                options=[
                    InputField(
                        name="clients", label="Client profiles", type=FieldType.BOOL, default=True
                    ),
                    InputField(
                        name="rules", label="Attribute rules", type=FieldType.BOOL, default=True
                    ),
                    InputField(
                        name="apply", label="Apply them too", type=FieldType.BOOL, default=True
                    ),
                ],
            ),
        )

    async def _read_log(self, params: dict[str, str]) -> ActionResult:
        host, log = self._host(params.get("host", "")), params.get("log", "")
        if log not in pages.LOGS:
            raise ValueError("There is no such log.")
        try:
            said = await self._with(host, lambda r: r.ctl("logs", 20, log=log, lines=500))
        except RemoteError as exc:
            return ActionResult(ok=False, message=str(exc))
        self._logs.pop((host.id, log), None)
        self._logs[(host.id, log)] = (datetime.now(UTC), str(said["text"]))
        while len(self._logs) > _MAX_LOGS:
            del self._logs[next(iter(self._logs))]
        return ActionResult(message="", view={"log": log})

    async def widget_value(self, widget_id: str) -> WidgetValue:
        known = self._instances().values()
        count = sum(i.down if widget_id == "down" else i.pending for i in known)
        return WidgetValue(value=count, href=f"/plugins/{pages.ID}")

    # ------------------------------------------------------------------ drawers
    async def drawer_view(self, drawer_id: str, view: dict[str, str]) -> DrawerContent:
        if drawer_id == "settings":
            return await self._settings(self._host(view.get("host", "")))
        kind: Kind = "clients" if drawer_id.endswith("client") else "rules"
        instances, groups = self._instances(), await self._groups()
        if not instances:
            raise ValueError("The plugin has no hosts yet.")
        _, shown = pages.group_filter(groups, view)
        item = None
        if not drawer_id.startswith("add_"):
            item = self._find(kind, view.get("key", ""), instances, shown)
        token = secrets.token_hex(12)
        self._opened[token] = dict(item.on) if item else {}
        while len(self._opened) > _MAX_OPENED:
            del self._opened[next(iter(self._opened))]
        # A new one goes to the group that the page shows, or to the only one there is.
        one_group = any(shown == set(g.members) for g in groups)
        ticked = set(item.on) if item else shown if one_group else set()
        profiles = sorted({c["name"] for i in instances.values() for c in i.items["clients"]})
        return drawers.content(kind, item, token, groups, instances, ticked, profiles)

    def _find(self, kind: Kind, key: str, instances: dict[str, Instance], shown: set[str]) -> Item:
        among = [one for i, one in instances.items() if i in shown]
        for item in items_of(kind, among):
            if item.key == key:
                return item
        raise ValueError("It is no longer there. Read the instances again.")

    async def _settings(self, host: Host) -> DrawerContent:
        name = (await self._chosen()).get(host.id, "")
        return DrawerContent(
            columns=[
                [
                    DrawerGroup(
                        title="Group",
                        hint="Majakka restarts the members of a group one at a time. Give the "
                        "same name to those that stand in for each other. Without a name, clusters "
                        "are found by the lists of members in their web panels. Headless instances "
                        "have no such lists: all of those without a name count as one group.",
                        parts=[
                            Fields(
                                fields=[
                                    InputField(
                                        name="group", label="Group", default=name, max_length=60
                                    )
                                ]
                            )
                        ],
                    )
                ]
            ],
            save=Button(action="save_host", label="Save", params={"host": host.id}),
        )

    async def drawer_action(
        self, drawer_id: str, action: str, params: dict[str, str]
    ) -> ActionResult:
        if action == "save_host":
            host = self._host(params.get("host", ""))
            chosen, name = await self._chosen(), " ".join(params.get("group", "").split())[:60]
            chosen.pop(host.id, None)
            if name:
                chosen[host.id] = name
            await self.ctx.store.set(_GROUPS, chosen)
            return ActionResult(message=f"Saved the group of {host.name}.")
        kind: Kind = "clients" if action.endswith("client") else "rules"
        opened = self._opened.get(params.get("token", ""))
        if opened is None:
            return ActionResult(ok=False, message="This is too old. Close it and open it again.")
        instances = self._instances()
        if params.get("all"):
            targets = [instances[i] for i in opened if i in instances]
        else:
            targets = drawers.chosen_targets(params, list(instances.values()))
        if not targets:
            return ActionResult(ok=False, message="Tick at least one instance.")
        if action.startswith("delete_"):
            return await self._delete(kind, targets, opened)
        try:
            item = drawers.client_from(params) if kind == "clients" else drawers.rule_from(params)
        except ValueError as exc:
            return ActionResult(ok=False, message=str(exc))
        if errors := drawers.missing(kind, item, new=not opened):
            return ActionResult(ok=False, message="", errors=errors)
        return await self._save(kind, item, targets, opened, apply=bool(params.get("apply")))

    async def _save(
        self,
        kind: Kind,
        item: dict[str, Any],
        targets: Sequence[Instance],
        opened: dict[str, dict[str, Any]],
        apply: bool,
    ) -> ActionResult:
        added = item  # for instances that do not have it yet
        if (
            kind == "clients"
            and not item["secret"]
            and any(t.host_id not in opened for t in targets)
        ):
            source = self._host(next(iter(opened)))
            try:
                all_ = await self._with(source, lambda r: r.ctl("export", secrets=True))
            except RemoteError as exc:
                return ActionResult(
                    ok=False, message=f"Its secret could not be read from {source.name}: {exc}"
                )
            name = opened[source.id]["name"]
            found = next((c["secret"] for c in all_["clients"] if c["name"] == name), None)
            if found is None:
                return ActionResult(ok=False, message=f"{source.name} no longer has {name}.")
            added = {**item, "secret": found}

        async def one(target: Instance) -> None:
            host, was = self._host(target.host_id), opened.get(target.host_id)

            async def work(remote: Remote) -> None:
                if was:
                    match = {"id": was.get("id"), "name": was["name"]}
                    said = await remote.ctl(
                        "upsert",
                        kind=kind,
                        item=item,
                        match=match,
                        expect=was["revision"],
                        by=self._by(),
                    )
                else:
                    said = await remote.ctl("upsert", kind=kind, item=added, by=self._by())
                # If it fails on another one, the user can press Save again.
                kept = {"id": was["id"]} if was and "id" in was else {}
                opened[target.host_id] = {
                    **item,
                    "secret": None,
                    **kept,
                    "revision": said["revision"],
                }
                await self._take_in(host, remote)

            await self._with(host, work)

        failed = await self._each(one, targets)
        if failed:
            return _partly("Saved", targets, failed)
        done = f"Saved {item['name']} on {_names(targets)}."
        if not apply:
            return ActionResult(message=f"{done} Apply it to put it into effect.")
        hosts = [self._host(t.host_id) for t in targets]
        try:
            job = await self.ctx.start_job(f"apply_{kind}", hosts)
        except ValueError as exc:
            return ActionResult(ok=False, message=f"{done} It was not applied: {exc}")
        return ActionResult(message=f"{done} Applying it.", job_id=job)

    async def _delete(
        self, kind: Kind, targets: Sequence[Instance], opened: dict[str, dict[str, Any]]
    ) -> ActionResult:
        targets = [t for t in targets if t.host_id in opened]
        if not targets:
            return ActionResult(ok=False, message="None of the ticked instances has it.")
        name = next(iter(opened.values()))["name"]

        async def one(target: Instance) -> None:
            host, was = self._host(target.host_id), opened[target.host_id]

            async def work(remote: Remote) -> None:
                match = {"id": was.get("id"), "name": was["name"]}
                await remote.ctl(
                    "delete", kind=kind, match=match, expect=was["revision"], by=self._by()
                )
                del opened[target.host_id]
                await self._take_in(host, remote)

            await self._with(host, work)

        failed = await self._each(one, targets)
        if failed:
            return _partly("Deleted", targets, failed)
        return ActionResult(
            message=f"Deleted {name} from {_names(targets)}. Apply it to put it into effect."
        )

    async def _each(
        self, one: Callable[[Instance], Awaitable[None]], targets: Sequence[Instance]
    ) -> dict[str, str]:
        """Do it on all of them at once. What went wrong, by the name of the instance."""

        async def tried(target: Instance) -> str:
            try:
                async with asyncio.timeout(20):  # a drawer has 30 seconds
                    await one(target)
            except TimeoutError:
                return "it did not answer in time"
            except RemoteError as exc:
                return str(exc)
            return ""

        said = await asyncio.gather(*(tried(t) for t in targets))
        return {t.name: s for t, s in zip(targets, said, strict=True) if s}


def _fail(message: str, output: str = "") -> ActionResult:
    raise UpgradeError(message, output)


class UpgradeError(RemoteError):
    """So that the members of the cluster that wait are left as they are."""

    def __init__(self, message: str, output: str) -> None:
        super().__init__(message)
        self.output = output


def _sentence(text: str) -> str:
    return f"{text[:1].upper()}{text[1:].rstrip('.')}."


def _names(some: Sequence[Host | Instance]) -> str:
    names = [s.name for s in some]
    return ", ".join(names) if len(names) <= 3 else f"{len(names)} instances"


def _partly(done: str, targets: Sequence[Instance], failed: dict[str, str]) -> ActionResult:
    worked = [t for t in targets if t.name not in failed]
    text = f"{done} on {_names(worked)}. " if worked else ""
    problems = "; ".join(f"{name}: {why}" for name, why in failed.items())
    return ActionResult(ok=False, message=f"{text}Not on {problems}"[:1000])


PLUGIN = FreeradiusLdapPlugin
