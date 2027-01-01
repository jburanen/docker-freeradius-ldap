"""The panels, from what was read before. Nothing here asks a host."""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from datetime import datetime
from urllib.parse import quote

from majakka.core.models import HealthStatus
from majakka.core.plugins import (
    Button,
    Buttons,
    Cell,
    FieldType,
    Filters,
    InputField,
    PanelContent,
    Pick,
    Table,
    Text,
    drawer_href,
    utc_text,
)

from .state import Group, Instance, Item, Kind, differs, items_of, without_group

ID = "freeradius_ldap"
ALL = "all"
LOGS = {"auth": "Authentication", "freeradius": "FreeRADIUS daemon"}
FIRST_CLIENT = (
    "The client profile of the first run is still in use: any device can ask RADIUS, with a secret "
    "that is publicly known. Change its networks and its secret, and apply that."
)
_EMPTY = (
    "No instances yet. On the Hosts page, choose this plugin on each Docker host that runs "
    "docker-freeradius-ldap, or give it the tag freeradius."
)


def group_filter(groups: Sequence[Group], view: Mapping[str, str]) -> tuple[InputField, set[str]]:
    """The menu, and the ids of the hosts that it lets through."""
    choices = {ALL: "All instances", **{g.key: g.name for g in groups}}
    now = view.get("group", ALL)
    now = now if now in choices else ALL
    field = InputField(
        name="group", label="Group", type=FieldType.SELECT, choices=choices, default=now
    )
    return field, {i for g in groups if now in (ALL, g.key) for i in g.members}


def _state(kind: Kind, one: Instance, group: Group, all_: Mapping[str, Instance]) -> Cell:
    if one.status is None:
        return Cell(text="Not known", status=HealthStatus.UNKNOWN)
    said = []
    if one.status.of(kind).pending:
        said.append("Pending")
    if not group.alone and differs(kind, [all_[i] for i in group.members]):
        said.append("Differs")
    tooltip = {
        "Pending": "Saved, but not applied.",
        "Differs": "Not every member of the group has the same.",
    }
    return Cell(
        text=" and ".join(said).capitalize() or "Applied",
        status=HealthStatus.WARNING if said else HealthStatus.OK,
        tooltip=" ".join(tooltip[s] for s in said),
    )


def _health(one: Instance) -> Cell:
    if one.problem:
        return Cell(
            text="Not read", status=HealthStatus.CRITICAL, below=one.problem[:300], below_wraps=True
        )
    if one.status is None:
        return Cell(text="Not read yet", status=HealthStatus.UNKNOWN)
    if not one.status.running:
        return Cell(text="Down", status=HealthStatus.CRITICAL)
    return Cell(text="Running", status=HealthStatus.OK)


def _warnings(instances: Mapping[str, Instance], groups: Sequence[Group]) -> list[Text]:
    """About all instances, whatever the table shows now."""
    found = []
    if some := [i.name for i in instances.values() if i.status and i.status.first_client]:
        found.append(f"{FIRST_CLIENT} This goes for {', '.join(some)}.")
    if some := [i.name for i in without_group(groups, instances)]:
        found.append(
            f"These headless instances have no group: {', '.join(some)}. Majakka cannot see which "
            "of them belong together, so it restarts all of them one at a time, and stops at the "
            "first failure. Set a group in the settings of each host."
        )
    return [Text(text=t, status=HealthStatus.WARNING) for t in found]


def page_of(host_id: str) -> str:
    return f"/plugins/{ID}/hosts/{quote(host_id, safe='')}"


def instances_panel(
    instances: Mapping[str, Instance], groups: Sequence[Group], view: Mapping[str, str]
) -> PanelContent:
    field, shown = group_filter(groups, view)
    group_of = {i: g for g in groups for i in g.members}
    ids = [i for g in groups for i in g.members if i in shown]
    rows = []
    for i in ids:
        one, group, s = instances[i], group_of[i], instances[i].status
        queued = sum(len(kinds) for kinds in s.queued.values()) if s else 0
        rows.append(
            [
                Cell(text=one.name, href=page_of(i)),
                Cell(text="Standalone", muted=True) if group.alone else group.name,
                _health(one),
                _state("clients", one, group, instances),
                _state("rules", one, group, instances),
                s.version if s else "",
                (s.freeradius_version or "") if s else "",
                queued,
                one.read_at,
            ]
        )
    if not instances:
        return PanelContent(blocks=[Text(text=_EMPTY)])
    fields = [
        InputField(
            name="source",
            label="Copy from",
            type=FieldType.SELECT,
            choices={"": "Choose an instance", **{i: o.name for i, o in instances.items()}},
            default="",
        ),
        InputField(name="version", label="Version", placeholder="1.8.0", max_length=20),
    ]
    clusters = [g for g in groups if not g.alone and set(g.members) <= shown]
    return PanelContent(
        blocks=[
            *_warnings(instances, groups),
            Table(
                columns=[
                    "Instance",
                    "Group",
                    "RADIUS",
                    "Clients",
                    "Rules",
                    "Version",
                    "FreeRADIUS",
                    "Queued",
                    "Read",
                ],
                hidden=["Queued"],
                rows=rows,
                keys=ids,
                lines=2,
                search=True,
                filters=[field],
                tools=[Button(action="refresh", label="Read again", icon="refresh")],
                select=[
                    Button(action="refresh", label="Read"),
                    Button(action="apply_clients", label="Apply clients"),
                    Button(action="apply_rules", label="Apply rules"),
                    Button(
                        action="restart",
                        label="Restart RADIUS",
                        confirm="Restart RADIUS on the selected instances, one at a time in each "
                        "group?",
                    ),
                    Button(action="copy", label="Copy to these"),
                    Button(action="upgrade", label="Set version"),
                ],
                picks=[
                    Pick(name=f"group_{n}", label=f"Select {g.name}", keys=list(g.members))
                    for n, g in enumerate(clusters)
                ],
                fields=fields,
            ),
        ]
    )


def _where(item: Item, instances: Mapping[str, Instance], among: Collection[str]) -> Cell:
    names = ", ".join(instances[i].name for i in item.on)
    return Cell(text=f"{len(item.on)} of {len(among)}", tooltip=names)


def _same(item: Item) -> Cell:
    if item.same:
        return Cell(text="Yes" if len(item.on) > 1 else "Only one", status=HealthStatus.OK)
    return Cell(text="No", status=HealthStatus.WARNING, tooltip="It differs between instances.")


def items_panel(
    kind: Kind,
    instances: Mapping[str, Instance],
    groups: Sequence[Group],
    view: Mapping[str, str],
) -> PanelContent:
    field, shown = group_filter(groups, view)
    drawer = "client" if kind == "clients" else "rule"
    rows = []
    for item in items_of(kind, [one for i, one in instances.items() if i in shown]):
        x = item.first
        name = Cell(
            text=x["name"],
            href=drawer_href(ID, drawer, {"key": item.key, "group": str(field.default)}),
        )
        if kind == "clients":
            about = [", ".join(x["cidrs"]), x.get("require_message_authenticator", "yes")]
        else:
            scope = f"Profile {x['nas_profile']}" if x.get("nas_profile") else x.get("nas_ip")
            sent = "; ".join(f"{a['attr']} {a['op']} {a['value']}" for a in x["attributes"])
            about = [x["ldap_group"], scope or "Every device", sent]
        on = "Yes" if x.get("enabled", True) else "No"
        rows.append([name, *about, on, _where(item, instances, shown), _same(item)])
    middle = (
        ["Networks", "Message-Authenticator"]
        if kind == "clients"
        else ["LDAP group", "For", "Attributes"]
    )
    return PanelContent(
        blocks=[
            Table(
                columns=["Name", *middle, "Enabled", "Instances", "Same"],
                fixed=["Enabled", "Instances", "Same"],
                rows=rows,
                search=True,
                page_size=50,
                filters=[field],
                empty="None were read yet." if instances else "No instances yet.",
            )
        ]
    )


def host_panel(one: Instance, group: Group, all_: Mapping[str, Instance]) -> PanelContent:
    s = one.status
    blocks: list[Text | Buttons] = []
    if one.problem:
        blocks.append(Text(text=one.problem, status=HealthStatus.CRITICAL))
    if s is None:
        blocks.append(Text(text="It was not read yet."))
    else:
        if s.first_client:
            blocks.append(Text(text=FIRST_CLIENT, status=HealthStatus.WARNING))
        blocks += [
            Text(label="RADIUS", text="Running" if s.running else "Down"),
            Text(label="Name of the node", text=s.name),
            Text(label="Group", text="Standalone" if group.alone else group.name),
            Text(label="Web panel", text="On" if s.ui else "Off (headless)"),
            Text(label="Version", text=s.version),
            Text(label="FreeRADIUS", text=s.freeradius_version or "Not known"),
        ]
        for title, kind in (("Clients", s.clients), ("Rules", s.rules)):
            text = f"{kind.count}, " + ("not applied yet" if kind.pending else "applied")
            if kind.applied_at:
                text += f". Last: {_time(kind.applied_at)} by {kind.applied_by}, {kind.result}"
            blocks.append(Text(label=title, text=text))
        known = {i.status.url for i in all_.values() if i.status}
        if others := [p.name or p.url for p in s.peers if p.url not in known]:
            blocks.append(Text(label="Members that Majakka does not have", text=", ".join(others)))
        for url, kinds in s.queued.items():
            text = f"{url}: {', '.join(kinds)}"
            if not s.ui:
                text += ". Not sent while the web panel is off: apply it there by hand"
            blocks.append(Text(label="Waits for a member", text=text))
    params = {"host": one.host_id}
    blocks.append(
        Buttons(
            items=[
                Button(action="refresh", label="Read again", params=params),
                Button(action="apply_clients", label="Apply clients", params=params),
                Button(action="apply_rules", label="Apply rules", params=params),
                Button(
                    action="restart",
                    label="Restart RADIUS",
                    params=params,
                    confirm=f"Restart RADIUS on {one.name}?",
                ),
            ]
        )
    )
    return PanelContent(blocks=[*blocks])


def _time(iso: str) -> str:
    try:
        return utc_text(datetime.fromisoformat(iso))
    except ValueError:
        return iso


def log_panel(host_id: str, log: str, found: tuple[datetime, str] | None) -> PanelContent:
    field = InputField(name="log", label="Log", type=FieldType.SELECT, choices=LOGS, default=log)
    read = Button(
        action="read_log",
        label="Read the log",
        icon="refresh",
        with_label=True,
        params={"host": host_id, "log": log},
        last=found[0] if found else None,
    )
    text = Text(text=found[1] or "It is empty.", code=True) if found else Text(text="Not read yet.")
    return PanelContent(blocks=[Filters(fields=[field]), Buttons(items=[read]), text])
