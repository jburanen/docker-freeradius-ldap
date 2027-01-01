import asyncio
import json
import pathlib

import pytest

from freeradius_ldap import drawers, remote, state

RULE = {
    "name": "admins",
    "ldap_group": "netadmins",
    "scope": "any",
    "enabled": "true",
    "preset": "cisco-admin",
    "attributes": "[]",
}
CLIENT = {
    "name": "switches",
    "cidrs": "192.0.2.0/24\n198.51.100.1",
    "secret": "s3cret",
    "enabled": "true",
}


def tick(world, *names):
    return {drawers.target_name(world.hosts[n].host.id): "true" for n in names}


async def drawer(world, drawer_id, key=""):
    content = await world.plugin.drawer_view(drawer_id, {"key": key} if key else {})
    return content, content.save.params["token"]


async def save(world, kind, values, *names, key="", **more):
    _, token = await drawer(world, kind if key else f"add_{kind}", key)
    params = {**values, **more, **tick(world, *names), "token": token}
    return await world.plugin.drawer_action(kind, f"save_{kind}", params)


def shown(content):
    return content.model_dump_json()


async def rows(world, panel, **view):
    content = await world.plugin.panel_view(panel, view)
    table = content.blocks[-1]
    return [
        dict(zip(table.columns, [getattr(c, "text", c) for c in row], strict=True))
        for row in table.rows
    ]


async def run(world, action, *names, **inputs):
    """As core does it: all hosts of a job at once."""
    some = [world.hosts[n].host for n in names]
    return await asyncio.gather(*(world.plugin.run_action(action, h, inputs) for h in some))


# --- reading and groups -----------------------------------------------------------------------
async def test_clusters_and_standalone(world):
    world.add("a", "b", cluster=True)
    world.add("solo")
    await world.read()
    found = {r["Instance"]: r for r in await rows(world, "instances")}
    assert found["a"]["Group"] == found["b"]["Group"] == "Cluster of a"
    assert found["solo"]["Group"] == "Standalone"
    assert found["solo"]["RADIUS"] == "Running" and found["solo"]["Version"] == "1.8.0"
    assert found["a"]["Clients"] == "Pending"
    await run(world, "apply_clients", "a", "b")
    await run(world, "apply_rules", "a", "b")
    assert {r["Clients"] for r in await rows(world, "instances", group="host:id/a")} == {"Applied"}


async def test_pages_without_hosts_and_before_reading(world):
    for panel in ("instances", "clients", "rules"):
        await world.plugin.panel_view(panel, {})
    world.add("a")
    for panel in ("instances", "clients", "rules", "host", "log"):
        await world.plugin.panel_view(panel, {"host": "id/a"})
    with pytest.raises(ValueError):
        await world.plugin.panel_view("host", {"host": "other"})


async def test_named_group(world):
    world.add("a", "b")
    for name in ("a", "b"):
        view = {"host": f"id/{name}"}
        await world.plugin.drawer_view("settings", view)
        await world.plugin.drawer_action("settings", "save_host", {**view, "group": "Pair"})
    await world.read()
    assert {r["Group"] for r in await rows(world, "instances")} == {"Pair"}


async def test_offline_keeps_what_was_known(world):
    world.add("a", "b", cluster=True)
    await world.read()
    world.hosts["b"].offline = True
    (result,) = await run(world, "refresh", "b")
    assert not result.ok and "Cannot connect" in result.message
    found = {r["Instance"]: r for r in await rows(world, "instances")}
    assert found["b"]["RADIUS"] == "Not read" and found["b"]["Group"] == "Cluster of a"
    assert (await world.plugin.widget_value("down")).value == 1


async def test_old_version(world):
    world.add("a")
    world.hosts["a"].labelled = False
    (result,) = await run(world, "refresh", "a")
    assert not result.ok and "1.8.0" in result.message


async def test_sudo_only_if_needed(world):
    world.add("a")
    world.hosts["a"].docker_group = False
    (result,) = await run(world, "refresh", "a")
    assert result.ok


# --- editing ----------------------------------------------------------------------------------
async def test_add_on_some(world):
    world.add("a", "b", "c")
    await world.read()
    result = await save(world, "client", CLIENT, "a", "b")
    assert result.ok, result
    assert world.trace == []  # saved, not applied
    found = {r["Name"]: r for r in await rows(world, "clients")}
    assert found["switches"]["Instances"] == "2 of 3" and found["switches"]["Same"] == "Yes"
    assert found["default"]["Instances"] == "3 of 3"
    assert world.hosts["a"].app.load_clients()[1]["cidrs"] == ["192.0.2.0/24", "198.51.100.1"]


async def test_edit_keeps_secrets_and_gives_them_to_new_instances(world):
    world.add("a", "b")
    await world.read()
    await save(world, "client", CLIENT, "a")
    edited = {**CLIENT, "secret": "", "cidrs": "203.0.113.0/24"}
    result = await save(world, "client", edited, "a", "b", key="switches")
    assert result.ok, result
    for name in ("a", "b"):
        item = world.hosts[name].app.load_clients()[1]
        assert (item["secret"], item["cidrs"]) == ("s3cret", ["203.0.113.0/24"])


async def test_a_change_made_elsewhere_is_not_lost(world):
    world.add("a", "b")
    await world.read()
    await save(world, "client", CLIENT, "a", "b")
    _, token = await drawer(world, "client", "switches")
    app = world.hosts["b"].app
    items = app.load_clients()
    items[1]["cidrs"] = ["203.0.113.9"]
    app.save_clients(items)
    params = {**CLIENT, "nas_type": "cisco", **tick(world, "a", "b"), "token": token}
    result = await world.plugin.drawer_action("client", "save_client", params)
    assert not result.ok and "Saved on a." in result.message and "b:" in result.message
    assert app.load_clients()[1]["cidrs"] == ["203.0.113.9"]
    # Again, only for the one that worked: that is not a conflict with itself.
    params = {**CLIENT, **tick(world, "a"), "token": token}
    assert (await world.plugin.drawer_action("client", "save_client", params)).ok


async def test_rules_and_presets(world):
    world.add("a", "b", cluster=True)
    await world.read()
    result = await save(world, "rule", RULE, "a", "b", apply="1")
    assert result.job_id == "job" and world.jobs == [("apply_rules", ["a", "b"], {})]
    (row,) = await rows(world, "rules")
    assert row["Attributes"] == "Cisco-AVPair += shell:priv-lvl=15" and row["Same"] == "Yes"
    content, _ = await drawer(world, "rule", "admins")
    assert content.name == "admins"
    renamed = {**RULE, "name": "ops", "preset": "", "attributes": '[["Class", "", "x"]]'}
    assert (await save(world, "rule", renamed, "a", "b", key="admins")).ok
    assert [r["Name"] for r in await rows(world, "rules")] == ["ops"]
    for h in world.hosts.values():
        assert h.app.load_rules()[0]["attributes"] == [{"attr": "Class", "op": "=", "value": "x"}]


async def test_rule_for_a_profile(world):
    world.add("a")
    await world.read()
    rule = {**RULE, "scope": "profile", "nas_profile": "default"}
    assert (await save(world, "rule", rule, "a")).ok
    assert (await rows(world, "rules"))[0]["For"] == "Profile default"
    await drawer(world, "rule", "admins")


async def test_what_is_missing(world):
    world.add("a")
    await world.read()
    empty = {"name": "", "cidrs": "", "secret": ""}
    assert (await save(world, "client", empty, "a")).errors.keys() == {"name", "cidrs", "secret"}
    assert not (await save(world, "client", CLIENT)).ok  # no instance ticked
    bad = await save(world, "client", {**CLIENT, "cidrs": "nope"}, "a")
    assert not bad.ok and "invalid CIDR" in bad.message
    stale = {**CLIENT, **tick(world, "a"), "token": "x"}
    assert not (await world.plugin.drawer_action("client", "save_client", stale)).ok


async def test_delete(world):
    world.add("a", "b")
    await world.read()
    await save(world, "client", CLIENT, "a", "b")
    _, token = await drawer(world, "client", "switches")
    params = {"token": token, **tick(world, "a")}
    assert (await world.plugin.drawer_action("client", "delete_client", params)).ok
    assert [len(h.app.load_clients()) for h in world.hosts.values()] == [1, 2]
    _, token = await drawer(world, "client", "switches")
    params = {"token": token, "all": "1"}
    assert (await world.plugin.drawer_action("client", "delete_client", params)).ok
    assert [len(h.app.load_clients()) for h in world.hosts.values()] == [1, 1]


async def test_secrets_stay_out_of_everything(world):
    world.add("a", "b", cluster=True)
    await world.read()
    results = [await save(world, "client", CLIENT, "a", apply="1")]
    results += await run(world, "copy", "a", "b", source="a")
    seen = [r.model_dump_json() for r in results] + [json.dumps(world.jobs)]
    for panel in ("instances", "clients", "rules", "host"):
        seen.append(shown(await world.plugin.panel_view(panel, {"host": "id/a"})))
    content, _ = await drawer(world, "client", "switches")
    seen += [shown(content), repr(world.plugin._seen)]
    seen += [c for h in world.hosts.values() for c in h.commands]
    revisions = [i["revision"] for i in world.plugin._seen["id/a"].items["clients"]]
    for text in seen:
        assert "s3cret" not in text and "testing123" not in text
        assert not any(r in text for r in revisions)
    keys = await world.plugin.ctx.cache.keys(), await world.plugin.ctx.store.keys()
    assert not any(list(k) for k in keys)


# --- jobs -------------------------------------------------------------------------------------
async def test_copy_shows_what_changes_and_asks(world):
    world.add("a", "b")
    await world.read()
    await save(world, "client", CLIENT, "a")
    await save(world, "rule", RULE, "b")
    params = {"selected": "id/a\nid/b", "source": "id/a"}
    asked = await world.plugin.panel_action("instances", "copy", params)
    assert [c.after for c in asked.ask.changes] == ["1 added", "1 removed"] and not world.jobs
    params |= {"confirmed": "true", "clients": "true", "rules": "true", "apply": "true"}
    await world.plugin.panel_action("instances", "copy", params)
    ((action, names, inputs),) = world.jobs
    assert (action, names) == ("copy", ["b"])
    (result,) = await run(world, action, *names, **inputs)
    assert result.ok, result
    assert world.hosts["b"].app.load_clients()[1]["secret"] == "s3cret"
    assert world.hosts["b"].app.load_rules() == []
    assert world.trace == [("b", "apply", "clients"), ("b", "apply", "rules")]


def watch_restarts(world, *names):
    """How many of them restart at the same time, at most."""
    busy = {"now": 0, "most": 0}
    for name in names:
        host = world.hosts[name]
        real = host.run

        async def slow(command, real=real, **kw):
            if not command.endswith("restart"):
                return await real(command, **kw)
            busy["now"] += 1
            busy["most"] = max(busy["most"], busy["now"])
            await asyncio.sleep(0.02)
            busy["now"] -= 1
            return await real(command, **kw)

        host.run = slow
    return busy


async def test_one_member_at_a_time_and_stop_at_a_failure(world):
    names = ["a", "b", "c"]
    world.add(*names, cluster=True)
    world.add("solo")
    busy = watch_restarts(world, *names)
    # Nothing was read yet: it finds out that they are a cluster first.
    assert all(r.ok for r in await run(world, "restart", *names))
    assert busy["most"] == 1
    world.trace.clear()
    world.hosts["a"].app._await_radiusd_up = lambda pid: (False, "it did not come back")
    first, second, third, solo = await run(world, "restart", *names, "solo")
    assert "did not come back" in first.message and solo.ok
    assert not second.ok and not third.ok and "Nothing was changed on b" in second.message
    assert [t[0] for t in world.trace if t[0] != "solo"] == ["a"]
    late = (await run(world, "restart", "c"))[0]  # core only lets five start at a time
    assert not late.ok


RESTARTS = pytest.mark.parametrize(
    ("action", "inputs"),
    [("restart", {}), ("apply_clients", {}), ("copy", {"source": "src"})],
)


@RESTARTS
@pytest.mark.parametrize("read", [False, True])
async def test_headless_without_group_never_restart_together(world, action, inputs, read):
    world.add("a", "b", "c", headless=True)
    world.add("src")
    if read:
        await world.read()
    app = world.hosts["src"].app
    app.save_clients([{**app.default_clients()[0], "cidrs": ["192.0.2.0/24"]}])
    busy = {"now": 0, "most": 0}
    for name in ("a", "b", "c"):
        host = world.hosts[name]

        async def slow(command, real=host.run, **kw):
            restarts = command.endswith((" restart", " apply"))
            busy["now"] += restarts
            busy["most"] = max(busy["most"], busy["now"])
            await asyncio.sleep(0.01)
            busy["now"] -= restarts
            return await real(command, **kw)

        host.run = slow
    assert all(r.ok for r in await run(world, action, "a", "b", "c", **inputs))
    assert busy["most"] == 1 and {t[0] for t in world.trace} == {"a", "b", "c"}


@RESTARTS
async def test_a_failure_stops_the_other_headless_ones(world, action, inputs):
    world.add("a", "b", "c", headless=True)
    world.add("src")
    for name in ("a", "b", "c"):
        app = world.hosts[name].app
        app._await_radiusd_up = lambda pid: (False, "it did not come back")
    results = await run(world, action, "a", "b", "c", **inputs)
    assert not any(r.ok for r in results)
    assert len({t[0] for t in world.trace}) == 1  # only the first was touched
    halted = [r.message for r in results if "Nothing was changed" in r.message]
    assert len(halted) == 2 and all("without a group" in m for m in halted)
    late = (await run(world, action, "c", **inputs))[0]  # as core starts only a few at a time
    assert "Nothing was changed on c" in late.message


async def test_a_late_member_that_reads_slowly_is_stopped_too(world, monkeypatch):
    monkeypatch.setattr(state, "GRACE", 0.05)
    world.add("a", "b", headless=True)
    await world.read()
    world.hosts["a"].app._await_radiusd_up = lambda pid: (False, "no")
    assert not (await run(world, "restart", "a"))[0].ok
    real = world.hosts["b"].run

    async def slow(command, **kw):
        await asyncio.sleep(0.05)
        return await real(command, **kw)

    world.hosts["b"].run = slow
    assert "Nothing was changed on b" in (await run(world, "restart", "b"))[0].message


async def test_switched_to_headless_since_it_was_read(world):
    world.add("a", "b")
    await world.read()
    busy = watch_restarts(world, "a", "b")
    await run(world, "restart", "a", "b")
    assert busy["most"] == 2  # standalone ones with a panel do not wait for each other
    for h in world.hosts.values():
        h.app.UI_ENABLED = False
    busy["most"] = 0
    assert all(r.ok for r in await run(world, "restart", "a", "b"))
    assert busy["most"] == 1


async def test_headless_groups(world):
    world.add("a", "b", "c", headless=True)
    await world.read()
    notice = "have no group: a, b, c."
    assert notice in shown(await world.plugin.panel_view("instances", {}))
    for name, group in (("a", "One"), ("b", "Two")):
        params = {"host": f"id/{name}", "group": group}
        await world.plugin.drawer_action("settings", "save_host", params)
    # One that is left is not several.
    assert "have no group" not in shown(await world.plugin.panel_view("instances", {}))
    busy = watch_restarts(world, "a", "b", "c")
    world.hosts["a"].app._await_radiusd_up = lambda pid: (False, "no")
    a, b, c = await run(world, "restart", "a", "b", "c")
    assert not a.ok and b.ok and c.ok and busy["most"] == 3


async def test_a_cluster_with_a_headless_member(world):
    """It goes with the headless ones that could belong to it too."""
    world.add("a", "b", cluster=True)
    world.add("c", headless=True)
    world.hosts["a"].app.UI_ENABLED = False
    busy = watch_restarts(world, "a", "b", "c")
    assert all(r.ok for r in await run(world, "restart", "a", "b", "c"))
    assert busy["most"] == 1


async def test_not_restarted_if_its_mode_is_not_known(world):
    world.add("a", "b", headless=True)
    for h in world.hosts.values():
        h.offline = True
    await asyncio.gather(
        *(world.plugin.run_action("refresh", h.host, {}) for h in [*world.hosts.values()])
    )
    assert all("Cannot connect" in r.message for r in await run(world, "restart", "a", "b"))
    for h in world.hosts.values():
        h.offline = False
    busy = watch_restarts(world, "a", "b")
    assert all(r.ok for r in await run(world, "restart", "a", "b"))
    assert busy["most"] == 1


async def test_older_versions_have_a_panel(world):
    world.add("a", "b")
    for h in world.hosts.values():
        h.says_mode = False
    await world.read()
    page = shown(await world.plugin.panel_view("instances", {}))
    assert "headless" not in page and "first run" not in page
    assert "Off" not in shown(await world.plugin.panel_view("host", {"host": "id/a"}))
    busy = watch_restarts(world, "a", "b")
    assert all(r.ok for r in await run(world, "restart", "a", "b"))
    assert busy["most"] == 2


async def test_warns_until_the_first_client_is_replaced(world):
    world.add("a", "b")
    await world.read()

    async def pages():
        views = [("instances", {}), ("host", {"host": "id/a"})]
        return [shown(await world.plugin.panel_view(*v)) for v in views]

    assert all("first run is still in use" in p for p in await pages())
    await run(world, "apply_clients", "a")
    edited = {**CLIENT, "name": "default"}
    assert (await save(world, "client", edited, "a", key="default")).ok
    assert all("first run is still in use" in p for p in await pages())  # not applied
    await run(world, "apply_clients", "a")
    table, host = await pages()
    assert "goes for b." in table and "first run" not in host


async def test_who_did_it_is_in_the_log(world):
    world.add("a", "b")
    await world.read()
    await save(world, "client", CLIENT, "a")
    world.user = "bob"
    await run(world, "apply_clients", "a")
    await run(world, "copy", "b", source="a")
    world.user = "x" * 200
    await run(world, "restart", "b")
    _, token = await drawer(world, "client", "switches")
    world.user = "carol"
    params = {"token": token, **tick(world, "a")}
    await world.plugin.drawer_action("client", "delete_client", params)
    assert world.hosts["a"].app.load_clients_state()["applied_by"] == "bob (Majakka)"
    assert world.hosts["b"].app.load_clients_state()["applied_by"] == "bob (Majakka)"
    said = [json.loads(s).get("by") for h in world.hosts.values() for s in h.requests]
    assert {s for s in said if s} == {
        "alice (Majakka)",
        "bob (Majakka)",
        "carol (Majakka)",
        "x" * 80 + " (Majakka)",
    }


async def test_queued_changes_of_a_headless_instance(world):
    world.add("a", headless=True)
    app = world.hosts["a"].app
    queue = {"pending": {"http://old:8080": {"rules": {"payload": []}}}}
    app.atomic_write(app.PENDING_PATH, json.dumps(queue))
    await world.read()
    page = shown(await world.plugin.panel_view("host", {"host": "id/a"}))
    assert "Not sent while the web panel is off" in page and "Off (headless)" in page


async def test_after_a_while_it_is_another_job(world, monkeypatch):
    monkeypatch.setattr(state, "GRACE", -1)
    world.add("a", "b", cluster=True)
    world.hosts["a"].app._await_radiusd_up = lambda pid: (False, "no")
    assert not (await run(world, "restart", "a"))[0].ok
    assert (await run(world, "restart", "b"))[0].ok


async def test_failed_apply_is_reported(world):
    world.add("a")
    world.hosts["a"].app.apply_clients = lambda *a: (False, "rolled back")
    (result,) = await run(world, "apply_clients", "a")
    assert not result.ok and result.message == "rolled back"


async def test_upgrade_and_back(world, monkeypatch):
    monkeypatch.setattr("freeradius_ldap._HEALTHY_TIME", 0.05)
    world.add("a", "b", cluster=True)
    results = await run(world, "upgrade", "a", "b", version="1.9.0")
    assert all(r.ok for r in results), results
    assert [t[0] for t in world.trace] == ["a", "b"]
    assert "hunter2" not in results[0].output  # compose quotes .env in errors
    assert not (await run(world, "upgrade", "a", version="1.9.0"))[0].changed
    world.trace.clear()
    for h in world.hosts.values():
        h.bad_versions = {"2.0.0"}
    first, second = await run(world, "upgrade", "a", "b", version="v2.0.0")
    assert "RADIUS does not run" in first.message and "1.9.0 runs again" in first.message
    assert not second.ok
    assert world.trace == [("a", "upgrade", "2.0.0"), ("a", "undo", "1.9.0")]


@pytest.mark.parametrize("version", ["", "latest", "1.7.4", "1.8", "1.8.0; id", "1.8.0\nX=1"])
async def test_bad_versions(world, version):
    world.add("a")
    assert not (await run(world, "upgrade", "a", version=version))[0].ok
    assert world.trace == []


async def test_panel_buttons(world):
    world.add("a", "b")
    action = world.plugin.panel_action
    await action("instances", "refresh", {})
    await action("host", "restart", {"host": "id/b"})
    assert world.jobs == [("refresh", ["a", "b"], {}), ("restart", ["b"], {})]
    assert not (await action("instances", "apply_rules", {"selected": ""})).ok
    assert not (await action("instances", "copy", {"selected": "id/a", "source": ""})).ok
    assert not (await action("instances", "copy", {"selected": "id/a", "source": "id/a"})).ok
    with pytest.raises(ValueError):
        await action("instances", "restart", {"selected": "id/other"})
    asked = await action("instances", "upgrade", {"selected": "id/a", "version": "1.9.0"})
    assert asked.ask.changes[0].after == "1.9.0"


async def test_log(world):
    world.add("a")
    app = world.hosts["a"].app
    log = pathlib.Path(app.LOG_FILES["freeradius"]["path"])
    log.write_text("Ready to process requests\n")  # noqa: ASYNC240 - a test
    params = {"host": "id/a", "log": "freeradius"}
    assert (await world.plugin.panel_action("log", "read_log", params)).ok
    assert "Ready to process" in shown(await world.plugin.panel_view("log", params))


# --- the shell --------------------------------------------------------------------------------
def panel(**more):
    values = {
        "name": "radius-admin",
        "state": "running",
        "role": "admin",
        "project": "radius",
        "folder": "/opt/my radius",
        "files": ("/opt/my radius/docker-compose.yml",),
    }
    return remote.Container(**{**values, **more})


def test_containers():
    with pytest.raises(remote.RemoteError, match="no container"):
        remote.panel_of([])
    with pytest.raises(remote.RemoteError, match="more than one"):
        remote.panel_of([panel(), panel(name="other")])
    with pytest.raises(remote.RemoteError, match="not running"):
        remote.panel_of([panel(state="exited")])
    with pytest.raises(remote.RemoteError, match="Docker Compose"):
        remote.upgrade_script(panel(folder=""), "1.8.0")


def test_answers():
    with pytest.raises(remote.RemoteError, match=r"1\.8\.0"):
        remote.parse_answer("", "python: can't open file '/app/ctl.py': [Errno 2]")
    with pytest.raises(remote.RemoteError, match="newer version of the plugin"):
        remote.parse_answer('{"protocol": 2, "ok": true, "data": {}}', "")
    with pytest.raises(remote.RemoteError, match="did not answer"):
        remote.parse_answer("[]", "")
