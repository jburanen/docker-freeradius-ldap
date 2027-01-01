import json

import app
import ctl
import engine
import pytest
import sync

RULE = {
    "name": "admins",
    "ldap_group": "netadmins",
    "nas_ip": "",
    "nas_profile": "",
    "enabled": True,
    "attributes": [{"attr": "Cisco-AVPair", "op": "+=", "value": "shell:priv-lvl=15"}],
}
PROFILE = {"name": "switches", "cidrs": ["192.0.2.0/24"], "secret": "s3cret"}


def call(command, **req):
    answer = ctl.run(command, json.dumps(req))
    json.dumps(answer)  # always possible
    return answer


def ok(command, **req):
    answer = call(command, **req)
    assert answer["ok"], answer
    return answer["data"]


def code(command, **req):
    answer = call(command, **req)
    assert not answer["ok"]
    return answer["code"]


def test_status():
    s = ok("status")
    assert (s["name"], s["running"], s["cluster"]) == ("r1", True, True)
    assert s["clients"]["count"] == 1 and s["clients"]["pending"]
    ok("apply", kind="clients")
    assert not ok("status")["clients"]["pending"]


def test_secrets_only_when_asked():
    ok("upsert", kind="clients", item=PROFILE)
    assert "s3cret" not in json.dumps(ok("export"))
    assert "s3cret" not in json.dumps(ok("status"))
    assert ok("export", secrets=True)["clients"][1]["secret"] == "s3cret"


def test_edit_keeps_the_secret_and_id():
    ok("upsert", kind="clients", item=PROFILE)
    before = ok("export")["clients"][1]
    changed = {**before, "cidrs": ["198.51.100.0/24"], "secret": None}
    ok("upsert", kind="clients", item=changed, match={"name": "switches"},
       expect=before["revision"])
    after = engine.load_clients()[1]
    assert after["secret"] == "s3cret" and after["cidrs"] == ["198.51.100.0/24"]
    assert after["id"] == before["id"] and "revision" not in after
    # What the caller saw is no longer so.
    assert code("upsert", kind="clients", item=changed, match={"name": "switches"},
                expect=before["revision"]) == "conflict"
    assert code("delete", kind="clients", match={"name": "switches"},
                expect=before["revision"]) == "conflict"


def test_revision_changes_with_the_secret():
    ok("upsert", kind="clients", item=PROFILE)
    first = ok("export")["clients"][1]["revision"]
    ok("upsert", kind="clients", item={**PROFILE, "secret": "other"}, match={"name": "switches"})
    assert ok("export")["clients"][1]["revision"] != first


def test_add_does_not_overwrite():
    ok("upsert", kind="clients", item=PROFILE)
    assert code("upsert", kind="clients", item=PROFILE) == "exists"
    assert code("upsert", kind="clients", item={**PROFILE, "name": "SWITCHES"}) == "exists"


def test_a_new_profile_needs_a_secret():
    assert code("upsert", kind="clients", item={**PROFILE, "secret": None}) == "invalid"
    assert len(engine.load_clients()) == 1


def test_missing_and_create():
    assert code("upsert", kind="rules", item=RULE, match={"name": "admins"}) == "missing"
    assert ok("upsert", kind="rules", item=RULE, match={"name": "admins"}, create=True)["created"]
    assert code("delete", kind="rules", match={"name": "nope"}) == "missing"
    ok("delete", kind="rules", match={"name": "admins"})
    assert engine.load_rules() == []


def test_rules_with_the_same_name_need_an_id():
    engine.save_rules([{**RULE, "id": "a"}, {**RULE, "id": "b"}])
    assert code("delete", kind="rules", match={"name": "admins"}) == "conflict"
    ok("delete", kind="rules", match={"name": "admins", "id": "b"})
    assert [r["id"] for r in engine.load_rules()] == ["a"]


def test_rule_needs_a_known_profile():
    assert code("upsert", kind="rules", item={**RULE, "nas_profile": "nope"}) == "missing"
    ok("upsert", kind="rules", item={**RULE, "nas_profile": "default"})


@pytest.mark.parametrize("field", ["name", "ldap_group"])
def test_no_line_breaks_in_the_users_file(field):
    bad = {**RULE, field: 'x\nDEFAULT Auth-Type := Accept'}
    assert code("upsert", kind="rules", item=bad) == "invalid"
    assert engine.validate_rules_payload([bad])


def test_replace():
    items = [{**PROFILE, "id": "p"}]
    assert ok("replace", kind="clients", items=items)["changed"]
    assert not ok("replace", kind="clients", items=[{**PROFILE, "id": "q", "enabled": True}])["changed"]
    assert code("replace", kind="clients", items=[{"name": "x"}]) == "invalid"
    assert code("replace", kind="clients", items="x") == "invalid"
    assert [c["name"] for c in engine.load_clients()] == ["switches"]


def test_apply_writes_the_files():
    ok("upsert", kind="rules", item=RULE)
    ok("apply", kind="rules", by="Majakka")
    with open(engine.AUTHORIZE_PATH, encoding="utf-8") as f:
        assert 'Ldap-Group == "netadmins"' in f.read()
    assert engine.load_state()["applied_by"] == "Majakka"


def test_clients_are_not_applied_for_nothing(monkeypatch):
    ok("apply", kind="clients")
    monkeypatch.setattr(engine, "apply_clients", lambda *a: pytest.fail("restarted"))
    assert "already" in ok("apply", kind="clients")["message"]


def test_no_enabled_profile():
    item = engine.load_clients()[0]
    ok("upsert", kind="clients", item={**item, "enabled": False}, match={"name": "default"})
    assert code("apply", kind="clients") == "invalid"
    ok("delete", kind="clients", match={"name": "default"})
    assert code("apply", kind="clients") == "invalid"


def test_failed_apply(monkeypatch):
    monkeypatch.setattr(engine, "apply_clients", lambda *a: (False, "rolled back"))
    answer = call("apply", kind="clients")
    assert (answer["code"], answer["error"]) == ("failed", "rolled back")


def test_logs():
    with open(engine.LOG_FILES["freeradius"]["path"], "w", encoding="utf-8") as f:
        f.write("one\ntwo\nthree\n")
    assert ok("logs", log="freeradius", lines=2)["text"] == "two\nthree"
    assert code("logs", log="../x") == "invalid"


def test_bad_requests():
    assert ctl.run("nope", "")["code"] == "invalid"
    assert ctl.run("status", "{")["code"] == "invalid"
    assert ctl.run("status", "[]")["code"] == "invalid"
    assert ctl.run("status", "")["ok"]
    assert code("apply", kind="x") == "invalid"
    assert code("delete", kind="rules") == "invalid"


def test_the_panel_still_works():
    c = app.app.test_client()
    with c.session_transaction() as s:
        s["user"], s["_csrf"] = "me", "t"
    form = {"_csrf": "t", "name": "r", "ldap_group": "g", "enabled": "on",
            "attr": "Class", "op": "=", "value": "x"}
    assert c.post("/rules/new", data=form).status_code == 302
    assert engine.load_rules()[0]["name"] == "r"
    c.post("/rules/new", data={**form, "name": "a\nb"})
    assert len(engine.load_rules()) == 1
    assert c.post("/apply", data={"_csrf": "t"}).status_code == 302
    assert c.post("/clients/apply", data={"_csrf": "t"}).status_code == 302
    for page in ("/", "/clients", "/cluster", "/logs/auth", "/rules/new", "/clients/new"):
        assert c.get(page).status_code == 200


def test_cluster_api_takes_the_lock_again():
    body = json.dumps({"rules": [RULE], "config_ts": 9e9}).encode()
    ts = str(int(__import__("time").time()))
    r = app.app.test_client().post("/api/cluster/apply", data=body, headers={
        "Content-Type": "application/json", "X-Cluster-Timestamp": ts,
        "X-Cluster-Signature": sync.cluster_sign(ts, body)})
    assert r.status_code == 200 and r.json["ok"]
    with engine.config_lock(), engine.config_lock():
        pass
    assert engine._config_depth == 0


def test_status_says_the_mode(monkeypatch):
    assert ok("status")["ui"] is True
    monkeypatch.setattr(engine, "UI_ENABLED", False)
    assert ok("status")["ui"] is False


def test_first_client_until_another_is_applied():
    assert ok("status")["first_client"]
    ok("apply", kind="clients")
    item = ok("export")["clients"][0]
    # Its name does not matter.
    ok("upsert", kind="clients", item={**item, "name": "all"}, match={"name": "default"})
    ok("apply", kind="clients")
    assert ok("status")["first_client"]
    ok("upsert", kind="clients", item={**item, "secret": "other"}, match={"name": "all"})
    assert ok("status")["first_client"]  # the server still has the old one
    ok("apply", kind="clients")
    assert not ok("status")["first_client"]


@pytest.mark.parametrize("change", [
    {"cidrs": ["192.0.2.0/24"]}, {"secret": "other"}, {"enabled": False}])
def test_not_the_first_client(change):
    engine.save_clients([{**engine.default_clients()[0], **change}, PROFILE])
    assert not ok("status")["first_client"]


def test_first_client_among_others():
    first = engine.default_clients()[0]
    engine.save_clients([PROFILE, {**first, "cidrs": ["192.0.2.1", "0.0.0.0/0"]}])
    assert ok("status")["first_client"]
    # The network of one and the secret of another are not one client.
    engine.save_clients([{**first, "secret": "x"}, {**first, "name": "b", "cidrs": ["192.0.2.1"]}])
    assert not ok("status")["first_client"]
