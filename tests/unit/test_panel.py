"""The web forms, used beside ctl.py (or a second browser)."""

import json
import re

import app
import ctl
import engine
import pytest
import sync

RULE = {"id": "r1", "name": "admins", "ldap_group": "netadmins", "nas_ip": "", "nas_profile": "",
        "enabled": True, "attributes": [{"attr": "Class", "op": "=", "value": "x"}]}
RULE_FORM = {"name": "admins", "ldap_group": "from the form", "enabled": "on",
             "attr": "Class", "op": "=", "value": "x"}
PROFILE = {"id": "c1", "name": "switches", "cidrs": ["192.0.2.0/24"], "secret": "old",
           "enabled": True}
PROFILE_FORM = {"name": "switches", "cidr": "192.0.2.0/24", "secret": "from the form",
                "enabled": "on"}


@pytest.fixture
def web():
    engine.save_rules([RULE])
    engine.save_clients([PROFILE])
    client = app.app.test_client()
    with client.session_transaction() as s:
        s["user"], s["_csrf"] = "me", "t"
    return client


def revision_in(page):
    return re.search(r'name="revision" value="(\w*)"', page.text)[1]


CASES = pytest.mark.parametrize(("kind", "url", "form", "field"), [
    ("rules", "/rules/r1/edit", RULE_FORM, "ldap_group"),
    ("clients", "/clients/c1/edit", PROFILE_FORM, "secret"),
])


def stored(kind):
    return ctl.load(kind)[0]


def change_elsewhere(kind, field):
    item = {**stored(kind), field: "newer"}
    answer = ctl.run("upsert", json.dumps({"kind": kind, "item": item,
                                           "match": {"name": item["name"]}}))
    assert answer["ok"], answer


@CASES
def test_edit(web, kind, url, form, field):
    form = {**form, "_csrf": "t", "revision": revision_in(web.get(url))}
    assert web.post(url, data=form).status_code == 302
    assert stored(kind)[field] == "from the form"
    # A double click sends it again.
    assert web.post(url, data=form).status_code == 302


@CASES
def test_a_stale_edit_is_refused(web, kind, url, form, field):
    form = {**form, "_csrf": "t", "revision": revision_in(web.get(url))}
    change_elsewhere(kind, field)
    page = web.post(url, data=form)
    assert page.status_code == 409 and "Not saved" in page.text
    assert stored(kind)[field] == "newer"
    # What was entered is still there, and sending it again does not get it in.
    assert 'value="from the form"' in page.text
    assert web.post(url, data={**form, "revision": revision_in(page)}).status_code == 409
    assert stored(kind)[field] == "newer"
    # Opened again, it can be saved.
    form["revision"] = revision_in(web.get(url))
    assert web.post(url, data=form).status_code == 302
    assert stored(kind)[field] == "from the form"


@CASES
def test_a_form_without_revision_is_refused(web, kind, url, form, field):
    """Such as one that was open while the panel was upgraded."""
    before = stored(kind)
    assert web.post(url, data={**form, "_csrf": "t"}).status_code == 409
    assert stored(kind) == before


def test_an_error_in_the_form_does_not_make_a_stale_edit_current(web):
    url = "/clients/c1/edit"
    form = {**PROFILE_FORM, "_csrf": "t", "revision": revision_in(web.get(url))}
    page = web.post(url, data={**form, "cidr": "nonsense"})
    assert page.status_code == 200 and "Invalid IP address" in page.text
    change_elsewhere("clients", "secret")
    assert web.post(url, data={**form, "revision": revision_in(page)}).status_code == 409
    assert stored("clients")["secret"] == "newer"


def test_new_forms_need_no_revision(web):
    for url in ("/rules/new", "/clients/new"):
        assert 'name="revision"' not in web.get(url).text


def test_apply_results_of_the_peers(web, monkeypatch):
    sync.save_peers([{"name": "up", "url": "http://up"}, {"name": "down", "url": "http://down"}])

    def call(url, endpoint, payload, timeout=0):
        assert engine._config_depth == 0  # never while holding the lock
        if url == "http://down":
            raise sync.ClusterError("no route")
        return {"ok": True, "message": "applied there", "peers": []}

    monkeypatch.setattr(sync, "cluster_call", call)
    for url in ("/apply", "/clients/apply"):
        page = web.post(url, data={"_csrf": "t", "has_targets": "1", "target": [
            "local", "http://up", "http://down"]}, follow_redirects=True)
        assert "up: applied there" in page.text
        assert "down: unreachable (no route)" in page.text
    assert sorted(engine.load_pending()["http://down"]) == ["clients", "rules"]
    assert ctl.run("status", "")["data"]["queued"] == {"http://down": ["clients", "rules"]}


@pytest.mark.parametrize(("commit", "shown"), [
    ("", None), ("main", None), ("95e66a0", "95e66a0"), ("95E66A0" + "1" * 33, "95e66a0"),
    ("95e66a0-dirty\n", "95e66a0+"),
])
def test_build_number(commit, shown):
    assert app.build_number(commit) == shown


@pytest.mark.parametrize("build", [None, "95e66a0"])
def test_version_and_build_on_the_pages(web, monkeypatch, build):
    monkeypatch.setattr(app, "BUILD_NUMBER", build)
    login = app.app.test_client().get("/login").text
    header, footer = re.search("<header>.*</header>", login, re.S)[0], login.split("<footer>")[1]
    assert f"v{engine.ADMIN_VERSION}" in header and "FreeRADIUS 3" not in login
    assert ("build 95e66a0" in header) == bool(build) and "build" not in footer
    page = web.get("/clients").text
    header, footer = re.search("<header>.*</header>", page, re.S)[0], page.split("<footer>")[1]
    assert f"v{engine.ADMIN_VERSION}" in footer and "class=\"version\"" not in header
    assert ("build 95e66a0" in footer) == bool(build)
