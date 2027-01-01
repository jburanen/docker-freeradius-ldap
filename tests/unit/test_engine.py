"""ctl.py on its own, the timed rotation of the logs, and the first start."""

import json
import os
import pathlib
import subprocess
import sys
import threading
import time

import engine
import pytest

APP = pathlib.Path(engine.__file__).parent


@pytest.fixture
def bare(tmp_path):
    """Runs Python with only its standard library (-S: no installed packages)
    and only the folders in the environment: no ADMIN_GROUP or LDAP settings."""
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "SYSTEMROOT")}
    for key, name in (("ADMIN_DATA_DIR", "data"), ("RADIUS_FILES_DIR", "files"),
                      ("RADIUS_CLIENTS_DIR", "clients"), ("RADIUS_LOG_DIR", "logs")):
        (tmp_path / name).mkdir()
        env[key] = str(tmp_path / name)
    if sys.platform == "win32":
        (tmp_path / "lib").mkdir()
        (tmp_path / "lib" / "fcntl.py").write_text("LOCK_EX = 2\ndef flock(f, how): pass\n")
        env["PYTHONPATH"] = str(tmp_path / "lib")

    def run(*args, more=None, **req):
        env.update(more or {})
        return subprocess.run([sys.executable, "-S", *args], input=json.dumps(req), env=env,
                              cwd=tmp_path, text=True, capture_output=True, timeout=60)
    run.env = env
    return run


def test_headless(bare, tmp_path):
    """main.py without the panel: no installed packages, and none of its settings."""
    queue = {"pending": {"http://r2:8080": {"rules": {"payload": []}}}}
    (tmp_path / "data" / "pending.json").write_text(json.dumps(queue))
    (tmp_path / "clients" / "clients.conf").touch()  # or it waits for radiusd
    env = {**bare.env, "RADIUS_ADMIN_UI": "off", "CLUSTER_SECRET": "cluster"}
    log = tmp_path / "logs" / "auth.log"
    process = subprocess.Popen([sys.executable, "-S", str(APP / "main.py")], env=env,
                               cwd=tmp_path, stderr=subprocess.PIPE)
    try:
        authorize, end = tmp_path / "files" / "authorize", time.monotonic() + 20
        conf = tmp_path / "clients" / "clients.conf"
        while not (authorize.exists() and conf.stat().st_size) and time.monotonic() < end:
            time.sleep(0.05)
        assert "client default {" in conf.read_text()
        time.sleep(0.3)
        assert process.poll() is None  # it stays
    finally:
        process.kill()
        process.communicate()
    text = log.read_text()
    assert "WARNING radius-admin: CLUSTER_SECRET is set" in text
    assert "queued for http://r2:8080 (rules) will NOT be sent" in text
    assert json.loads((tmp_path / "data" / "pending.json").read_text()) == queue


def test_headless_does_not_load_the_panel(bare, tmp_path):
    code = (f"import sys; sys.path.insert(0, {str(APP)!r}); import main; "
            "main.engine.startup = lambda: None; main.threading.Event.wait = lambda self: None; "
            "main.main(); print(*sorted({'app', 'engine', 'sync'} & set(sys.modules)))")
    r = bare("-c", code, more={"RADIUS_ADMIN_UI": "off"})
    assert r.stdout.split() == ["engine"], r.stderr
    assert "WARNING" not in r.stderr  # no cluster, so nothing to warn about


@pytest.mark.parametrize(("value", "on"), [
    (None, True), ("", True), ("on", True), ("yes", True), ("of", True),
    ("off", False), (" OFF ", False), ("false", False), ("no", False), ("0", False)])
def test_the_panel_is_on_unless_turned_off(bare, value, on):
    code = (f"import sys; sys.path.insert(0, {str(APP)!r}); import types, main; "
            "sys.modules['app'] = types.SimpleNamespace(main=lambda: print('panel')); "
            "main.headless = lambda: print('headless'); main.main()")
    r = bare("-c", code, more={} if value is None else {"RADIUS_ADMIN_UI": value})
    assert r.stdout.split() == ["panel" if on else "headless"], r.stderr
    assert ("neither on nor off" in r.stderr) == (value == "of")


def test_compose_files_differ_only_in_the_panel():
    def lines(name):
        text = (APP.parents[1] / name).read_text(encoding="utf-8")
        return [x for x in text.splitlines() if x.strip() and not x.strip().startswith("#")]

    full, headless = lines("docker-compose.yml"), lines("docker-compose.headless.yml")
    port = full.index('      - "0.0.0.0:${ADMIN_PORT:-8080}:8080"')
    assert full[port - 1] == "    ports:"
    full[port - 1:port + 1] = ["    environment:", '      RADIUS_ADMIN_UI: "off"']
    assert full == headless


def test_ctl_needs_only_the_standard_library(bare, tmp_path):
    for package in ("flask", "ldap3"):
        assert "ModuleNotFoundError" in bare("-c", f"import {package}").stderr

    def ctl(command, **req):
        r = bare(str(APP / "ctl.py"), command, **req)
        assert r.stdout, r.stderr
        answer = json.loads(r.stdout)
        assert answer["protocol"] == 1 and r.returncode == (0 if answer["ok"] else 1)
        return answer

    rule = {"name": "admins", "ldap_group": "netadmins", "enabled": True,
            "attributes": [{"attr": "Class", "op": "=", "value": "x"}]}
    profile = {"name": "switches", "cidrs": ["192.0.2.0/24"], "secret": "s3cret"}
    assert ctl("upsert", kind="rules", item=rule)["ok"]
    assert ctl("upsert", kind="clients", item=profile)["ok"]
    assert ctl("export")["data"]["rules"][0]["name"] == "admins"
    # There is no radiusd here to reload, but the file is written.
    assert ctl("apply", kind="rules")["code"] == "failed"
    assert 'Ldap-Group == "netadmins"' in (tmp_path / "files" / "authorize").read_text()
    assert "'admins' saved by ctl" in ctl("logs", log="auth")["data"]["text"]
    if os.path.isdir("/proc"):
        status = ctl("status")["data"]
        assert status["version"] == engine.ADMIN_VERSION and not status["running"]


def test_ctl_loads_only_the_engine(bare):
    code = (f"import sys; sys.path.insert(0, {str(APP)!r}); import ctl; "
            "print(*sorted({'app', 'engine', 'sync'} & set(sys.modules)))")
    assert bare("-c", code).stdout.split() == ["engine"]


class Stop(BaseException):
    pass


def test_logs_are_rotated_on_a_timer(monkeypatch):
    monkeypatch.setattr(engine, "RADIUS_LOG_MAX_MB", 1)
    path = engine.LOG_FILES["freeradius"]["path"]
    big = b"x" * (1024 * 1024 + 1)
    sizes = []
    with open(path, "ab", buffering=0) as writer:  # open all the time, as tee has it
        writer.write(b"small\n")

        def sleep(seconds):
            assert seconds == engine.LOG_ROTATE_SECONDS
            sizes.append(os.path.getsize(path))
            if len(sizes) == 3:
                raise Stop
            if len(sizes) == 1:
                writer.write(big)

        monkeypatch.setattr(engine.time, "sleep", sleep)
        inode = os.stat(path).st_ino
        with pytest.raises(Stop):
            engine.log_rotation_loop()
        assert sizes == [6, 0, 0]  # left alone, then truncated
        assert os.stat(path).st_ino == inode
        writer.write(b"next\n")
    assert pathlib.Path(path).read_bytes() == b"next\n"
    assert pathlib.Path(path + ".1").read_bytes() == b"small\n" + big


def test_rotation_survives_errors_and_missing_logs(monkeypatch, caplog):
    def sleep(seconds):
        raise Stop

    monkeypatch.setattr(engine.time, "sleep", sleep)
    with pytest.raises(Stop):
        engine.log_rotation_loop()
    assert not caplog.records  # no file yet is not worth a line each minute
    seen = []

    def broken(path):
        seen.append(path)
        raise ValueError

    monkeypatch.setattr(engine, "rotate_log_if_needed", broken)
    with pytest.raises(Stop):
        engine.log_rotation_loop()
    assert len(seen) == len(engine.LOG_FILES)


def test_startup(monkeypatch):
    """Seeds the first profile once, keeps what is there, and starts the timer."""
    rotating = threading.Event()
    monkeypatch.setattr(engine, "log_rotation_loop", rotating.set)
    restarts = []
    monkeypatch.setattr(engine, "_signal_restart", lambda: restarts.append(1))
    os.unlink(engine.CLIENTS_PATH)
    engine.startup()
    assert rotating.wait(5)
    assert [c["name"] for c in engine.load_clients()] == ["default"] and len(restarts) == 1
    assert os.path.exists(engine.AUTHORIZE_PATH)

    engine.save_clients([{**engine.load_clients()[0], "name": "mine"}])
    engine.startup()
    assert [c["name"] for c in engine.load_clients()] == ["mine"] and len(restarts) == 1
    with open(engine.CLIENTS_CONF_PATH, encoding="utf-8") as f:
        assert "client mine {" in f.read()
