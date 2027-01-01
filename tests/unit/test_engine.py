"""ctl.py on its own, the timed rotation of the logs, and the first start."""

import json
import os
import pathlib
import subprocess
import sys
import threading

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

    def run(*args, **req):
        return subprocess.run([sys.executable, "-S", *args], input=json.dumps(req), env=env,
                              cwd=tmp_path, text=True, capture_output=True, timeout=60)
    return run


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
