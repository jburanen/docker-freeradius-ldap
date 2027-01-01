"""The modules read their settings and folders from the environment when they are imported."""

import os
import pathlib
import sys
import tempfile
import types

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "web" / "app"))

if sys.platform == "win32":  # only to run these tests there: the image is Linux
    sys.modules["fcntl"] = types.SimpleNamespace(LOCK_EX=2, flock=lambda f, how: None)

_folder = pathlib.Path(tempfile.mkdtemp(prefix="radius-admin-tests-"))
for name in ("data", "files", "clients", "logs"):
    (_folder / name).mkdir()
os.environ.update(
    LDAP_SERVER="ldap://127.0.0.1:1",
    LDAP_BIND_DN="cn=x",
    LDAP_BIND_PASSWORD="x",
    LDAP_USER_BASE_DN="dc=x",
    LDAP_GROUP_BASE_DN="dc=x",
    ADMIN_GROUP="admins",
    ADMIN_DATA_DIR=str(_folder / "data"),
    RADIUS_FILES_DIR=str(_folder / "files"),
    RADIUS_CLIENTS_DIR=str(_folder / "clients"),
    RADIUS_LOG_DIR=str(_folder / "logs"),
    CLUSTER_SECRET="cluster",
    CLUSTER_NODE_NAME="r1",
    CLUSTER_NODE_URL="http://r1:8080",
)

import engine  # noqa: E402
import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    """No files of an earlier test, and a radiusd that always comes back."""
    for name in ("data", "files", "clients", "logs"):
        for f in (_folder / name).iterdir():
            if f.name != "auth.log":  # the log handler has it open
                f.unlink()
    monkeypatch.setattr(engine, "find_radiusd_pid", lambda: 42)
    monkeypatch.setattr(engine, "freeradius_version", lambda: "3.2.7")
    monkeypatch.setattr(engine, "reload_freeradius", lambda: (True, "reloaded"))
    monkeypatch.setattr(engine, "_signal_restart", lambda: 42)
    monkeypatch.setattr(engine, "_await_radiusd_up", lambda pid: (True, "restarted"))
    engine.save_clients(engine.default_clients())
