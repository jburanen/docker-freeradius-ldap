"""Docker hosts that are not there, each with the real ctl.py of this repository behind it."""

import importlib
import json
import os
import pathlib
import re
import sys
import types
from dataclasses import dataclass
from unittest.mock import AsyncMock, MagicMock

import pytest
from majakka.core.models import Connection, Host
from majakka.core.plugins import PluginContext

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "web" / "app"), str(ROOT / "majakka-plugin")]
if sys.platform == "win32":  # only to run these tests there
    sys.modules["fcntl"] = types.SimpleNamespace(LOCK_EX=2, flock=lambda f, how: None)

from freeradius_ldap import FreeradiusLdapPlugin, remote  # noqa: E402


@dataclass
class Result:
    stdout: str = ""
    stderr: str = ""
    exit_status: int = 0

    @property
    def ok(self):
        return self.exit_status == 0


def load_ctl(folder, name, monkeypatch):
    """Its own copy of engine.py and ctl.py, as they keep their folders in globals."""
    for sub in ("data", "files", "clients", "logs"):
        (folder / sub).mkdir(parents=True)
    values = {
        "ADMIN_DATA_DIR": str(folder / "data"),
        "RADIUS_FILES_DIR": str(folder / "files"),
        "RADIUS_CLIENTS_DIR": str(folder / "clients"),
        "RADIUS_LOG_DIR": str(folder / "logs"),
        "CLUSTER_SECRET": "cluster",
        "CLUSTER_NODE_NAME": "radius-1",  # the default: everyone has the same
        "CLUSTER_NODE_URL": f"http://{name}:8080",
    }
    for key, value in values.items():
        monkeypatch.setitem(os.environ, key, value)
    for module in ("engine", "ctl"):
        sys.modules.pop(module, None)
    ctl = importlib.import_module("ctl")
    app = ctl.engine
    app.find_radiusd_pid = lambda: 42
    app.freeradius_version = lambda: "3.2.7"
    app.reload_freeradius = lambda: (True, "reloaded")
    app._signal_restart = lambda: 42
    app._await_radiusd_up = lambda pid: (True, "radiusd restarted")
    app.save_clients(app.default_clients())
    return ctl


class DockerHost:
    def __init__(self, name, ctl, trace):
        self.host = Host(id=f"id/{name}", name=name, connection=Connection(address=name))
        self.ctl, self.app, self.trace = ctl, ctl.engine, trace
        self.version, self.offline, self.labelled = "1.8.0", False, True
        self.docker_group, self.says_mode = True, True
        self.bad_versions = set()
        self.commands, self.requests = [], []

    async def __aenter__(self):
        if self.offline:
            raise ConnectionError(f"Cannot connect to {self.host.name}")
        return self

    async def __aexit__(self, *exc):
        pass

    async def run(self, command, *, timeout=300, sudo=False, stdin=None):
        self.commands.append(command)
        if not sudo and not self.docker_group:
            return Result("permission denied while trying to connect", exit_status=1)
        if command.startswith("docker ps"):
            role = "admin" if self.labelled else ""
            fields = ["radius-admin", "running", role, "radius", "/opt/radius"]
            return Result("@@" + "\t".join([*fields, "/opt/radius/docker-compose.yml"]) + "\n")
        if match := re.search(r"STACK_VERSION=(\d+\.\d+\.\d+)", command):
            self.trace.append((self.host.name, "upgrade", match[1]))
            self.before, self.version = self.version, match[1]
            return Result("pulled\nfailed to read .env: line 3: hunter2\n")
        if remote.ENV_BACKUP in command:
            self.trace.append((self.host.name, "undo", self.before))
            self.version = self.before
            return Result("back\n")
        name = command.split()[-1]
        assert command == f"docker exec -i radius-admin python /app/ctl.py {name}"
        self.requests.append(stdin.decode())
        if name in ("apply", "restart"):
            self.trace.append((self.host.name, name, json.loads(stdin).get("kind", "")))
        self.app.ADMIN_VERSION = self.version
        running = self.version not in self.bad_versions
        self.app.find_radiusd_pid = lambda: 42 if running else None
        answer = self.ctl.run(name, stdin.decode())
        if name == "status" and not self.says_mode:  # before there was a mode
            del answer["data"]["ui"], answer["data"]["first_client"]
        return Result(json.dumps(answer), exit_status=0 if answer["ok"] else 1)


class World:
    def __init__(self, folder, monkeypatch):
        self._folder, self._monkeypatch = folder, monkeypatch
        self.hosts, self.trace, self.jobs = {}, [], []
        self.user = "alice"
        ctx = PluginContext(
            "freeradius_ldap",
            {},
            secrets=MagicMock(),
            events=AsyncMock(),
            transports=MagicMock(open=self._open),
            logger=MagicMock(),
            hosts=lambda: [h.host for h in self.hosts.values()],
            start_job=self._start_job,
            current_user=lambda: self.user,
        )
        self.plugin = FreeradiusLdapPlugin(ctx)

    def add(self, *names, cluster=False, headless=False):
        for name in names:
            ctl = load_ctl(self._folder / name, name, self._monkeypatch)
            ctl.engine.UI_ENABLED = not headless
            if cluster:
                peers = [{"name": n, "url": f"http://{n}:8080"} for n in names if n != name]
                ctl.engine.atomic_write(ctl.engine.PEERS_PATH, json.dumps({"peers": peers}))
            self.hosts[name] = DockerHost(name, ctl, self.trace)

    async def _open(self, host):
        return self.hosts[host.name]

    async def _start_job(self, action, hosts=(), inputs=None):
        self.jobs.append((action, [h.name for h in hosts], inputs or {}))
        return "job"

    async def read(self):
        for h in self.hosts.values():
            await self.plugin.run_action("refresh", h.host, {})


@pytest.fixture
def world(tmp_path, monkeypatch):
    return World(tmp_path, monkeypatch)
