"""The Docker host: finding the containers, and asking the management tool in radius-admin. That
container is called the panel here, also if it runs without its web panel.

Everything goes through ``docker exec -i freeradius-admin python /app/ctl.py``, over SSH (the
container was radius-admin in 1.8.1 and older; a label finds both): the request is JSON on
stdin, as others on the host can see a command, and it can have RADIUS secrets in it.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass
from typing import Any

PROTOCOL = 1  # of ctl.py
ROLE = "io.github.jburanen.freeradius-ldap.role"  # a label of both images: admin or server
OLDEST = (1, 8, 0)  # the first version with ctl.py
TOO_OLD = "It needs version 1.8.0 or newer. Upgrade it by hand once, as its README says."
VERSION = re.compile(r"^(\d{1,4})\.(\d{1,4})\.(\d{1,4})$")
ENV_BACKUP = ".env.majakka.bak"
_DENIED = "permission denied"
_COMPOSE = "com.docker.compose.project"
_FIELDS = (
    "{{.Names}}",
    "{{.State}}",
    f'{{{{.Label "{ROLE}"}}}}',
    f'{{{{.Label "{_COMPOSE}"}}}}',
    f'{{{{.Label "{_COMPOSE}.working_dir"}}}}',
    f'{{{{.Label "{_COMPOSE}.config_files"}}}}',
)
FIND = f"docker ps -a --no-trunc --format {shlex.quote('@@' + chr(9).join(_FIELDS))} 2>&1"


class RemoteError(Exception):
    """With a message for the user. ``code``: that of ctl.py, or "" if it did not answer."""

    def __init__(self, message: str, code: str = "") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class Container:
    name: str
    state: str
    role: str
    project: str
    folder: str
    files: tuple[str, ...]


def parse_version(text: str) -> tuple[int, int, int]:
    """Raises ValueError with a message for the user."""
    match = VERSION.match(text.strip().removeprefix("v"))
    if not match:
        raise ValueError(f"Not a version such as 1.8.0: {text[:40]!r}.")
    return int(match[1]), int(match[2]), int(match[3])


def parse_containers(text: str) -> list[Container]:
    found = []
    for line in text.splitlines():
        fields = line.removeprefix("@@").split("\t")
        if not line.startswith("@@") or len(fields) != len(_FIELDS):
            continue
        name, state, role, project, folder, files = fields
        if role or name == "radius-admin":  # its name when there was no label yet
            paths = tuple(f for f in files.split(",") if f)
            found.append(Container(name, state, role, project, folder, paths))
    return found


def panel_of(containers: list[Container]) -> Container:
    panels = [c for c in containers if c.role == "admin"]
    if not panels:
        if any(c.name == "radius-admin" for c in containers):
            raise RemoteError(TOO_OLD)
        raise RemoteError("There is no container of freeradius-ldap on this host.")
    if len(panels) > 1:
        raise RemoteError("There is more than one deployment on this host. One is supported.")
    if panels[0].state != "running":
        raise RemoteError(f"The container {panels[0].name} is not running ({panels[0].state}).")
    return panels[0]


def parse_answer(stdout: str, stderr: str) -> Any:
    """What ctl.py said. Raises RemoteError."""
    try:
        answer = json.loads(stdout)
        protocol, ok = answer["protocol"], answer["ok"]
    except (ValueError, KeyError, TypeError):
        last = (stderr.strip() or stdout.strip() or "no answer").splitlines()[-1]
        if "can't open file" in last:
            raise RemoteError(TOO_OLD) from None
        raise RemoteError(f"The management tool did not answer: {last[:200]}") from None
    if protocol != PROTOCOL:
        raise RemoteError("This version of the deployment needs a newer version of the plugin.")
    if not ok:
        raise RemoteError(str(answer.get("error"))[:500], str(answer.get("code")))
    return answer["data"]


class Remote:
    """One connection to a Docker host."""

    def __init__(self, transport: Any) -> None:
        self._t = transport
        self._sudo = False
        self._panel: Container | None = None

    async def panel(self) -> Container:
        if self._panel is None:
            r = await self._t.run(FIND, timeout=30)
            if not r.ok and _DENIED in f"{r.stdout}{r.stderr}".lower():
                self._sudo = True
                r = await self._t.run(FIND, timeout=30, sudo=True)
            if not r.ok:
                said = (r.stdout.strip() or r.stderr.strip() or "no answer").splitlines()[-1]
                raise RemoteError(f"Docker cannot be used: {said[:200]}")
            self._panel = panel_of(parse_containers(r.stdout))
        return self._panel

    async def ctl(self, command: str, timeout: float = 30, **request: Any) -> Any:
        """``command`` is one of those of ctl.py, never input from a user."""
        panel = await self.panel()
        r = await self._t.run(
            f"docker exec -i {shlex.quote(panel.name)} python /app/ctl.py {command}",
            timeout=timeout,
            sudo=self._sudo,
            stdin=json.dumps(request).encode(),
        )
        return parse_answer(r.stdout, r.stderr)

    async def set_version(self, version: str) -> str:
        """Pull that version and create the containers again. If that fails, it puts the version of
        before back. Returns the output. Raises RemoteError."""
        parse_version(version)
        return await self._script(upgrade_script(await self.panel(), version), 1800)

    async def undo_version(self) -> str:
        return await self._script(undo_script(await self.panel()), 600)

    async def _script(self, script: str, timeout: float) -> str:
        r = await self._t.run(script, timeout=timeout, sudo=self._sudo)
        if r.exit_status == NOT_WRITABLE and not self._sudo:
            r = await self._t.run(script, timeout=timeout, sudo=True)
        # Compose quotes lines of .env that it cannot read, and there are passwords in it.
        output = "\n".join(x for x in r.stdout.splitlines() if ".env" not in x)[-20_000:]
        if not r.ok:
            raise RemoteError(_PROBLEMS.get(r.exit_status) or f"It did not work. {output[-300:]}")
        return output


NOT_WRITABLE = 13
_PROBLEMS = {
    3: "The folder of the deployment, or the .env in it, is not there.",
    4: "Its compose file does not use STACK_VERSION. Replace it with that of the release first.",
    5: "The images could not be pulled. Nothing was changed. Does this version exist?",
    6: "The new containers could not be started. The version of before was put back.",
    NOT_WRITABLE: "The .env of the deployment cannot be written.",
}


def _compose(panel: Container) -> str:
    q = shlex.quote
    if not panel.folder or not panel.files or not panel.project:
        raise RemoteError("The deployment was not started with Docker Compose.")
    files = " ".join(f"-f {q(f)}" for f in panel.files)
    return f"docker compose -p {q(panel.project)} --project-directory {q(panel.folder)} {files}"


def upgrade_script(panel: Container, version: str) -> str:
    compose, q = _compose(panel), shlex.quote
    line = f"STACK_VERSION={version}"  # checked: only digits and dots
    return (
        f"cd {q(panel.folder)} 2>/dev/null && [ -f .env ] || exit 3; "
        f"[ -w .env ] && [ -w . ] || exit {NOT_WRITABLE}; "
        f"grep -qF 'STACK_VERSION' {' '.join(q(f) for f in panel.files)} || exit 4; "
        f"cp -p .env {ENV_BACKUP} || exit {NOT_WRITABLE}; "
        "if grep -q '^STACK_VERSION=' .env; "
        f"then sed -i 's/^STACK_VERSION=.*/{line}/' .env; "
        f"else printf '\\n%s\\n' '{line}' >> .env; fi; "
        f"{compose} pull 2>&1 || {{ cp -p {ENV_BACKUP} .env; exit 5; }}; "
        f"{compose} up -d 2>&1 || "
        f"{{ cp -p {ENV_BACKUP} .env; {compose} up -d 2>&1; exit 6; }}"
    )


def undo_script(panel: Container) -> str:
    return (
        f"cd {shlex.quote(panel.folder)} && cp -p {ENV_BACKUP} .env && {_compose(panel)} up -d 2>&1"
    )
