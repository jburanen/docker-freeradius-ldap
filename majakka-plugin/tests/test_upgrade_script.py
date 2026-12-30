"""The script that sets the version, in a real shell with a docker that only writes down."""

import shutil
import subprocess

import pytest

from freeradius_ldap import remote

pytestmark = pytest.mark.skipif(not shutil.which("sh"), reason="needs a shell")


@pytest.fixture
def stack(tmp_path):
    folder = tmp_path / "my radius"
    folder.mkdir()
    (folder / "docker-compose.yml").write_text("image: x:${STACK_VERSION:-1.8.0}\n")
    (folder / ".env").write_text("LDAP_BIND_PASSWORD=a/b&c", newline="\n")  # no line break
    return folder


def run(folder, script, fails=""):
    # docker is a function, so that nothing on this computer is asked.
    case = f'case "$*" in *" {fails or "nothing"}"*) return 1;; esac'
    fake = f'docker() {{ echo "$*" >> calls; {case}; }}; '
    r = subprocess.run(["sh", "-c", fake + script], capture_output=True, text=True, check=False)
    return r.returncode


def script(folder, version="1.9.0"):
    path = folder.as_posix()
    if path[1:2] == ":":  # Git Bash
        path = f"/{path[0].lower()}{path[2:]}"
    files = (f"{path}/docker-compose.yml",)
    box = remote.Container("radius-admin", "running", "admin", "radius", path, files)
    return remote.upgrade_script(box, version), remote.undo_script(box)


def env(folder):
    return (folder / ".env").read_text().split()


def test_adds_and_changes_the_version(stack):
    assert run(stack, script(stack)[0]) == 0
    assert env(stack) == ["LDAP_BIND_PASSWORD=a/b&c", "STACK_VERSION=1.9.0"]
    assert run(stack, script(stack, "1.9.1")[0]) == 0
    assert env(stack) == ["LDAP_BIND_PASSWORD=a/b&c", "STACK_VERSION=1.9.1"]
    assert run(stack, script(stack)[1]) == 0
    assert env(stack)[-1] == "STACK_VERSION=1.9.0"
    calls = (stack / "calls").read_text()
    assert "pull" in calls and "up -d" in calls


@pytest.mark.parametrize(("fails", "code"), [("pull", 5), ("up", 6)])
def test_puts_it_back(stack, fails, code):
    assert run(stack, script(stack)[0], fails) == code
    assert env(stack) == ["LDAP_BIND_PASSWORD=a/b&c"]


def test_refuses(stack):
    (stack / "docker-compose.yml").write_text("build: ./web\n")
    assert run(stack, script(stack)[0]) == 4
    (stack / ".env").unlink()
    assert run(stack, script(stack)[0]) == 3
    assert not (stack / "calls").exists()
