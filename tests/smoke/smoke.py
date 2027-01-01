"""Runs the released compose file with a throwaway directory. Needs Docker, and
the images under the names in docker-compose.yml:

    python3 tests/smoke/smoke.py build                  # both images
    python3 tests/smoke/smoke.py fresh                  # a new deployment
    python3 tests/smoke/smoke.py upgrade <old checkout> # from a git clone of 1.7.4

It uses the container names of the stack: never run it on a Docker host that has
a real deployment.
"""

import http.cookiejar
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = ROOT / "tests" / "smoke"
VERSION = re.search(r'^ADMIN_VERSION = "(.+)"', (ROOT / "web/app/engine.py").read_text(), re.M)[1]
SERVER = f"ghcr.io/jburanen/freeradius-ldap:{VERSION}"
ADMIN = f"ghcr.io/jburanen/freeradius-ldap-admin:{VERSION}"
ENV = {
    "LDAP_SERVER": "ldap://ldap:389",
    "LDAP_BIND_DN": "cn=admin,dc=example,dc=org",
    "LDAP_BIND_PASSWORD": "admin-password",
}


def sh(*args, cwd=None, stdin=None, check=True, timeout=300):
    r = subprocess.run(args, cwd=cwd, input=stdin, text=True, capture_output=True, timeout=timeout)
    if check and r.returncode:
        raise SystemExit(f"FAILED: {' '.join(args)}\n{r.stdout}\n{r.stderr}")
    return r


def step(text):
    print(f"[{time.monotonic() - START:5.1f}s] {text}", flush=True)


def expect(what, condition, detail=""):
    if not condition:
        raise SystemExit(f"FAILED: {what}\n{detail}")
    step(f"ok: {what}")


def until(what, check, timeout=60, detail=lambda: ""):
    end = time.monotonic() + timeout
    while True:
        try:
            if found := check():
                return found
        except (OSError, ValueError, KeyError):
            pass
        if time.monotonic() > end:
            raise SystemExit(f"FAILED: timed out waiting for {what}\n{detail()}")
        time.sleep(0.5)


def build():
    jobs = [subprocess.Popen(["docker", "build", "-q", "-t", tag, str(ROOT / folder)])
            for tag, folder in ((SERVER, "freeradius"), (ADMIN, "web"))]
    if any([j.wait() for j in jobs]):
        raise SystemExit("FAILED: build")


class Stack:
    def __init__(self, folder):
        self.folder = pathlib.Path(folder)
        for name in ("directory.ldif", "docker-compose.ldap.yml"):
            shutil.copy(HERE / name, self.folder)

    def env(self, **changes):
        lines = (ROOT / ".env.example").read_text().splitlines()
        for key, value in {**ENV, **changes}.items():
            lines = [x for x in lines if not x.startswith(f"{key}=")] + [f"{key}={value}"]
        (self.folder / ".env").write_text("\n".join(lines) + "\n")

    def compose(self, *args, **kw):
        return sh("docker", "compose", "-f", "docker-compose.yml", "-f",
                  "docker-compose.ldap.yml", *args, cwd=self.folder, **kw)

    def ctl(self, command, fails=False, **req):
        r = sh("docker", "exec", "-i", "radius-admin", "python", "/app/ctl.py", command,
               stdin=json.dumps(req), check=False)
        try:
            answer = json.loads(r.stdout)
        except ValueError:
            raise ValueError(f"no answer: {r.stdout} {r.stderr}") from None
        if fails:
            return answer
        if not answer["ok"]:
            raise SystemExit(f"FAILED: ctl {command}: {answer}")
        return answer["data"]

    def ready(self):
        until("the directory", lambda: sh(
            "docker", "compose", "-f", "docker-compose.yml", "-f", "docker-compose.ldap.yml",
            "exec", "-T", "ldap", "ldapsearch", "-x", "-H", "ldap://localhost",
            "-D", ENV["LDAP_BIND_DN"], "-w", ENV["LDAP_BIND_PASSWORD"],
            "-b", "dc=example,dc=org", "(uid=bob)", cwd=self.folder, check=False,
        ).stdout.count("dn: uid=bob"))
        until("the panel", lambda: urllib.request.urlopen("http://127.0.0.1:8080/login").status)
        # Seeding the first client restarts radiusd: wait until it answers.
        until("radiusd", lambda: "Access-" in self.auth("alice", "alice-password"),
              30, lambda: self.auth("alice", "alice-password"))

    def auth(self, user, password, secret="testing123"):
        r = sh("docker", "exec", "freeradius", "/opt/bin/radtest", user, password, "127.0.0.1", "0",
               secret, check=False, timeout=60)
        return r.stdout + r.stderr

    def login(self, user, password):
        """Whether the web panel lets them in."""
        web = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        page = web.open("http://127.0.0.1:8080/login").read().decode()
        token = re.search(r'name="_csrf" value="(\w+)"', page)[1]
        data = {"_csrf": token, "username": user, "password": password}
        web.open("http://127.0.0.1:8080/login", urllib.parse.urlencode(data).encode())
        return "Client Profiles" in web.open("http://127.0.0.1:8080/clients").read().decode()

    def down(self):
        self.compose("down", "-v", "-t", "2", check=False)


def accepted(text):
    return "Access-Accept" in text


def rejected(text):
    return "Access-Reject" in text


def fresh(stack):
    shutil.copy(ROOT / "docker-compose.yml", stack.folder)
    stack.env(RADIUS_REQUIRED_GROUP="")
    stack.compose("up", "-d")
    stack.ready()

    r = stack.compose("exec", "-T", "freeradius", "radtest", "alice", "alice-password",
                      "localhost", "0", "testing123", check=False)
    expect("radtest as in the README", accepted(r.stdout), r.stdout + r.stderr)
    r = stack.compose("run", "--rm", "--no-deps", "-T", "freeradius", "radiusd", "-XC", check=False)
    expect("radiusd -XC", "Configuration appears to be OK" in r.stdout, r.stdout[-3000:])
    s = stack.ctl("status")
    expect("versions", (s["version"], s["freeradius_version"]) == (VERSION, "3.2.7"), s)
    expect("good password", accepted(stack.auth("alice", "alice-password")))
    expect("anyone in the directory", accepted(stack.auth("bob", "bob-password")))
    expect("bad password", rejected(stack.auth("alice", "wrong")))
    expect("panel login", stack.login("alice", "alice-password"))
    expect("panel refuses others", not stack.login("bob", "bob-password"))

    stack.ctl("upsert", kind="rules", item={
        "name": "admins", "ldap_group": "radius-users", "nas_ip": "", "nas_profile": "default",
        "enabled": True,
        "attributes": [{"attr": "Cisco-AVPair", "op": "+=", "value": "shell:priv-lvl=15"}]})
    stack.ctl("apply", kind="rules")
    # The reload happens a moment after the signal.
    until("the attribute", lambda: "shell:priv-lvl=15" in stack.auth("alice", "alice-password"), 15)
    expect("only for the group", "priv-lvl" not in stack.auth("bob", "bob-password"))

    default = stack.ctl("export")["clients"][0]
    stack.ctl("upsert", kind="clients", match={"name": "default"}, expect=default["revision"],
              item={**default, "secret": "another-secret"})
    stack.ctl("apply", kind="clients")
    expect("the new secret", accepted(stack.auth("alice", "alice-password", "another-secret")))

    # Two clients for one network: FreeRADIUS does not start with that.
    stack.ctl("upsert", kind="clients",
              item={"name": "twice", "cidrs": ["0.0.0.0/0"], "secret": "x"})
    answer = stack.ctl("apply", fails=True, kind="clients")
    expect("a bad change is rolled back",
           not answer["ok"] and "rolled back" in answer["error"], answer)
    expect("and RADIUS still works",
           accepted(stack.auth("alice", "alice-password", "another-secret")))
    stack.ctl("delete", kind="clients", match={"name": "twice"})
    stack.ctl("apply", kind="clients")

    stack.env(RADIUS_REQUIRED_GROUP="radius-users")
    stack.compose("up", "-d", "--force-recreate")
    until("the group gate", lambda: rejected(stack.auth("bob", "bob-password", "another-secret")))
    expect("members get in", accepted(stack.auth("alice", "alice-password", "another-secret")))
    s = until("the panel again", lambda: stack.ctl("status"))
    expect("the panel sees the recreated radiusd", s["running"], s)
    stack.ctl("restart")
    expect("and can restart it", accepted(stack.auth("alice", "alice-password", "another-secret")))
    # With only that service named, the panel loses the container it depends on.
    stack.compose("up", "-d", "--force-recreate", "freeradius")
    stack.compose("up", "-d")
    s = until("the panel after a repair", lambda: stack.ctl("status"), 30)
    expect("a plain up -d repairs the panel", s["running"], s)
    log = stack.ctl("logs", log="auth")["text"]
    expect("the log", "Access-Reject for bob" in log and "another-secret" not in log, log)


def upgrade(stack, old):
    """The compose file of the clone is replaced by that of the release, in the same folder."""
    shutil.copytree(old, stack.folder, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".git"))
    stack.env(FREERADIUS_IMAGE="freeradius/freeradius-server:3.2.7-alpine")
    stack.compose("up", "-d", "--build")
    stack.ready()
    before = sh("docker", "exec", "radius-admin", "cat", "/data/clients.json").stdout
    shutil.copy(ROOT / "docker-compose.yml", stack.folder)
    stack.compose("up", "-d")
    s = until("the new version", lambda: stack.ctl("status"))
    expect("runs the new version", s["version"] == VERSION and s["running"], s)
    after = sh("docker", "exec", "radius-admin", "cat", "/data/clients.json").stdout
    expect("the clients are still there", before == after and '"id"' in after)
    until("RADIUS", lambda: accepted(stack.auth("alice", "alice-password")))


def main(what, *args):
    if what == "build":
        return build()
    with tempfile.TemporaryDirectory(prefix="radius-smoke-") as folder:
        stack = Stack(folder)
        try:
            {"fresh": fresh, "upgrade": upgrade}[what](stack, *args)
        except BaseException:
            print(stack.compose("logs", "--no-color", "--tail", "150", check=False).stdout)
            raise
        finally:
            stack.down()
    step("passed")


START = time.monotonic()
if __name__ == "__main__":
    main(*sys.argv[1:])
