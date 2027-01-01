"""The engine of radius-admin: everything that manages the FreeRADIUS server of
this instance, without a web panel.

Stores the attribute rules and client profiles, checks them, renders them into
the files that FreeRADIUS reads, applies them (with rollback) and reads and
rotates the logs. app.py (the panel), sync.py (the cluster) and ctl.py (the
command line) are built on it. It must never import those, Flask or ldap3, or
need a setting of the panel's sign-in.
"""

import fcntl
import glob
import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import signal
import socket
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("radius-admin")

# Shown in the panel's footer. The release version of the whole stack: the release
# workflow refuses a git tag that differs from it.
ADMIN_VERSION = "1.8.1"


def env(name, default=None, required=False):
    value = os.environ.get(name, default)
    if required and not value:
        raise RuntimeError(f"required environment variable {name} is not set")
    return value


DATA_DIR = env("ADMIN_DATA_DIR", "/data")
RADIUS_FILES_DIR = env("RADIUS_FILES_DIR", "/radius-files")
RADIUS_CLIENTS_DIR = env("RADIUS_CLIENTS_DIR", "/radius-clients")
RULES_PATH = os.path.join(DATA_DIR, "rules.json")
STATE_PATH = os.path.join(DATA_DIR, "state.json")
PEERS_PATH = os.path.join(DATA_DIR, "peers.json")
PENDING_PATH = os.path.join(DATA_DIR, "pending.json")
CLIENTS_PATH = os.path.join(DATA_DIR, "clients.json")
CLIENTS_STATE_PATH = os.path.join(DATA_DIR, "clients_state.json")
AUTHORIZE_PATH = os.path.join(RADIUS_FILES_DIR, "authorize")
# Generated client list on the shared radius-clients volume; freeradius
# $-INCLUDEs it (see freeradius/raddb/clients.conf).
CLIENTS_CONF_PATH = os.path.join(RADIUS_CLIENTS_DIR, "clients.conf")

# Whether the web panel runs. Without it ("headless"), main.py only keeps the
# files and logs in order, and ctl.py is the way to manage this instance. Only a
# clear "off" counts: with a typing error the panel stays.
UI_SETTING = (env("RADIUS_ADMIN_UI") or "on").strip().lower()
UI_ENABLED = UI_SETTING not in ("off", "no", "false", "0")

# What this instance is called in a cluster, and whether it is in one. Only its
# status uses these here: the cluster itself is in sync.py. CLUSTER_NODE_URL is
# how the other panels reach this one.
CLUSTER_SECRET = env("CLUSTER_SECRET", "")
CLUSTER_NODE_NAME = env("CLUSTER_NODE_NAME", "") or socket.gethostname()
CLUSTER_NODE_URL = (env("CLUSTER_NODE_URL", "") or "").strip().rstrip("/")

# Log files shown on the Logs page, both on the shared radius-logs volume:
# radius.log is tee'd from the freeradius container's stdout (see
# docker-compose.yml, includes rlm_ldap messages); auth.log collects every
# RADIUS authentication result (written by FreeRADIUS's linelog module, see
# mods-enabled/linelog-authlog) plus radius-admin's own logging (LDAP binds,
# panel logins, applies) via the handler below.
LOG_DIR = env("RADIUS_LOG_DIR", "/logs")
LOG_FILES = {
    "freeradius": {"label": "FreeRADIUS Daemon", "path": os.path.join(LOG_DIR, "radius.log")},
    "auth": {"label": "Authentication", "path": os.path.join(LOG_DIR, "auth.log")},
}
RADIUS_LOG_MAX_MB = int(env("RADIUS_LOG_MAX_MB", "10"))
LOG_ROTATE_SECONDS = 60
LOG_TAIL_BYTES = 64 * 1024

try:
    # Append mode (O_APPEND), so in-place truncation by rotate/clear is safe.
    _file_handler = logging.FileHandler(LOG_FILES["auth"]["path"])
    _file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s radius-admin: %(message)s"))
    logging.getLogger().addHandler(_file_handler)
except OSError as _exc:
    log.warning("cannot open %s: %s -- auth log page will be incomplete",
                LOG_FILES["auth"]["path"], _exc)

ATTR_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
UNQUOTED_VALUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
OPERATORS = ("=", ":=", "+=")

# --- Client profiles, managed by the Clients tab ---
# A profile is a named parameter set (secret, proto, options, ...) plus one or
# more CIDRs. Each CIDR is rendered as its own FreeRADIUS client{} block, all
# sharing the profile name as their shortname.
CLIENT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
NAS_TYPE_RE = re.compile(r"^[A-Za-z0-9_-]+$")
# Each free-form extra line must be `directive = value`; no braces (which
# would break out of the client{} block) or line breaks.
CLIENT_EXTRA_RE = re.compile(r"^[A-Za-z0-9_]+\s*=\s*[^{}\r\n]+$")
TRISTATE = ("yes", "no", "auto")
CLIENT_PROTOS = ("udp", "tcp", "*")

# Out-of-box profile: the same values the four removed RADIUS_CLIENT_* env
# vars used to seed. Written on first run; editable in the panel afterwards.
FIRST_CIDR = "0.0.0.0/0"
FIRST_SECRET = "testing123"


def default_clients():
    return [{
        "id": uuid.uuid4().hex[:12],
        "name": "default",
        "cidrs": [FIRST_CIDR],
        "secret": FIRST_SECRET,
        "proto": "udp",
        "nas_type": "other",
        "require_message_authenticator": "yes",
        "limit_proxy_state": "auto",
        "extra": "",
        "enabled": True,
    }]


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------

def atomic_write(path, content):
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    os.replace(tmp, path)


# Two processes change the files in DATA_DIR: the panel, and ctl.py (run with
# `docker exec`, see there). Everything that reads, changes and saves rules or
# clients, or applies them, holds this lock, so that neither loses what the
# other wrote. Never call a peer while holding it: two instances that apply to
# each other would wait for one another.
_config_mutex = threading.RLock()
_config_depth = 0


@contextmanager
def config_lock():
    global _config_depth
    with _config_mutex:
        if _config_depth:  # this thread has the file lock already
            yield
            return
        with open(os.path.join(DATA_DIR, ".lock"), "w", encoding="utf-8") as f:
            fcntl.flock(f, fcntl.LOCK_EX)  # released when the file is closed
            _config_depth += 1
            try:
                yield
            finally:
                _config_depth -= 1


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def load_rules():
    return load_json(RULES_PATH, {"rules": []})["rules"]


def save_rules(rules):
    atomic_write(RULES_PATH, json.dumps({"rules": rules}, indent=2))


def load_state():
    return load_json(STATE_PATH, {})


def save_state(state):
    atomic_write(STATE_PATH, json.dumps(state, indent=2))


def _migrate_profile(p):
    """Upgrade a legacy single-`ipaddr` client (<= 1.3) to a `cidrs` profile."""
    if isinstance(p, dict) and "cidrs" not in p and "ipaddr" in p:
        p = dict(p)
        p["cidrs"] = [p.pop("ipaddr")]
    return p


def load_clients():
    return [_migrate_profile(p)
            for p in load_json(CLIENTS_PATH, {"clients": []})["clients"]]


def save_clients(clients):
    atomic_write(CLIENTS_PATH, json.dumps({"clients": clients}, indent=2))


def load_clients_state():
    return load_json(CLIENTS_STATE_PATH, {})


def save_clients_state(state):
    atomic_write(CLIENTS_STATE_PATH, json.dumps(state, indent=2))


# The cluster (sync.py) writes these two. They are only read here, for the status.

def load_peers():
    return load_json(PEERS_PATH, {"peers": []})["peers"]


def load_pending():
    return load_json(PENDING_PATH, {"pending": {}})["pending"]


# ---------------------------------------------------------------------------
# users-file rendering
# ---------------------------------------------------------------------------

def render_users_value(value):
    if UNQUOTED_VALUE_RE.fullmatch(value):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def render_users_file(rules):
    lines = [
        "# Generated by radius-admin -- DO NOT EDIT, changes are overwritten.",
        f"# Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        "",
    ]
    for rule in rules:
        if not rule.get("enabled", True) or not rule["attributes"]:
            continue
        group = rule["ldap_group"].replace("\\", "\\\\").replace('"', '\\"')
        checks = [f'Ldap-Group == "{group}"']
        if rule.get("nas_profile"):
            # A profile groups one or more CIDRs that all share the profile
            # name as their client shortname; the sites copy %{client:shortname}
            # into &request:Tmp-String-8 before calling files, so matching the
            # name here scopes the rule to every NAS in the profile.
            prof = rule["nas_profile"].replace("\\", "\\\\").replace('"', '\\"')
            checks.append(f'Tmp-String-8 == "{prof}"')
        elif rule.get("nas_ip"):
            checks.append(f"NAS-IP-Address == {rule['nas_ip']}")
        lines.append(f"# rule: {rule['name']}")
        lines.append("DEFAULT\t" + ", ".join(checks))
        for a in rule["attributes"]:
            lines.append(f"\t{a['attr']} {a['op']} {render_users_value(a['value'])},")
        lines.append("\tFall-Through = Yes")
        lines.append("")
    return "\n".join(lines) + "\n"


def rendered_hash(rules):
    # Hash only the rule content, not the timestamp header, so an unchanged
    # ruleset never shows as pending.
    body = json.dumps(
        [r for r in rules if r.get("enabled", True)], sort_keys=True
    )
    return hashlib.sha256(body.encode()).hexdigest()


def content_hash(items):
    """Of rules or clients, disabled ones too, without their ids: equal on two
    instances that have the same configuration, however it got there."""
    body = json.dumps([{k: v for k, v in i.items() if k != "id"} for i in items],
                      sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()


def revision(item):
    """Of one rule or profile: changes with anything in it, also its secret.
    Whoever saves an edit compares it with that of the item they read."""
    return content_hash([item])


def write_authorize(rules):
    atomic_write(AUTHORIZE_PATH, render_users_file(rules))


# ---------------------------------------------------------------------------
# clients.conf rendering (profile -> one client{} block per CIDR)
# ---------------------------------------------------------------------------

def _quote_secret(value):
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def profile_cidrs(profile):
    return [c for c in profile.get("cidrs", []) if str(c).strip()]


def render_profile_blocks(profile):
    """One FreeRADIUS client{} block per CIDR. Block names must be unique, so
    multi-CIDR profiles get a numeric suffix; all blocks share the profile
    name as their shortname so logs identify the profile, not the CIDR."""
    cidrs = profile_cidrs(profile)
    name = profile["name"]
    blocks = []
    for i, cidr in enumerate(cidrs):
        block_name = name if len(cidrs) == 1 else f"{name}-{i + 1}"
        # In FreeRADIUS 3.2 `ipaddr` accepts IPv4, IPv6, and CIDR for both.
        lines = [f'client {block_name} {{']
        lines.append(f'\tipaddr = {cidr}')
        if block_name != name:
            lines.append(f'\tshortname = {name}')
        lines.append(f'\tproto = {profile.get("proto", "udp")}')
        lines.append(f'\tsecret = {_quote_secret(profile["secret"])}')
        if profile.get("nas_type"):
            lines.append(f'\tnas_type = {profile["nas_type"]}')
        lines.append("\trequire_message_authenticator = "
                     f'{profile.get("require_message_authenticator", "yes")}')
        lines.append(f'\tlimit_proxy_state = {profile.get("limit_proxy_state", "auto")}')
        for extra in profile.get("extra", "").splitlines():
            if extra.strip():
                lines.append(f"\t{extra.strip()}")
        lines.append("}")
        blocks.append("\n".join(lines))
    return blocks


def render_clients_conf(clients):
    lines = [
        "# Generated by radius-admin -- DO NOT EDIT, changes are overwritten.",
        f"# Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        "",
    ]
    for profile in clients:
        if not profile.get("enabled", True) or not profile_cidrs(profile):
            continue
        lines.append(f"# profile: {profile['name']}")
        for block in render_profile_blocks(profile):
            lines.append(block)
        lines.append("")
    return "\n".join(lines) + "\n"


def first_client_in_use():
    """Whether any device can ask RADIUS with the secret that is in the README:
    the client of the first run, whatever its name is now. Also if that was
    changed but not applied, as the server then still has the old clients.conf."""
    texts = [render_clients_conf(load_clients())]
    try:
        with open(CLIENTS_CONF_PATH, encoding="utf-8") as f:
            texts.append(f.read())
    except OSError:
        pass  # nothing was applied yet
    wanted = {f"ipaddr = {FIRST_CIDR}", f"secret = {_quote_secret(FIRST_SECRET)}"}
    return any(wanted <= {line.strip() for line in block.splitlines()}
               for text in texts for block in text.split("\nclient "))


def clients_hash(clients):
    # Hash enabled clients' content (not the timestamp header) so an unchanged
    # set never shows as pending.
    body = json.dumps(
        [{k: v for k, v in c.items() if k != "id"}
         for c in clients if c.get("enabled", True)],
        sort_keys=True,
    )
    return hashlib.sha256(body.encode()).hexdigest()


def write_clients_conf(clients):
    atomic_write(CLIENTS_CONF_PATH, render_clients_conf(clients))


def clients_pending(clients):
    return load_clients_state().get("applied_hash") != clients_hash(clients)


def pending_changes(rules):
    return load_state().get("applied_hash") != rendered_hash(rules)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def has_line_break(value):
    return any(c in str(value) for c in "\r\n")


def validate_rules_payload(rules):
    """Structural check of a pushed ruleset; returns an error string or None."""
    if not isinstance(rules, list):
        return "rules must be a list"
    for rule in rules:
        if not isinstance(rule, dict):
            return "rule entries must be objects"
        name = str(rule.get("name", "")).strip()
        if not name or not str(rule.get("ldap_group", "")).strip():
            return "every rule needs a name and an LDAP group"
        # Both end up in the generated users file: a line break would let them
        # add lines of their own to it.
        if has_line_break(rule["name"]) or has_line_break(rule["ldap_group"]):
            return f"line break in the name or LDAP group of rule {name!r}"
        if rule.get("nas_ip"):
            try:
                ipaddress.ip_address(rule["nas_ip"])
            except ValueError:
                return f"invalid NAS IP in rule {name!r}"
        profile = rule.get("nas_profile")
        if profile is not None and (not isinstance(profile, str) or has_line_break(profile)):
            return f"invalid NAS profile in rule {name!r}"
        attrs = rule.get("attributes")
        if not isinstance(attrs, list) or not attrs:
            return f"rule {name!r} has no attributes"
        for a in attrs:
            if not isinstance(a, dict) or not ATTR_NAME_RE.fullmatch(str(a.get("attr", ""))):
                return f"invalid attribute name in rule {name!r}"
            if a.get("op") not in OPERATORS:
                return f"invalid operator in rule {name!r}"
            value = a.get("value")
            if not isinstance(value, str) or not value or "\n" in value or "\r" in value:
                return f"invalid attribute value in rule {name!r}"
        rule.setdefault("id", uuid.uuid4().hex[:12])
        rule["enabled"] = bool(rule.get("enabled", True))
    return None


def validate_clients_payload(clients):
    """Structural check of a pushed profile list; returns an error string or
    None. Mirrors validate_profile_form so a peer can't be handed a
    clients.conf that would crash-loop its radiusd."""
    if not isinstance(clients, list):
        return "clients must be a list"
    if not any(isinstance(c, dict) and c.get("enabled", True) for c in clients):
        return "at least one enabled profile is required"
    seen = set()
    for profile in clients:
        profile = _migrate_profile(profile)
        if not isinstance(profile, dict):
            return "profile entries must be objects"
        name = str(profile.get("name", ""))
        if not CLIENT_NAME_RE.fullmatch(name):
            return f"invalid profile name {name!r}"
        if name.lower() in seen:
            return f"duplicate profile name {name!r}"
        seen.add(name.lower())
        cidrs = profile.get("cidrs")
        if not isinstance(cidrs, list) or not any(str(c).strip() for c in cidrs):
            return f"profile {name!r} has no CIDRs"
        for cidr in cidrs:
            try:
                ipaddress.ip_network(str(cidr), strict=False)
            except ValueError:
                return f"invalid CIDR {cidr!r} in profile {name!r}"
        secret = profile.get("secret")
        if not isinstance(secret, str) or not secret or "\n" in secret or "\r" in secret:
            return f"invalid secret in profile {name!r}"
        if profile.get("proto", "udp") not in CLIENT_PROTOS:
            return f"invalid proto in profile {name!r}"
        if profile.get("nas_type") and not NAS_TYPE_RE.fullmatch(str(profile["nas_type"])):
            return f"invalid nas_type in profile {name!r}"
        if profile.get("require_message_authenticator", "yes") not in TRISTATE:
            return f"invalid require_message_authenticator in profile {name!r}"
        if profile.get("limit_proxy_state", "auto") not in TRISTATE:
            return f"invalid limit_proxy_state in profile {name!r}"
        for line in str(profile.get("extra", "")).splitlines():
            if line.strip() and not CLIENT_EXTRA_RE.fullmatch(line.strip()):
                return f"invalid extra directive in profile {name!r}"
        profile.setdefault("id", uuid.uuid4().hex[:12])
        profile["enabled"] = bool(profile.get("enabled", True))
    return None


# ---------------------------------------------------------------------------
# FreeRADIUS reload (shared PID namespace with the freeradius container)
# ---------------------------------------------------------------------------

def find_radiusd_pid():
    pids = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/comm", encoding="utf-8") as f:
                if f.read().strip() == "radiusd":
                    pids.append(int(entry))
        except OSError:
            continue
    return min(pids) if pids else None


def reload_freeradius():
    pid = find_radiusd_pid()
    if pid is None:
        return False, "radiusd process not found -- is the freeradius container running?"
    try:
        os.kill(pid, signal.SIGHUP)
    except OSError as exc:
        return False, f"failed to signal radiusd (pid {pid}): {exc}"
    return True, f"sent HUP to radiusd (pid {pid})"


# --- radiusd restart, for client changes (SIGHUP cannot reload clients) ---
# The freeradius container's PID 1 is a supervisor loop (docker-compose.yml):
# SIGTERM'ing the radiusd child makes it relaunch, re-reading clients.conf.
# A crash-looping radiusd (bad clients.conf) never stays up for 2s, which is
# how we detect failure and roll back.

def _await_radiusd_up(old_pid, timeout=20):
    """Wait for a radiusd that differs from old_pid and stays up >= ~2s."""
    deadline = time.monotonic() + timeout
    prev = None
    while time.monotonic() < deadline:
        time.sleep(2)
        pid = find_radiusd_pid()
        if pid and pid != old_pid and pid == prev:
            return True, f"radiusd restarted (pid {pid})"
        prev = pid
    return False, "radiusd did not stay up after restart -- check the FreeRADIUS log"


def _signal_restart():
    """SIGTERM the current radiusd so the supervisor relaunches it. Returns
    the pid signalled (or None if radiusd is not running yet)."""
    pid = find_radiusd_pid()
    if pid is not None:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    return pid


def apply_clients(clients, applied_by, config_ts=None):
    """Render clients.conf, restart radiusd, and roll back to the previous
    file if the new one fails to load -- a bad clients.conf must never leave
    authentication down. config_ts orders applies across the cluster.
    Returns (ok, message)."""
    backup = CLIENTS_CONF_PATH + ".prev"
    had_backup = os.path.exists(CLIENTS_CONF_PATH)
    if had_backup:
        try:
            shutil.copyfile(CLIENTS_CONF_PATH, backup)
        except OSError:
            had_backup = False
    write_clients_conf(clients)

    ok, message = _await_radiusd_up(_signal_restart())
    if not ok and had_backup:
        log.error("clients apply left radiusd down; rolling back to %s", backup)
        try:
            shutil.copyfile(backup, CLIENTS_CONF_PATH)
        except OSError as exc:
            message += f"; ROLLBACK FAILED ({exc}) -- fix clients.conf by hand"
            save_clients_state({
                "applied_hash": None,
                "applied_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "applied_by": applied_by,
                "result": message,
                "config_ts": config_ts or time.time(),
            })
            return False, message
        rb_ok, rb_msg = _await_radiusd_up(_signal_restart())
        message = ("new clients.conf failed to load, rolled back to the "
                   f"previous clients ({rb_msg})")

    save_clients_state({
        "applied_hash": clients_hash(clients) if ok else None,
        "applied_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "applied_by": applied_by,
        "result": message,
        "config_ts": config_ts or time.time(),
    })
    return ok, message


# The full version string ("FreeRADIUS Version 3.2.7, for host ...") is a
# compile-time literal in radiusd / libfreeradius-server.so. radiusd never
# logs it outside -v/-X, and the installed .so filenames are unversioned,
# so reading the binaries is the only live source (verified against
# v3.2.x radiusd.c and the official image Dockerfile, 2026-07-16).
FR_VERSION_RE = re.compile(rb"FreeRADIUS Version (\d+\.\d+[0-9A-Za-z.]*)")
FREERADIUS_IMAGE = env("FREERADIUS_IMAGE", "")
_fr_version_cache = {"pid": None, "version": None, "checked": 0.0}


def _probe_freeradius_version(pid):
    # Both containers run uid 0 in the shared PID namespace, which makes
    # /proc/<pid>/root and /proc/<pid>/exe readable (LSM policy permitting).
    candidates = [f"/proc/{pid}/exe"]
    for libdir in ("opt/lib", "opt/lib/freeradius", "usr/lib", "usr/lib/freeradius"):
        candidates += glob.glob(f"/proc/{pid}/root/{libdir}/libfreeradius-server*.so")
    for path in candidates:
        try:
            with open(path, "rb") as f:
                m = FR_VERSION_RE.search(f.read())
        except OSError:
            continue
        if m:
            return m.group(1).decode()
    return None


def image_tag_version():
    # freeradius/freeradius-server:3.2.7-alpine -> "3.2.7"
    m = re.search(r":(\d+\.\d+[0-9A-Za-z.]*)", FREERADIUS_IMAGE)
    return m.group(1) if m else None


def freeradius_version():
    """Version of the running radiusd, else the configured image tag.

    Probe results are cached per radiusd pid; failures are retried at most
    once a minute so page loads stay cheap.
    """
    pid = find_radiusd_pid()
    now = time.monotonic()
    if pid is not None:
        cache = _fr_version_cache
        if cache["pid"] == pid and (cache["version"] or now - cache["checked"] < 60):
            version = cache["version"]
        else:
            version = _probe_freeradius_version(pid)
            if version is None and cache["pid"] != pid:
                log.info("cannot read the radiusd binary via /proc/%d (LSM "
                         "policy?); footer shows the FREERADIUS_IMAGE tag", pid)
            cache.update(pid=pid, version=version, checked=now)
        if version:
            return version
    return image_tag_version()


def apply_rules_locally(rules, applied_by, config_ts=None):
    """Write the users file, HUP radiusd, record state. Shared by the local
    Apply path and the cluster API. config_ts is the wall-clock time of the
    originating admin action, used to order applies across the cluster."""
    write_authorize(rules)
    ok, message = reload_freeradius()
    save_state({
        "applied_hash": rendered_hash(rules) if ok else None,
        "applied_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "applied_by": applied_by,
        "result": message,
        "config_ts": config_ts or time.time(),
    })
    return ok, message


# ---------------------------------------------------------------------------
# Log viewing (shared radius-logs volume)
# ---------------------------------------------------------------------------

def read_log_tail(path):
    """Last LOG_TAIL_BYTES of a log file, or None if there is no file."""
    try:
        with open(path, "rb") as f:
            size = f.seek(0, os.SEEK_END)
            f.seek(max(0, size - LOG_TAIL_BYTES))
            data = f.read()
    except OSError:
        return None
    text = data.decode("utf-8", "replace")
    if size > LOG_TAIL_BYTES:
        text = text.split("\n", 1)[-1]  # drop the leading partial line
    return text


def rotate_log_if_needed(path):
    """Cap a log at RADIUS_LOG_MAX_MB, keeping one previous generation.

    The persistent writers (tee for radius.log, the FileHandler for auth.log)
    hold an O_APPEND fd on the file, so it must be truncated in place --
    replacing the file would leave the writer appending to an orphaned inode
    (linelog reopens auth.log per message, so it is safe either way). Lines
    written between the copy and the truncate are lost, the same trade-off
    as logrotate's copytruncate.
    """
    try:
        if os.path.getsize(path) <= RADIUS_LOG_MAX_MB * 1024 * 1024:
            return
    except OSError:
        return  # not there (yet)
    try:
        shutil.copyfile(path, path + ".1")
        os.truncate(path, 0)
        log.info("rotated %s (> %d MB)", path, RADIUS_LOG_MAX_MB)
    except OSError as exc:
        log.warning("log rotation failed: %s", exc)


def log_rotation_loop():
    while True:
        for info in LOG_FILES.values():
            try:
                rotate_log_if_needed(info["path"])
            except Exception:
                log.exception("log rotation loop error")
        time.sleep(LOG_ROTATE_SECONDS)


# ---------------------------------------------------------------------------
# Startup of the long-running process (ctl.py does not do this)
# ---------------------------------------------------------------------------

def startup():
    os.makedirs(DATA_DIR, exist_ok=True)
    # Make the generated file reflect the stored rules from the start, so the
    # stock users file from the FreeRADIUS image never lingers. radiusd is
    # only reloaded on an explicit Apply.
    try:
        with config_lock():
            write_authorize(load_rules())
    except OSError as exc:
        log.warning("could not write %s at startup: %s", AUTHORIZE_PATH, exc)

    # Seed the default client on first run, then always (re)write clients.conf
    # so it reflects the stored clients. On the very first boot the shared
    # volume was empty when freeradius started ($-INCLUDE found nothing, zero
    # clients loaded), so restart radiusd once to pick up the seed.
    try:
        with config_lock():
            if not os.path.exists(CLIENTS_PATH):
                save_clients(default_clients())
                log.info("seeded the default RADIUS client (secret 'testing123')")
            conf_existed = os.path.exists(CLIENTS_CONF_PATH)
            write_clients_conf(load_clients())
            if not conf_existed:
                ok, msg = _await_radiusd_up(_signal_restart())
                log.info("clients.conf seeded; radiusd restart: %s", msg)
    except OSError as exc:
        log.warning("could not write %s at startup: %s", CLIENTS_CONF_PATH, exc)

    threading.Thread(target=log_rotation_loop, daemon=True,
                     name="log-rotation").start()
