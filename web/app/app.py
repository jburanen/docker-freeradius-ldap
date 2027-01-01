"""radius-admin: web panel for managing custom RADIUS reply attributes.

Rules map an LDAP/AD group (plus optional NAS IP) to a list of RADIUS reply
attributes. They are stored in /data/rules.json and rendered into a FreeRADIUS
users file at /radius-files/authorize (a volume shared with the freeradius
container). "Apply" rewrites the file and sends SIGHUP to radiusd, which
re-reads it transactionally -- a file that fails to parse leaves the old
rules active.

Login uses the same LDAP settings as RADIUS itself (bind-as-user), gated by
membership in the ADMIN_GROUP group.

This is only the web part: pages, forms, sessions, sign-in and the HTTP side of
the cluster API. What they do is in engine.py, and calling the other instances
of a cluster in sync.py.
"""

import hmac
import ipaddress
import logging
import os
import re
import secrets
import ssl
import time
import uuid
from datetime import datetime
from functools import wraps

from flask import (Flask, abort, flash, redirect, render_template, request,
                   session, url_for)
from ldap3 import NONE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

import engine
import sync

log = logging.getLogger("radius-admin")

LDAP_SERVER = engine.env("LDAP_SERVER", required=True)
LDAP_START_TLS = engine.env("LDAP_START_TLS", "no").strip().lower() in ("yes", "true", "1", "on")
LDAP_TLS_REQUIRE_CERT = engine.env("LDAP_TLS_REQUIRE_CERT", "allow").strip().lower()
LDAP_BIND_DN = engine.env("LDAP_BIND_DN", required=True)
LDAP_BIND_PASSWORD = engine.env("LDAP_BIND_PASSWORD", required=True)
LDAP_USER_BASE_DN = engine.env("LDAP_USER_BASE_DN", required=True)
LDAP_USER_OBJECT_FILTER = engine.env("LDAP_USER_OBJECT_FILTER", "(objectClass=person)")
LDAP_USER_NAME_ATTRIBUTE = engine.env("LDAP_USER_NAME_ATTRIBUTE", "uid")
LDAP_GROUP_BASE_DN = engine.env("LDAP_GROUP_BASE_DN", required=True)
LDAP_GROUP_OBJECT_FILTER = engine.env("LDAP_GROUP_OBJECT_FILTER", "(objectClass=groupOfNames)")
ADMIN_GROUP = engine.env("ADMIN_GROUP", required=True)


def build_number(commit):
    """What a development build shows after the version: the git commit it was
    made from, with a + if there were uncommitted changes. None for a release."""
    found = re.fullmatch(r"([0-9a-f]{7,40})(-dirty)?", commit.strip().lower())
    return found[1][:7] + ("+" if found[2] else "") if found else None


# The image has it from the build argument COMMIT, which releases do not set.
BUILD_NUMBER = build_number(engine.env("RADIUS_ADMIN_COMMIT", ""))

# Presets are inserted client-side into the rule form; attribute names come
# from dictionaries FreeRADIUS 3.2 loads by default (cisco, checkpoint,
# foundry).
PRESETS = {
    "cisco-admin": {
        "label": "Cisco IOS — admin (priv 15)",
        "attributes": [["Cisco-AVPair", "+=", "shell:priv-lvl=15"]],
    },
    "cisco-readonly": {
        "label": "Cisco IOS — read-only (priv 1)",
        "attributes": [["Cisco-AVPair", "+=", "shell:priv-lvl=1"]],
    },
    "gaia-admin": {
        "label": "Check Point Gaia — adminRole (superuser)",
        "attributes": [
            ["CP-Gaia-User-Role", "=", "adminRole"],
            ["CP-Gaia-SuperUser-Access", "=", "1"],
        ],
    },
    "gaia-monitor": {
        "label": "Check Point Gaia — monitorRole (read-only)",
        "attributes": [["CP-Gaia-User-Role", "=", "monitorRole"]],
    },
    "icx-admin": {
        "label": "Brocade ICX — super-user (level 0)",
        "attributes": [["Foundry-Privilege-Level", "=", "0"]],
    },
    "icx-readonly": {
        "label": "Brocade ICX — read-only (level 5)",
        "attributes": [["Foundry-Privilege-Level", "=", "5"]],
    },
}

app = Flask(__name__)
app.secret_key = engine.env("ADMIN_SESSION_SECRET") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")



# ---------------------------------------------------------------------------
# LDAP authentication
# ---------------------------------------------------------------------------

def ldap_connection(user_dn, password):
    tls = Tls(
        validate=ssl.CERT_REQUIRED
        if LDAP_TLS_REQUIRE_CERT == "demand"
        else ssl.CERT_NONE
    )
    server = Server(LDAP_SERVER, tls=tls, get_info=NONE, connect_timeout=5)
    conn = Connection(server, user=user_dn, password=password, receive_timeout=10)
    conn.open()
    if LDAP_START_TLS:
        conn.start_tls()
    if not conn.bind():
        conn.unbind()
        return None
    return conn


def first_rdn_value(dn):
    first = dn.split(",", 1)[0]
    return first.split("=", 1)[1].strip() if "=" in first else first.strip()


def check_admin_group(service_conn, user_dn, username, member_of):
    wanted = ADMIN_GROUP.lower()
    if any(first_rdn_value(g).lower() == wanted for g in member_of):
        return True
    # Directories without memberOf (e.g. plain OpenLDAP groupOfNames):
    # search for a group entry that lists the user.
    flt = (
        "(&"
        + LDAP_GROUP_OBJECT_FILTER
        + f"(cn={escape_filter_chars(ADMIN_GROUP)})"
        + "(|"
        + f"(member={escape_filter_chars(user_dn)})"
        + f"(uniqueMember={escape_filter_chars(user_dn)})"
        + f"(memberUid={escape_filter_chars(username)})"
        + "))"
    )
    service_conn.search(LDAP_GROUP_BASE_DN, flt, attributes=["cn"])
    return len(service_conn.entries) > 0


def authenticate(username, password):
    """Returns (ok, message). Never raises on bad credentials."""
    if not username or not password:
        # Guard against LDAP unauthenticated binds: an empty password would
        # "succeed" as an anonymous bind on many servers.
        return False, "Username and password are required."
    try:
        svc = ldap_connection(LDAP_BIND_DN, LDAP_BIND_PASSWORD)
        if svc is None:
            log.error("service account bind failed -- check LDAP_BIND_DN/PASSWORD")
            return False, "Directory configuration error. Check the container logs."
        try:
            flt = (
                "(&"
                + LDAP_USER_OBJECT_FILTER
                + f"({LDAP_USER_NAME_ATTRIBUTE}={escape_filter_chars(username)})"
                + ")"
            )
            svc.search(LDAP_USER_BASE_DN, flt, attributes=["memberOf"])
            if len(svc.entries) != 1:
                return False, "Invalid username or password."
            entry = svc.entries[0]
            user_dn = entry.entry_dn
            member_of = (
                [str(v) for v in entry.memberOf.values]
                if "memberOf" in entry
                else []
            )

            user_conn = ldap_connection(user_dn, password)
            if user_conn is None:
                return False, "Invalid username or password."
            user_conn.unbind()

            if not check_admin_group(svc, user_dn, username, member_of):
                log.warning("login denied for %s: not in group %r", username, ADMIN_GROUP)
                return False, f"You are not a member of the required group ({ADMIN_GROUP})."
            return True, None
        finally:
            svc.unbind()
    except LDAPException as exc:
        log.error("LDAP error during login: %s", exc)
        return False, "Could not reach the directory server."


# ---------------------------------------------------------------------------
# Web plumbing
# ---------------------------------------------------------------------------

def csrf_token():
    token = session.get("_csrf")
    if not token:
        token = secrets.token_hex(16)
        session["_csrf"] = token
    return token


app.jinja_env.globals["csrf_token"] = csrf_token


@app.template_filter("localtime")
def format_localtime(iso_ts):
    """Render a stored ISO-8601 UTC stamp in the host's timezone (the
    containers mount /etc/localtime). Stamps stay UTC on disk and on the
    cluster API; peers' stamps are converted by the viewing instance."""
    if not iso_ts:
        return "never"
    try:
        dt = datetime.fromisoformat(str(iso_ts))
    except ValueError:
        return iso_ts
    return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


@app.context_processor
def inject_versions():
    # The login page shows the version and build of the panel, but not that of
    # the FreeRADIUS server.
    return {
        "admin_version": engine.ADMIN_VERSION,
        "build_number": BUILD_NUMBER,
        "freeradius_version": engine.freeradius_version() if session.get("user") else None,
    }


@app.before_request
def csrf_protect():
    if request.path.startswith("/api/"):
        return None  # server-to-server endpoints authenticate via HMAC
    if request.method == "POST":
        if request.form.get("_csrf") != session.get("_csrf"):
            abort(400, "CSRF token mismatch -- reload the page and try again.")
    return None


def locked_post(view):
    """Hold engine.config_lock() while a view handles a POST. Pages stay readable."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if request.method != "POST":
            return view(*args, **kwargs)
        with engine.config_lock():
            return view(*args, **kwargs)
    return wrapped


def cluster_api(view):
    """Auth for the server-to-server endpoints (HMAC, not the login session)."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not engine.CLUSTER_SECRET:
            abort(404)
        ts = request.headers.get("X-Cluster-Timestamp", "")
        sig = request.headers.get("X-Cluster-Signature", "")
        if not ts.isdigit() or abs(time.time() - int(ts)) > 300:
            abort(403)
        if not hmac.compare_digest(sync.cluster_sign(ts, request.get_data()), sig):
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def validate_rule_form(form, profile_names=()):
    errors = []
    name = form.get("name", "").strip()
    ldap_group = form.get("ldap_group", "").strip()
    nas_mode = form.get("nas_mode", "any").strip()
    nas_ip = ""
    nas_profile = ""
    enabled = form.get("enabled") == "on"
    if not name or engine.has_line_break(name):
        errors.append("Rule name is required (single line).")
    if not ldap_group or engine.has_line_break(ldap_group):
        errors.append("LDAP group is required (single line).")
    if nas_mode == "ip":
        nas_ip = form.get("nas_ip", "").strip()
        if nas_ip:
            try:
                ipaddress.ip_address(nas_ip)
            except ValueError:
                errors.append("NAS IP must be a single valid IP address (or empty).")
    elif nas_mode == "profile":
        nas_profile = form.get("nas_profile", "").strip()
        if not nas_profile:
            errors.append("Select a client profile, or choose a different match.")
        elif profile_names and nas_profile not in profile_names:
            errors.append(f"Unknown client profile: {nas_profile!r}")

    attributes = []
    for attr, op, value in zip(
        form.getlist("attr"), form.getlist("op"), form.getlist("value")
    ):
        attr, op, value = attr.strip(), op.strip(), value.strip()
        if not attr and not value:
            continue  # blank row
        if not engine.ATTR_NAME_RE.fullmatch(attr):
            errors.append(f"Invalid attribute name: {attr!r}")
        if op not in engine.OPERATORS:
            errors.append(f"Invalid operator for {attr}: {op!r}")
        if not value or "\n" in value or "\r" in value:
            errors.append(f"Invalid value for {attr} (required, single line).")
        attributes.append({"attr": attr, "op": op, "value": value})
    if not attributes:
        errors.append("At least one attribute is required.")

    rule = {
        "name": name,
        "ldap_group": ldap_group,
        "nas_ip": nas_ip,
        "nas_profile": nas_profile,
        "enabled": enabled,
        "attributes": attributes,
    }
    return rule, errors


def validate_profile_form(form):
    errors = []
    name = form.get("name", "").strip()
    # Each list entry is one hidden "cidr" field, but split on whitespace too
    # so a space-delimited paste still works if the browser JS is bypassed.
    cidrs = [tok for c in form.getlist("cidr") for tok in c.split()]
    secret = form.get("secret", "")
    proto = form.get("proto", "udp").strip()
    nas_type = form.get("nas_type", "").strip()
    msg_auth = form.get("require_message_authenticator", "yes").strip()
    limit_proxy = form.get("limit_proxy_state", "auto").strip()
    extra = form.get("extra", "").replace("\r\n", "\n").strip()
    enabled = form.get("enabled") == "on"

    if not engine.CLIENT_NAME_RE.fullmatch(name):
        errors.append("Profile name is required (letters, digits, . _ - ).")
    if not cidrs:
        errors.append("At least one IP address / CIDR is required.")
    for cidr in cidrs:
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            errors.append(f"Invalid IP address or CIDR: {cidr!r}")
    if not secret or "\n" in secret or "\r" in secret:
        errors.append("Shared secret is required (single line).")
    if proto not in engine.CLIENT_PROTOS:
        errors.append(f"Protocol must be one of {', '.join(engine.CLIENT_PROTOS)}.")
    if nas_type and not engine.NAS_TYPE_RE.fullmatch(nas_type):
        errors.append("NAS type may contain only letters, digits, _ and -.")
    if msg_auth not in engine.TRISTATE:
        errors.append("Require-Message-Authenticator must be yes, no, or auto.")
    if limit_proxy not in engine.TRISTATE:
        errors.append("Limit-Proxy-State must be yes, no, or auto.")
    for line in extra.split("\n"):
        if line.strip() and not engine.CLIENT_EXTRA_RE.fullmatch(line.strip()):
            errors.append(f"Invalid extra directive: {line.strip()!r} "
                          "(use `directive = value`, no braces).")

    profile = {
        "name": name,
        "cidrs": cidrs,
        "secret": secret,
        "proto": proto,
        "nas_type": nas_type,
        "require_message_authenticator": msg_auth,
        "limit_proxy_state": limit_proxy,
        "extra": extra,
        "enabled": enabled,
    }
    return profile, errors


def profile_name_taken(profiles, name, exclude_id=None):
    lowered = name.strip().lower()
    return any(p["name"].strip().lower() == lowered and p.get("id") != exclude_id
               for p in profiles)


def flash_vendor_reminders(rule):
    """Post-save hints for attributes that need matching device-side config."""
    if any(a["attr"].startswith("CP-Gaia") for a in rule["attributes"]):
        flash(
            {
                "text": "Check Point Gaia: this rule only works once the "
                        "matching RBA role exists on each Gaia device. Run "
                        "this in clish on each device:",
                "command": f"add rba role radius-group-{rule['ldap_group']} "
                           "domain-type System all-features",
            },
            "info",
        )


def refuse_stale_edit(stored, edited, form):
    """Whether saving `edited` would undo a change made after the form was
    opened: its `revision` is no longer that of the stored item. Call it with
    the lock. Saving what is stored already is fine: a double click does."""
    if engine.revision(stored) in (form.get("revision"), engine.revision(edited)):
        return False
    flash(f"Not saved: {stored['name']!r} was changed since you opened this "
          "form. What you entered is still below; open it again from the list "
          "to edit the current version.", "error")
    return True


def parse_apply_targets(form):
    """Selected apply targets. Without a cluster (no has_targets field) returns
    ['local']; with the cluster form, returns the checked targets or None when
    nothing was selected (the caller should flash and redirect)."""
    if not form.get("has_targets"):
        return ["local"]
    return form.getlist("target") or None


def instance_sync_rows(kind, peers, statuses, local_pending, local_hash):
    """Per-instance apply status for the dashboard Apply box. Each row is
    applied (this instance's running config == the config shown here),
    pending (an Apply would change it), or unreachable. kind in
    {rules, clients}."""
    state_key = "state" if kind == "rules" else "clients_state"
    rows = [{
        "value": "local",
        "name": engine.CLUSTER_NODE_NAME,
        "local": True,
        "status": "pending" if local_pending else "applied",
    }]
    for peer in peers:
        status = statuses.get(peer["url"], {})
        if status.get("error"):
            state = "unreachable"
        else:
            applied_hash = (status.get(state_key) or {}).get("applied_hash")
            state = "applied" if applied_hash == local_hash else "pending"
        rows.append({"value": peer["url"], "name": peer.get("name"),
                     "local": False, "status": state})
    return rows


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        ok, message = authenticate(username, password)
        if ok:
            session["user"] = username
            log.info("login ok: %s", username)
            return redirect(url_for("clients_page"))
        time.sleep(1)  # slow down brute force
        flash(message, "error")
    return render_template("login.html")


@app.post("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    rules = engine.load_rules()
    peers = engine.load_peers()
    local_pending = engine.pending_changes(rules)
    statuses = sync.fetch_peer_statuses(peers) if peers else {}
    return render_template(
        "index.html",
        rules=rules,
        preview=engine.render_users_file(rules),
        state=engine.load_state(),
        peers=peers,
        node_name=engine.CLUSTER_NODE_NAME,
        local_status="pending" if local_pending else "applied",
        instances=instance_sync_rows("rules", peers, statuses, local_pending,
                                     engine.rendered_hash(rules)),
    )


@app.route("/rules/new", methods=["GET", "POST"])
@login_required
@locked_post
def rule_new():
    profiles = [c["name"] for c in engine.load_clients()]
    if request.method == "POST":
        rule, errors = validate_rule_form(request.form, profiles)
        if errors:
            for e in errors:
                flash(e, "error")
        else:
            rule["id"] = uuid.uuid4().hex[:12]
            rules = engine.load_rules()
            rules.append(rule)
            engine.save_rules(rules)
            flash(f"Rule '{rule['name']}' saved. Apply to activate it.", "ok")
            flash_vendor_reminders(rule)
            return redirect(url_for("index"))
    return render_template("edit.html", rule=None, presets=PRESETS, profiles=profiles)


@app.route("/rules/<rule_id>/edit", methods=["GET", "POST"])
@login_required
@locked_post
def rule_edit(rule_id):
    rules = engine.load_rules()
    existing = next((r for r in rules if r["id"] == rule_id), None)
    if existing is None:
        abort(404)
    profiles = [c["name"] for c in engine.load_clients()]
    if request.method == "POST":
        rule, errors = validate_rule_form(request.form, profiles)
        if refuse_stale_edit(existing, rule, request.form):
            return render_template("edit.html", rule=rule, presets=PRESETS,
                                   profiles=profiles,
                                   revision=request.form.get("revision", "")), 409
        if errors:
            for e in errors:
                flash(e, "error")
        else:
            rule["id"] = rule_id
            rules[rules.index(existing)] = rule
            engine.save_rules(rules)
            flash(f"Rule '{rule['name']}' updated. Apply to activate the change.", "ok")
            flash_vendor_reminders(rule)
            return redirect(url_for("index"))
    return render_template("edit.html", rule=existing, presets=PRESETS,
                           profiles=profiles, revision=engine.revision(existing))


@app.post("/rules/<rule_id>/delete")
@login_required
@locked_post
def rule_delete(rule_id):
    rules = [r for r in engine.load_rules() if r["id"] != rule_id]
    engine.save_rules(rules)
    flash("Rule deleted. Apply to activate the change.", "ok")
    return redirect(url_for("index"))


@app.post("/rules/<rule_id>/toggle")
@login_required
@locked_post
def rule_toggle(rule_id):
    rules = engine.load_rules()
    for r in rules:
        if r["id"] == rule_id:
            r["enabled"] = not r.get("enabled", True)
    engine.save_rules(rules)
    flash("Rule toggled. Apply to activate the change.", "ok")
    return redirect(url_for("index"))


# --- Client profiles (parameter set + one or more CIDRs) ---

@app.route("/clients")
@login_required
def clients_page():
    clients = engine.load_clients()
    peers = engine.load_peers()
    local_pending = engine.clients_pending(clients)
    statuses = sync.fetch_peer_statuses(peers) if peers else {}
    return render_template(
        "clients.html",
        clients=clients,
        preview=engine.render_clients_conf(clients),
        state=engine.load_clients_state(),
        peers=peers,
        node_name=engine.CLUSTER_NODE_NAME,
        local_status="pending" if local_pending else "applied",
        instances=instance_sync_rows("clients", peers, statuses, local_pending,
                                     engine.clients_hash(clients)),
    )


@app.route("/clients/new", methods=["GET", "POST"])
@login_required
@locked_post
def client_new():
    if request.method == "POST":
        profile, errors = validate_profile_form(request.form)
        if not errors and profile_name_taken(engine.load_clients(), profile["name"]):
            errors.append(f"A profile named {profile['name']!r} already exists.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("client_edit.html", profile=profile, protos=engine.CLIENT_PROTOS)
        profile["id"] = uuid.uuid4().hex[:12]
        clients = engine.load_clients()
        clients.append(profile)
        engine.save_clients(clients)
        flash(f"Profile '{profile['name']}' saved. Apply to activate it.", "ok")
        return redirect(url_for("clients_page"))
    return render_template("client_edit.html", profile=None, protos=engine.CLIENT_PROTOS)


@app.route("/clients/<client_id>/edit", methods=["GET", "POST"])
@login_required
@locked_post
def client_edit(client_id):
    clients = engine.load_clients()
    existing = next((c for c in clients if c["id"] == client_id), None)
    if existing is None:
        abort(404)
    if request.method == "POST":
        profile, errors = validate_profile_form(request.form)
        profile["id"] = client_id
        stale = refuse_stale_edit(existing, profile, request.form)
        if not errors and profile_name_taken(clients, profile["name"], client_id):
            errors.append(f"A profile named {profile['name']!r} already exists.")
        if stale or errors:
            for e in [] if stale else errors:
                flash(e, "error")
            # With the revision that the form came with: what is on the page is
            # based on that one.
            return render_template("client_edit.html", profile=profile,
                                   protos=engine.CLIENT_PROTOS,
                                   revision=request.form.get("revision", "")), 409 if stale else 200
        clients[clients.index(existing)] = profile
        engine.save_clients(clients)
        flash(f"Profile '{profile['name']}' updated. Apply to activate the change.", "ok")
        return redirect(url_for("clients_page"))
    return render_template("client_edit.html", profile=existing,
                           protos=engine.CLIENT_PROTOS, revision=engine.revision(existing))


@app.post("/clients/<client_id>/delete")
@login_required
@locked_post
def client_delete(client_id):
    clients = [c for c in engine.load_clients() if c["id"] != client_id]
    engine.save_clients(clients)
    flash("Profile deleted. Apply to activate the change.", "ok")
    return redirect(url_for("clients_page"))


@app.post("/clients/<client_id>/toggle")
@login_required
@locked_post
def client_toggle(client_id):
    clients = engine.load_clients()
    for c in clients:
        if c["id"] == client_id:
            c["enabled"] = not c.get("enabled", True)
    engine.save_clients(clients)
    flash("Profile toggled. Apply to activate the change.", "ok")
    return redirect(url_for("clients_page"))


@app.post("/clients/apply")
@login_required
def clients_apply():
    user = session.get("user")
    peers = engine.load_peers()
    targets = parse_apply_targets(request.form)
    if targets is None:
        flash("Select at least one instance to apply to.", "error")
        return redirect(url_for("clients_page"))

    with engine.config_lock():
        clients = engine.load_clients()
        if not any(c.get("enabled", True) and engine.profile_cidrs(c) for c in clients):
            flash("Refusing to apply: no enabled profile with a CIDR means the "
                  "server would reject every request. Add or enable a profile "
                  "first.", "error")
            return redirect(url_for("clients_page"))
        config_ts = time.time()  # orders this apply across the cluster
        if "local" in targets:
            ok, message = engine.apply_clients(clients, user, config_ts)
            log.info("clients apply by %s: %s", user, message)
            # Only name the instance when there is a cluster to disambiguate.
            flash(f"{engine.CLUSTER_NODE_NAME}: {message}" if peers else message,
                  "ok" if ok else "error")

    # Without the lock: see config_lock().
    for category, message in sync.push_config_to_peers(
            "clients", clients, peers, targets, config_ts, user):
        flash(message, category)
    return redirect(url_for("clients_page"))


@app.post("/apply")
@login_required
def apply():
    user = session.get("user")
    peers = engine.load_peers()
    targets = parse_apply_targets(request.form)
    if targets is None:
        flash("Select at least one instance to apply to.", "error")
        return redirect(url_for("index"))

    with engine.config_lock():
        rules = engine.load_rules()
        config_ts = time.time()
        if "local" in targets:
            ok, message = engine.apply_rules_locally(rules, user, config_ts)
            log.info("apply by %s: %s", user, message)
            flash(f"{engine.CLUSTER_NODE_NAME}: {message}" if peers else message,
                  "ok" if ok else "error")

    for category, message in sync.push_config_to_peers(
            "rules", rules, peers, targets, config_ts, user):
        flash(message, category)
    return redirect(url_for("index"))


# --- Cluster UI ---

@app.route("/cluster")
@login_required
def cluster():
    peers = engine.load_peers()
    statuses = sync.fetch_peer_statuses(peers)
    return render_template(
        "cluster.html",
        peers=peers,
        statuses=statuses,
        pending=engine.load_pending(),
        local_hash=engine.rendered_hash(engine.load_rules()),
        local_clients_hash=engine.clients_hash(engine.load_clients()),
        node_name=engine.CLUSTER_NODE_NAME,
        node_url=engine.CLUSTER_NODE_URL,
        cluster_enabled=bool(engine.CLUSTER_SECRET),
    )


@app.post("/cluster/add")
@login_required
def cluster_add():
    if not engine.CLUSTER_SECRET or not engine.CLUSTER_NODE_URL:
        flash("Set CLUSTER_SECRET and CLUSTER_NODE_URL in .env on every "
              "instance first (see .env.example).", "error")
        return redirect(url_for("cluster"))
    url = sync.normalize_url(request.form.get("url", ""))
    if not url.startswith(("http://", "https://")):
        flash("Instance URL must start with http:// or https://.", "error")
        return redirect(url_for("cluster"))
    if url == engine.CLUSTER_NODE_URL:
        flash("That is this instance's own URL.", "error")
        return redirect(url_for("cluster"))
    try:
        resp = sync.cluster_call(url, "/api/cluster/register",
                            {"name": engine.CLUSTER_NODE_NAME, "url": engine.CLUSTER_NODE_URL,
                             "peers": engine.load_peers()})
    except sync.ClusterError as exc:
        flash(f"Could not register with {url}: {exc}", "error")
        return redirect(url_for("cluster"))
    sync.merge_peers([{"name": resp.get("name"), "url": url}]
                + [e for e in resp.get("peers", []) if isinstance(e, dict)])
    # One-hop propagation so every member ends up with the full list.
    peers = engine.load_peers()
    full_list = peers + [{"name": engine.CLUSTER_NODE_NAME, "url": engine.CLUSTER_NODE_URL}]
    for peer in peers:
        try:
            sync.cluster_call(peer["url"], "/api/cluster/peers", {"peers": full_list})
        except sync.ClusterError as exc:
            flash(f"{peer['name']}: could not sync the instance list ({exc})", "error")
    log.info("cluster: registered with %s (%s)", resp.get("name"), url)
    flash(f"Registered with {resp.get('name') or url}.", "ok")
    return redirect(url_for("cluster"))


@app.post("/cluster/remove")
@login_required
def cluster_remove():
    url = sync.normalize_url(request.form.get("url", ""))
    sync.save_peers([p for p in engine.load_peers() if p["url"] != url])
    sync.clear_pending(url)
    log.info("cluster: removed peer %s", url)
    flash("Instance removed from this instance's list (other instances keep "
          "their own lists).", "ok")
    return redirect(url_for("cluster"))


@app.post("/cluster/pending/cancel")
@login_required
def cluster_pending_cancel():
    url = sync.normalize_url(request.form.get("url", ""))
    kind = request.form.get("kind") or None
    sync.clear_pending(url, kind)
    log.info("cluster: cancelled queued %s apply for %s by %s",
             kind or "all", url, session.get("user"))
    flash("Queued apply cancelled.", "ok")
    return redirect(url_for("cluster"))


# --- Cluster server-to-server API (HMAC-authenticated, no login session) ---

@app.post("/api/cluster/status")
@cluster_api
def api_cluster_status():
    return {
        "name": engine.CLUSTER_NODE_NAME,
        "url": engine.CLUSTER_NODE_URL,
        "version": engine.ADMIN_VERSION,
        "rules_hash": engine.rendered_hash(engine.load_rules()),
        "state": engine.load_state(),
        "clients_hash": engine.clients_hash(engine.load_clients()),
        "clients_state": engine.load_clients_state(),
        "peers": engine.load_peers(),
    }


@app.post("/api/cluster/register")
@cluster_api
def api_cluster_register():
    data = request.get_json(silent=True) or {}
    entries = [{"name": data.get("name"), "url": data.get("url")}]
    entries += [e for e in data.get("peers", []) if isinstance(e, dict)]
    sync.merge_peers(entries)
    log.info("cluster: instance %s (%s) registered here",
             data.get("name"), data.get("url"))
    return {"name": engine.CLUSTER_NODE_NAME, "url": engine.CLUSTER_NODE_URL,
            "peers": engine.load_peers()}


@app.post("/api/cluster/peers")
@cluster_api
def api_cluster_peers():
    data = request.get_json(silent=True) or {}
    sync.merge_peers([e for e in data.get("peers", []) if isinstance(e, dict)])
    return {"ok": True}


@app.post("/api/cluster/apply")
@cluster_api
@locked_post
def api_cluster_apply():
    data = request.get_json(silent=True) or {}
    rules = data.get("rules")
    error = engine.validate_rules_payload(rules)
    if error:
        log.warning("cluster apply rejected: %s", error)
        return {"ok": False, "message": f"ruleset rejected: {error}"}, 400
    try:
        incoming_ts = float(data.get("config_ts") or 0)
    except (TypeError, ValueError):
        incoming_ts = 0
    current_ts = float(engine.load_state().get("config_ts") or 0)
    if incoming_ts and incoming_ts < current_ts:
        # A queued (catch-up) delivery arriving after a newer direct apply.
        return {"ok": False, "message": "stale ruleset -- a newer apply "
                                        "already reached this instance"}, 409
    engine.save_rules(rules)
    applied_by = str(data.get("applied_by") or "cluster peer")
    ok, message = engine.apply_rules_locally(rules, applied_by, incoming_ts or None)
    log.info("cluster apply from %s: %s", applied_by, message)
    return {"ok": ok, "message": message}


@app.post("/api/cluster/apply-clients")
@cluster_api
@locked_post
def api_cluster_apply_clients():
    data = request.get_json(silent=True) or {}
    clients = data.get("clients")
    error = engine.validate_clients_payload(clients)
    if error:
        log.warning("cluster clients apply rejected: %s", error)
        return {"ok": False, "message": f"clients rejected: {error}"}, 400
    try:
        incoming_ts = float(data.get("config_ts") or 0)
    except (TypeError, ValueError):
        incoming_ts = 0
    cstate = engine.load_clients_state()
    current_ts = float(cstate.get("config_ts") or 0)
    if incoming_ts and incoming_ts < current_ts:
        # A queued (catch-up) delivery superseded by a newer direct apply.
        return {"ok": False, "message": "stale clients -- a newer apply "
                                        "already reached this instance"}, 409
    # Idempotent: if these clients are already applied here, don't restart
    # radiusd again (retries after a timeout would otherwise churn).
    if engine.clients_hash(clients) == cstate.get("applied_hash"):
        return {"ok": True, "message": "already in sync (no restart needed)"}
    engine.save_clients(clients)
    applied_by = str(data.get("applied_by") or "cluster peer")
    ok, message = engine.apply_clients(clients, applied_by, incoming_ts or None)
    log.info("cluster clients apply from %s: %s", applied_by, message)
    return {"ok": ok, "message": message}


def log_file_or_404(log_name):
    if log_name not in engine.LOG_FILES:
        abort(404)
    return engine.LOG_FILES[log_name]


@app.route("/logs")
@login_required
def logs_index():
    return redirect(url_for("logs", log_name="freeradius"))


@app.route("/logs/<log_name>")
@login_required
def logs(log_name):
    info = log_file_or_404(log_name)
    return render_template(
        "logs.html",
        log_name=log_name,
        log_files=engine.LOG_FILES,
        log_text=engine.read_log_tail(info["path"]),
        tail_kb=engine.LOG_TAIL_BYTES // 1024,
        max_mb=engine.RADIUS_LOG_MAX_MB,
    )


@app.get("/logs/<log_name>/tail")
@login_required
def logs_tail(log_name):
    # Polled by the auto-refresh script on the logs page.
    text = engine.read_log_tail(log_file_or_404(log_name)["path"])
    return (text or "", {"Content-Type": "text/plain; charset=utf-8"})


@app.post("/logs/<log_name>/clear")
@login_required
def logs_clear(log_name):
    info = log_file_or_404(log_name)
    try:
        # In place: the writer (tee / FileHandler) keeps its O_APPEND fd.
        os.truncate(info["path"], 0)
        log.info("%s log cleared by %s", log_name, session.get("user"))
        flash(f"{info['label']} log cleared.", "ok")
    except OSError as exc:
        flash(f"Could not clear the log: {exc}", "error")
    return redirect(url_for("logs", log_name=log_name))


# ---------------------------------------------------------------------------

def startup():
    engine.startup()
    if engine.CLUSTER_SECRET:
        sync.start()


if __name__ == "__main__":
    from waitress import serve

    startup()
    log.info("radius-admin listening on :8080 (admin group: %s)", ADMIN_GROUP)
    serve(app, host="0.0.0.0", port=8080)
