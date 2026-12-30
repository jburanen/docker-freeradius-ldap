"""Manage this instance from the Docker host, without the web panel:

    docker exec -i radius-admin python /app/ctl.py <command> < request.json

The Majakka plugin (majakka-plugin/ in the repository) uses this over SSH. There
is no login: whoever may run `docker exec` is root on the host already.

A command reads one JSON object from stdin (nothing is the same as {}) and
writes one to stdout: {"protocol": 1, "ok": true, "data": ...} or {"protocol":
1, "ok": false, "code": ..., "error": ...}. Logging goes to stderr. Shared
secrets are only in the output of `export` with "secrets": true.

As in the panel, saving changes nothing in the running server: `apply` does.
"""

import json
import sys
import time
import uuid

import app

# Raise it when a client of an older version would misread the output.
PROTOCOL = 1
KINDS = ("rules", "clients")
MAX_LOG_LINES = 2000


class CtlError(Exception):
    """code: invalid, missing, exists, conflict or failed."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def kind_of(req):
    kind = req.get("kind")
    if kind not in KINDS:
        raise CtlError("invalid", f"kind must be one of {', '.join(KINDS)}")
    return kind


def load(kind):
    return app.load_rules() if kind == "rules" else app.load_clients()


def save(kind, items):
    if kind == "rules":
        error = app.validate_rules_payload(items)
    # The last profile may be deleted or disabled, as in the panel: applying
    # that is what is refused.
    elif any(c.get("enabled", True) for c in items if isinstance(c, dict)):
        error = app.validate_clients_payload(items)
    else:
        error = None
        for c in items:
            error = error or app.validate_clients_payload([{**c, "enabled": True}])
    if error:
        raise CtlError("invalid", error)
    (app.save_rules if kind == "rules" else app.save_clients)(items)


def revision(item):
    """Changes with anything in the item, also with its secret."""
    return app.content_hash([item])


def requested_by(req):
    return " ".join(str(req.get("by") or "ctl").split())[:100]


def find(kind, items, match):
    """The index of a rule, by its id or else its name, or of a profile, by its
    name. None if it is not there. Rules can share a name."""
    if not isinstance(match, dict):
        raise CtlError("invalid", "match must be an object")
    if kind == "rules" and match.get("id"):
        for i, item in enumerate(items):
            if item.get("id") == match["id"]:
                return i
    name = str(match.get("name") or "").strip().lower()
    found = [i for i, item in enumerate(items)
             if name and item["name"].strip().lower() == name]
    if len(found) > 1:
        raise CtlError("conflict", f"{len(found)} rules are called {match['name']!r} here")
    return found[0] if found else None


def check_expected(item, req):
    if req.get("expect") and revision(item) != req["expect"]:
        raise CtlError("conflict", f"{item['name']!r} was changed since it was "
                                   "read -- read it again first")


# --- commands ---------------------------------------------------------------

def cmd_status(req):
    rules, clients = app.load_rules(), app.load_clients()

    def about(items, state, pending):
        return {
            "count": len(items),
            "hash": app.content_hash(items),
            "pending": pending,
            "applied_at": state.get("applied_at"),
            "applied_by": state.get("applied_by"),
            "result": state.get("result"),
        }

    return {
        "name": app.CLUSTER_NODE_NAME,
        "url": app.CLUSTER_NODE_URL,
        "version": app.ADMIN_VERSION,
        "freeradius_version": app.freeradius_version(),
        "running": app.find_radiusd_pid() is not None,
        "cluster": bool(app.CLUSTER_SECRET),
        "peers": app.load_peers(),
        "queued": {url: sorted(kinds) for url, kinds in app.load_pending().items()
                   if isinstance(kinds, dict)},
        "rules": about(rules, app.load_state(), app.pending_changes(rules)),
        "clients": about(clients, app.load_clients_state(), app.clients_pending(clients)),
    }


def cmd_export(req):
    out = {}
    for kind in KINDS:
        out[kind] = []
        for item in load(kind):
            shown = {**item, "revision": revision(item)}
            if kind == "clients" and req.get("secrets") is not True:
                shown["secret"] = None
            out[kind].append(shown)
    return out


def cmd_upsert(req):
    """Add an item, or with `match` change the one that is there. `create`: add
    it if that is not there. A profile whose secret is null keeps its own."""
    kind, item = kind_of(req), req.get("item")
    if not isinstance(item, dict):
        raise CtlError("invalid", "item must be an object")
    item = {k: v for k, v in item.items() if k != "revision"}
    name = str(item.get("name") or "").strip()
    if not name:
        raise CtlError("invalid", "a name is required")
    item["name"] = name
    with app.config_lock():
        items = load(kind)
        at = find(kind, items, req["match"]) if req.get("match") else None
        if at is None and req.get("match") and req.get("create") is not True:
            raise CtlError("missing", f"{req['match'].get('name')!r} is not here")
        if any(i != at and other["name"].strip().lower() == name.lower()
               for i, other in enumerate(items)):
            raise CtlError("exists", f"there already is one called {name!r}")
        if kind == "rules" and item.get("nas_profile"):
            if item["nas_profile"] not in [c["name"] for c in app.load_clients()]:
                raise CtlError("missing", f"there is no client profile {item['nas_profile']!r}")
        if at is not None:
            check_expected(items[at], req)
            if kind == "clients" and item.get("secret") is None:
                item["secret"] = items[at]["secret"]
            item["id"] = items[at].get("id") or uuid.uuid4().hex[:12]
            items[at] = item
        else:
            item["id"] = str(item.get("id") or uuid.uuid4().hex[:12])
            if any(other.get("id") == item["id"] for other in items):
                item["id"] = uuid.uuid4().hex[:12]
            items.append(item)
        save(kind, items)
    app.log.info("%s: %r saved by %s", kind, name, requested_by(req))
    return {"created": at is None, "revision": revision(item)}


def cmd_delete(req):
    kind = kind_of(req)
    with app.config_lock():
        items = load(kind)
        at = find(kind, items, req.get("match"))
        if at is None:
            raise CtlError("missing", f"{req['match'].get('name')!r} is not here")
        check_expected(items[at], req)
        gone = items.pop(at)
        save(kind, items)
    app.log.info("%s: %r deleted by %s", kind, gone["name"], requested_by(req))
    return {}


def cmd_replace(req):
    kind, items = kind_of(req), req.get("items")
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        raise CtlError("invalid", "items must be a list of objects")
    items = [{k: v for k, v in i.items() if k != "revision"} for i in items]
    with app.config_lock():
        changed = app.content_hash(items) != app.content_hash(load(kind))
        if changed:
            save(kind, items)
    app.log.info("%s: all replaced by %s", kind, requested_by(req))
    return {"changed": changed}


def cmd_apply(req):
    kind, by = kind_of(req), requested_by(req)
    with app.config_lock():
        items = load(kind)
        if kind == "rules":
            ok, message = app.apply_rules_locally(items, by, time.time())
        elif not any(c.get("enabled", True) and app.profile_cidrs(c) for c in items):
            raise CtlError("invalid", "no enabled profile with a CIDR: the server "
                                      "would reject every request")
        # Clients need a restart of radiusd: not for nothing.
        elif not app.clients_pending(items) and req.get("force") is not True:
            return {"message": "already applied (no restart needed)"}
        else:
            ok, message = app.apply_clients(items, by, time.time())
    app.log.info("%s apply by %s: %s", kind, by, message)
    if not ok:
        raise CtlError("failed", message)
    return {"message": message}


def cmd_restart(req):
    with app.config_lock():
        ok, message = app._await_radiusd_up(app._signal_restart())
    app.log.info("radiusd restart by %s: %s", requested_by(req), message)
    if not ok:
        raise CtlError("failed", message)
    return {"message": message}


def cmd_logs(req):
    info = app.LOG_FILES.get(req.get("log"))
    if info is None:
        raise CtlError("invalid", f"log must be one of {', '.join(app.LOG_FILES)}")
    try:
        lines = min(max(int(req.get("lines") or 200), 1), MAX_LOG_LINES)
    except (TypeError, ValueError):
        raise CtlError("invalid", "lines must be a number") from None
    text = app.read_log_tail(info["path"]) or ""
    return {"text": "\n".join(text.splitlines()[-lines:])}


COMMANDS = {
    "status": cmd_status,
    "export": cmd_export,
    "upsert": cmd_upsert,
    "delete": cmd_delete,
    "replace": cmd_replace,
    "apply": cmd_apply,
    "restart": cmd_restart,
    "logs": cmd_logs,
}


def run(command, text):
    """The answer to a command, as an object."""
    try:
        if command not in COMMANDS:
            raise CtlError("invalid", f"commands: {', '.join(COMMANDS)}")
        try:
            req = json.loads(text) if text.strip() else {}
        except ValueError:
            raise CtlError("invalid", "stdin is not JSON") from None
        if not isinstance(req, dict):
            raise CtlError("invalid", "stdin must be a JSON object")
        return {"protocol": PROTOCOL, "ok": True, "data": COMMANDS[command](req)}
    except CtlError as exc:
        return {"protocol": PROTOCOL, "ok": False, "code": exc.code, "error": str(exc)}
    except OSError as exc:
        return {"protocol": PROTOCOL, "ok": False, "code": "failed", "error": str(exc)}


def main():
    command = sys.argv[1] if len(sys.argv) == 2 else ""
    answer = run(command, "" if sys.stdin.isatty() else sys.stdin.read())
    json.dump(answer, sys.stdout)
    print()
    return 0 if answer["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
