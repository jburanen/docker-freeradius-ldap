"""The cluster: several deployments of this stack, registered with each other
and applied to together.

Every instance runs the same panel against its own FreeRADIUS. Peers are
registered by URL; server-to-server calls are JSON POSTs signed with
HMAC-SHA256 over "<unix ts>.<body>" so the shared secret never travels
(5-minute freshness window). Apply pushes the full ruleset -- last apply
wins, there is no merging.

All instances must share CLUSTER_SECRET (empty disables clustering and its
API). Never call a peer while holding engine.config_lock(): see there.
"""

import hashlib
import hmac
import json
import logging
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

import engine

log = logging.getLogger("radius-admin")

CLUSTER_TIMEOUT = 6
# Applying clients restarts radiusd on the receiver (with rollback), which
# can take tens of seconds -- well past CLUSTER_TIMEOUT -- so peer client
# applies use their own generous timeout.
CLIENTS_APPLY_TIMEOUT = 60
PENDING_RETRY_SECONDS = 60

# Cluster-synced config kinds: which peer endpoint delivers each, and the
# JSON key its payload travels under. Drives both direct applies and the
# offline-catch-up retry loop.
SYNC_KINDS = {
    "rules": {"endpoint": "/api/cluster/apply", "key": "rules"},
    "clients": {"endpoint": "/api/cluster/apply-clients", "key": "clients"},
}


def save_peers(peers):
    engine.atomic_write(engine.PEERS_PATH, json.dumps({"peers": peers}, indent=2))


def normalize_url(url):
    return (url or "").strip().rstrip("/")


def merge_peers(new_entries):
    """Add unknown instances (keyed by URL, never self) to the peer list."""
    peers = engine.load_peers()
    known = {p["url"] for p in peers} | {engine.CLUSTER_NODE_URL}
    changed = False
    for entry in new_entries:
        url = normalize_url(entry.get("url"))
        if not url.startswith(("http://", "https://")) or url in known:
            continue
        peers.append({"name": str(entry.get("name") or url), "url": url})
        known.add(url)
        changed = True
    if changed:
        save_peers(peers)
    return peers


def cluster_sign(timestamp, body):
    return hmac.new(engine.CLUSTER_SECRET.encode(),
                    f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()


class ClusterError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status  # HTTP status if the peer answered, else None


# Peer calls go to other instances directly, never through a proxy.
_cluster_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def cluster_call(base_url, endpoint, payload, timeout=CLUSTER_TIMEOUT):
    body = json.dumps(payload).encode()
    ts = str(int(time.time()))
    req = urllib.request.Request(
        normalize_url(base_url) + endpoint,
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-Cluster-Timestamp": ts,
            "X-Cluster-Signature": cluster_sign(ts, body),
        },
    )
    try:
        with _cluster_opener.open(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            raise ClusterError("signature refused -- do both instances share "
                               "CLUSTER_SECRET, and are their clocks in sync?",
                               status=403) from exc
        if exc.code == 404:
            raise ClusterError("no cluster API there -- is it radius-admin "
                               ">= 1.1 with CLUSTER_SECRET set?",
                               status=404) from exc
        try:
            detail = json.loads(exc.read().decode("utf-8")).get("message", "")
        except (ValueError, OSError, AttributeError):
            detail = ""
        raise ClusterError(detail or f"HTTP {exc.code}", status=exc.code) from exc
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise ClusterError(str(getattr(exc, "reason", exc))) from exc


# --- Pending deliveries: applies that targeted an unreachable instance ---
# Queued on the originating instance and retried in the background until
# delivered, so a member that was down catches up automatically. Keyed by
# peer URL then kind ("rules" / "clients"), so a queued rules apply and a
# queued clients apply for the same peer are independent (newest per kind
# wins). The receiver's config_ts check drops a queued payload superseded by
# a newer apply in the meantime.

_pending_lock = threading.Lock()


def _save_pending(pending):
    engine.atomic_write(engine.PENDING_PATH, json.dumps({"pending": pending}, indent=2))


def queue_pending(kind, url, payload, applied_by, config_ts):
    with _pending_lock:
        pending = engine.load_pending()
        pending.setdefault(url, {})[kind] = {
            "payload": payload,
            "applied_by": applied_by,
            "config_ts": config_ts,
            "queued_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        _save_pending(pending)


def clear_pending(url, kind=None):
    """Drop queued deliveries for a peer -- one kind, or all when kind=None."""
    with _pending_lock:
        pending = engine.load_pending()
        if url not in pending:
            return
        if kind is None or not isinstance(pending[url], dict):
            del pending[url]
        else:
            pending[url].pop(kind, None)
            if not pending[url]:
                del pending[url]
        _save_pending(pending)


def pending_retry_loop():
    while True:
        time.sleep(PENDING_RETRY_SECONDS)
        try:
            peer_urls = {p["url"] for p in engine.load_peers()}
            for url, kinds in list(engine.load_pending().items()):
                if url not in peer_urls:  # peer was removed meanwhile
                    clear_pending(url)
                    continue
                if not isinstance(kinds, dict):
                    clear_pending(url)  # legacy/malformed entry
                    continue
                for kind, entry in list(kinds.items()):
                    spec = SYNC_KINDS.get(kind)
                    if not spec or not isinstance(entry, dict) or "payload" not in entry:
                        clear_pending(url, kind)
                        continue
                    timeout = (CLIENTS_APPLY_TIMEOUT if kind == "clients"
                               else CLUSTER_TIMEOUT)
                    try:
                        resp = cluster_call(url, spec["endpoint"], {
                            spec["key"]: entry["payload"],
                            "applied_by": entry["applied_by"],
                            "config_ts": entry["config_ts"],
                        }, timeout=timeout)
                    except ClusterError as exc:
                        if exc.status in (400, 409):
                            # Rejected for good: invalid, or superseded by a
                            # newer apply that already reached the peer.
                            clear_pending(url, kind)
                            log.info("dropped queued %s apply for %s: %s",
                                     kind, url, exc)
                        continue
                    clear_pending(url, kind)
                    log.info("delivered queued %s apply to %s: %s",
                             kind, url, resp.get("message"))
        except Exception:
            log.exception("pending delivery loop error")


def start():
    """Deliver applies that targeted an instance while it was offline."""
    threading.Thread(target=pending_retry_loop, daemon=True,
                     name="pending-retry").start()


def push_config_to_peers(kind, payload, peers, targets, config_ts, user):
    """Push a config payload (rules/clients) to the selected peers, queueing
    for retry when a peer is unreachable. Returns (category, message) per
    peer, as the panel shows them."""
    results = []
    spec = SYNC_KINDS[kind]
    timeout = CLIENTS_APPLY_TIMEOUT if kind == "clients" else CLUSTER_TIMEOUT
    applied_by = f"{user} (via {engine.CLUSTER_NODE_NAME})"
    for peer in peers:
        if peer["url"] not in targets:
            continue
        try:
            resp = cluster_call(peer["url"], spec["endpoint"],
                                {spec["key"]: payload, "applied_by": applied_by,
                                 "config_ts": config_ts}, timeout=timeout)
            ok = bool(resp.get("ok"))
            message = resp.get("message", "no response detail")
            clear_pending(peer["url"], kind)  # this apply supersedes any queued
        except ClusterError as exc:
            if exc.status in (400, 409):  # rejected, retrying won't help
                ok, message = False, str(exc)
            else:
                queue_pending(kind, peer["url"], payload, applied_by, config_ts)
                log.info("cluster %s apply to %s failed (%s); queued for retry",
                         kind, peer["url"], exc)
                results.append(("info", (
                    f"{peer['name']}: unreachable ({exc}) -- {kind} apply "
                    f"queued, delivered automatically when the instance is "
                    f"back (retried every {PENDING_RETRY_SECONDS} s).")))
                continue
        log.info("cluster %s apply to %s by %s: %s", kind, peer["url"], user, message)
        results.append(("ok" if ok else "error", f"{peer['name']}: {message}"))
    return results


def fetch_peer_statuses(peers, timeout=4):
    """Query each peer's /api/cluster/status. Values are always dicts with
    `state` and `clients_state` present (a peer on an older version omits
    newer keys; an error/non-dict response becomes {'error': ...})."""
    statuses = {}
    for peer in peers:
        try:
            status = cluster_call(peer["url"], "/api/cluster/status", {}, timeout=timeout)
            if not isinstance(status, dict):
                status = {"error": "unexpected response from peer"}
        except ClusterError as exc:
            status = {"error": str(exc)}
        status.setdefault("state", {})
        status.setdefault("clients_state", {})
        statuses[peer["url"]] = status
    return statuses
