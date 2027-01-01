# Architecture decision log

Record decisions here as they're made so future sessions (and humans) have the
context. Newest first. Keep entries short: what was decided, why, what was
rejected.

## Template

```
## YYYY-MM-DD — Decision title
**Decided:** ...
**Why:** ...
**Rejected alternatives:** ...
```

## 2027-01-01 — Fixed project name, and the panel container is freeradius-admin
**Decided:** `name: freeradius-ldap` and the container names `freeradius` and
`freeradius-admin` in all three compose files. The service is still
`radius-admin`. Deployments of 1.8.1 and older put their project name in `.env`
as `COMPOSE_PROJECT_NAME`, which takes precedence, and so keep their volumes.
Replaces the earlier rule never to set a project name.

## 2027-01-01 — Repository renamed from docker-freeradius-ldap to freeradius-ldap
**Decided:** the name that the images, the plugin and the README already used.
Existing directories, Compose projects and volumes keep the old name: renaming
those would start with empty volumes. Never create a repository with the old
name again: GitHub redirects the old links only as long as there is none.

## 2027-01-01 — Headless mode: radius-admin without its web panel
**Decided:** `RADIUS_ADMIN_UI=off` in the same image and container, set by a
second compose file that replaces docker-compose.yml (same services, containers
and volumes). `main.py` chooses; headless only needs the engine. The queue of
changes for peers is kept, not sent or deleted. In the plugin, headless
instances without a group that a user chose share one turn for restarts, with any
cluster that one of them is in, and a host is read again before its turn.
**Why:** the plugin can then be the only way in, without a port or sign-in.
Nothing tells which headless instances back each other up, so restarting all of
them one at a time is the only safe default.
**Rejected alternatives:** a Compose profile or override file (more than one file
or flag to deploy); a third image; syncing without the panel (needs its port).

## 2027-01-01 — Panel split into engine, cluster sync and web part
**Decided:** `engine.py` (standard library only), `sync.py` and `app.py`; ctl.py
imports only the engine. The engine reads peers.json and pending.json, because
`ctl.py status` reports them, but only sync.py writes them or calls a peer.
**Why:** ctl.py needed Flask and ADMIN_GROUP without having a sign-in; prepares
for a mode without the web panel.

## 2026-12-30 — Released as two prebuilt images on GHCR (1.8.0)
**Decided:** `ghcr.io/jburanen/freeradius-ldap` (official alpine image + raddb +
supervisor script) and `ghcr.io/jburanen/freeradius-ldap-admin`, one version for
both (`ADMIN_VERSION` = git tag), built, smoke-tested and pushed by GitHub
Actions. Deploying needs only docker-compose.yml and .env. Supersedes "no
Dockerfile for freeradius" and "compose builds the panel". amd64 only, as the
base image is. No top-level `name:` in compose: it would orphan the volumes of
existing deployments.
**Rejected alternatives:** panel image only (raddb files would still have to ship
beside the compose file); one combined image (updating the panel would interrupt
RADIUS).

## 2026-12-30 — Majakka plugin manages deployments through `docker exec ctl.py`
**Decided:** the plugin (majakka-plugin/) signs in to the Docker host over SSH and
runs `/app/ctl.py` in radius-admin, JSON in and out. Panel and ctl.py share a
file lock (`config_lock`). Edits only save; applies are separate jobs, one
instance of a group at a time, stopping at the first failure.
**Why:** no new network API or key, RADIUS secrets never cross plain HTTP, and
the same connection can upgrade the containers.
**Rejected alternatives:** a management HTTP API on the panel; writing the JSON
files from outside (no validation, no lock).
**Limitation:** an unreachable instance is not queued, unlike the panel's own
cluster apply.

## 2026-07-17 — Attribute rules can target a client profile, not just a NAS IP
**Decided:** A rule's NAS scope is now one of: all devices, a single NAS IP,
or a client **profile** (picked from clients.json in the rule editor). Model:
rules keep `nas_ip` and gain `nas_profile` (mutually exclusive, both empty =
any). Rendering: profile → `Tmp-String-8 == "<profile>"`, IP →
`NAS-IP-Address == <ip>` (unchanged). Both sites copy `%{client:shortname}`
into `&request:Tmp-String-8` right before `files`; every CIDR block of a
profile shares `shortname = <profile>`, so one name matches all its CIDRs.
**Why:** Profiles already group a set of NAS CIDRs with shared params; letting
a rule reference the profile means no re-typing IPs, and it matches CIDR
ranges/multiple entries — which an exact `NAS-IP-Address ==` check can't.
Reusing the profile's shortname is the FreeRADIUS-native "match a client
group" idiom and needs no new state.
**Rejected alternatives:** Expanding a profile into multiple
`NAS-IP-Address ==` checks (users-file `==` is exact, not CIDR, and multiple
checks AND rather than OR — wrong for multi-CIDR profiles). Using
`&control:Tmp-String-8` (rlm_files matches check items against the *request*
list, so control wouldn't be seen — unlike Tmp-String-9, which is read in an
unlang condition). Storing profile IPs on the rule (would drift from the
Clients tab; better to match live by shortname).
**Caveat:** In an EAP inner tunnel `%{client:shortname}` may resolve to the
inner client, not the real NAS — same limitation the NAS-IP scope always had.

## 2026-07-17 — Clients modeled as profiles (params + multiple CIDRs)
**Decided:** A Clients-tab entry is a "profile": one named parameter set
(secret, proto, nas_type, msg-auth/proxy-state, extra directives) plus a list
of CIDRs. Each CIDR renders as its own FreeRADIUS `client{}` block; block
names are `<profile>` (single CIDR) or `<profile>-<n>` (multiple), all sharing
`shortname = <profile>` so logs identify the profile, not the CIDR. Profile
names must be unique (they seed block names; duplicates would be a fatal
clients.conf parse error). Storage stays clients.json / the `radius-clients`
volume; legacy single-`ipaddr` entries (≤1.3, incl. the old seed) are migrated
to `cidrs:[ipaddr]` on load. clients_hash still excludes `id`, so it now keys
on the cidrs list too. Cluster sync, restart+rollback, and the receiver's
validate/idempotency all carry over unchanged (validate_clients_payload
updated for the cidrs shape).
**Why:** The user administers NAS ranges that share one secret/parameter set
across several subnets; one profile with N CIDRs beats N near-identical
clients. FreeRADIUS has no multi-IP client block, so fan-out to N blocks is
the necessary translation.
**Rejected alternatives:** one client block with a list of IPs (unsupported in
3.2); keeping one-CIDR-per-entry and just relabeling (doesn't reduce the
duplication the user is hitting).

## 2026-07-17 — RADIUS clients managed in the panel; radiusd restart via PID-1 supervisor
**Decided:** Clients move out of `$ENV`-driven clients.conf into the panel's
Clients tab (clients.json in admin-data → rendered clients.conf on the new
`radius-clients` volume, `$-INCLUDE`d by a thin bind-mounted stub). The four
RADIUS_CLIENT_* env vars are removed; their old values seed a default client
on first run. Applying clients rewrites the file and RESTARTS radiusd, because
SIGHUP does not reload clients (verified against v3.2.x `main_config_hup()` —
only modules/virtual-servers/logfiles reload). To restart radiusd without
docker.sock and without dropping radius-admin, the freeradius container's
PID 1 is now a shell supervisor loop; radius-admin SIGTERMs the radiusd child
and the supervisor relaunches it. apply_clients keeps a `.prev` and rolls
back if the new file crash-loops radiusd (detected: no radiusd stays up ~2s
in a 20s window). Because the supervisor (PID 1) never dies, the shared PID
namespace and radius-admin survive, so a bad clients.conf is recoverable from
the panel.
**Why:** User wanted granular per-client config in the UI. Restart is
unavoidable for clients; the supervisor makes it safe (namespace-preserving)
and rollback-able.
**Rejected alternatives:** killing radiusd-as-PID-1 to force a container
restart (breaks radius-admin's shared PID namespace → both crash-loop on a
bad file, locking the admin out of the fix); docker.sock to `restart`
freeradius (security, already rejected for the rules feature); FreeRADIUS
dynamic clients (runtime lookup from SQL/file — heavier, changes auth flow);
leaving clients in `.env` (not the requested granular UI control).
**Scope note (superseded 2026-07-17):** clients now sync across the cluster
too — see the amendment below.

## 2026-07-17 — Clients sync across the cluster (same machinery as rules)
**Decided:** The Clients tab's Apply gained the same multi-instance targeting
as rules. Generalized the sync layer over a "kind" (rules|clients): SYNC_KINDS
maps each to its peer endpoint + payload key; `push_config_to_peers` and the
pending queue (now keyed peer→kind, newest per kind) are shared. New receiver
`/api/cluster/apply-clients` validates (validate_clients_payload), 409s stale
config_ts, is idempotent when the incoming clients hash already matches (skips
a needless radiusd restart on retries), then save + apply_clients (restart +
rollback). Peer client calls use CLIENTS_APPLY_TIMEOUT (60s) because the
receiver restarts radiusd; status endpoint also returns clients_hash /
clients_state so the Cluster page shows a Clients matching/differs column.
**Why:** The point of clustering is identical config on every redundant node;
clients are config too. Reusing the rules machinery kept it small and
consistent (offline catch-up, ordering, idempotency all come for free).
**Rejected alternatives:** a second parallel pending file/thread for clients
(more moving parts); syncing clients silently on every rules apply (clients
restart radiusd — must be an explicit, separately-targetable action).

## 2026-07-16 — Clustering: HMAC-signed peer API, full-ruleset push, mesh via one-hop merge
**Decided:** Multiple deployments cluster through radius-admin itself. Peers
live in /data/peers.json (name+URL). Server-to-server calls are JSON POSTs
signed HMAC-SHA256 over "unix_ts.body" with a shared CLUSTER_SECRET (never
transmitted; ±5 min window; endpoints 404 when the secret is unset and are
CSRF-exempt). Apply multi-selects targets; remote targets get the FULL
ruleset (validated structurally, then save + render + HUP on the receiver)
— last apply wins, no merging. Registration is mutual (register endpoint
adds the caller and returns its own list) plus a one-hop /api/cluster/peers
push of the merged list to all members, so registering one member joins the
mesh. Peer removal is local-only. HTTP client is stdlib urllib with
ProxyHandler({}) so http_proxy env never hijacks peer calls. Node identity
from CLUSTER_NODE_NAME/CLUSTER_NODE_URL in .env.
**Why:** No new services or deps; works with the existing per-instance
LDAP login; "log in anywhere, apply everywhere" with per-instance
multi-select was the requirement.
**Rejected alternatives:** shared database / config replication daemon
(new service, conflicts with compose-only constraint); rsync/scp of
rules.json (no HUP, no auth); making one node a master (defeats redundancy
— any panel must be usable when others are down); bearer-token auth
(secret would cross plain HTTP).
**Amended same day — offline members catch up:** applies that can't reach a
targeted member queue in /data/pending.json on the ORIGIN (newest ruleset
per peer wins) and a daemon thread retries every 60 s. Chosen over
pull-on-startup by the returning member because only the origin knows the
apply's intent — a later apply that deliberately excluded that member must
NOT reach it. Ordering: every apply carries config_ts (wall clock, NTP
assumed — same trust as the HMAC window); receivers 409 anything older than
their current config_ts, and the origin drops queued entries on 400/409.
Limitation (documented): if the origin is down too, delivery waits for the
origin's return.

## 2026-07-16 — Footer FreeRADIUS version probed via /proc/<pid>/root
**Decided:** The panel footer shows `ADMIN_VERSION` (constant in app.py,
bump on panel changes) and the running FreeRADIUS version, read through the
already-shared PID namespace (same-uid access, both containers run root):
regex-scan `/proc/<pid>/exe` and `/proc/<pid>/root/opt/lib/
libfreeradius-server*.so` for the compiled-in "FreeRADIUS Version x.y.z"
literal, cached per radiusd pid (failed probes retried at most 1/min).
Last resort: parse the `FREERADIUS_IMAGE` tag, interpolated in compose for
the freeradius image and passed to radius-admin (defaults duplicated in
compose — keep in sync). Versions render only when logged in.
**Why the binary scan (learned 2026-07-16, first attempt shipped broken):**
the image's .so filenames are UNVERSIONED (no `-3.2.7.so` suffix), and
radiusd logs its version banner only under -v/-X, never in normal mode —
verified against v3.2.x radiusd.c and the alpine Dockerfile (prefix /opt,
no USER directive). So filename-glob and log-banner probes can never work.
**Rejected alternatives:** Status-Server query (needs a RADIUS client lib +
secret); mounting docker.sock (security).

## 2026-07-16 — Admin panel log viewer via fifo + tee onto a shared volume
**Decided:** radiusd keeps logging to stdout, but the compose command routes
it through a fifo into `tee -a /logs/radius.log` (named volume `radius-logs`,
mounted rw in radius-admin). `exec` keeps radiusd as PID 1 for docker-stop
signals. The panel's `/logs` page tails the last 64 KB with 3 s polling;
rotation is copytruncate at `RADIUS_LOG_MAX_MB` (default 10, one `.1`
generation) because tee holds an O_APPEND fd — never replace the inode.
Volume mounts at `/logs`, not `/var/log/radius`, to keep radacct out of it.
**Why:** No docker.sock in a web-facing container, no custom image, and
`docker compose logs -f freeradius` still works unchanged.
**Rejected alternatives:** docker.sock + logs API (root-equivalent exposure);
`-l /path/file` only (loses docker logs); reading radiusd's stdout fd via the
shared PID namespace (would steal data from the docker log driver).
**Amended same day (twice):** the page is now tabbed. Second tab is
`/logs/auth.log`, shared by two writers: FreeRADIUS linelog instances
(mods-enabled/linelog-authlog, called from the outer post-auth /
Post-Auth-Type REJECT — outer only, or EAP double-logs) emitting one
`radius:` line per final Access-Accept/Reject incl. Module-Failure-Message,
and radius-admin's root-logger FileHandler (`radius-admin:` lines for panel
logins/binds/applies). Chosen over `log { auth = yes }` because that needs
mounting/maintaining the whole stock radiusd.conf and lands in the wrong
stream anyway. Both writers append, so in-place truncate rules apply.

## 2026-07-15 — Custom attributes via rlm_files users file + SIGHUP
**Decided:** The admin panel renders attribute rules (LDAP group → reply
attributes) into a FreeRADIUS users file on a shared named volume
(`radius-policy`); Apply sends SIGHUP to radiusd through a shared PID
namespace (`pid: "container:freeradius"`). rlm_files HUP reload is
transactional — parse failure keeps old rules.
**Why:** Uses only stock FreeRADIUS mechanisms (files module is enabled by
default), no SQL backend, no docker.sock exposure, no custom freeradius image.
**Rejected alternatives:** SQL module + DB (heavy, new service);
mounting docker.sock into web container to restart freeradius (security);
rest_module (needs FreeRADIUS 4 features / more moving parts).

## 2026-07-15 — Admin panel is compose-built Flask (exception to no-build)
**Decided:** `web/` is a small Flask+ldap3+waitress app on python:3.12-alpine,
built automatically by `docker compose up -d` (`build: ./web`). The
"no build" hard constraint is narrowed to: no *manual* build steps, and the
freeradius service itself stays on the unmodified official image.
**Why:** LDAP client + web framework need dependencies; pip-install-at-startup
is fragile (network dependency on every recreate, unpinned drift).
**Rejected alternatives:** stdlib-only Python (would mean hand-writing an
LDAP BER client); pip at container startup; publishing a prebuilt image
(possible later; adds registry/release overhead now).

## 2026-07-15 — No-build deployment via $ENV{} config expansion
**Decided:** Use the official `freeradius/freeradius-server:3.2.7` image with
project raddb files bind-mounted over the stock ones. All site-specific values
come from `.env` via FreeRADIUS's native `$ENV{...}` parse-time expansion.
**Why:** User requirement: `docker compose up -d` with zero build steps.
`$ENV{}` avoids both custom images and entrypoint templating (envsubst).
**Rejected alternatives:** Custom Dockerfile (build step), envsubst entrypoint
script (extra moving part, ordering issues with the image's own entrypoint).

## 2026-07-15 — Bind-as-user (Auth-Type ldap) as the primary auth path
**Decided:** PAP requests authenticate by binding to the directory as the
user. MSCHAPv2/PEAP only works where the directory exposes a readable
password (dev OpenLDAP), not plain AD.
**Why:** Works identically for AD and generic LDAP with no extra services.
**Rejected alternatives:** Samba/winbind + ntlm_auth for AD MSCHAPv2 —
deferred to roadmap; it needs a domain join, which breaks the
zero-configuration compose story.

## 2026-07-15 — Dev LDAP container removed (supersedes earlier decision)
**Decided:** Dropped the bundled dev OpenLDAP (`--profile dev`, osixia image,
seed LDIF) entirely, same day it was added. All testing happens against a
real LDAP/AD directory.
**Why:** Jason asked to remove it — testing is done against real
infrastructure, and the extra container/profile/seed data was dead weight.
**Note:** RADIUS_REQUIRED_GROUP / ADMIN_GROUP defaults in .env.example
(`radius-users` / `radius-admins`) are now just suggested group names.
