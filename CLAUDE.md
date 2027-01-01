# freeradius-ldap

Docker-deployed FreeRADIUS server with an LDAP / Active Directory user
database backend, plus a web admin panel (`radius-admin`) for managing
custom RADIUS reply attributes.

## Hard constraints

- **`docker compose up -d` must be the entire deployment**, with only
  `docker-compose.yml` and `.env` on the host: no clone, no build. Both services
  run prebuilt images from GHCR. `docker-compose.build.yml` builds them from the
  repo instead. Nothing site-specific may ever be baked into an image.
  `docker-compose.headless.yml`, saved as `docker-compose.yml`, is the same
  without the web panel: keep both files the same but for the panel (tested).
- **Never change the project name (`name: freeradius-ldap`), services, containers
  (`freeradius`, `freeradius-admin`) or volumes** of the compose files. Compose
  names volumes after the project: existing deployments would start with empty
  ones. Those of 1.8.1 and older were named after their directory, and keep that
  name with `COMPOSE_PROJECT_NAME` in `.env`, which takes precedence over `name:`.
  Their panel container was `radius-admin`, which is still the name of the
  service. The Majakka plugin finds the container by the image role label.
- **Most site-specific config comes from `.env`.** FreeRADIUS configs use
  native `$ENV{VAR}` expansion (parsed at startup). Never hardcode
  credentials, hosts, or filters in raddb files; add a variable to
  `.env.example` instead and document it there. Exception: RADIUS **clients**
  (NAS devices) are managed in the panel's Clients tab and rendered into
  `clients.conf` on a shared volume, not driven by `.env`.
- Secrets live only in `.env` (in `.gitignore`, and denied to Claude in
  `.claude/settings.json`: a `.claudeignore` has no effect). `.env.example`
  carries safe placeholders and is the single source of documentation for
  every variable.

## Architecture

- `freeradius` service: `ghcr.io/jburanen/freeradius-ldap`, from
  `freeradius/Dockerfile`: the official
  `freeradius/freeradius-server:3.2.7-alpine` image (build arg
  `FREERADIUS_IMAGE`, also baked into radius-admin for the footer fallback —
  keep the defaults in both Dockerfiles in sync) plus `raddb/` and the supervisor.
  amd64 only, as the base image is.
  UDP 1812/1813. PID 1 is a small `sh` supervisor loop
  (`freeradius/radius-supervisor.sh`) that keeps radiusd running and relaunches it on exit; radiusd's
  stdout is mirrored to `/logs/radius.log` on the `radius-logs` volume via a
  fifo + `tee`. The supervisor (not `exec radiusd`) is PID 1 so the shared
  PID namespace survives a radiusd restart — that is how the panel applies
  client changes (SIGHUP can't reload clients) without taking radius-admin
  down. A `trap` forwards SIGTERM so `docker stop` stays clean.
  Alpine variant is required: its libldap links OpenSSL like FreeRADIUS itself,
  while the Ubuntu image mixes GnuTLS/OpenSSL (rlm_ldap warns of TLS
  instability/crashes).
- Config baked into the image (repo `freeradius/raddb/` →
  `/opt/etc/raddb/`, which `/etc/raddb` links to):
  - `clients.conf` — thin stub; `$-INCLUDE clients-generated/clients.conf`
    (optional include) pulls the panel-generated client list from the
    `radius-clients` volume (mounted at `/etc/raddb/clients-generated`)
  - `mods-enabled/ldap` — rlm_ldap; user+group lookup, bind-as-user auth;
    `pool.start = 0` so the server starts even if LDAP is down
  - `mods-enabled/linelog-authlog` — two linelog instances appending one
    line per final auth result to `/logs/auth.log`; called from the outer
    site's post-auth / Post-Auth-Type REJECT (outer only, or EAP would
    double-log)
  - `sites-available/default` and `inner-tunnel` — replace stock sites
    (stock `sites-enabled/` symlinks point there, so replacing
    sites-available is sufficient). PAP → `Auth-Type ldap` (bind-as-user);
    EAP handled via inner-tunnel; optional group gate via
    `RADIUS_REQUIRED_GROUP` (empty = allow all directory users).
- `radius-admin` service (`web/`): Flask + ldap3 + waitress on python alpine,
  image `ghcr.io/jburanen/freeradius-ldap-admin`. Manages "attribute rules" (LDAP group [+ optional NAS
  scope: a single NAS IP or a **client profile**] → RADIUS reply attributes) stored in the `admin-data` volume as
  rules.json, rendered as a FreeRADIUS users file into the `radius-policy`
  volume, which freeradius mounts at `/opt/etc/raddb/mods-config/files`
  (read by the stock `files` module; both sites call `files` in authorize).
  A rule's NAS scope renders to a `files` check item: an IP →
  `NAS-IP-Address == <ip>`, a profile → `Tmp-String-8 == "<profile>"`. Both
  sites copy `%{client:shortname}` into `&request:Tmp-String-8` right before
  `files`; since every CIDR block of a profile shares `shortname = <profile>`,
  matching the name scopes the rule to all of the profile's CIDRs at once
  (something an exact `NAS-IP-Address ==` cannot do). The rule form's profile
  dropdown is populated from clients.json; a rule referencing a since-deleted
  profile still renders (shown "(deleted)" in the editor) and simply never
  matches. Apply = rewrite file + SIGHUP radiusd via shared PID namespace
  (`pid: "service:freeradius"`). A **Clients** tab manages client
  **profiles** (clients.json in admin-data → `clients.conf` on the
  `radius-clients` volume). A profile is a named parameter set (secret,
  proto, options) plus one or more CIDRs; each CIDR renders as its own
  `client{}` block (unique block name `<profile>` or `<profile>-<n>`, all
  sharing `shortname = <profile>`). Its Apply rewrites the file and
  **restarts** radiusd (SIGTERM the radiusd child → supervisor relaunches;
  SIGHUP does NOT reload clients), keeping a `.prev` backup and rolling back
  automatically if the new file fails to load (a crash-looping radiusd never
  stays up ~2s, which is the failure signal). A default profile is seeded on
  first run. Legacy single-`ipaddr` clients (≤1.3) are migrated to `cidrs`
  on load. Login = LDAP
  bind-as-user with the same
  `LDAP_*` env vars, gated by `ADMIN_GROUP` membership (memberOf first, then
  member/uniqueMember/memberUid group search). A tabbed "Logs" page tails
  `/logs/radius.log` (raw radiusd, incl. rlm_ldap) and `/logs/auth.log`
  (per-request auth results from linelog, `radius:` prefix, interleaved
  with the panel's own LDAP logins/binds/applies via a root-logger
  FileHandler, `radius-admin:` prefix) from the `radius-logs` volume —
  3 s auto-refresh, clear button, and a **client-side line filter**
  (case-insensitive substring, optional regex, optional invert/"hide
  matches"; re-applied on every refresh against the full tail held in JS —
  the `/tail` endpoint still returns unfiltered text), copytruncate rotation
  at `RADIUS_LOG_MAX_MB` (default 10) each, checked every minute by a thread of
  the panel. Clustering (optional, enabled by a
  shared `CLUSTER_SECRET`): peers registered by URL on the Cluster page
  (mutual registration + one-hop list propagation = full mesh from one
  action; peers.json in admin-data). **Both** rules and clients sync — each
  tab's Apply box multi-selects target instances. Remote applies POST the
  full payload to `/api/cluster/apply` (rules) or `/api/cluster/apply-clients`
  (clients) — JSON signed with HMAC-SHA256 over "ts.body" (±5 min window,
  CSRF-exempt, stdlib urllib with proxies disabled); the receiver
  validates/saves and applies locally (rules HUP, clients restart+rollback;
  clients apply is idempotent on matching hash to avoid needless restarts on
  retry). Applies to unreachable members queue in pending.json on the origin,
  keyed by peer+kind (newest per kind), and a daemon thread retries every
  60 s; every apply carries config_ts so receivers 409 stale queued
  deliveries superseded by a newer direct apply. Client peer calls use a
  longer timeout (radiusd restart). A login-gated footer shows
  `ADMIN_VERSION` and the running FreeRADIUS version, found by regex-scanning
  the radiusd binary / libfreeradius-server.so through `/proc/<pid>` in the
  shared PID namespace (cached per radiusd pid; the compiled-in version
  literal is the only live source — radiusd logs it only under -v/-X and
  the .so filenames are unversioned). Falls back to the `FREERADIUS_IMAGE`
  tag. Vendor presets: Cisco
  (Cisco-AVPair shell:priv-lvl), Check Point Gaia (CP-Gaia-User-Role,
  CP-Gaia-SuperUser-Access), Brocade ICX (Foundry-Privilege-Level) — all in
  dictionaries FreeRADIUS 3.2 loads by default (verified against v3.2.x
  share/dictionary on GitHub). Each client profile exposes name, one or more
  CIDRs, secret, proto, nas_type, require_message_authenticator /
  limit_proxy_state, and free-form extra directives; profile names must be
  unique (they seed the client{} block names).

- The code in `web/app/`: `engine.py` has storage, validation, rendering, apply
  and rollback, startup and the logs; `sync.py` the calls to cluster peers and
  the retry queue; `app.py` the web part (pages, forms, sessions, LDAP sign-in,
  the HTTP side of the cluster API). `app.py` uses both others, `sync.py` only
  the engine. The engine and `ctl.py` must run with the standard library alone
  and without `ADMIN_GROUP` or `LDAP_*` (tested): a later mode has no panel.
- **Headless** (`RADIUS_ADMIN_UI=off`, set by docker-compose.headless.yml): the
  image starts `main.py`, which then does not import `app.py` or `sync.py`. It
  only runs `engine.startup()` (first-run setup, log rotation) and logs what the
  cluster will miss. No port, sign-in or peer sync; `ctl.py` does the rest. Its
  status has `ui`, and `first_client` while the seeded client is saved or still in
  clients.conf. The plugin takes a missing `ui` as true (older versions).
- The edit forms carry the `revision` of the item they were opened with, and
  saving is refused (409) if the stored one differs: the check of ctl.py. When
  a form is shown again after an error, keep the revision it came with.
- `web/app/ctl.py`: the same operations as the panel from the command line, JSON
  on stdin and stdout, for `docker exec`. Panel and ctl.py are two processes that change the same files, so
  everything that reads, changes and saves rules or clients holds
  `config_lock()` (flock on `/data/.lock`; routes: `@locked_post`). Never call a
  peer while holding it. Its output has a `protocol` number that the plugin
  checks: raise it on incompatible changes.
- `majakka-plugin/freeradius_ldap/`: plugin for
  [Majakka](https://github.com/jburanen/majakka), over SSH + `docker exec
  ctl.py`. It may import only `majakka.core.plugins` and `majakka.core.models`.
  Run `majakka plugin-manifest` after each change of its manifest and commit
  `manifest.json`. Never put a RADIUS secret in the inputs of a job, the cache or
  a message: Majakka logs those. Anything that restarts RADIUS goes through
  `Turns`: one member of a group at a time, and headless instances without a
  chosen group all count as one group (`turn_of`).

## Gotchas / domain notes

- **AD + MSCHAPv2 (PEAP) does not work** via plain LDAP — AD never exposes
  password hashes. PAP/EAP-TTLS-PAP (bind-as-user) is the supported AD path;
  MSCHAPv2 against AD would require Samba/winbind + ntlm_auth (roadmap).
- The ldap module's `update` section caches `userPassword` when the bind
  account can read it — that's what makes CHAP/MSCHAP possible on
  directories that expose passwords (never AD).
- `$ENV{...}` is expanded when the config file is parsed. Unlang conditions
  can't reliably contain `$ENV`, so env values used in conditions are first
  copied into `&control:Tmp-String-9` via `update` (see the group check in
  both sites).
- The startup warning `Please change "%{control:Tmp-String-9}" to
  &control:Tmp-String-9` in the Ldap-Group condition is a **false positive —
  do not apply it**. Ldap-Group is a virtual comparison attribute; an
  &attribute reference on the RHS is a fatal parse error ("Cannot use
  attribute reference on right side of condition"). Verified 2026-07-15.
- Profile-scoped attribute rules use `&request:Tmp-String-8` (NOT control):
  `rlm_files` matches check items against the **request** list, so the
  `%{client:shortname}` copy must land there — same list NAS-IP-Address lives
  in. Contrast Tmp-String-9, which is `&control` because it is read from an
  unlang `if` condition, not by files. Two different Tmp-String slots on
  purpose. In an EAP inner tunnel `%{client:shortname}` may resolve to the
  inner client rather than the real NAS (same limitation the old NAS-IP scope
  had); scope such rules by group alone if that bites.
- **Line endings matter**: raddb/LDIF/compose files must stay LF —
  `.gitattributes` enforces this. CRLF breaks parsing inside the containers.
- `chase_referrals = yes` + `rebind = yes` in the ldap module are required
  for multi-DC Active Directory.
- **SIGHUP does NOT reload clients** (verified against v3.2.x
  `main_config_hup()`: it reloads only modules, virtual servers, and log
  files). Client changes need a radiusd restart — hence the PID-1 supervisor
  and the panel's SIGTERM-the-child restart. Rule/users-file changes still
  use SIGHUP (transactional).
- A bad `clients.conf` makes radiusd fail to start → the supervisor
  crash-loops it (throttled 1/s). `apply_clients` detects this (no radiusd
  stays up ~2s within a 20 s window) and rolls back to `clients.conf.prev`,
  so a typo can't leave auth down. radius-admin stays up throughout because
  the supervisor (PID 1) never dies — the admin can still fix it in the panel.
- BlastRADIUS (CVE-2024-3596): `require_message_authenticator` /
  `limit_proxy_state` are now **per-client** fields in the Clients tab
  (default yes / auto on the seeded client). Per-client granularity means a
  patched NAS can require it without forcing every device, unlike the old
  single catch-all `$ENV`-driven block.
- Compose fails fast if `.env` is missing (`env_file` is required) — that's
  intentional, it forces `cp .env.example .env`.
- Timestamps are stored/exchanged as ISO-8601 UTC (state.json, pending.json,
  cluster API) and only converted for display by the `|localtime` Jinja
  filter. Both containers mount `/etc/localtime:ro` from the (Linux) host so
  rendered stamps and log lines follow the host timezone.
- The Rules and Clients dashboards fetch peer statuses (via
  `fetch_peer_statuses`, timeout 4s each) when a cluster is configured, to
  show per-instance applied/pending in the Apply box — so those pages do
  blocking peer HTTP on every load when clustered (a down peer adds up to its
  timeout). No cluster configured (no peers) = no calls.
- `fetch_peer_statuses` / the /cluster route normalize each peer's status to a
  dict with `state` and `clients_state` present before rendering. A peer on an older version
  omits newer keys (e.g. `clients_state`), and the default Jinja `Undefined`
  RAISES on nested attribute access (`s.clients_state.applied_at`) → 500. Keep
  peer-status fields defaulted in the route, not assumed present in templates.
- Cluster sync is deliberately last-apply-wins full replacement of both
  rules.json and clients.json — no merging, no conflict detection. Concurrent
  edits on two panels are resolved by whichever admin applies last. Peer
  removal is local-only (each instance owns its peers.json). The pending
  queue is keyed by peer+kind so a queued rules apply and a queued clients
  apply for the same offline peer don't clobber each other.
- tee holds an O_APPEND fd on `/logs/radius.log` and the panel's FileHandler
  one on `/logs/auth.log`, so radius-admin must rotate and clear them with
  in-place `os.truncate` — never `os.replace`, which would leave the writer
  appending to an orphaned inode (linelog reopens auth.log per message and
  tolerates either). The volume mounts at `/logs`, deliberately not
  `/var/log/radius`, so radacct detail files stay out of it.
- SIGHUP reload of rlm_files is transactional: a users file that fails to
  parse leaves the previously loaded rules active, so a bad Apply can't take
  auth down. radius-admin overwrites the generated `authorize` on its own
  startup (from rules.json) but only HUPs on explicit Apply.
- If the freeradius container is recreated, radius-admin must be recreated
  too (its PID namespace ref breaks). `docker compose up -d` without service
  names does that. `up -d --force-recreate freeradius` does NOT: the panel stays
  down until a plain `docker compose up -d` (both are in the smoke test).
- The `radius-policy` named volume prepopulates from the image's stock
  mods-config/files on first create — freeradius must be created before
  radius-admin (depends_on guarantees it), or rlm_files would see an empty
  dir and fail.
- The `radius-clients` volume starts empty, so on the very first `up`
  freeradius comes up with **zero clients** (the `$-INCLUDE` finds nothing
  and rejects everything); radius-admin's startup seeds the default client,
  writes `clients.conf`, and restarts radiusd once to load it. This is why
  the stub uses `$-INCLUDE` (optional) not `$INCLUDE` — otherwise radiusd
  would refuse to start on first boot. Subsequent boots read the persisted
  `clients.conf` directly, no restart.

## Commands

```sh
docker compose up -d                    # deploy / apply compose changes
./merge-env.sh                          # when upgrading: append new .env vars
docker compose logs -f freeradius
docker compose logs -f radius-admin
docker compose exec freeradius radtest <user> <pass> localhost 0 <secret>
docker compose run --rm freeradius radiusd -X    # debug mode (stop the service first)
docker compose up -d --force-recreate   # apply .env changes (never name only freeradius)
docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build  # from source
```

## Testing changes

- `pytest tests/unit`: panel and ctl.py, also on Windows (conftest.py stands in
  for `fcntl`).
- `python3 tests/smoke/smoke.py build|fresh|upgrade|headless|switch`: the real compose file with
  real containers and a throwaway OpenLDAP. It uses the real container names, so
  only run it in CI or on a Docker host without a deployment.
- `majakka-plugin/tests`: needs Majakka installed (`pip install -e` of a clone).

CI runs all of them. With Docker Desktop, the smoke tests also run on Windows
(set `PYTHONUTF8=1`), one at a time. Not covered: Active Directory. After changes to LDAP or auth, radtest a known account against a real
one.

## Development host

`scripts/deploy-dev.sh [commit]` deploys a pushed commit to the host in
`deploy/dev-host.env` (git-ignored: never commit its name), checks the panel and
RADIUS, and goes back to the previous version if a check fails.

## Releasing

Set the version in `ADMIN_VERSION`, both `STACK_VERSION` defaults in
docker-compose.yml and docker-compose.headless.yml, `.env.example` and the manifest of the plugin, merge, and
push the tag `v<version>`. The release workflow checks, tests, pushes the images
and creates the GitHub release.

## Conventions

- Keep raddb files minimal and commented — they replace stock files, so
  anything not listed falls back to image defaults (all other mods-enabled,
  policies, dictionaries).
- Config style follows stock FreeRADIUS 3.2 raddb (tabs, `&attribute`
  references in unlang).
- `ADMIN_VERSION` in `web/app/engine.py` is the version of the whole stack, see
  Releasing. Development builds also show a build number, the git commit: pass
  it as `COMMIT` when building with docker-compose.build.yml (see there). Never
  set it for a release.
- Decision log: `.claude/memory/decisions.md`. Open roadmap: README.

## Roadmap (agreed)

- ntlm_auth/winbind option for PEAP-MSCHAPv2 against AD
- EAP TLS certificate management (currently image snakeoil certs)
- Manage the RADIUS_REQUIRED_GROUP gate from the admin panel (NAS clients
  are now managed there via the Clients tab)
