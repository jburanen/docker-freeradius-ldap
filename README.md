# freeradius-ldap

A Docker-deployed [FreeRADIUS](https://freeradius.org/) server backed by an
LDAP or Active Directory user database, with a web admin panel for managing
custom RADIUS reply attributes (Cisco IOS, Check Point Gaia, Brocade ICX
presets included). `docker compose up -d` is the entire deployment: Compose
pulls two prebuilt images, and everything specific to your site comes from
`.env`. Several deployments can form a cluster, and a
[Majakka plugin](#majakka-plugin) manages any number of them from one place,
also [without the web panel](#with-or-without-the-web-panel).

This is an independent project, not a part of FreeRADIUS. Until version 1.8.1 its
repository was called `docker-freeradius-ldap`.

## Quick start

You need Docker with Compose 2.17 or newer, on a 64-bit Intel or AMD (amd64)
Linux host. No clone of this repository is needed, only two files:

```sh
mkdir freeradius-ldap && cd freeradius-ldap
base=https://github.com/jburanen/freeradius-ldap/releases/latest/download
curl -fLO $base/docker-compose.yml
curl -fL -o .env $base/env.example
chmod 600 .env
nano .env                   # point it at your AD/LDAP and set secrets
docker compose up -d
```

Test authentication with a directory account (the first run seeds a default
client with the shared secret `testing123`):

```sh
docker compose exec freeradius radtest <username> <password> localhost 0 testing123
```

Expect `Access-Accept`. From another machine, point `radtest`/your NAS at UDP
1812 with that shared secret. Manage clients and their secrets in the panel's
**Clients** tab (see below) — change the default before exposing the server.

Then open the admin panel at `http://<host>:8080` (port from `ADMIN_PORT`)
and log in with directory credentials — access requires membership in the
group named by `ADMIN_GROUP`.

To manage it only from Majakka, run it
[without the web panel](#with-or-without-the-web-panel) instead.

## With or without the web panel

| | With the panel (default) | Headless |
|---|---|---|
| Compose file | `docker-compose.yml` | `docker-compose.headless.yml`, saved as `docker-compose.yml` |
| Managed with | The web panel, the Majakka plugin, or both | The [Majakka plugin](#majakka-plugin) |
| Ports | RADIUS, and the panel on `ADMIN_PORT` | RADIUS only |
| Settings that it does not need | | `ADMIN_PORT`, `ADMIN_GROUP`, `ADMIN_SESSION_SECRET`, `CLUSTER_*` |
| Several instances | [Clustering](#clustering-redundant-deployments): the panels send changes to each other | Majakka changes each instance. They do not know each other |
| An instance that was offline during an apply | Catches up by itself, if it was applied in a panel | **Apply it again by hand** once it is back |

Everything else is the same: the images, the containers, the volumes and how
RADIUS works. Headless needs version 1.9.0 or newer.

**A new headless deployment** is made as in the [quick start](#quick-start), with
the other compose file:

```sh
curl -fL -o docker-compose.yml $base/docker-compose.headless.yml
```

Then add its Docker host to Majakka, and **replace the client profile of the
first run**: it accepts any address (`0.0.0.0/0`) with the secret `testing123`.
The plugin warns until that is changed and applied.

**To switch an existing deployment** (if it was made with version 1.8.1 or older,
first [keep its project name](#upgrading-from-181-or-older)), in either direction, replace its
`docker-compose.yml` with the other file, **in the same directory**, and run
`docker compose up -d`. The rules, clients and logs stay, and RADIUS keeps
running: only the `freeradius-admin` container is created again.

Before you switch the members of a cluster to headless:

- **They no longer sync.** Changes that are still queued for a member that is
  offline are not sent: apply them there by hand. The log of `radius-admin`
  names them, and the plugin shows them. They stay in the queue, so if you turn
  the panel on again they are sent then, unless the member got a newer apply.
- Remove `CLUSTER_SECRET` from `.env`. Otherwise each start logs a warning. A
  change of `.env` also creates the RADIUS container again, so do one host at a
  time.
- Give them the same **group** in the plugin, in the settings of each host, so
  that they are restarted one at a time. Headless instances without a group all
  take turns with each other, as the plugin cannot know which belong together.

**An instance that is offline while you apply, save or copy in Majakka is
reported as failed, and nothing is queued for it**, with or without the panel.
Once it is back, do it again for that one, or copy the configuration of another
instance to it. Until then the plugin shows that they differ, if they are in the
same group.

Without Majakka, the same tool works on the Docker host itself, with JSON in and
out. [Its source](web/app/ctl.py) describes the commands:

```sh
docker exec -i freeradius-admin python /app/ctl.py status
```

## Admin panel

The `radius-admin` service manages **attribute rules**: each rule maps an
LDAP/AD group (optionally restricted to a single NAS IP, or to a **client
profile** defined on the Clients tab so it covers every CIDR in that profile)
to a list of RADIUS reply attributes. Typical use: members of `netadmins` get
`Cisco-AVPair = "shell:priv-lvl=15"` on Cisco switches, `CP-Gaia-User-Role =
adminRole` on Check Point Gaia, `Foundry-Privilege-Level = 0` on Brocade ICX —
all available as one-click presets, plus free-form attributes from any
dictionary FreeRADIUS loads.

- **Login** uses the same `LDAP_*` settings as RADIUS auth (bind-as-user).
  Access requires membership in the group named by `ADMIN_GROUP`.
- **Apply & reload** renders the rules into a FreeRADIUS `users` file on a
  shared volume and sends radiusd a SIGHUP. The reload is transactional: if
  the new file fails to parse, FreeRADIUS keeps the previous rules.
- Saving a rule never touches the running server until you press Apply; the
  dashboard shows a "pending changes" badge and a live preview of the
  generated file.
- **Clients** (tab) manages the RADIUS clients (NAS devices) that may talk to
  the server, organized as **profiles**: a shared parameter set — shared
  secret, protocol, NAS type, per-client BlastRADIUS options
  (Message-Authenticator / Proxy-State), and any extra `clients.conf`
  directives — applied to **one or more CIDRs**, each of which becomes its own
  FreeRADIUS client block. A default profile (CIDR `0.0.0.0/0`, secret
  `testing123`) is seeded on first run. Because FreeRADIUS loads clients only
  at startup, **Apply** on this tab restarts radiusd (a ~1–2 s interruption)
  rather than hot-reloading; if the new configuration fails to load, the
  panel rolls back to the previous clients automatically so a typo can't take
  authentication down.

![screencap of the rule management page](images/rules.png)

![screencap of the rule addition page](images/newrule.png)

- **Logs** shows two live, auto-refreshing tails: the raw radiusd output
  (the same stream as `docker compose logs freeradius`, including rlm_ldap
  directory messages), and an **LDAP / auth** log with one line per RADIUS
  authentication result — Access-Accept/Reject with the failure detail,
  which in this stack means the LDAP bind outcome — interleaved with the
  panel's own logins, binds, and rule applies. Both files live on a shared
  volume, each capped at `RADIUS_LOG_MAX_MB` (default 10 MB, one previous
  generation kept).

![screencap of the logs page](images/logs.png)

- The panel speaks plain HTTP; put a TLS reverse proxy in front of it for
  production.

## Clustering (redundant deployments)

Deploy the stack on two or more hosts and join them into a cluster: log in
to **any** instance's panel and apply the **attribute rules and the RADIUS
clients** to all of them — or multi-select which instances receive them — in
one click.

1. In each instance's `.env`, set the **same** `CLUSTER_SECRET`, a friendly
   `CLUSTER_NODE_NAME`, and `CLUSTER_NODE_URL` (that panel's address as the
   other instances reach it), then `docker compose up -d`.
2. On the new instance's **Cluster** page, register the URL of any existing
   member (or vice versa). Registration is mutual and the member list is
   shared, so one action joins the full mesh.
3. Both the Rules dashboard and the Clients tab then show their Apply box with
   a checkbox per instance (all selected by default). Applying clients
   restarts radiusd on each selected instance.

![screencap of the cluster status page](images/cluster.png)

Notes: instance-to-instance calls are HMAC-signed with `CLUSTER_SECRET`
(the secret is never transmitted; clocks must agree within 5 minutes). Rules
and clients are each pushed as a full replacement — the last apply wins. Each
instance still authenticates panel logins against its own LDAP settings, and
the Cluster page shows reachability, version, and — separately for rules and
clients — whether each member matches the instance you're looking at.

If a targeted instance is **offline during an apply**, the apply is queued
on the instance you used and retried every 60 seconds until the member is
back — it catches up automatically. Rules and clients queue independently per
member. Every apply carries a timestamp, so a queued (older) delivery is
discarded if a newer apply already reached the member directly. Queued
deliveries are shown on the Cluster page, where they can also be cancelled.
The queue lives on the originating instance: if that instance is itself down,
delivery resumes when it returns.

## Majakka plugin

[majakka-plugin/freeradius_ldap](majakka-plugin/freeradius_ldap/README.md) is a
plugin for [Majakka](https://github.com/jburanen/majakka) that controls
standalone deployments and clusters from one page: see what is applied where,
edit client profiles and attribute rules on any selection of instances, apply,
copy a configuration, restart, upgrade and read logs. It works over SSH to the
Docker hosts, so the deployments need no extra port or key, and it needs
version 1.8.0 or newer of them. It shows the name of the Majakka user in their
logs, such as `alice (Majakka)`. On the **Plugins** page of Majakka, import
`majakka-freeradius-ldap.tgz` from the
[latest release](https://github.com/jburanen/freeradius-ldap/releases/latest).

## How it works

| Image | What it is |
|---|---|
| `ghcr.io/jburanen/freeradius-ldap` | The official `freeradius/freeradius-server` (Alpine) with the configuration in `freeradius/raddb/` |
| `ghcr.io/jburanen/freeradius-ldap-admin` | The admin panel, and the tool that Majakka uses |

- **freeradius**: FreeRADIUS's native `$ENV{...}` expansion pulls every
  site-specific value (LDAP server, bind credentials, filters) from the
  container environment, which Compose loads from `.env`. The image has no
  values of yours in it. RADIUS clients (NAS devices and their shared secrets)
  are the exception — they are managed in the panel's Clients tab and written to
  a shared volume. To change a configuration file itself, mount your own over
  it: there is an example in `docker-compose.yml`.
- **Users** are looked up in LDAP/AD; plaintext (PAP) requests authenticate by
  binding to the directory as the user — the standard approach for Active
  Directory, which never exposes password hashes.
- **Groups**: set `RADIUS_REQUIRED_GROUP` in `.env` to restrict access to
  members of one LDAP/AD group; leave it empty to allow any directory user.

## Configuration

Every setting is documented inline in [.env.example](.env.example), including
Active Directory example values for each section (server URI, bind DN, user
filter with `sAMAccountName`, `memberOf` group membership).

| Area | Variables |
|------|-----------|
| Ports | `RADIUS_AUTH_PORT`, `RADIUS_ACCT_PORT`, `ADMIN_PORT` |
| Version | `STACK_VERSION` (optional) |
| RADIUS clients | Managed in the panel's **Clients** tab (not `.env`) |
| Access policy | `RADIUS_REQUIRED_GROUP` |
| Admin panel | `RADIUS_ADMIN_UI`, `ADMIN_GROUP`, `ADMIN_SESSION_SECRET`, `RADIUS_LOG_MAX_MB` |
| Cluster | `CLUSTER_SECRET`, `CLUSTER_NODE_NAME`, `CLUSTER_NODE_URL` |
| Directory connection | `LDAP_SERVER`, `LDAP_START_TLS`, `LDAP_TLS_REQUIRE_CERT`, `LDAP_BIND_DN`, `LDAP_BIND_PASSWORD`, `LDAP_BASE_DN` |
| User lookup | `LDAP_USER_BASE_DN`, `LDAP_USER_OBJECT_FILTER`, `LDAP_USER_NAME_ATTRIBUTE` |
| Group lookup | `LDAP_GROUP_BASE_DN`, `LDAP_GROUP_OBJECT_FILTER`, `LDAP_GROUP_MEMBERSHIP_FILTER`, `LDAP_GROUP_MEMBERSHIP_ATTRIBUTE` |

After changing `.env`, apply with `docker compose up -d --force-recreate`. Do not
name only the `freeradius` service there: the panel depends on its container, and
stays down until the next `docker compose up -d`.

### Upgrading

Set the release to run in `.env`, then pull and recreate:

```sh
# in .env:  STACK_VERSION=1.8.1
docker compose pull
docker compose up -d
```

To go back, set the version that ran before. Rules, clients and logs are in
volumes, and stay.

A release can add settings or change `docker-compose.yml`: its notes say so. Then
download the new `docker-compose.yml` (headless: `docker-compose.headless.yml`,
saved under that name), `merge-env.sh` and `env.example` (save it
as `.env.example`) into the same directory first. `sh merge-env.sh` appends each
variable that your `.env` lacks, backs `.env` up to `.env.bak`, and never changes
existing lines. Variables that are commented out are not copied.

### Upgrading from 1.8.1 or older

The compose files of newer versions set the project name `freeradius-ldap`.
Before, it was the name of the directory, and Compose names the volumes after
it. **Before you replace the compose file**, and while the old version still
runs, write the existing name to `.env`:

```sh
project=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' freeradius)
printf '\nCOMPOSE_PROJECT_NAME=%s\n' "$project" >> .env
```

Keep that line. Without it, `docker compose up -d` stops because the container
name `freeradius` is in use, or, if the old containers were removed, starts with
new, empty volumes. The old volumes are still there then: run
`docker compose down`, add the line, and run `docker compose up -d` again.

The container of the admin panel is now called `freeradius-admin`. It was
`radius-admin`: change that in your own scripts. The service in the compose file
is still `radius-admin`.

### Moving from a git clone (1.7.4 and older)

First [keep the project name](#upgrading-from-181-or-older). Then, in the same
directory:

```sh
git remote set-url origin https://github.com/jburanen/freeradius-ldap.git
git pull                    # or replace docker-compose.yml with that of the release
docker compose pull
docker compose up -d
```

If you changed files in `freeradius/raddb/`, mount them again: they are part of
the image now. `FREERADIUS_IMAGE` in `.env` no longer has an effect here.

### Building the images yourself

```sh
docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

## Authentication methods

| Method | Works against | Notes |
|--------|--------------|-------|
| PAP (incl. EAP-TTLS/PAP) | AD and any LDAP | Bind-as-user; recommended for AD |
| CHAP / MSCHAPv2 (incl. PEAP) | Directories that expose a readable password | **Not** plain AD — AD needs Samba/winbind + `ntlm_auth` (not included yet) |

## Troubleshooting

```sh
docker compose logs -f freeradius     # server log (stdout)
docker compose stop freeradius
docker compose run --rm freeradius radiusd -X   # full debug mode, foreground
```

## Repository layout

```
docker-compose.yml            # the whole stack, from the released images
docker-compose.headless.yml   # the same without the web panel
docker-compose.build.yml      # builds them from this repository instead
.env.example                  # all settings, documented (copy to .env)
merge-env.sh                  # when upgrading: append new vars to your .env
freeradius/                   # the server image
  raddb/clients.conf          #   includes the clients that the panel writes
  raddb/mods-enabled/ldap     #   LDAP module ($ENV-driven)
  raddb/sites-available/      #   outer virtual server and EAP inner tunnel
web/                          # the admin panel image (Flask)
  app/main.py                 #   starts the panel, or runs without it
  app/app.py                  #   the web pages and the sign-in
  app/engine.py               #   stores, renders and applies; no web panel needed
  app/sync.py                 #   keeps the instances of a cluster in sync
  app/ctl.py                  #   the same from the command line, for the plugin
majakka-plugin/               # the Majakka plugin
tests/                        # unit tests, and a smoke test with real containers
CLAUDE.md                     # project context for AI-assisted development
```

## Security

- `.env` holds all secrets and is git-ignored; only `.env.example` (safe
  placeholders) is committed. Client shared secrets live in the
  `admin-data`/`radius-clients` volumes, not `.env`.
- Whoever may run `docker` on the host can read and change everything here,
  without a login to the panel.
- In the Clients tab, restrict each profile's CIDRs to your NAS subnets and
  replace the seeded default profile (`0.0.0.0/0`, secret `testing123`) before
  exposing the server.
- Use `ldaps://` or `LDAP_START_TLS=yes` plus a least-privilege bind account
  against production directories.

## Roadmap

- Manage the group gate from the admin panel (NAS clients are now managed in
  the Clients tab)
- Add read-only user group and necessary RBAC
- Colorize the log level in logs output to visually separate the columns and also make error logs more noticable
- Add Majakka-style first-run config for with-UI mode, but probably keep .env-based model for headless mode

## License

[GPL-2.0](LICENSE)
