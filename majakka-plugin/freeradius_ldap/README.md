# FreeRADIUS

Controls deployments of [freeradius-ldap](https://github.com/jburanen/freeradius-ldap) from one place:
standalone ones, whole clusters, or any selection of them. Their own web panels keep working next to it, or can be
[turned off](https://github.com/jburanen/freeradius-ldap#with-or-without-the-web-panel) (headless).

## What it needs

- Majakka with plugin API 9.17 or newer.
- Each **Docker host** as a Linux host in Majakka, with this plugin chosen on it, or the tag `freeradius`.
- Version **1.8.0** or newer of the deployment. Older ones have to be
  [upgraded by hand](https://github.com/jburanen/freeradius-ldap#moving-from-a-git-clone-174-and-older) once.
- An account that may use Docker, by its group or with sudo. That is as good as root on the host.

One deployment per host is supported. There is no port or key to set up: the plugin works over SSH, and runs the management
tool in the `freeradius-admin` container (`radius-admin` in 1.8.1 and older) with `docker exec`, whether its web panel
is on or off.

## Import

On the **Plugins** page of Majakka, import `majakka-freeradius-ldap.tgz` from the
[latest release](https://github.com/jburanen/freeradius-ldap/releases/latest), or this folder by its link on GitHub.

## The page

| Panel | What it does |
|---|---|
| Instances | Each deployment: its group, whether RADIUS runs, versions, and whether its clients and rules are applied, pending, or differ in its group. Select any of them, or a whole cluster, for the buttons above the table |
| Client profiles | The devices that may ask RADIUS, on which instances they are, and whether they are the same there. Click one to edit it |
| Attribute rules | The same for what members of a group get from RADIUS |

Click an instance for its own page, with details and logs. Two widgets count the instances where RADIUS is down and those with
changes that are not applied.

**Clusters** are found by the lists of members that the panels have. Another group can be set for each host, in its settings.

**Headless instances** keep no such lists, so set a group for those that stand in for each other. Until then, all headless
instances without a group count as one: they are restarted one at a time, and a failure stops the rest. The page names them if
there are several. Give independent ones groups of their own to have them done at the same time.

The page also warns while an instance still has **the client profile of the first run**, which accepts any address with a publicly
known secret. The warning goes away once another one is applied. Versions before 1.9.0 do not report this.

## Saving and applying

As in the web panel, **Save** changes nothing in the running server, and **Apply** does. A drawer saves on every instance that
is ticked. Where a profile or rule was changed by someone else in the meantime, it is not saved, and the drawer says so. Leave the
secret of a profile empty to keep it. An instance that does not have the profile yet then gets that of another one.

## Actions

All of these are jobs, and can be steps in workflows.

| Action | What it changes on a host |
|---|---|
| Read deployments | Nothing. It also runs along with the refresh of the hosts |
| Apply client profiles | Writes `clients.conf` and restarts RADIUS, which takes a second or two. If it does not start, the file of before is put back |
| Apply attribute rules | Writes the users file and has RADIUS read it again, without a restart |
| Copy a configuration | Replaces **all** client profiles, attribute rules or both with those of another instance, with their secrets, and applies them |
| Restart RADIUS | Restarts the server, not its container |
| Set the version | Sets `STACK_VERSION` in the `.env` of the deployment, pulls the images and creates the containers again. If RADIUS does not run in the new version, the one of before is put back. A copy of `.env` stays next to it, as `.env.majakka.bak` |

- In a group, everything that restarts RADIUS is done **on one instance at a time**. After one that failed, the others are left as
  they are, so that a bad change does not stop them all. To go on without the one that failed, select only the others.
- An instance that cannot be reached is reported as failed. It does **not** catch up later by itself, unlike after an apply in the
  web panel: apply or copy again once it is back. For headless instances there is no other way.
- The log of the instance and its web panel show who made these changes, such as "alice (Majakka)". What a schedule or an event
  started is by "system (Majakka)". Setting the version is only in the activity log of Majakka.

## What it stores

- In its store: the names of the groups that you set. Nothing else is kept, and the rest is read again after a restart.
- RADIUS secrets pass through Majakka only while they are saved or copied. They are not shown, stored or logged.
- Logs that you read stay in memory until Majakka restarts, and everyone who can see the plugin can read them there.
- It contacts no outside services. The Docker hosts pull images from `ghcr.io`.

## Development

```sh
pip install -e "<clone of majakka>[dev]" flask==3.0.3
majakka plugin-manifest majakka-plugin/freeradius_ldap   # after each change of the manifest
pytest -c majakka-plugin/pyproject.toml majakka-plugin/tests
```
