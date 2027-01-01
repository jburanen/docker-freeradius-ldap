"""What the plugin knows of each deployment, which of them belong together, and where they differ.

All of it is only in memory, and read again after a restart: the revisions and hashes are made with
the RADIUS secrets, so that a changed one shows. They never go to the cache or the browser.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from collections.abc import AsyncIterator, Iterable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime
from time import monotonic
from typing import Any, Literal

from pydantic import BaseModel, Field

Kind = Literal["rules", "clients"]
GRACE = 3  # seconds
HEADLESS = "headless"  # the key of the turns of all that have no group


class Applied(BaseModel):
    """The rules or the clients of an instance."""

    count: int = 0
    hash: str = Field(default="", repr=False)
    pending: bool = False  # saved, but not applied
    applied_at: str | None = None
    applied_by: str | None = None
    result: str | None = None


class Peer(BaseModel):
    name: str = ""
    url: str


class Status(BaseModel):
    name: str
    url: str = ""
    version: str
    freeradius_version: str | None = None
    running: bool
    ui: bool = True  # whether its web panel runs: always, in versions that do not say
    first_client: bool = False  # any device can use the secret of the first run
    peers: list[Peer] = Field(default_factory=list)
    queued: dict[str, list[str]] = Field(default_factory=dict)
    rules: Applied
    clients: Applied

    def of(self, kind: Kind) -> Applied:
        return self.rules if kind == "rules" else self.clients


@dataclass(slots=True)
class Instance:
    host_id: str
    name: str  # of the host in Majakka: the names in .env are often all the same
    status: Status | None = None  # the last one that was read
    items: dict[Kind, list[dict[str, Any]]] = field(
        default_factory=lambda: {"rules": [], "clients": []}, repr=False
    )
    problem: str = ""  # why it could not be read the last time
    read_at: datetime | None = None

    @property
    def down(self) -> bool:
        return bool(self.problem) or (self.status is not None and not self.status.running)

    @property
    def headless(self) -> bool:
        return self.status is not None and not self.status.ui

    @property
    def pending(self) -> bool:
        s = self.status
        return s is not None and (s.rules.pending or s.clients.pending)


@dataclass(frozen=True, slots=True)
class Group:
    key: str
    name: str
    members: tuple[str, ...]  # ids of hosts

    @property
    def alone(self) -> bool:
        return len(self.members) == 1

    @property
    def chosen(self) -> bool:
        return self.key.startswith("name:")


def groups_of(instances: Sequence[Instance], chosen: Mapping[str, str]) -> list[Group]:
    """The clusters, by the lists that the panels have of each other. ``chosen``: names of groups
    that users gave to hosts, which win."""
    found: list[Group] = []
    named: dict[str, list[str]] = {}
    clusters: list[tuple[set[str], list[Instance]]] = []
    for one in instances:
        if name := chosen.get(one.host_id):
            named.setdefault(name, []).append(one.host_id)
            continue
        urls = {f"host:{one.host_id}"}
        if one.status and one.status.peers:
            urls |= {p.url for p in one.status.peers} | {one.status.url}
        elif one.status and one.status.url:
            urls.add(one.status.url)
        members = [one]
        for cluster in [c for c in clusters if c[0] & urls]:
            clusters.remove(cluster)
            urls |= cluster[0]
            members = cluster[1] + members
        clusters.append((urls, members))
    for name, ids in named.items():
        found.append(Group(f"name:{name}", name, tuple(ids)))
    for _, members in clusters:
        first = min(members, key=lambda i: i.name)
        name = first.name if len(members) == 1 else f"Cluster of {first.name}"
        found.append(Group(f"host:{first.host_id}", name, tuple(i.host_id for i in members)))
    return sorted(found, key=lambda g: (g.alone, g.name))


def turn_of(group: Group, groups: Iterable[Group], instances: Mapping[str, Instance]) -> Group:
    """Those that take turns with the members of ``group``. Headless instances keep no lists of
    each other, so nothing tells which of them form a cluster. Until a user puts them in groups,
    all of them count as one, with any cluster that one of them is still in."""

    def unsure(g: Group) -> bool:
        return not g.chosen and any(instances[i].headless for i in g.members)

    if not unsure(group):
        return group
    return Group(HEADLESS, "", tuple(i for g in groups if unsure(g) for i in g.members))


def without_group(groups: Iterable[Group], instances: Mapping[str, Instance]) -> list[Instance]:
    """The headless instances that a user should put in groups, if there are several."""
    found = [
        instances[g.members[0]]
        for g in groups
        if g.alone and not g.chosen and instances[g.members[0]].headless
    ]
    return found if len(found) > 1 else []


def differs(kind: Kind, members: Iterable[Instance]) -> bool:
    return len({i.status.of(kind).hash for i in members if i.status}) > 1


@dataclass(slots=True)
class Item:
    """A rule or client profile, on every instance that has it."""

    key: str
    on: dict[str, dict[str, Any]]  # by the id of the host

    @property
    def first(self) -> dict[str, Any]:
        return next(iter(self.on.values()))

    @property
    def same(self) -> bool:
        return len({i["revision"] for i in self.on.values()}) == 1


def items_of(kind: Kind, instances: Iterable[Instance]) -> list[Item]:
    """By name. Rules of one instance can share a name: those count by their ids."""
    found: dict[str, Item] = {}
    for one in instances:
        names = Counter(i["name"].lower() for i in one.items[kind])
        for item in one.items[kind]:
            name = item["name"].lower()
            key = name if names[name] == 1 else f"{name}#{item['id']}"
            found.setdefault(key, Item(key, {})).on[one.host_id] = item
    return sorted(found.values(), key=lambda i: i.key)


def what_changes(kind: Kind, source: Instance, target: Instance) -> str:
    """If the target gets everything of the source: "2 added, 1 removed"."""
    have = {i["name"].lower(): i["revision"] for i in target.items[kind]}
    gets = {i["name"].lower(): i["revision"] for i in source.items[kind]}
    counts = {
        "added": len(gets.keys() - have.keys()),
        "changed": sum(have[n] != gets[n] for n in gets.keys() & have.keys()),
        "removed": len(have.keys() - gets.keys()),
    }
    said = ", ".join(f"{n} {what}" for what, n in counts.items() if n)
    same = source.status and target.status
    if not said and same and differs(kind, [source, target]):
        return "another order"
    return said or "nothing"


class HaltedError(Exception):
    """Another member of the group failed, so this one was left as it is."""


@dataclass(slots=True)
class _Roll:
    active: int = 0
    failed: str = ""  # the name of the member
    until: float = 0


class Turns:
    """One member of a group at a time. Core works on several hosts of a job at once, and would
    restart every member of a cluster together. After one failed, the others that wait are left as
    they are. Core only lets a few hosts start at a time, so that also goes for those that come
    right after."""

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = {}
        self._rolls: dict[tuple[str, str], _Roll] = {}

    @asynccontextmanager
    async def take(self, group: Group, action: str, name: str, since: float) -> AsyncIterator[None]:
        """Raise in it if it failed. ``since``: when its part of the job began, by monotonic()."""
        roll = self._rolls.setdefault((group.key, action), _Roll())
        if roll.failed and not roll.active and since > roll.until:
            roll.failed = ""  # that was an earlier job
        roll.active += 1
        try:
            async with self._locks.setdefault(group.key, asyncio.Lock()):
                if roll.failed and not group.alone:
                    which, more = f"{roll.failed} of the same group", ""
                    if group.key == HEADLESS:
                        which = roll.failed
                        more = (
                            " Headless instances without a group count as one group: set their "
                            "groups if they do not belong together."
                        )
                    raise HaltedError(
                        f"Nothing was changed on {name}, as {which} failed. Correct that first, "
                        f"or choose only the others.{more}"
                    )
                try:
                    yield
                except BaseException:
                    roll.failed = name
                    raise
        finally:
            roll.active -= 1
            roll.until = monotonic() + GRACE
