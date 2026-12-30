"""The drawers: what is in them, and reading what they send."""

from __future__ import annotations

import hashlib
from collections.abc import Collection, Mapping, Sequence
from typing import Any

from majakka.core.plugins import (
    Button,
    DrawerContent,
    DrawerGroup,
    Fields,
    FieldType,
    InputField,
    Rows,
    Text,
    rows_of,
)

from .presets import PRESETS
from .state import Group, Instance, Item, Kind

ATTRIBUTES = Rows(
    name="attributes",
    columns=[
        InputField(name="attr", label="Attribute", placeholder="Cisco-AVPair", max_length=100),
        InputField(name="op", label="Operator: =, := or +=", placeholder="=", max_length=2),
        InputField(name="value", label="Value", placeholder="shell:priv-lvl=15"),
    ],
    add="Add attribute",
)
_TRISTATE = {"yes": "Yes", "no": "No", "auto": "Automatic"}
_NOUN = {"clients": "profile", "rules": "rule"}


def target_name(host_id: str) -> str:
    """The name of the checkbox of a host: an id can have characters that a name cannot."""
    return "t_" + hashlib.sha256(host_id.encode()).hexdigest()[:16]


def chosen_targets(params: Mapping[str, str], instances: Sequence[Instance]) -> list[Instance]:
    return [i for i in instances if params.get(target_name(i.host_id)) == "true"]


def _targets(
    groups: Sequence[Group], instances: Mapping[str, Instance], ticked: Collection[str]
) -> list[DrawerGroup]:
    out = []
    for group in groups:
        boxes = [
            InputField(
                name=target_name(i),
                label=instances[i].name,
                type=FieldType.BOOL,
                default=i in ticked,
                help=instances[i].problem[:200],
            )
            for i in group.members
        ]
        title = "Standalone: " if group.alone else ""
        out.append(DrawerGroup(title=f"{title}{group.name}"[:80], parts=[Fields(fields=boxes)]))
    return out


def _client_groups(item: Mapping[str, Any], new: bool) -> list[DrawerGroup]:
    basic = [
        InputField(
            name="name",
            label="Name",
            default=item.get("name", ""),
            required=True,
            max_length=100,
            help="Letters, digits, dots, dashes and underscores. Rules refer to it.",
        ),
        InputField(
            name="cidrs",
            label="Addresses and networks",
            default="\n".join(item.get("cidrs", [])),
            lines=4,
            max_length=20_000,
            required=True,
            placeholder="192.0.2.0/24",
            help="Of the devices that ask this server, one on each line.",
        ),
        InputField(
            name="secret",
            label="Shared secret",
            type=FieldType.SECRET,
            max_length=500,
            help="" if new else "Empty: each instance keeps the one it has.",
        ),
        InputField(
            name="enabled", label="Enabled", type=FieldType.BOOL, default=item.get("enabled", True)
        ),
    ]
    more = [
        InputField(
            name="proto",
            label="Protocol",
            type=FieldType.SELECT,
            choices={"udp": "UDP", "tcp": "TCP", "*": "Both"},
            default=item.get("proto") or "udp",
        ),
        InputField(
            name="nas_type",
            label="NAS type",
            default=item.get("nas_type", "other"),
            max_length=50,
        ),
        InputField(
            name="require_message_authenticator",
            label="Require Message-Authenticator",
            type=FieldType.SELECT,
            choices=_TRISTATE,
            default=item.get("require_message_authenticator") or "yes",
            help="Protects against BlastRADIUS. Only turn it off for devices that cannot do it.",
        ),
        InputField(
            name="limit_proxy_state",
            label="Limit Proxy-State",
            type=FieldType.SELECT,
            choices=_TRISTATE,
            default=item.get("limit_proxy_state") or "auto",
        ),
        InputField(
            name="extra",
            label="More directives",
            default=item.get("extra", ""),
            lines=3,
            max_length=5000,
            placeholder="directive = value",
            help="For the client block of FreeRADIUS, one on each line.",
        ),
    ]
    return [
        DrawerGroup(title="Client profile", parts=[Fields(fields=basic)]),
        DrawerGroup(title="Options", collapsible=True, parts=[Fields(fields=more)]),
    ]


def _rule_groups(item: Mapping[str, Any], profiles: Sequence[str]) -> list[DrawerGroup]:
    profile, ip = item.get("nas_profile") or "", item.get("nas_ip") or ""
    names = list(dict.fromkeys([*profiles, *([profile] if profile else [])]))
    scopes = {"any": "Every device", "ip": "One device, by its address"}
    if names:
        scopes["profile"] = "The devices of a client profile"
    scope = "profile" if profile else "ip" if ip else "any"
    fields = [
        InputField(
            name="name", label="Name", default=item.get("name", ""), required=True, max_length=100
        ),
        InputField(
            name="ldap_group",
            label="LDAP or AD group",
            default=item.get("ldap_group", ""),
            required=True,
            max_length=500,
            help="Its members get the attributes below.",
        ),
        InputField(
            name="scope",
            label="For",
            type=FieldType.SELECT,
            choices=scopes,
            default=scope,
        ),
        InputField(
            name="nas_ip",
            label="Address of the device",
            default=ip,
            required=True,
            max_length=50,
            when={"scope": "ip"},
        ),
    ]
    if names:
        fields.append(
            InputField(
                name="nas_profile",
                label="Client profile",
                type=FieldType.SELECT,
                choices={n: n for n in names},
                default=profile or names[0],
                when={"scope": "profile"},
            )
        )
    fields.append(
        InputField(
            name="enabled", label="Enabled", type=FieldType.BOOL, default=item.get("enabled", True)
        )
    )
    rows: list[list[str | None]] = [
        [a["attr"], a["op"], a["value"]] for a in item.get("attributes", [])
    ]
    preset = InputField(
        name="preset",
        label="Also add those of",
        type=FieldType.SELECT,
        choices={"": "Nothing", **{k: label for k, (label, _) in PRESETS.items()}},
        default="",
    )
    return [
        DrawerGroup(title="Attribute rule", parts=[Fields(fields=fields)]),
        DrawerGroup(
            title="Reply attributes",
            hint="An attribute, an operator (=, := or +=) and a value.",
            parts=[ATTRIBUTES.model_copy(update={"rows": rows}), Fields(fields=[preset])],
        ),
    ]


def content(
    kind: Kind,
    item: Item | None,
    token: str,
    groups: Sequence[Group],
    instances: Mapping[str, Instance],
    ticked: Collection[str],
    profiles: Sequence[str],
) -> DrawerContent:
    """``item``: None to add one. ``token``: what the user is shown now, see Plugin._opened."""
    noun, one = _NOUN[kind], "client" if kind == "clients" else "rule"
    shown = item.first if item else {}
    first = (
        _client_groups(shown, item is None) if kind == "clients" else _rule_groups(shown, profiles)
    )
    if item and not item.same:
        name = instances[next(iter(item.on))].name
        warning = Text(
            text=f"It is not the same on every instance. This is that of {name}. Save replaces it "
            "on the ones that are ticked."
        )
        first[0] = first[0].model_copy(update={"parts": [warning, *first[0].parts]})
    params = {"token": token}
    more = [Button(action=f"save_{one}", label="Save and apply", params={**params, "apply": "1"})]
    delete = None
    if item:
        on = [instances[i].name for i in item.on]
        more.append(
            Button(
                action=f"delete_{one}",
                label="Delete from ticked",
                params=params,
                danger=True,
                confirm=f"Delete this {noun} from the instances that are ticked?",
            )
        )
        delete = Button(
            action=f"delete_{one}",
            label="Delete everywhere",
            params={**params, "all": "1"},
            danger=True,
            confirm=f"Delete the {noun} {shown['name']} from {', '.join(on)}?",
        )
    return DrawerContent(
        name=shown.get("name", ""),
        columns=[first, _targets(groups, instances, ticked)],
        save=Button(action=f"save_{one}", label="Save", params=params),
        more=more,
        delete=delete,
    )


def client_from(params: Mapping[str, str]) -> dict[str, Any]:
    """The instances check it: this only reads it."""
    return {
        "name": params.get("name", "").strip(),
        "cidrs": params.get("cidrs", "").replace(",", " ").split(),
        "secret": params.get("secret") or None,
        "proto": params.get("proto", "udp"),
        "nas_type": params.get("nas_type", "").strip(),
        "require_message_authenticator": params.get("require_message_authenticator", "yes"),
        "limit_proxy_state": params.get("limit_proxy_state", "auto"),
        "extra": params.get("extra", "").replace("\r\n", "\n").strip(),
        "enabled": params.get("enabled") == "true",
    }


def rule_from(params: Mapping[str, str]) -> dict[str, Any]:
    """Raises ValueError with a message for the user."""
    scope = params.get("scope", "any")
    attributes = [
        {"attr": attr or "", "op": op or "=", "value": value or ""}
        for attr, op, value in rows_of(params, ATTRIBUTES)
    ]
    if preset := params.get("preset"):
        if preset not in PRESETS:
            raise ValueError("There is no such preset.")
        attributes += [{"attr": a, "op": op, "value": v} for a, op, v in PRESETS[preset][1]]
    return {
        "name": params.get("name", "").strip(),
        "ldap_group": params.get("ldap_group", "").strip(),
        "nas_ip": params.get("nas_ip", "").strip() if scope == "ip" else "",
        "nas_profile": params.get("nas_profile", "") if scope == "profile" else "",
        "enabled": params.get("enabled") == "true",
        "attributes": attributes,
    }


def missing(kind: Kind, item: Mapping[str, Any], new: bool) -> dict[str, str]:
    """What the user left out, by field."""
    errors = {}
    if not item["name"]:
        errors["name"] = "Give it a name."
    if kind == "clients":
        if not item["cidrs"]:
            errors["cidrs"] = "Give at least one address or network."
        if new and not item["secret"]:
            errors["secret"] = "A new profile needs a secret."  # noqa: S105 - a message
    else:
        if not item["ldap_group"]:
            errors["ldap_group"] = "Give the group."
        if not item["attributes"]:
            errors["attributes"] = "Add at least one attribute, or choose a preset."
    return errors
