"""The reply attributes that the panel offers with one click: see PRESETS in web/app/app.py."""

from __future__ import annotations

PRESETS: dict[str, tuple[str, list[tuple[str, str, str]]]] = {
    "cisco-admin": (
        "Cisco IOS: admin (priv 15)",
        [("Cisco-AVPair", "+=", "shell:priv-lvl=15")],
    ),
    "cisco-readonly": (
        "Cisco IOS: read-only (priv 1)",
        [("Cisco-AVPair", "+=", "shell:priv-lvl=1")],
    ),
    "gaia-admin": (
        "Check Point Gaia: adminRole (superuser)",
        [("CP-Gaia-User-Role", "=", "adminRole"), ("CP-Gaia-SuperUser-Access", "=", "1")],
    ),
    "gaia-monitor": (
        "Check Point Gaia: monitorRole (read-only)",
        [("CP-Gaia-User-Role", "=", "monitorRole")],
    ),
    "icx-admin": (
        "Brocade ICX: super-user (level 0)",
        [("Foundry-Privilege-Level", "=", "0")],
    ),
    "icx-readonly": (
        "Brocade ICX: read-only (level 5)",
        [("Foundry-Privilege-Level", "=", "5")],
    ),
}
