"""Text colours meet WCAG 2.2 AA contrast (4.5:1) in light and dark themes.

Each pair is a text colour on a background it is actually drawn on, in the
public site (web/css/site.css) and the vault (static/css/styles.css). The
site's microprint is decorative (aria-hidden) and not listed. --accent and
--accent-strong are fills (buttons), so text in an accent colour uses
--accent-ink; test_accent_fills_are_not_used_for_text keeps it that way.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "web" / "css" / "site.css"
VAULT = ROOT / "src" / "image_encryption_system" / "static" / "css" / "styles.css"

SITE_PAIRS = [
    *[
        (fg, bg)
        for fg in ("--ink", "--ink-soft", "--ink-faint")
        for bg in ("--paper", "--paper-deep", "--sheet")
    ],
    *[("--green-deep", bg) for bg in ("--paper", "--paper-deep", "--sheet", "--green-wash")],
    *[("--violet", bg) for bg in ("--paper", "--paper-deep", "--sheet", "--violet-wash")],
    *[("--brass", bg) for bg in ("--sheet", "--brass-wash")],
    *[("--red", bg) for bg in ("--paper", "--paper-deep", "--red-wash")],
    ("--on-green", "--green-deep"),
    ("--terminal-ink", "--terminal"),
]
VAULT_PAIRS = [
    *[(fg, bg) for fg in ("--ink", "--ink-soft", "--ink-faint") for bg in ("--paper", "--sheet")],
    *[("--accent-ink", bg) for bg in ("--paper", "--sheet", "--accent-wash")],
    *[("--link", bg) for bg in ("--paper", "--sheet")],
    ("--on-accent", "--accent"),
    *[("--danger", bg) for bg in ("--sheet", "--danger-wash")],
    *[("--warn", bg) for bg in ("--sheet", "--warn-wash")],
    *[("--brass", bg) for bg in ("--sheet", "--brass-wash")],
    ("--seal-server", "--sheet"),
    ("--viewer-ink", "--viewer-bg"),
    ("--viewer-soft", "--viewer-bg"),
]
HEX = re.compile(r"(--[a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\b")


def themes(css: str) -> dict[str, dict[str, str]]:
    light_part, dark_part = css.split("@media (prefers-color-scheme: dark)", 1)
    light = dict(HEX.findall(light_part))
    return {"light": light, "dark": {**light, **dict(HEX.findall(dark_part.split("\n}\n", 1)[0]))}}


def _luminance(colour: str) -> float:
    channels = [int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast(a: str, b: str) -> float:
    high, low = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def test_contrast_formula() -> None:
    assert round(contrast("#000000", "#ffffff"), 2) == 21.0
    assert round(contrast("#777777", "#ffffff"), 2) == 4.48


@pytest.mark.parametrize(
    ("sheet", "pairs"), [(SITE, SITE_PAIRS), (VAULT, VAULT_PAIRS)], ids=["site", "vault"]
)
def test_text_colours_meet_wcag_aa(sheet: Path, pairs) -> None:
    failures = []
    for theme, tokens in themes(sheet.read_text()).items():
        for fg, bg in pairs:
            ratio = contrast(tokens[fg], tokens[bg])
            if ratio < 4.5:
                failures.append(f"{theme}: {fg} {tokens[fg]} on {bg} {tokens[bg]} = {ratio:.2f}")
    assert not failures, "\n".join(failures)


def test_accent_fills_are_not_used_for_text() -> None:
    css_dir = VAULT.parent
    for sheet in css_dir.glob("*.css"):
        text = sheet.read_text()
        assert not re.search(r"(?<!-)color:\s*var\(--accent(-strong)?\)", text), sheet.name
