"""Static drift guard (AF-28): docs/app-prototype.html ACT_CAT must cover every
AddonCategory, and renderActions must never drop an unknown category.

Source-inspection only; NOT shippable proof for UI changes.
"""
from __future__ import annotations

import re
import typing
from pathlib import Path

from shared.addons.registry import discover_addon_tree
from shared.addons.spec import AddonCategory

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / "docs" / "app-prototype.html").read_text(encoding="utf-8")


def _act_cat_keys() -> set[str]:
    m = re.search(r"const ACT_CAT\s*=\s*\{(.*?)\};", HTML, re.S)
    assert m, "ACT_CAT not found"
    return set(re.findall(r"([A-Za-z_]\w*)\s*:", m.group(1)))


def test_act_cat_keys_equal_addon_category():
    assert _act_cat_keys() == set(typing.get_args(AddonCategory))


def test_every_discovered_addon_category_is_in_act_cat():
    keys = _act_cat_keys()
    specs = discover_addon_tree(strict=True)
    assert specs
    missing = {s.id: s.category for s in specs if s.category not in keys}
    assert not missing, missing


def test_render_actions_has_fallback_for_unknown_categories():
    m = re.search(r"function renderActions\(\)\{(.*?)\n\}\n", HTML, re.S)
    assert m, "renderActions not found"
    body = m.group(1)
    assert re.search(r"Object\.keys\(cats\)\.filter\([^)]*ACT_CAT", body) or re.search(
        r"Object\.keys\(cats\)\.forEach\([^\n]*\n[^\n]*(in ACT_CAT|ACT_CAT\[)", body
    ), "no fallback loop over categories missing from ACT_CAT"
