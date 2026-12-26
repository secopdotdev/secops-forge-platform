"""Gate: every KEY= in the committed dotenv templates is read by code or is allowlisted.

Corpus: repo code files, tracked plus untracked-not-ignored (not tests, docs, plans, templates). A key counts as read when its
exact name is a token in that code (the 17 *_EXPIRES keys are named in
shared/credential_expiry.py KNOWN_EXPIRY_KEYS), or when it starts with a live DYNAMIC_PREFIXES entry
(names built at runtime). Token-level, not semantic: a key
named only in a code comment counts as read. Enforcement tier: pytest.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from tests._repo_files import repo_files

pytestmark = pytest.mark.repo_guard

ROOT = Path(__file__).resolve().parent.parent

TEMPLATES = ("env-template.env", "ro-template.env", "rw-template.env", "app-packager-template.env")
CODE_SUFFIXES = frozenset({".py", ".ps1", ".psm1", ".js", ".toml", ".spec", ".vbs", ".sh", ".cmd", ".bat",
                           ".iss", ".ipynb", ".yaml", ".yml"})
SKIP_TOP_DIRS = frozenset({"tests", "docs", ".readme", "training", ".claude", ".planning", "active", "research"})

# Keys that no code reads YET, on purpose. key -> reason. Stale entries fail the gate.
# Empty on purpose.
ALLOWLIST: dict[str, str] = {}
# Names built at runtime. prefix -> where. Live only when the prefix is a token in code (OD-10 A).
DYNAMIC_PREFIXES: dict[str, str] = {
    "AZURE_TENANT_ID_MATCHER_": "shared/config.py tenant_name_map; shared/resolve.py; utilities/azure-pim-requestor.py",
}

_KEY_LINE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=")
_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def template_keys(root: Path, templates=TEMPLATES) -> dict[str, list[str]]:
    keys: dict[str, list[str]] = {}
    for name in templates:
        path = root / name
        if path.is_file():
            for line in path.read_text(encoding="utf-8").splitlines():
                m = _KEY_LINE.match(line)
                if m:
                    keys.setdefault(m.group(1), []).append(name)
    return keys


def tracked_files(root: Path) -> list[str]:
    return repo_files(root)


def _file_tokens(root: Path, rel: str) -> set[str]:
    full = root / rel
    return set(_TOKEN.findall(full.read_text(encoding="utf-8", errors="ignore"))) if full.is_file() else set()


def code_tokens(root: Path, files: list[str], templates=TEMPLATES) -> set[str]:
    tokens: set[str] = set()
    for rel in files:
        p = Path(rel)
        if p.parts[0] in SKIP_TOP_DIRS or rel in templates or p.suffix not in CODE_SUFFIXES:
            continue
        tokens |= _file_tokens(root, rel)
    return tokens


def template_key_problems(root: Path, files: list[str], allowlist=None, dynamic=None,
                          templates=TEMPLATES, template_root: Path | None = None) -> list[str]:
    """template_root (optional) reads the templates from another directory: a copy with one key added is gated
    against the real code corpus. The code corpus is always read from root."""
    allowlist = ALLOWLIST if allowlist is None else allowlist
    dynamic = DYNAMIC_PREFIXES if dynamic is None else dynamic
    keys = template_keys(root if template_root is None else template_root, templates)
    if not keys:
        return ["no template keys found. Fix: the gate is scanning the wrong root."]
    tokens = code_tokens(root, files, templates)
    problems: list[str] = []
    live_prefixes = {p for p in dynamic if any(t.startswith(p) for t in tokens)}
    for p in dynamic:
        if p not in live_prefixes:
            problems.append(f"DYNAMIC_PREFIXES entry {p!r} appears in no code. Fix: delete it.")
    for key, where in sorted(keys.items()):
        read = key in tokens or any(key.startswith(p) for p in live_prefixes)
        if read and key in allowlist:
            problems.append(f"ALLOWLIST entry {key} is read by code now. Fix: delete it from ALLOWLIST.")
        elif not read and key not in allowlist:
            problems.append(f"{key} ({', '.join(where)}) is read by no code. "
                            "Fix: remove it from the template, or add it to ALLOWLIST with a reason.")
    for key in allowlist:
        if key not in keys:
            problems.append(f"ALLOWLIST entry {key} is in no template. Fix: delete it from ALLOWLIST.")
    return problems


def _fixture(tmp_path, template_text, code_text, extra=None):
    (tmp_path / "ro-template.env").write_text(template_text, encoding="utf-8")
    (tmp_path / "app.py").write_text(code_text, encoding="utf-8")
    files = ["ro-template.env", "app.py"]
    for rel, text in (extra or {}).items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
        files.append(rel)
    return files


def test_gate_fails_on_empty_fixture(tmp_path):
    assert "wrong root" in template_key_problems(tmp_path, [])[0]


def test_gate_fails_on_an_unread_key(tmp_path):
    files = _fixture(tmp_path, "READ_ME=\nDEAD_KEY=\n", 'import os\nos.environ.get("READ_ME")\n')
    assert template_key_problems(tmp_path, files, allowlist={}, dynamic={}) == [
        "DEAD_KEY (ro-template.env) is read by no code. Fix: remove it from the template, or add it to ALLOWLIST with a reason."]


def test_gate_passes_when_every_key_is_read(tmp_path):
    files = _fixture(tmp_path, "READ_ME=\n", 'x = "READ_ME"\n')
    assert template_key_problems(tmp_path, files, allowlist={}, dynamic={}) == []


def test_gate_is_not_fooled_by_a_longer_name_containing_the_key(tmp_path):
    files = _fixture(tmp_path, "PORT=\n", 'x = "SERVER_PORT_OVERRIDE"\n')
    assert any(p.startswith("PORT ") for p in template_key_problems(tmp_path, files, allowlist={}, dynamic={}))


def test_allowlisted_unread_key_passes(tmp_path):
    files = _fixture(tmp_path, "RESERVED_KEY=\n", "pass\n")
    assert template_key_problems(tmp_path, files, allowlist={"RESERVED_KEY": "r"}, dynamic={}) == []


def test_stale_allowlist_entry_fails(tmp_path):
    files = _fixture(tmp_path, "READ_ME=\n", 'x = "READ_ME"\n')
    problems = template_key_problems(tmp_path, files, allowlist={"READ_ME": "r", "GONE": "r"}, dynamic={})
    assert any("READ_ME is read by code now" in p for p in problems)
    assert any("GONE is in no template" in p for p in problems)


def test_dynamic_prefix_must_be_live(tmp_path):
    files = _fixture(tmp_path, "SLOT_1=\nSLOT_1_NAME=\n", 'P = "SLOT_"\n')
    assert template_key_problems(tmp_path, files, allowlist={}, dynamic={"SLOT_": "x"}) == []
    assert any("DYNAMIC_PREFIXES entry 'NOPE_'" in p
               for p in template_key_problems(tmp_path, files, allowlist={}, dynamic={"NOPE_": "x"}))


EXPIRY_MODULE = "shared/credential_expiry.py"
REGISTRY = "shared/platform/health_probes.py"
# The 4 *_EXPIRES keys that only credential_expiry.py names. The health registry names the other 11.
EXPIRY_ONLY_IN_CREDENTIAL_EXPIRY = frozenset({"AZURE_RO_EXPIRES", "AZURE_RW_EXPIRES", "MAIL_RW_EXPIRES",
                                              "NETBOX_RW_EXPIRES"})


def _flagged(problems: list[str]) -> set[str]:
    return {p.split(" ", 1)[0] for p in problems}


def test_real_tree_without_either_expiry_consumer_flags_exactly_the_15_expires_keys():
    """Proves the gate bites on the real tree: drop BOTH readers of the *_EXPIRES keys (the expiry module and the
    health registry) and exactly those 15 keys fail."""
    expires = {k for k in template_keys(ROOT) if k.endswith("_EXPIRES")}
    assert len(expires) == 15, sorted(expires)
    files = [f for f in tracked_files(ROOT) if f not in (EXPIRY_MODULE, REGISTRY)]
    assert _flagged(template_key_problems(ROOT, files, allowlist={})) == expires


def test_registry_reads_11_expires_keys_so_only_4_fail_without_credential_expiry():
    files = [f for f in tracked_files(ROOT) if f != EXPIRY_MODULE]
    assert _flagged(template_key_problems(ROOT, files)) == EXPIRY_ONLY_IN_CREDENTIAL_EXPIRY


def test_health_registry_still_names_the_11_expires_keys_it_owns():
    expires = {k for k in template_keys(ROOT) if k.endswith("_EXPIRES")}
    owned = expires - EXPIRY_ONLY_IN_CREDENTIAL_EXPIRY
    assert len(owned) == 11 and owned <= _file_tokens(ROOT, REGISTRY), sorted(owned - _file_tokens(ROOT, REGISTRY))


def test_real_templates_with_one_truly_unread_key_fail(tmp_path):
    """Wrong input on the real tree: a copy of the real templates plus one key no code names must fail, and that
    key must be the only problem (the real corpus is otherwise clean)."""
    for name in TEMPLATES:
        if (ROOT / name).is_file():
            (tmp_path / name).write_text((ROOT / name).read_text(encoding="utf-8"), encoding="utf-8")
    rw = tmp_path / "rw-template.env"
    rw.write_text(rw.read_text(encoding="utf-8") + "\nZZ_TRULY_UNREAD_EXPIRES=\n", encoding="utf-8")
    assert template_key_problems(ROOT, tracked_files(ROOT), template_root=tmp_path) == [
        "ZZ_TRULY_UNREAD_EXPIRES (rw-template.env) is read by no code. Fix: remove it from the template, "
        "or add it to ALLOWLIST with a reason."]


def test_real_templates_with_no_code_corpus_fail_on_empty_input():
    """Empty input: with no code files every real template key is unread, so the gate must fail."""
    problems = template_key_problems(ROOT, [])
    assert any(p.startswith("SENTINEL_RO_EXPIRES (") for p in problems) and len(problems) > 100, problems[:3]


def test_real_templates_have_no_unread_keys():
    assert template_key_problems(ROOT, tracked_files(ROOT)) == []
