"""RO/RW template split invariants.

Locks the separation so a future edit can't silently put a write credential in
the zero-touch RO bundle (which would land it on the keyring) or leave a secret
VALUE in a tracked template.
"""
import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from shared.secrets import is_interactive_rw  # noqa: E402  (predicate single-source)
RO_TPL = REPO / "ro-template.env"
RW_TPL = REPO / "rw-template.env"

# Non-secret defaults legitimately carrying a value in a template.
_ALLOWED_VALUED = {"FALCON_CLOUD", "RO_SCRIPT_LIBRARY_FOLDER", "RO_SCRIPT_LIBRARY_SITE"}


def _entries(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or "=" not in line:
            continue
        k, _, v = line.partition("=")
        out[k.strip()] = v.strip()
    return out


def test_both_templates_exist():
    assert RO_TPL.exists() and RW_TPL.exists()


def test_rw_template_holds_only_rw_creds():
    # rw-template.env carries ONLY interactive RW creds (secrets-rw.7z, unlock_rw).
    # AUTO_RW rides the RO bundle, so an _AUTO_RW_ key here is also an offender —
    # use the predicate, not a raw "_RW_" substring (which AUTO_RW would satisfy).
    # Exception: RW_GROUP_* are Teams config values (not credentials) needed by
    # arm-rw-bundle-group.py; they follow a prefix convention that predates _RW_ naming.
    _ALLOWED_NON_CRED = frozenset({"RW_GROUP_TEAM_ID", "RW_GROUP_CHANNEL_ID"})
    keys = _entries(RW_TPL).keys()
    assert keys, "RW template has no entries"
    offenders = [k for k in keys if not is_interactive_rw(k) and k not in _ALLOWED_NON_CRED]
    assert not offenders, f"non-interactive-RW keys in rw-template.env: {offenders}"


def test_ro_template_has_no_rw_creds():
    # Interactive RW must never ride the zero-touch RO bundle (it would land on the
    # keyring, bypassing the getpass gate). AUTO_RW IS allowed here by design, so the
    # check rejects is_interactive_rw() only — not the bare "_RW_" substring.
    offenders = [k for k in _entries(RO_TPL) if is_interactive_rw(k)]
    assert not offenders, f"interactive RW creds leaked into ro-template.env: {offenders}"


@pytest.mark.parametrize("path", [RO_TPL, RW_TPL], ids=["ro", "rw"])
def test_templates_carry_no_secret_values(path):
    """Every entry is an empty placeholder (except whitelisted non-secret defaults)."""
    filled = {k: v for k, v in _entries(path).items()
              if v and k not in _ALLOWED_VALUED}
    assert not filled, f"{path.name} has filled values (possible secret leak): {list(filled)}"


def test_rw_creds_are_complete_pairs():
    """Each *_RW_CLIENT_ID has a matching *_RW_CLIENT_SECRET (no half-wired app)."""
    keys = set(_entries(RW_TPL))
    ids = {k for k in keys if k.endswith("_RW_CLIENT_ID")}
    for cid in ids:
        secret = cid.replace("_CLIENT_ID", "_CLIENT_SECRET")
        assert secret in keys, f"{cid} has no matching {secret}"
