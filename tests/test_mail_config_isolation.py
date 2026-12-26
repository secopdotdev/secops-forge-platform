"""The default (no opt-in) [mail] config path never reads the real repo config.toml / config.local.toml."""
from __future__ import annotations

from shared import config as cfg
from utilities import emailer


def test_default_mail_config_root_is_never_the_real_repo(monkeypatch):
    seen: list = []
    real_merge = cfg._merged_raw
    monkeypatch.setattr(cfg, "_merged_raw", lambda root=None: seen.append(root) or real_merge(root))
    assert emailer._mail_cfg().max_recipients == 25
    assert emailer._guard("soc@example.test", ["a@example.test"]) == ["a@example.test"]
    assert len(seen) == 2 and all(r is not None for r in seen)
    repo = cfg._repo_root().resolve()
    assert all(repo not in (r.resolve(), *r.resolve().parents) for r in seen), seen
