"""Regression: IPython imported in-process must not make the suite interactive (IOCHANG-01)."""
from __future__ import annotations

import msal


def test_ipython_import_does_not_make_secrets_interactive(monkeypatch):
    from IPython.display import display  # noqa: F401  (what the hunt tests import)
    import shared.secrets as sec

    calls = []
    monkeypatch.setattr(
        msal.PublicClientApplication, "initiate_device_flow",
        lambda *a, **k: calls.append(1), raising=False,
    )
    assert sec._interactive() is False
    assert calls == []
