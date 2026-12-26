"""Who calls shared.config.bootstrap(), in what order, and what it must not break."""
from __future__ import annotations

import ast
import json
import os
from pathlib import Path

import shared.config as cfg
from shared import secrets as S

ROOT = Path(__file__).resolve().parent.parent
GUID = "55555555-6666-7777-8888-999999999999"


def _names_called(node: ast.AST) -> set[str]:
    out: set[str] = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            f = n.func
            out.add(f.id if isinstance(f, ast.Name) else getattr(f, "attr", ""))
    return out


def _function(path: Path, name: str) -> ast.AST:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return next(n for n in ast.walk(tree)
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name)


async def test_ensure_secrets_loaded_runs_bootstrap_before_tls(monkeypatch):
    order: list[str] = []
    monkeypatch.setattr(cfg, "bootstrap", lambda *a, **k: order.append("bootstrap") or 0)
    import shared.tls_bootstrap as tls
    monkeypatch.setattr(tls, "apply", lambda *a, **k: order.append("tls"))
    monkeypatch.setattr(cfg, "_ensure_secrets_loaded_sync", lambda: order.append("sync"))
    await cfg.ensure_secrets_loaded()
    assert order == ["bootstrap", "tls", "sync"]


def _fake_keyring(monkeypatch):
    import keyring
    monkeypatch.setattr(keyring, "get_password", lambda svc, key: None)
    monkeypatch.setattr(keyring, "set_password", lambda svc, key, val: None)


def _ro_root(tmp_path):
    (tmp_path / S.RO_KEY_ARTIFACT).write_text(json.dumps({
        "version": 2, "tenant_id": "test-tenant-id",
        "keyvault_uri": "https://test-vault.vault.azure.net/", "secret_name": "ro-content-key",
    }), encoding="utf-8")
    (tmp_path / S.RO_BUNDLE).write_bytes(b"dummy-bundle")


def test_bootstrap_injected_ro_shaped_key_does_not_fake_an_unlock(monkeypatch, tmp_path):
    """In-process: an RO-shaped client id from app-packager.env is not a live RO unlock."""
    _ro_root(tmp_path)
    (tmp_path / "app-packager.env").write_text(f"GRAPH_RO_CLIENT_ID={GUID}\n", encoding="utf-8")
    _fake_keyring(monkeypatch)
    monkeypatch.setattr(cfg, "_repo_root", lambda: tmp_path)
    monkeypatch.setattr(S, "_repo_root", lambda: tmp_path)
    monkeypatch.setattr(cfg, "_dotenv_root", lambda: tmp_path)
    monkeypatch.setenv("GRAPH_RO_CLIENT_ID", "")
    calls = {"n": 0}

    async def _fake_unlock(root, cfg_obj, on_message=None) -> None:
        calls["n"] += 1

    monkeypatch.setattr(S, "unlock_ro_via_web", _fake_unlock)
    assert cfg.bootstrap() == 1
    assert os.environ["GRAPH_RO_CLIENT_ID"] == GUID
    cfg._ensure_secrets_loaded_sync()
    assert calls["n"] == 1, "a plaintext-injected RO-shaped key must not skip the real unlock"


def test_a_real_ro_secret_still_short_circuits(monkeypatch, tmp_path):
    """CRIT-01 must keep working: an inherited RO secret means the parent already unlocked."""
    _ro_root(tmp_path)
    _fake_keyring(monkeypatch)
    monkeypatch.setattr(cfg, "_repo_root", lambda: tmp_path)
    monkeypatch.setattr(S, "_repo_root", lambda: tmp_path)
    monkeypatch.setenv("GRAPH_RO_CLIENT_SECRET", "inherited-from-parent")
    calls = {"n": 0}

    async def _fake_unlock(root, cfg_obj, on_message=None) -> None:
        calls["n"] += 1

    monkeypatch.setattr(S, "unlock_ro_via_web", _fake_unlock)
    cfg._ensure_secrets_loaded_sync()
    assert calls["n"] == 0


def test_cross_process_inherited_ro_id_behaviour_is_pinned(monkeypatch, tmp_path):
    """OD-14: a child that inherits only an RO-shaped ID (not in its own _BOOTSTRAP_INJECTED).
    OD-14 = A (resolved): pinned to today's behaviour (short-circuit, no unlock)."""
    _ro_root(tmp_path)
    _fake_keyring(monkeypatch)
    monkeypatch.setattr(cfg, "_repo_root", lambda: tmp_path)
    monkeypatch.setattr(S, "_repo_root", lambda: tmp_path)
    monkeypatch.setenv("GRAPH_RO_CLIENT_ID", GUID)
    calls = {"n": 0}

    async def _fake_unlock(root, cfg_obj, on_message=None) -> None:
        calls["n"] += 1

    monkeypatch.setattr(S, "unlock_ro_via_web", _fake_unlock)
    cfg._ensure_secrets_loaded_sync()
    assert calls["n"] == 0


def test_query_runner_bootstraps_but_never_prompts():
    names = _names_called(ast.parse((ROOT / "query_runner" / "cli.py").read_text(encoding="utf-8")))
    assert "bootstrap" in names
    assert "ensure_secrets_loaded" not in names and "load_tunables" not in names


def test_run_py_uses_bootstrap_not_load_tunables():
    names = _names_called(ast.parse((ROOT / "run.py").read_text(encoding="utf-8")))
    assert "bootstrap" in names and "load_tunables" not in names


def test_server_lifespan_calls_bootstrap():
    assert "bootstrap" in _names_called(_function(ROOT / "server.py", "_lifespan"))


def test_server_bootstraps_before_tls_and_port_resolution_when_run_as_main():
    tree = ast.parse((ROOT / "server.py").read_text(encoding="utf-8"))
    tls_line = next(n.lineno for n in tree.body
                    if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
                    and isinstance(n.value.func, ast.Name) and n.value.func.id == "_tls_apply")
    port_line = next(n.lineno for n in tree.body
                     if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "_EXPLICIT_PORT"
                                                          for t in n.targets))
    guards = [n for n in tree.body if isinstance(n, ast.If) and "__main__" in ast.unparse(n.test)
              and "_bootstrap_at_launch" in _names_called(n)]
    assert guards and guards[0].lineno < tls_line < port_line


def test_injected_then_locked_then_really_unlocked_still_short_circuits(monkeypatch, tmp_path):
    """_BOOTSTRAP_INJECTED is add-only. A name bootstrap injected, lock_ro() popped and a REAL
    unlock then rewrote stays in the set, but the real unlock also writes secret keys that were
    never injected by bootstrap, so the CRIT-01 guard must still trip for a spawned child."""
    _ro_root(tmp_path)
    (tmp_path / "app-packager.env").write_text(f"GRAPH_RO_CLIENT_ID={GUID}\n", encoding="utf-8")
    _fake_keyring(monkeypatch)
    monkeypatch.setattr(cfg, "_repo_root", lambda: tmp_path)
    monkeypatch.setattr(S, "_repo_root", lambda: tmp_path)
    monkeypatch.setattr(cfg, "_dotenv_root", lambda: tmp_path)
    monkeypatch.setenv("GRAPH_RO_CLIENT_ID", "")
    monkeypatch.setenv("GRAPH_RO_CLIENT_SECRET", "")
    monkeypatch.setattr(S, "_RO_INJECTED_KEYS", [])
    monkeypatch.setattr(S, "_RO_LOADED", False)
    calls = {"n": 0}

    async def _fake_unlock(root, cfg_obj, on_message=None) -> None:
        calls["n"] += 1

    monkeypatch.setattr(S, "unlock_ro_via_web", _fake_unlock)
    assert cfg.bootstrap() == 1
    assert "GRAPH_RO_CLIENT_ID" in cfg._BOOTSTRAP_INJECTED
    # An RO unlock tracks and injects the id AND the secret (the real _inject_ro_env path).
    S._RO_INJECTED_KEYS = ["GRAPH_RO_CLIENT_ID", "GRAPH_RO_CLIENT_SECRET"]
    os.environ["GRAPH_RO_CLIENT_ID"] = GUID
    os.environ["GRAPH_RO_CLIENT_SECRET"] = "unlocked-secret"
    S.lock_ro()
    assert not os.environ.get("GRAPH_RO_CLIENT_ID") and not os.environ.get("GRAPH_RO_CLIENT_SECRET")
    # Locked and idle: only the plaintext id comes back, which must NOT count as unlocked.
    assert cfg.bootstrap() == 1
    cfg._ensure_secrets_loaded_sync()
    assert calls["n"] == 1
    # A second, real unlock rewrites both names; the secret is not in the add-only set.
    os.environ["GRAPH_RO_CLIENT_SECRET"] = "unlocked-secret-2"
    assert "GRAPH_RO_CLIENT_SECRET" not in cfg._BOOTSTRAP_INJECTED
    cfg._ensure_secrets_loaded_sync()
    assert calls["n"] == 1, "a real unlock (secret present) must short-circuit for a spawned child"


def test_every_ro_lock_site_restores_plaintext_identity():
    src = ROOT / "api" / "secrets.py"
    for fn in ("_enforce_ro_expiry", "lock_ro", "lock_both_tiers"):
        assert "_after_ro_lock" in _names_called(_function(src, fn)), fn


def test_after_ro_lock_does_not_resurrect_an_ro_secret_from_dotenv(monkeypatch, tmp_path):
    """Review I1: the post-lock restore is identity-only. A credential that sits in .env must not
    come back after lock_ro() (that would undo the lock); the allowlisted identity must."""
    from api import secrets as api_secrets
    monkeypatch.setattr(cfg, "_repo_root", lambda: tmp_path)
    monkeypatch.setattr(cfg, "_dotenv_root", lambda: tmp_path)
    (tmp_path / ".env").write_text("GRAPH_RO_CLIENT_SECRET=plaintext-in-dotenv\n", encoding="utf-8")
    (tmp_path / "app-packager.env").write_text(f"AZURE_CLIENT_ID={GUID}\n", encoding="utf-8")
    monkeypatch.setenv("GRAPH_RO_CLIENT_SECRET", "")
    monkeypatch.setenv("AZURE_CLIENT_ID", "")
    monkeypatch.setattr(S, "_RO_INJECTED_KEYS", [])
    monkeypatch.setattr(S, "_RO_LOADED", False)
    assert cfg.bootstrap() == 2                         # startup: both enter os.environ
    # A real unlock overwrites and tracks them, then the lock pops them.
    S._RO_INJECTED_KEYS = ["GRAPH_RO_CLIENT_SECRET", "AZURE_CLIENT_ID"]
    os.environ["GRAPH_RO_CLIENT_SECRET"] = "vault-secret"
    os.environ["AZURE_CLIENT_ID"] = GUID
    S.lock_ro()
    assert not os.environ.get("GRAPH_RO_CLIENT_SECRET") and not os.environ.get("AZURE_CLIENT_ID")
    api_secrets._after_ro_lock()
    assert not os.environ.get("GRAPH_RO_CLIENT_SECRET"), "the lock must stay a lock"
    assert os.environ.get("AZURE_CLIENT_ID") == GUID
    assert "AZURE_CLIENT_ID" in cfg._BOOTSTRAP_INJECTED


def test_after_ro_lock_reloads_identity(monkeypatch, tmp_path):
    from api import secrets as api_secrets
    monkeypatch.setattr(cfg, "_dotenv_root", lambda: tmp_path)
    (tmp_path / "app-packager.env").write_text(f"AZURE_CLIENT_ID={GUID}\n", encoding="utf-8")
    monkeypatch.setenv("AZURE_CLIENT_ID", "")
    api_secrets._after_ro_lock()
    assert os.environ["AZURE_CLIENT_ID"] == GUID
