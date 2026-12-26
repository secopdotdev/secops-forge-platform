"""api/vault.py -- Vault (keyring + 7z) routes.

Security constraints (enforced here, not by caller):
- No credential values in any response body.
- VAULT_PASSWORD never transits the API.
- RW vault unlock is terminal-only (prompts via unlock_rw()); the RW bundle
  itself is produced with utilities/make-rw-bundle.py, not run.ps1.
"""
from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import sys
from pathlib import Path
from typing import AsyncIterator, Optional

import keyring
import keyring.errors
from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from shared import secrets as _secrets
from shared.config import KEYRING_SERVICE, KEYRING_KEYS_SENTINEL

LOG = logging.getLogger(__name__)
router = APIRouter()

_REPO_ROOT = Path(__file__).resolve().parent.parent
_VENV_PY   = _REPO_ROOT / ".venv" / "Scripts" / "python.exe"


def _resolve_interpreter(venv_py: Path) -> str:
    """Pick the Python that runs the `/reload` subprocess.

    Dev mode has a `.venv`; the packaged installer (no `.venv`) must use the bundled
    runtime (`sys.executable`). Hardcoding the `.venv` path made `/reload` raise
    FileNotFoundError in the installed app -- the same installed-mode bug already fixed
    in api/hunt.py and api/bootstrap.py.
    """
    return str(venv_py) if venv_py.exists() else sys.executable


# Interpreter for the run.py --reload-ro subprocess: .venv in dev, bundled python when installed.
_PYTHON = _resolve_interpreter(_VENV_PY)


def _credential_keys() -> list[str]:
    raw = keyring.get_password(KEYRING_SERVICE, KEYRING_KEYS_SENTINEL) or ""
    return [k.strip() for k in raw.split(",") if k.strip()]


def _credential_keys_with_injected() -> list[str]:
    """Union of keyring-persisted key NAMES and any in-process RO-injected key NAMES.

    fix-037: a password-mechanism `/reload` (`vault_reload()`) unlocks RO purely
    in-process via `_secrets.unlock_ro_via_web()` -- it never writes the keyring
    sentinel. `GET /api/vault/status`/`keys` read `_credential_keys()` alone and so
    under-reported a genuinely-unlocked session (e.g. "2/2 loaded" while 19 keys were
    actually live). Used only by those two endpoints -- `POST /api/vault/verify`
    (tier=ro) deliberately keeps its `total`/`loaded`/`missing_count` fields
    keyring-only and layers session state as separate additive fields instead
    (see its own docstring), so it must NOT call this union helper.
    """
    keys = _credential_keys()
    seen = set(keys)
    for k in _secrets.ro_injected_keys():
        if k not in seen:
            keys.append(k)
            seen.add(k)
    return keys


def _classify_key(name: str) -> str:
    """Coarse type for UI grouping, derived from the canonical suffix. Never a value."""
    n = name.upper()
    if n.endswith("_CLIENT_SECRET") or n.endswith("_SECRET"):
        return "SECRET"
    if n.endswith("_CLIENT_ID"):
        return "CLIENT_ID"
    if n.endswith("_TENANT_ID"):
        return "TENANT_ID"
    if n.endswith("_WORKSPACE_ID"):
        return "WORKSPACE_ID"
    if n.endswith("_API_KEY"):
        return "API_KEY"
    return "CONFIG"


@router.get("/keys")
async def vault_keys() -> dict:
    """List RO keyring credential KEY NAMES + loaded status for the vault UI.

    Returns names + a loaded boolean ONLY -- never secret values (the whole point of the
    DPAPI keyring is that values never leave it). Replaces the UI's hardcoded credential list.
    """
    keys = _credential_keys_with_injected()
    injected = set(_secrets.ro_injected_keys())
    out = []
    for k in keys:
        loaded = k in injected or keyring.get_password(KEYRING_SERVICE, k) not in (None, "")
        out.append({"name": k, "type": _classify_key(k), "loaded": loaded})
    return {"keys": out, "count": len(out), "loaded": sum(1 for x in out if x["loaded"])}


@router.get("/status")
async def vault_status() -> dict:
    keys = _credential_keys_with_injected()
    injected = set(_secrets.ro_injected_keys())
    loaded = sum(
        1 for k in keys
        if k in injected or keyring.get_password(KEYRING_SERVICE, k) not in (None, "")
    )
    # Layered resolver, not the bare _REPO_ROOT anchor -- same D-09 fix RW
    # already got; a per-user ~/.secops-forge RO pair must be found here too.
    ro_present = (_secrets._resolve_secrets_dir(require_ro_pair=True) / "secrets-ro.7z").exists()
    # RW presence is resolved via the layered secrets-dir resolver (07-01), not a
    # bare _REPO_ROOT anchor -- a portable-host secrets-rw.7z produced by
    # utilities/make-rw-bundle.py lives in the resolved per-user dir
    # (SECOPS_FORGE_SECRETS_DIR / SECOPS_FORGE_HOME / %USERPROFILE%\.secops-forge\),
    # not the repo root, and this status check must find it there too (D-09
    # adjacent: "RW discoverable via the resolver" is a phase goal).
    rw_dir = _secrets._resolve_secrets_dir(require_ro_pair=False)
    rw_present = (rw_dir / _secrets.RW_BUNDLE).exists()
    return {
        "ro": {"archive_present": ro_present,
               "credentials_loaded": loaded,
               "total_keys": len(keys)},
        "rw": {"archive_present": rw_present, "locked": True},
    }


class TierBody(BaseModel):
    tier: str


@router.post("/verify")
async def vault_verify(body: TierBody) -> dict:
    """Tier-aware session/credential verification (ARCH-03/TD-9).

    RW is memory-only by design: the DPAPI keyring is NEVER read to answer an RW
    query -- doing so is the exact anti-pattern this fix corrects (a stale AUTO_RW
    keyring count previously misrepresented live RW session state). RO's keyring/
    AUTO_RW inventory read stays legitimate (AUTO_RW keys really are keyring-backed)
    but is now layered with live session state instead of standing alone.
    """
    if body.tier not in ("ro", "rw"):
        raise HTTPException(status_code=422, detail="tier must be 'ro' or 'rw'")

    if body.tier == "rw":
        from api.secrets import rw_is_unlocked

        unlocked = rw_is_unlocked()
        session_keys = _secrets.rw_injected_keys() if unlocked else []
        return {
            "tier": "rw",
            "status": "ok" if unlocked else "locked",
            "session_unlocked": unlocked,
            "session_keys": len(session_keys),
        }

    # tier == "ro"
    from api.secrets import ro_is_unlocked

    try:
        keys = _credential_keys()
        missing = [k for k in keys
                   if keyring.get_password(KEYRING_SERVICE, k) in (None, "")]
    except keyring.errors.KeyringError as exc:
        raise HTTPException(status_code=400, detail=f"keyring read failed: {exc}")

    ro_unlocked = ro_is_unlocked()
    ro_session_keys = _secrets.ro_injected_keys() if ro_unlocked else []
    return {
        "tier": "ro",
        "status": "ok" if not missing else "partial",
        "total": len(keys),
        "loaded": len(keys) - len(missing),
        "missing_count": len(missing),
        "session_unlocked": ro_unlocked,
        "session_keys": len(ro_session_keys),
    }


class ReloadBody(BaseModel):
    tier: str
    passphrase: Optional[str] = None


def _ro_artifact_mechanism() -> Optional[str]:
    """Best-effort read of the armed RO artifact's declared unlock mechanism.

    Returns None when the artifact is absent or unreadable -- callers treat None
    as "fall back to the legacy subprocess reload path." Returns "password" for
    a v2 password-mechanism artifact OR a v3 multi-recipient artifact that has a
    password recipient (regardless of what other recipients are also present) --
    unlock_ro_via_web() is the single dispatcher that already knows how to route
    both v2 and v3 artifacts correctly, so this function's only job is "can the
    in-process passphrase path be used," not "what is the sole mechanism."
    """
    # Layered resolver, not the bare _REPO_ROOT anchor -- a per-user
    # ~/.secops-forge dir holding its own RO artifact must win over the baked
    # default, matching _resolve_secrets_dir's require_ro_pair=True predicate.
    artifact = _secrets._resolve_secrets_dir(require_ro_pair=True) / "config.secrets-ro.local.json"
    if not artifact.exists():
        return None
    try:
        data = json.loads(artifact.read_text(encoding="utf-8"))
    except Exception as exc:
        LOG.warning(
            "RO artifact %s is unreadable/corrupt: %s: %s",
            artifact, type(exc).__name__, exc,
        )
        return None
    if _secrets._artifact_version(data) == 3:
        recipients = data.get("recipients")
        if isinstance(recipients, list) and any(
            isinstance(r, dict) and r.get("type") == "password" for r in recipients
        ):
            return "password"
        return None
    if data.get("version") != 2:
        return None
    return str(data.get("mechanism") or "keyvault")


@router.post("/reload")
async def vault_reload(body: ReloadBody) -> dict:
    if body.tier != "ro":
        raise HTTPException(
            status_code=422,
            detail=(
                "RW vault reload requires a terminal passphrase prompt -- unlock "
                "RW interactively (unlock_rw()); to (re)create secrets-rw.7z on a "
                "portable host, use utilities/make-rw-bundle.py."
            ),
        )

    if _ro_artifact_mechanism() == "password":
        # In-process unlock -- no subprocess shell-out, no silent fallback to the
        # 2-key AUTO_RW-only mechanism. Mirrors api/secrets.py's unlock_ro_password()
        # error-mapping exactly: ValueError (missing/empty passphrase) -> 422,
        # RuntimeError (wrong passphrase / decrypt failure) -> 400.
        try:
            # Layered resolver, not the bare _REPO_ROOT anchor -- matches the
            # artifact-check fix above (a per-user ~/.secops-forge RO pair
            # must be unlocked, not silently skipped in favor of the baked default).
            await _secrets.unlock_ro_via_web(
                root=_secrets._resolve_secrets_dir(require_ro_pair=True),
                passphrase=body.passphrase,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        except RuntimeError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        keys = _secrets.ro_injected_keys()
        LOG.info("RO credentials reloaded in-process (password mechanism, %d key(s)).", len(keys))
        return {
            "status": "reloaded",
            "detail": f"{len(keys)} key(s) reloaded (password mechanism).",
        }

    # Non-password mechanisms (keyvault/group) retain the subprocess reload path.
    # Search the resolved secrets dir first (per-user ~/.secops-forge wins over
    # the baked default, same as the password path above), then the legacy
    # repo-root / one-level-up candidates for back-compat.
    _resolved_ro_dir = _secrets._resolve_secrets_dir(require_ro_pair=True)
    _candidates = [
        _resolved_ro_dir / "secrets-ro.7z",
        _REPO_ROOT / "secrets-ro.7z",
        _REPO_ROOT.parent / "secrets-ro.7z",
    ]
    archive = next((p for p in _candidates if p.exists()), None)
    if archive is None:
        searched = ", ".join(str(p) for p in _candidates)
        raise HTTPException(
            status_code=404,
            detail=f"secrets-ro.7z not found; searched: {searched}",
        )
    try:
        proc = await asyncio.create_subprocess_exec(
            _PYTHON, "run.py", "--reload-ro",
            cwd=str(_REPO_ROOT),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=60.0)
        if proc.returncode != 0:
            # run.py's _fail()/_info()/_warn() print to stdout, not stderr — stderr alone
            # is empty on nearly every run.py failure. Prefer stderr (traceback / crash
            # output) but fall back to stdout (run.py's own [FAIL]/[WARN] diagnostics).
            detail = stderr.decode("utf-8", errors="replace").strip() or \
                stdout.decode("utf-8", errors="replace").strip()
            return {"status": "error", "detail": detail[:300]}
        return {"status": "reloaded",
                "detail": stdout.decode("utf-8", errors="replace")[:300]}
    except asyncio.TimeoutError:
        return {"status": "timeout", "detail": "reload took >60s"}


@router.post("/export-env")
async def vault_export_env() -> dict:
    from api.secrets import rw_is_unlocked

    if not rw_is_unlocked():
        raise HTTPException(
            status_code=403,
            detail="Unlock RW to export credentials to your shell",
        )

    keys = _credential_keys()
    return {
        "status": "ok",
        "key_count": len(keys),
        "instruction": "Run: . ./_activate.ps1  to load env vars into your shell",
    }


class PurgeBody(BaseModel):
    confirm: str = ""


@router.get("/arm-status")
async def vault_arm_status() -> dict:
    """Return the RO bundle arming state (v1 / v2 + mechanism / v3 multi-recipient / unarmed).

    No secrets in response.
    """
    # Layered resolver, not the bare _REPO_ROOT anchor -- a per-user
    # ~/.secops-forge dir holding its own RO artifact must win over the baked
    # default, matching _resolve_secrets_dir's require_ro_pair=True predicate.
    artifact = _secrets._resolve_secrets_dir(require_ro_pair=True) / "config.secrets-ro.local.json"
    if not artifact.exists():
        return {"primed": False, "version": None, "mechanism": None,
                 "detail": "No artifact — run arm-ro-bundle.py"}
    try:
        data = json.loads(artifact.read_text(encoding="utf-8"))
    except Exception as exc:
        LOG.warning(
            "RO artifact %s is unreadable/corrupt: %s: %s",
            artifact, type(exc).__name__, exc,
        )
        return {"primed": False, "version": None, "mechanism": None, "detail": "Artifact unreadable"}
    if _secrets._artifact_version(data) == 3:
        recipients = data.get("recipients")
        types: list[str] = []
        if isinstance(recipients, list):
            for r in recipients:
                if isinstance(r, dict):
                    rtype = r.get("type")
                    if isinstance(rtype, str):
                        types.append(rtype)
        if not types:
            return {"primed": False, "version": None, "mechanism": None,
                     "detail": "v3 artifact has no usable recipients — re-arm"}
        mechanism = types[0] if len(types) == 1 else "multi"
        detail = f"v3 — {' + '.join(types)} (multi-recipient, unlock via any)"
        return {
            "primed": True,
            "version": 3,
            "mechanism": mechanism,
            "recipient_types": types,
            "tenant_id": data.get("tenant_id"),
            "group_id": data.get("group_id"),
            "detail": detail,
        }
    if data.get("version") == 2:
        mechanism = data.get("mechanism") or "keyvault"
        if mechanism == "password":
            detail = "v2 — password mechanism (shared operator passphrase)"
        elif mechanism == "group":
            detail = f"v2 — Entra group {data.get('group_id', '?')} (SharePoint-ACL-bound)"
        else:
            detail = f"v2 — KV: {data.get('keyvault_uri', '?')}"
        return {
            "primed": True,
            "version": 2,
            "mechanism": mechanism,
            "tenant_id": data.get("tenant_id"),
            "keyvault_uri": data.get("keyvault_uri"),
            "group_id": data.get("group_id"),
            "secret_name": data.get("secret_name"),
            "detail": detail,
        }
    return {
        "primed": False,
        "version": 1,
        "mechanism": None,
        "detail": "v1 (obfuscation only) — re-arm to upgrade to Key Vault/group/password",
    }


@router.get("/template")
async def vault_template(tier: str) -> dict:
    """Raw contents of ro-template.env / rw-template.env for ARM VIA PASSWORD pre-fill.

    Templates ship with blank values (KEY=) and comment-documented guidance above each
    var -- safe to return verbatim, no credential values ever populate this file.
    """
    if tier not in ("ro", "rw"):
        raise HTTPException(status_code=422, detail="tier must be 'ro' or 'rw'")
    path = _REPO_ROOT / f"{tier}-template.env"
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"{tier}-template.env not found")
    return {"tier": tier, "content": path.read_text(encoding="utf-8")}


class ArmBody(BaseModel):
    tenant_id: str
    keyvault_uri: str
    source_env: str = ""


@router.post("/arm")
async def vault_arm(body: ArmBody) -> StreamingResponse:
    """SSE-stream arm-ro-bundle.py execution.

    Each event: {"type":"out","msg":"..."} | {"type":"done"} | {"type":"failed","msg":"..."}
    """
    arm_script = _REPO_ROOT / "utilities" / "arm-ro-bundle.py"
    if not arm_script.exists():
        raise HTTPException(status_code=404, detail="utilities/arm-ro-bundle.py not found")
    if not body.tenant_id or not body.keyvault_uri:
        raise HTTPException(status_code=422, detail="tenant_id and keyvault_uri are required")

    cmd: list[str] = [
        _PYTHON, str(arm_script),
        "--tenant-id", body.tenant_id,
        "--keyvault-uri", body.keyvault_uri,
    ]
    if body.source_env:
        cmd += ["--source-env", body.source_env]

    async def _stream() -> AsyncIterator[str]:
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=str(_REPO_ROOT),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            assert proc.stdout is not None
            async for raw in proc.stdout:
                line = raw.decode("utf-8", errors="replace").rstrip()
                if line:
                    yield "data: " + json.dumps({"type": "out", "msg": line}) + "\n\n"
            await proc.wait()
            if proc.returncode == 0:
                yield "data: " + json.dumps({"type": "done"}) + "\n\n"
            else:
                LOG.warning("arm-ro-bundle.py exited %d", proc.returncode)
                yield "data: " + json.dumps({"type": "failed", "msg": f"exit {proc.returncode}"}) + "\n\n"
        except Exception as exc:
            LOG.warning("arm-ro-bundle.py invocation failed: %s: %s", type(exc).__name__, exc)
            yield "data: " + json.dumps({"type": "failed", "msg": str(exc)}) + "\n\n"

    return StreamingResponse(
        _stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


class ArmPasswordBody(BaseModel):
    tier: str
    env_content: str
    passphrase: str
    force: bool = False


_ARM_PASSWORD_MIN_PASSPHRASE_LEN = 12


@router.post("/arm-password")
async def vault_arm_password(body: ArmPasswordBody) -> StreamingResponse:
    """SSE-stream password-mechanism arming of secrets-ro.7z or secrets-rw.7z.

    Mirrors /arm's event shape. The operator pastes their filled ro.env/
    rw.env content and chooses a new passphrase; this writes it to a temp
    file OUTSIDE the repo, runs `run.py --encrypt` with VAULT_PASSWORD passed via
    the subprocess env (never a CLI arg, never logged), and always deletes the
    temp plaintext in a finally -- run.py's own --encrypt only warns the operator
    to delete it themselves, which doesn't apply when the plaintext arrived as an
    HTTP body instead of a file the operator created.
    """
    if body.tier not in ("ro", "rw"):
        raise HTTPException(status_code=422, detail="tier must be 'ro' or 'rw'")
    if not body.env_content.strip():
        raise HTTPException(status_code=422, detail="env_content must not be empty")
    if len(body.passphrase) < _ARM_PASSWORD_MIN_PASSPHRASE_LEN:
        raise HTTPException(
            status_code=422,
            detail=f"passphrase must be at least {_ARM_PASSWORD_MIN_PASSPHRASE_LEN} characters",
        )

    target = _REPO_ROOT / ("secrets-ro.7z" if body.tier == "ro" else "secrets-rw.7z")

    import os
    import tempfile

    fd, tmp_name = tempfile.mkstemp(suffix=".fill")
    tmp_path = Path(tmp_name)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(body.env_content)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    cmd: list[str] = [
        _PYTHON, str(_REPO_ROOT / "run.py"),
        "--encrypt", str(tmp_path),
        "-p", "-o", str(target),
    ]
    if body.tier == "ro":
        cmd.append("--ro-password")
    if body.force:
        cmd.append("-f")

    async def _stream() -> AsyncIterator[str]:
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=str(_REPO_ROOT),
                env={**os.environ, "VAULT_PASSWORD": body.passphrase},
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            assert proc.stdout is not None
            async for raw in proc.stdout:
                line = raw.decode("utf-8", errors="replace").rstrip()
                if line:
                    yield "data: " + json.dumps({"type": "out", "msg": line}) + "\n\n"
            await proc.wait()
            if proc.returncode == 0:
                yield "data: " + json.dumps({"type": "done"}) + "\n\n"
            else:
                LOG.warning("run.py --encrypt (arm-via-password) exited %d", proc.returncode)
                yield "data: " + json.dumps({"type": "failed", "msg": f"exit {proc.returncode}"}) + "\n\n"
        except Exception as exc:
            LOG.warning(
                "run.py --encrypt (arm-via-password) invocation failed: %s: %s",
                type(exc).__name__, exc,
            )
            yield "data: " + json.dumps({"type": "failed", "msg": str(exc)}) + "\n\n"
        finally:
            tmp_path.unlink(missing_ok=True)

    return StreamingResponse(
        _stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/purge")
async def vault_purge(body: PurgeBody) -> dict:
    if body.confirm != "PURGE_CONFIRMED":
        raise HTTPException(
            status_code=400,
            detail="Pass {\"confirm\": \"PURGE_CONFIRMED\"} to execute purge",
        )
    keys = _credential_keys()
    purged = 0
    for k in keys:
        try:
            keyring.delete_password(KEYRING_SERVICE, k)
            purged += 1
        except keyring.errors.PasswordDeleteError:
            pass
    try:
        keyring.delete_password(KEYRING_SERVICE, KEYRING_KEYS_SENTINEL)
    except Exception:
        pass
    return {"status": "purged", "credentials_purged": purged}


# ── FORGE-06: vault drag-and-drop archive upload ──────────────────────────────────
# The correct import path for an already-
# encrypted bundle is `.\run.ps1 path\to\secrets-ro.7z` (the "legacy manual-copy flow") --
# this endpoint automates exactly that: it writes the dropped bytes to the same repo-root
# location run.ps1 / vault_reload() already look for, nothing more. It is deliberately NOT
# the ARM VIA PASSWORD path (that path re-encrypts NEW plaintext content the operator
# pastes in; this path accepts an archive that is ALREADY encrypted on another machine).
_SEVEN_ZIP_MAGIC = bytes.fromhex("377ABCAF271C")
_MAX_ARCHIVE_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB -- generous; these credential bundles are tiny


class UploadArchiveBody(BaseModel):
    tier: str
    filename: str
    content_b64: str
    force: bool = False


@router.post("/upload-archive")
async def vault_upload_archive(body: UploadArchiveBody) -> dict:
    """Accept an already-encrypted secrets-ro.7z / secrets-rw.7z dropped in the vault UI
    and write it to the repo-root location run.ps1's own import flow (and /reload,
    /arm-status) already look for. Content arrives base64-encoded in the JSON body
    (consistent with this API's existing zip_b64/png_b64 binary-payload convention) rather
    than a multipart upload, so no new dependency (python-multipart) is required.

    Validates extension, size, and the 7z magic-byte signature before writing anything to
    disk; never overwrites an existing bundle unless force=True (mirrors ARM VIA PASSWORD's
    own overwrite gate, /arm-password's `force` field). The write is atomic (temp file +
    os.replace) so a failed/partial upload can never corrupt an existing good bundle.

    NOTE (documented limitation, not fixed here): a secrets-ro.7z uploaded from another
    machine is only decryptable if THIS machine's config.secrets-ro.local.json key artifact
    matches the one it was armed with -- placing the bytes does not by itself guarantee the
    bundle is usable here. That is an operator/provisioning concern beyond this endpoint.
    """
    if body.tier not in ("ro", "rw"):
        raise HTTPException(status_code=422, detail="tier must be 'ro' or 'rw'")
    if not body.filename.lower().endswith(".7z"):
        raise HTTPException(status_code=422, detail="only .7z archives are accepted")
    try:
        raw = base64.b64decode(body.content_b64, validate=True)
    except Exception:
        raise HTTPException(status_code=422, detail="content_b64 is not valid base64")
    if not raw:
        raise HTTPException(status_code=422, detail="uploaded file is empty")
    if len(raw) > _MAX_ARCHIVE_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"archive exceeds {_MAX_ARCHIVE_UPLOAD_BYTES // (1024 * 1024)} MiB limit",
        )
    if raw[:6] != _SEVEN_ZIP_MAGIC:
        raise HTTPException(status_code=422, detail="not a valid 7z archive (bad magic bytes)")

    target = _REPO_ROOT / f"secrets-{body.tier}.7z"
    if target.exists() and not body.force:
        raise HTTPException(
            status_code=409,
            detail=f"{target.name} already exists — pass force=true to overwrite",
        )

    tmp = target.with_suffix(".7z.tmp")
    try:
        tmp.write_bytes(raw)
        os.replace(tmp, target)  # atomic -- never leaves a partial bundle at the target path
    finally:
        tmp.unlink(missing_ok=True)  # no-op once os.replace has moved it

    next_step = (
        "POST /api/vault/reload to load RO credentials into the keyring."
        if body.tier == "ro"
        else "Use the RW unlock flow (unlock_rw()) to unlock this bundle when needed."
    )
    return {
        "status": "ok",
        "tier": body.tier,
        "target": target.name,
        "bytes": len(raw),
        "detail": f"Wrote {target.name} ({len(raw)} bytes). {next_step}",
    }
