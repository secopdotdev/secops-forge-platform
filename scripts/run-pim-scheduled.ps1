#Requires -Version 5.1
<#
.SYNOPSIS
    Thin wrapper executed daily by the SECOPS-FORGE-PIM-Daily scheduled task.

.DESCRIPTION
    Task action script.  Must NOT be called directly for normal PIM activation
    — use run.ps1 --pim for that.  This wrapper is intentionally minimal:

      0. (pre-flight) Token-cache check via a no-prompt Python probe.  If no
         usable cached account exists, writes a heartbeat (exit 3) and stops
         WITHOUT calling run.py — this prevents the interactive browser-auth
         hang that would otherwise occur on a cache miss in a headless session.
      1. Sources _activate.ps1 to load DPAPI-backed keyring secrets into the
         current session (MSAL token cache is user-DPAPI-scoped — SYSTEM tasks
         and "run whether logged on or not" cannot decrypt it; see pim-schedule.ps1).
      2. Reads schedule config from PimConfig (config.local.toml > config.toml >
         defaults) via a Python probe so settings are consistent regardless of
         whether PIM_SCHEDULE_* env vars were explicitly exported to the session.
      3. Builds the run.py command from those config values.
      4. Runs python run.py --pim [plane flags] --justification "<justification>".
      5. ALWAYS writes a heartbeat JSON (~/.secops-forge/pim-schedule-last-run.json)
         regardless of success or failure — a missing heartbeat is a stale signal.
      6. Exits with run.py's exit code so Task Scheduler's LastTaskResult reflects
         the activation outcome (not the heartbeat-writer's result).

    ROBUSTNESS CONTRACT
    ====================
    The heartbeat write must survive even if run.py crashes or times out.
    ErrorActionPreference is set to Continue (not Stop) after the activation step
    so a heartbeat failure does not mask the original exit code.

    AUTH EXPIRY / SILENT-FAILURE DETECTION
    ========================================
    A run.py exit code != 0 AND a stale heartbeat (age > 26h) both trigger the
    "authentication expired" warning in FORGE and run.ps1 --schedule-status.
    SECURITY: a scheduled run activates privileged roles with no one present.
    Anyone who can run code as this Windows user can use the cached sign-in it
    relies on. Turn it on only on a machine you trust for those roles.

    HEARTBEAT CLI
    =============
    Heartbeat writes use:
        python -m shared.schedule write --exit-code N --roles M --detail STR
    This replaces the former inline python -c "..." form: argv is never subject
    to shell string-interpolation or quoting fragility (apostrophes in $detail
    previously broke the inline string).

    AUTH PROBE
    ==========
    The probe imports shared.auth (not api.pim) to avoid the FastAPI router,
    module-level load_config() call, and other heavy web-stack side effects that
    api/pim.py has at import time.  It reuses the same get_public_app() factory
    and DPAPI token cache that run.py uses, so the cache-hit/miss signal is
    identical to what run.py would find.

    Probe exit-code contract (also printed to stdout for defensive matching):
        AUTH_OK    -- a valid cached token was found; proceed to run.py
        AUTH_NONE  -- no cached account; exit 3, do NOT call run.py
        AUTH_STALE -- account exists but acquire_token_silent returned None;
                      treated as AUTH_NONE (no usable token)
    On probe ERROR (Python not found, import failure, etc.) the wrapper treats
    the probe as a soft pass and still attempts run.py.  A probe import error
    does not introduce the interactive-auth hang because run.py fails fast on
    import errors too; the hang only occurs when MSAL reaches acquire_token_
    interactive, which requires a successful auth-module import first.

.PARAMETER DryRun
    Switch.  Appends --dry-run to the run.py invocation: lists eligible roles
    but activates NOTHING.  Used for the pre-merge verification fire (see locked
    design decisions in the plan).

.EXAMPLE
    # Normal (task scheduler fires this automatically)
    # Not for direct use.

    # Pre-merge / manual dry-run verification
    .\scripts\run-pim-scheduled.ps1 -DryRun

.NOTES
    Managed by scripts/pim-schedule.ps1 (Register action). Task: SECOPS-FORGE-PIM-Daily.
    Python interpreter: <installdir>\python\python.exe if present (installed/
    packaged dist), else .venv\Scripts\python.exe relative to the repo root (dev tree).
    Working directory: set to repo root by the scheduled task action.
#>
param(
    [switch] $DryRun
)

# ---- Durable transcript (unattended Task Scheduler output must survive) ------
# This wraps the ENTIRE existing body -- including its own inner try/catch/finally
# (the heartbeat writer) -- in a new OUTER try/finally, so Stop-Transcript fires
# after the heartbeat write, never before or in place of it. Verified before
# wrapping: _activate.ps1 (sourced below) -> set-host.py --activate only ever
# emits `$env:KEY = "value"` ASSIGNMENT statements via Invoke-Expression --
# PowerShell assignment expressions produce no host output, so the transcript
# does not capture secret values from that path. No other line in this script
# echoes a credential value.
$_logDir = Join-Path $env:USERPROFILE '.secops-forge\logs'
$_transcriptStarted = $false
try {
    New-Item -ItemType Directory -Path $_logDir -Force -ErrorAction SilentlyContinue | Out-Null
    $_transcriptPath = Join-Path $_logDir ("run-pim-scheduled-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    Start-Transcript -Path $_transcriptPath -Append | Out-Null
    $_transcriptStarted = $true
} catch {
    # Non-fatal -- the scheduled run must proceed even if the transcript cannot start.
}

try {

# Use Continue, not Stop, as the global preference so the heartbeat write in the
# finally block is not skipped by a non-terminating error during activation.
$ErrorActionPreference = 'Continue'

# ── Resolve repo root and Python interpreter ───────────────────────────────────
# run-pim-scheduled.ps1 lives in scripts\ — repo root is one level up.
# Dev tree: interpreter is .venv\Scripts\python.exe under the repo root.
# Installed (packaged) dist: scripts\ lives under <installdir>\toolkit\, and the
# bundled interpreter is <installdir>\python\python.exe — one level ABOVE the
# repo root, sibling to toolkit\, not inside it. Detect installed mode first;
# fall back to the dev-tree .venv path so this script still works uninstalled.
#
# Provenance check (not just Test-Path existence): only trust the sibling
# python.exe when $RepoRoot's own directory name is literally "toolkit" —
# the layout package.ps1 always produces. A bare Test-Path would silently
# trust any stray python.exe left at that sibling path (e.g. a prior/broken
# install one level up), which then runs unattended with a live DPAPI token
# cache against real privileged Azure roles — this script never prompts, so
# a wrong interpreter has no chance to be caught interactively.
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$DevVenvPy   = Join-Path $RepoRoot '.venv\Scripts\python.exe'
$InstalledPy = $null
if ((Split-Path $RepoRoot -Leaf) -eq 'toolkit') {
    $candidate = Join-Path (Split-Path $RepoRoot -Parent) 'python\python.exe'
    if (Test-Path $candidate) { $InstalledPy = $candidate }
}
$VenvPy = if ($InstalledPy) { $InstalledPy } else { $DevVenvPy }
Write-Host "[pim-sched] Using interpreter: $VenvPy" -ForegroundColor Cyan
$RunPy    = Join-Path $RepoRoot 'run.py'
$ActivateScript = Join-Path $RepoRoot '_activate.ps1'

# Set PYTHONPATH so both the auth probe and the heartbeat CLI resolve shared.*
# modules regardless of the current working directory (Task Scheduler may set
# a different cwd from the repo root).
$env:PYTHONPATH = if ($env:PYTHONPATH) { "$RepoRoot;$env:PYTHONPATH" } else { $RepoRoot }

# ── Initialise exit tracking ───────────────────────────────────────────────────
$rc     = 1        # default: assume failure until proven otherwise
$detail = ''

# ── Step 1: Source _activate.ps1 (BEFORE the probe — probe needs AZURE_CLIENT_ID) ──
# _activate.ps1 exports AZURE_TENANT_ID, AZURE_CLIENT_ID, FALCON_RO_*, etc.
# It does NOT export PIM_SCHEDULE_* tunables (those are config, not keyring secrets).
if (Test-Path $ActivateScript) {
    try {
        . $ActivateScript
    } catch {
        # Activation failure is not fatal; log and continue.
        $detail = "activate warning: $_"
        Write-Warning "[pim-sched] _activate.ps1 warning: $_"
    }
} else {
    Write-Warning "[pim-sched] _activate.ps1 not found at $ActivateScript — credentials may be missing."
    $detail = "activate-not-found"
}

# ── Step 2: Token-cache pre-flight probe (no-prompt; BEFORE the try block) ────
# The probe is placed outside the try/finally to prevent the finally block
# (heartbeat writer) from firing twice when we exit early with code 3.
# In PowerShell, exit inside a try fires the finally — placing the probe here
# avoids that double-write.
#
# Probe approach: import shared.auth directly (not api.pim) to skip the FastAPI
# router, module-level load_config() call, and other heavy web-stack side effects
# in api/pim.py.  The same get_public_app() factory and DPAPI token cache are
# used, so the cache-hit/miss signal is identical to what run.py would find.
#
# On probe ERROR (Python missing, import failure): soft-pass — still attempt
# run.py.  A probe import error does not reintroduce the interactive-auth hang
# because that hang requires a successful MSAL import AND a cache-miss result;
# if the import itself fails, run.py will fail fast on the same import error
# rather than hanging on acquire_token_interactive.
$probeScript = @'
import sys, os
sys.path.insert(0, sys.argv[1])
try:
    from shared.auth import get_public_app
    from shared.config import load as load_config
except ImportError as e:
    print("AUTH_ERROR:" + str(e))
    sys.exit(2)

tenant_id  = os.environ.get("AZURE_TENANT_ID") or "organizations"
client_id  = os.environ.get("AZURE_CLIENT_ID", "")
graph_scope = "https://graph.microsoft.com/.default"

try:
    cfg = load_config()
    app = get_public_app(tenant_id, client_id, cfg)
    accounts = app.get_accounts()
    if not accounts:
        print("AUTH_NONE")
        sys.exit(0)
    result = app.acquire_token_silent([graph_scope], account=accounts[0])
    if result and "access_token" in result:
        print("AUTH_OK")
    else:
        print("AUTH_STALE")
except Exception as e:
    print("AUTH_ERROR:" + str(e))
    sys.exit(2)
'@

$probeStatus = 'AUTH_ERROR'  # default: treat missing output as soft-pass
# fix-070: PowerShell 5.1 does not escape embedded double-quotes when
# marshalling a multi-line string into argv for a non-PS executable, so
# `python.exe -c $probeScript` mangles the probe's own quote characters
# (observed: `os.environ.get(AZURE_CLIENT_ID, ")` -> unterminated string
# literal). Writing the script to a temp .py file and invoking it by path
# avoids argv quoting entirely. Cleanup runs in `finally` so the temp file
# is removed on every exit path (probe success, AUTH_ERROR soft-pass, or an
# invocation exception).
$probeScriptPath = Join-Path $env:TEMP "pim-probe-$([guid]::NewGuid().ToString('N')).py"
try {
    Set-Content -Path $probeScriptPath -Value $probeScript -Encoding UTF8 -NoNewline
    $probeOut = & $VenvPy -W ignore $probeScriptPath $RepoRoot 2>$null
    if ($probeOut) {
        # Take the last non-empty line for defensive matching (MSAL may emit
        # log lines before the status token if WARNING/INFO logging is enabled).
        $lastLine = ($probeOut -split "`n" | Where-Object { $_.Trim() -ne '' } | Select-Object -Last 1).Trim()
        if ($lastLine -match 'AUTH_OK|AUTH_NONE|AUTH_STALE|AUTH_ERROR') {
            $probeStatus = $lastLine -replace ':.*', ''  # strip detail after colon
        }
    }
} catch {
    Write-Warning "[pim-sched] Auth probe invocation failed (soft pass): $_"
    $probeStatus = 'AUTH_ERROR'
} finally {
    if (Test-Path $probeScriptPath) {
        Remove-Item -Path $probeScriptPath -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "[pim-sched] Auth probe result: $probeStatus" -ForegroundColor Cyan

if ($probeStatus -eq 'AUTH_NONE' -or $probeStatus -eq 'AUTH_STALE') {
    $noTokenDetail = "no usable token cache - run .\run.ps1 --pim once interactively to bootstrap"
    Write-Warning "[pim-sched] $noTokenDetail"
    # Write heartbeat with exit code 3 (no token cache) then exit immediately.
    # This block is OUTSIDE the try/finally so the finally heartbeat writer does
    # NOT fire again after this exit.
    try {
        & $VenvPy -m shared.schedule write --exit-code 3 --roles 0 --detail $noTokenDetail 2>&1 | Out-Null
    } catch {
        Write-Warning "[pim-sched] Heartbeat write (no-token) failed (non-fatal): $_"
    }
    exit 3
}
# AUTH_OK or AUTH_ERROR (soft pass) — fall through to run.py below.

try {
    # ── Step 3: Read schedule config via PimConfig ─────────────────────────────
    # Values come from shared.config.pim_schedule_probe_values(): it loads .env (bootstrap) and applies the OD-13 precedence.
    $configJson = & $VenvPy -c @"
import sys, json
sys.path.insert(0, r'$RepoRoot')
from shared.config import pim_schedule_probe_values
print(json.dumps(pim_schedule_probe_values()))
"@
    if ($LASTEXITCODE -ne 0 -or -not $configJson) {
        throw "Failed to read PimConfig — Python probe exited $LASTEXITCODE"
    }
    $cfg = $configJson | ConvertFrom-Json
    $justification = $cfg.justification
    $planes        = $cfg.planes

    # ── Step 4: Build run.py arguments ────────────────────────────────────────
    # --no-interactive is mandatory here: this script runs unattended under
    # Task Scheduler with no renderable session. Without it, a stale MSAL
    # cache falls through to acquire_token_interactive (browser popup) and
    # hangs indefinitely instead of failing fast (fix-064).
    $pyArgs = @('run.py', '--pim', '--justification', $justification, '--no-interactive')

    switch ($planes.ToLower()) {
        'entra' { $pyArgs += '--no-arm'   }
        'arm'   { $pyArgs += '--no-entra' }
        # 'both'  → no extra flags (both planes active by default)
    }

    if ($DryRun) {
        $pyArgs += '--dry-run'
    }

    # ── Step 5: Run PIM activation ────────────────────────────────────────────
    Write-Host "[pim-sched] Running: python $($pyArgs -join ' ')" -ForegroundColor Cyan
    & $VenvPy @pyArgs
    $rc = $LASTEXITCODE

    # Real per-role count from the results file azure-pim-requestor.py just
    # wrote (fix-066) — replaces the previously-hardcoded --roles 0, which
    # meant the heartbeat/WebUI could never show how many roles a scheduled
    # run actually touched, success or failure. Best-effort: a read failure
    # falls back to 0 rather than breaking the heartbeat write below.
    $roleCount = 0
    try {
        $roleCountOut = & $VenvPy -c @"
import sys
sys.path.insert(0, r'$RepoRoot')
from shared.schedule import read_last_run_results
data = read_last_run_results()
print(len(data['results']) if data and isinstance(data.get('results'), list) else 0)
"@ 2>$null
        if ($roleCountOut -match '^\d+$') { $roleCount = [int]$roleCountOut }
    } catch {
        Write-Warning "[pim-sched] Could not read last-run role count (non-fatal): $_"
    }

    $interpTag = if ($InstalledPy) { 'installed' } else { 'dev-venv' }
    if ($rc -eq 0) {
        $detail = "planes=$planes dry_run=$($DryRun.IsPresent) py=$interpTag"
        Write-Host "[pim-sched] PIM activation completed (exit $rc, $roleCount role(s))." -ForegroundColor Green
    } else {
        $detail = "planes=$planes dry_run=$($DryRun.IsPresent) py=$interpTag exit=$rc"
        Write-Warning "[pim-sched] PIM activation returned exit code $rc ($roleCount role(s) processed)."
    }

} catch {
    # Unexpected error (e.g. Python not found, script missing).
    $rc     = if ($rc -ne 0) { $rc } else { 2 }
    $detail = "fatal: $_"
    Write-Error "[pim-sched] Fatal error: $_"

} finally {
    # ── Step 6: Write heartbeat (ALWAYS — even on failure) ────────────────────
    # The heartbeat is the primary stale-detection signal.  Its absence within
    # 26 hours triggers a loud FORGE / run.ps1 warning (auth expiry or task
    # not running).  Do NOT let a heartbeat-writer failure change the exit code.
    #
    # The new CLI form passes $detail as a separate argv element — no Python
    # string interpolation, no apostrophe/quoting fragility.
    $hbDetail = if ($detail) { $detail } else { "exit=$rc" }
    try {
        & $VenvPy -m shared.schedule write --exit-code $rc --roles $roleCount --detail $hbDetail 2>&1 | Out-Null
    } catch {
        Write-Warning "[pim-sched] Heartbeat write failed (non-fatal): $_"
    }
}

# ── Exit with run.py's exit code ──────────────────────────────────────────────
# Task Scheduler reads LastTaskResult from this exit code.
# 0 = success; non-zero = failed (surfaces in Get-ScheduledTaskInfo + FORGE status).
exit $rc

} finally {
    if ($_transcriptStarted) { try { Stop-Transcript | Out-Null } catch {} }
}
