#Requires -Version 5.1
<#
.SYNOPSIS
    Single entry-point bootstrap for the EDR SIEM Tools repository.

.DESCRIPTION
    1. Locates Python 3.11+  (py launcher -> version flags -> PATH -> registry -> common dirs)
    2. Creates .venv if missing
    3. Activates the virtual environment via Activate.ps1
    4. Upgrades pip  (python -m pip install --upgrade pip)
    5. Delegates all remaining work to run.py (requirements, secrets,
       env-var validation, network checks, optional PIM activation)

    Default (no-arg) behaviour:
    - Auto-detects secrets-ro.7z (or legacy .env.7z) in the repo root.
    - secrets-ro.7z decrypts zero-touch -- no password needed (embedded derived key).
    - Legacy .env.7z prompts for vault password via Read-Host (masked input),
      or skips the prompt if VAULT_PASSWORD is already set.
    - Stores credentials: non-secret config via setx into HKCU\Environment;
      secrets into the OS keyring (DPAPI-protected).
    - Deletes the archive from the repo root once import is verified (not if sourced
      from an explicit path outside the repo root).

    All remaining arguments are forwarded verbatim to run.py.

    Run  .\run.ps1 -Help  (or  --help / -h)  for the full usage guide.

.EXAMPLE
    .\run.ps1
    Auto-detect secrets-ro.7z, import credentials, validate environment.

.EXAMPLE
    .\run.ps1 ..\creds\secrets-ro.7z
    Import from an explicit path (archive is NOT deleted).

.EXAMPLE
    .\run.ps1 --pim --justification "SOC investigation #1234"
    Bootstrap + activate all eligible Azure PIM roles.

.EXAMPLE
    .\run.ps1 --pim --dry-run
    Bootstrap + list eligible PIM roles without activating them.
#>
param(
    [Alias('h')]
    [switch] $Help
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---- Durable transcript (bootstrap/PIM output must survive window close) -----
# Start-Transcript does NOT capture SecureString input by design (PowerShell
# masks Read-Host -AsSecureString prompts) -- the VAULT_PASSWORD prompt below
# stays unrecorded in plaintext. Wrapped in try/catch: a locked/unwritable log
# dir must never block bootstrap. Wrapping the whole remaining body in
# try/finally (below) ensures Stop-Transcript fires on every exit path,
# including the many `exit N` calls scattered through this script.
# $_transcriptStarted gates the Stop in finally: if Start-Transcript itself
# threw (e.g. a transcript is already running in this runspace), Stop-Transcript
# must NOT run here -- it would stop someone else's (e.g. a parent script's)
# transcript instead of ours.
$_logDir = Join-Path $env:USERPROFILE '.secops-forge\logs'
$_transcriptStarted = $false
try {
    New-Item -ItemType Directory -Path $_logDir -Force -ErrorAction SilentlyContinue | Out-Null
    $_transcriptPath = Join-Path $_logDir ("run-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    Start-Transcript -Path $_transcriptPath -Append | Out-Null
    $_transcriptStarted = $true
} catch {
    # Non-fatal -- bootstrap must proceed even if the transcript cannot start.
}

try {

# Collect all remaining arguments via the automatic $args, NOT a
# [Parameter(ValueFromRemainingArguments)] param. A [Parameter()]-attributed param
# promotes this script to an ADVANCED function, which auto-adds the common parameters
# (-ErrorAction / -OutVariable / -PipelineVariable / ...). PowerShell then prefix-matches
# one-letter flags like -e/-o/-p to those common params and rejects them as ambiguous
# BEFORE the script body runs. Using $args keeps this a SIMPLE function (no common
# params), so the short forms -e/-o/-p/-f AND the long forms --encrypt/--out/--password/
# --force/--pim all pass straight through to run.py untouched.
[string[]] $RunArgs = $args

$RepoRoot = $PSScriptRoot
$VenvDir  = Join-Path $RepoRoot '.venv'
$VenvPy   = Join-Path $VenvDir  'Scripts\python.exe'
$VenvAct  = Join-Path $VenvDir  'Scripts\Activate.ps1'
$RunPy    = Join-Path $RepoRoot 'run.py'

# ---- Utility functions -------------------------------------------------------
function Write-Tag ([string]$Tag, [string]$Msg) { Write-Host "[$Tag] $Msg" }

# ---- Installed-tree detection (fix-101) --------------------------------------
# This script is the DEV bootstrap: find a system Python, build .venv, pip install.
# Run from inside an INSTALLED tree ({app}\toolkit) that is actively harmful. The
# installed layout is {app}\python\ (a fully provisioned runtime, ~437 packages
# installed offline at setup time) beside {app}\toolkit\ (this script). Left to its
# own devices the interpreter probe below ignores that sibling entirely, finds the
# Windows Store Python, and creates {app}\toolkit\.venv containing nothing but pip --
# which then SHADOWS the good runtime. Compounded by run.py's installed-mode skip
# (it honours an inherited SECOPS_INSTALLED=1 from START-SHELL.ps1 / RUN-BOOTSTRAP.bat
# and declines to pip install), the result is the empty-venv ModuleNotFoundError that
# fix-101 records.
#
# Detection is by LAYOUT (a sibling python\python.exe), not by the SECOPS_INSTALLED env
# var: the env var describes how the shell was launched and is trivially inherited into
# the wrong context, whereas the sibling runtime either exists on disk or does not.
$BundledPy       = Join-Path (Split-Path -Parent $RepoRoot) 'python\python.exe'
$IsInstalledTree = Test-Path $BundledPy

if ($IsInstalledTree) {
    Write-Tag 'INFO' 'Installed tree detected -- using the bundled runtime (no .venv).'
    Write-Tag 'INFO' "        Python : $BundledPy"
    # Every downstream call site (heartbeat probe, query_runner CLI, run.py itself) goes
    # through $VenvPy, so re-pointing this one handle is the whole fix.
    $VenvPy = $BundledPy
    # The dependencies really are pre-installed here, so run.py's skip is CORRECT in this
    # context -- assert it explicitly rather than depending on what the parent shell
    # happened to export. run.py re-verifies by importing, so a lie here is caught.
    $env:SECOPS_INSTALLED = '1'

    # A .venv from a previous run of this script (before this guard existed) still
    # shadows the bundled runtime for anyone who activates it by hand. Flag it loudly;
    # do not delete it unasked -- removing a directory the operator may have populated
    # is not this script's call.
    if (Test-Path $VenvDir) {
        Write-Tag 'WARN' "A stale .venv exists at $VenvDir and is NOT used by this script."
        Write-Tag 'WARN' '        It was almost certainly created by an older run.ps1 and is empty.'
        Write-Tag 'WARN' "        Safe to delete:  Remove-Item -Recurse -Force '$VenvDir'"
    }
}


function _TestPy ([string]$Cmd, [string[]]$CmdArgs = @()) {
    # Returns $true iff Cmd (name on PATH or absolute path) runs as Python 3.11+.
    # [string[]] type constraint on $CmdArgs is required: a 1-element array from an
    # unconstrained if/else collapses to a scalar string; splatting a string enumerates
    # it character-by-character (py.exe receives '-' then '3' instead of '-3', triggering
    # a stdin REPL hang that exits 0 on EOF -- a false-success). Forcing [string[]] keeps
    # each token intact. (PowerShell single-element splat.)
    if ($Cmd -notmatch '[\\/]') {
        if (-not (Get-Command $Cmd -ErrorAction SilentlyContinue)) { return $false }
    } elseif (-not (Test-Path $Cmd -ErrorAction SilentlyContinue)) {
        return $false
    }
    [string[]] $probe = $CmdArgs + @('-c', 'import sys; raise SystemExit(0 if sys.version_info >= (3,11) else 1)')
    # Capture stderr instead of discarding it (A1): a candidate that EXISTS but errors
    # (broken install, missing DLL, wrong arch) otherwise fails silently. We keep the
    # bool return contract intact and stash the reason in $script:_LastPyErr so the final
    # "Python not found" block can surface the real interpreter error for diagnosability.
    try { $_out = (& $Cmd @probe 2>&1 | Out-String) } catch { $script:_LastPyErr = "${Cmd}: $_"; return $false }
    if ($LASTEXITCODE -ne 0) {
        $_t = $_out.Trim()
        if ($_t) { $script:_LastPyErr = "$Cmd $($CmdArgs -join ' '): $_t" }
        return $false
    }
    return $true
}

function Show-Help {
    # Nested helpers keep all Write-Host calls in one place
    function hdr ([string]$t) { Write-Host "`n  $t" -ForegroundColor Cyan }
    function row ([string]$l, [string]$r = '') {
        if ($r) {
            Write-Host -NoNewline ("    {0,-36}" -f $l) -ForegroundColor White
            Write-Host " $r" -ForegroundColor Gray
        } else {
            Write-Host "    $l" -ForegroundColor Gray
        }
    }
    function code ([string]$s) { Write-Host "    $s" -ForegroundColor Yellow }
    function note ([string]$s) { Write-Host "    $s" -ForegroundColor DarkGray }
    function ok   ([string]$s) { Write-Host "    $s" -ForegroundColor Green }
    function warn ([string]$s) { Write-Host "`n    !! $s" -ForegroundColor Magenta }

    Write-Host ''
    Write-Host '  ============================================================' -ForegroundColor DarkCyan
    Write-Host '   EDR n'' SIEM Tools  --  Bootstrap Launcher                  ' -ForegroundColor Cyan
    Write-Host '   run.ps1 + run.py  |  PowerShell 5.1+  |  Python 3.11+      ' -ForegroundColor DarkCyan
    Write-Host '  ============================================================' -ForegroundColor DarkCyan

    hdr 'SYNOPSIS'
    note '  One command that fully prepares the toolkit on a new machine:'
    note '  detects Python 3.11+, creates a virtual environment, installs all'
    note '  dependencies, decrypts and loads credentials into the OS keyring'
    note '  (DPAPI-protected), validates the environment, and optionally activates'
    note '  Azure PIM (just-in-time admin) roles -- all in one step.'

    hdr 'USAGE'
    code '  .\run.ps1 [<archive.7z>] [--pim [flags]] [-Help]'
    code '  .\run.ps1 kql <file.kql> [--backend sentinel|defender|both|fallback] [--timespan 1d] [-v]'
    code '  .\run.ps1 -e|--encrypt <file> [-o|--out <path>] [-p|--password] [-f|--force]'

    hdr 'POSITIONAL ARGUMENT'
    row '<archive.7z>' 'Optional. Path to a credential archive.'
    row ''            'If omitted, auto-detects secrets-ro.7z (or legacy .env.7z) in repo root.'
    row ''            'Archives in the REPO ROOT are deleted after verified import.'
    row ''            'Archives from ANY OTHER PATH are left in place.'

    hdr 'FLAGS (run.ps1)'
    row '-Help, -h, --help'              'Show this help and exit.'
    row '--setup-schedule [HH:MM]'       'Register the daily PIM activation task (default: 07:00 or PIM_SCHEDULE_TIME).'
    row '--remove-schedule'              'Unregister the daily PIM activation task.'
    row '--schedule-status'              'Show daily PIM task registration + heartbeat status.'

    hdr 'FLAGS (forwarded to run.py / azure-pim-requestor.py)'
    row '--pim'                     'Activate Azure PIM roles after bootstrap completes.'
    row '--dry-run'                 'With --pim: list eligible roles without activating.'
    row '--justification TEXT'      'With --pim: business justification string (audited log).'
    row '--device-code'             'With --pim: device-code flow for headless / SSH machines.'
    row '--no-entra'                'With --pim: skip Entra ID directory roles.'
    row '--no-arm'                  'With --pim: skip Azure subscription (ARM) roles.'
    row '--tenant-ids GUID[,GUID]'  'With --pim: explicit comma-separated tenant GUIDs.'
    row '--client-id GUID'          'With --pim: explicit app registration client ID.'
    row '--no-verify-ssl'           'Disable TLS verification (last resort only).'
    row '--ca-bundle PATH'          'Explicit Zscaler / corporate CA certificate path.'
    row '--proxy URL'               'HTTPS proxy (e.g. http://proxy.corp.local:8080).'
    row '-v / --verbose'            'With --pim: debug-level PIM operation logging.'

    hdr 'ENCRYPT / RE-PACKAGE CREDENTIALS  (admin)'
    note '  After editing a decrypted plaintext env file, re-encrypt it into a'
    note '  distributable bundle. Long and one-letter flags are interchangeable.'
    Write-Host ''
    row '-e, --encrypt <file>' 'Plaintext env file to encrypt (selects encrypt mode).'
    row '-o, --out <path>'     'Output archive. Default: secrets-ro.7z (or .env.7z with -p).'
    row '-p, --password'       'Password-protected archive (prompted here, twice). Else zero-touch RO.'
    row '-f, --force'          'Overwrite an existing output archive.'
    Write-Host ''
    note '  Tiers:'
    note '    (default)  zero-touch RO -> secrets-ro.7z, embedded derived key, decrypts'
    note '               with NO password. Interactive *_RW_* keys are REFUSED here.'
    note '    -p         password-protected -> .env.7z (or -o secrets-rw.7z for write creds).'
    note '  Never prints secret values; reminds you to delete the plaintext afterward.'
    Write-Host ''
    Write-Host '    # Re-pack the read-only bundle after editing plaintext secrets' -ForegroundColor DarkGray
    code '  .\run.ps1 -e secrets.env'
    code '  .\run.ps1 --encrypt secrets.env --out secrets-ro.7z --force'
    Write-Host ''
    Write-Host '    # Build a password-protected write-tier bundle' -ForegroundColor DarkGray
    code '  .\run.ps1 -e rw-secrets.env -p -o secrets-rw.7z'

    hdr 'BOOTSTRAP SEQUENCE'
    ok  '  1.  Detect Python 3.11+'
    note '      Search order:'
    note '        a) py --list-paths  -> newest registered 3.11+ install (full exe path)'
    note '        b) py -3.14 / -3.13 / -3.12 / -3.11  (version-specific launcher flag)'
    note '        c) python3.14 / python3.13 / python3.12 / python3.11 / python3  (PATH)'
    note '        d) Windows registry  HKCU\...\PythonCore\3.x\InstallPath'
    note '                             HKLM\...\PythonCore\3.x\InstallPath  (64 + WOW64)'
    note '        e) Common install dirs (newest first):'
    note '              %LOCALAPPDATA%\Programs\Python\Python3XX\python.exe'
    note '              %ProgramFiles%\Python3XX\python.exe'
    note '              %LOCALAPPDATA%\Microsoft\WindowsApps\python3.XX.exe  (Windows Store)'
    note '              C:\Python3XX\python.exe'
    note '        f) Generic python / python3 on PATH  (last resort)'
    ok  '  2.  Create .venv  (if missing)              python -m venv .venv'
    ok  '  3.  Activate .venv                          .venv\Scripts\Activate.ps1'
    ok  '  4.  Upgrade pip                             python -m pip install --upgrade pip'
    note '      --- remaining steps handled by run.py ---'
    ok  '  5.  Install dependencies                    pip install -r requirements.txt'
    ok  '  6.  Decrypt secrets-ro.7z                   zero-touch (embedded derived key)'
    ok  '  7.  Load RO credentials          ->  DPAPI OS keyring  (persistent, encrypted)'
    ok  '  8.  Load non-secret config       ->  HKCU\Environment via setx  (persistent)'
    ok  '  9.  Generate _activate.ps1 / _activate.sh'
    ok  ' 10.  Validate environment         ->  green ticks / fix hints per service'
    ok  ' 11.  [Optional] Activate PIM roles when --pim was passed'

    hdr 'CREDENTIAL ARCHIVES  (two-tier self-contained bundles)'
    Write-Host '    Two archive files ship separately from the codebase:' -ForegroundColor White
    Write-Host ''
    Write-Host '    secrets-ro.7z' -ForegroundColor White -NoNewline
    Write-Host '  --  Read-only credentials + tenant/workspace config' -ForegroundColor Gray
    note '      Decrypts ZERO-TOUCH -- no password needed.'
    note '      Contains: API keys, tenant IDs, workspace IDs, base URLs.'
    note '      Loaded into: DPAPI OS keyring after import (never stored in plaintext).'
    note '      Drop in the repo root; bootstrap deletes it after a verified import.'
    Write-Host ''
    Write-Host '    secrets-rw.7z' -ForegroundColor White -NoNewline
    Write-Host '  --  Write/destructive credentials' -ForegroundColor Gray
    note '      Passphrase-prompted ON DEMAND by the individual IR scripts.'
    note '      Contains: contain, isolate, disable, bulk-close, IOC push credentials.'
    note '      Held in process memory only -- NEVER written to disk or the keyring.'
    Write-Host ''
    note '  Legacy .env.7z is still accepted (prompts for vault password at run.ps1 level).'
    note '  Ask your team lead to regenerate in the two-tier format if you have the old one.'

    hdr 'QUICK EXAMPLES'
    Write-Host '    # New machine -- first-time setup' -ForegroundColor DarkGray
    code '  .\run.ps1'
    note '  Finds Python, creates venv, installs deps, decrypts secrets-ro.7z, validates.'
    Write-Host ''
    Write-Host '    # Import credentials from a path outside the repo (archive not deleted)' -ForegroundColor DarkGray
    code '  .\run.ps1 ..\creds\secrets-ro.7z'
    Write-Host ''
    Write-Host '    # Bootstrap + immediately activate all eligible Azure PIM roles' -ForegroundColor DarkGray
    code '  .\run.ps1 --pim --justification "SOC shift start"'
    Write-Host ''
    Write-Host '    # See your eligible PIM roles without activating them' -ForegroundColor DarkGray
    code '  .\run.ps1 --pim --dry-run'
    Write-Host ''
    Write-Host '    # PIM on an SSH / headless machine (no browser)' -ForegroundColor DarkGray
    code '  .\run.ps1 --pim --device-code --justification "Runbook automation"'
    Write-Host ''
    Write-Host '    # Skip Entra directory roles, activate only Azure resource roles' -ForegroundColor DarkGray
    code '  .\run.ps1 --pim --no-entra --justification "ARM only"'
    Write-Host ''
    Write-Host '    # Load credentials into your current shell after bootstrap' -ForegroundColor DarkGray
    code '  . .\_activate.ps1           # PowerShell  (run at start of every session)'
    code '  source ./_activate.sh       # bash / zsh  (WSL, Git Bash)'
    note '  Non-secret config persists via setx; only secrets need the activation step.'
    Write-Host ''
    Write-Host '    # Run run.py help directly (venv must be active)' -ForegroundColor DarkGray
    code '  . .\.venv\Scripts\Activate.ps1'
    code '  python run.py --help'
    Write-Host ''
    Write-Host '    # Run a KQL threat-hunt file against Sentinel (CSV auto-named to output/)' -ForegroundColor DarkGray
    code '  .\run.ps1 kql threat-hunting\my-hunt.kql'
    Write-Host ''
    Write-Host '    # Dry-run: preview what would execute without querying' -ForegroundColor DarkGray
    code '  .\run.ps1 kql threat-hunting\my-hunt.kql --dry-run'
    Write-Host ''
    Write-Host '    # Hunt with verbose output and a 7-day window, pipe CSV to stdout' -ForegroundColor DarkGray
    code '  .\run.ps1 kql threat-hunting\my-hunt.kql --timespan 7d --stdout -v'
    Write-Host ''
    Write-Host '    # Fallback: try Sentinel first, then Defender XDR if Sentinel returns no rows' -ForegroundColor DarkGray
    code '  .\run.ps1 kql threat-hunting\my-hunt.kql --backend fallback -v'
    Write-Host ''
    Write-Host '    # Get kql-run help' -ForegroundColor DarkGray
    code '  .\run.ps1 kql --help'

    hdr 'KEY ENVIRONMENT VARIABLES'
    note '  RO tier -- loaded from secrets-ro.7z, stored in DPAPI keyring:'
    row '    AZURE_TENANT_ID'                  'Primary Entra tenant GUID'
    row '    AZURE_CLIENT_ID'                  'Custom public-client PIM app (NOT first-party)'
    row '    AZURE_SUBSCRIPTION_ID'            'Subscription GUID (Sentinel REST)'
    row '    DEFENDER_TENANT_ID'               'Entra tenant for Defender/Graph (-> AZURE_TENANT_ID)'
    row '    DEFENDER_RO_CLIENT_ID / _SECRET'  'Defender read-only app credentials'
    row '    SENTINEL_WORKSPACE_ID'            'Log Analytics workspace GUID'
    row '    SENTINEL_RESOURCE_GROUP'          'Sentinel workspace resource group'
    row '    FALCON_RO_CLIENT_ID / _SECRET'    'CrowdStrike read-only OAuth2 credentials'
    row '    FALCON_CLOUD'                     'us-1 | us-2 | eu-1 | us-gov-1'
    row '    NETBOX_URL / NETBOX_RO_API_KEY'   'NetBox base URL + read-only token'
    row '    MAIL_CLIENT_ID / _SECRET'         'Graph mail-send app (Mail.Send + Mail.ReadWrite)'
    row '    MAIL_SENDER_UPN'                  'Mailbox to send from (e.g. soc@corp.com)'
    note ''
    note '  RW tier -- unlocked from secrets-rw.7z on-demand (memory only, never keyring):'
    row '    DEFENDER_RW_CLIENT_ID / _SECRET'  'Defender write-scope (Alert.ReadWrite, Machine.Isolate)'
    row '    FALCON_RW_CLIENT_ID / _SECRET'    'CrowdStrike write-scope (contain, IOC push)'
    row '    GRAPH_RW_CLIENT_ID / _SECRET'     'Graph write-scope (User.EnableDisableAccount.All)'
    note ''
    note '  Full reference: env-template.env, ro-template.env and rw-template.env'

    hdr 'TROUBLESHOOTING'
    warn 'Python not found / version too old'
    note '  Install Python 3.13 (recommended):'
    code '  winget install Python.Python.3.13'
    note '  Or download from https://python.org  (check Add to PATH + Register with py launcher)'
    note '  Verify all registered installs:'
    code '  py --list-paths'
    note '  Minimum supported: Python 3.11   (3.13+ strongly recommended)'

    warn 'Credentials missing / keyring errors after bootstrap'
    note '  Re-run the bootstrap -- it is fully idempotent:'
    code '  .\run.ps1'
    note '  Inspect stored secret keys:'
    code "  python -c `"import keyring; print(keyring.get_password('secops-forge','__keys__'))`""

    warn '[SKIP] for every hunt in the notebook'
    note '  Credentials are not loaded in your current shell. Source the activation script:'
    code '  . .\_activate.ps1'

    warn 'SSL: CERTIFICATE_VERIFY_FAILED  (TLS-inspecting proxy)'
    note '  Get the proxy root CA (PEM) and add it to the Windows trust store, or point the CA variables at it:'
    code '  $env:REQUESTS_CA_BUNDLE = "C:\path\to\proxy-root-ca.pem"'

    warn 'AADSTS65002 -- PIM delegated scopes denied'
    note '  AZURE_CLIENT_ID must be a CUSTOM public-client app, not a Microsoft first-party ID.'
    note '  Required admin-consented Graph scopes on your custom app:'
    note '    RoleEligibilitySchedule.ReadWrite.Directory'
    note '    RoleManagement.ReadWrite.Directory'
    note '  See README.md and docs\api-permissions.md for app registration and permissions.'

    warn 'AADSTS70043 -- ARM token expired (24 h re-auth)'
    note '  Conditional Access sign-in-frequency policy requires re-auth. Run:'
    code '  az login --tenant <your-tenant-id>'
    note '  Do NOT add --scope (triggers the first-party restriction -- AADSTS65002).'

    warn 'Bootstrap hangs or prompt never appears'
    note '  Never run run.ps1 via run_in_background or from a non-interactive context.'
    note '  Read-Host -AsSecureString requires a live terminal. Complete all interactive'
    note '  auth BEFORE any background / concurrent steps.'

    warn 'py7zr / keyring / other import errors'
    code '  pip install -r requirements.txt'

    warn 'Jupyter kernel crashes on startup'
    code '  pip install --upgrade ipykernel jupyter'
    code '  python -m ipykernel install --user'

    hdr 'DOCUMENTATION FILES'
    row '  README.md'               'Install, run, add a task, permissions, live-test status'
    row '  docs\api-permissions.md' 'API permissions per task'
    Write-Host ''
    Write-Host ''
}

# ---- Early-exit: help --------------------------------------------------------
if ($Help -or $RunArgs -contains '--help') {
    Show-Help
    exit 0
}

# ---- Early-exit: schedule management ----------------------------------------
# These three flags are handled entirely in PowerShell and never forwarded to
# run.py.  They need $RepoRoot (set at line 62) but do NOT need the venv or
# Python — $VenvPy may not yet exist when these run.
$_SchedScript = Join-Path $RepoRoot 'scripts\pim-schedule.ps1'

if ($RunArgs -contains '--setup-schedule') {
    # Peek at the token immediately after the flag; if it looks like HH:MM use
    # it, otherwise fall back to PIM_SCHEDULE_TIME env var, then the config
    # default "07:00" (matching PimConfig.schedule_time).
    $_flagIdx = [array]::IndexOf($RunArgs, '--setup-schedule')
    $_nextTok = if ($_flagIdx + 1 -lt $RunArgs.Count) { $RunArgs[$_flagIdx + 1] } else { $null }
    if ($_nextTok -and $_nextTok -match '^([01]\d|2[0-3]):[0-5]\d$') {
        $_schedTime = $_nextTok
    } elseif ($env:PIM_SCHEDULE_TIME -and $env:PIM_SCHEDULE_TIME -match '^([01]\d|2[0-3]):[0-5]\d$') {
        $_schedTime = $env:PIM_SCHEDULE_TIME
    } else {
        $_schedTime = '07:00'
    }
    Write-Tag 'INFO' "Registering daily PIM task at $_schedTime..."
    & powershell.exe -NonInteractive -NoProfile -ExecutionPolicy Bypass `
        -File $_SchedScript -Action Register -Time $_schedTime -ScriptRoot $RepoRoot
    if ($LASTEXITCODE -ne 0) {
        Write-Tag 'ERROR' 'Task registration failed. Check scripts\pim-schedule.ps1 for details.'
        exit $LASTEXITCODE
    }
    Write-Host ''
    Write-Host '  Auth reminder: run  .\run.ps1 --pim  once interactively to populate' -ForegroundColor Yellow
    Write-Host '  the MSAL token cache before the first scheduled run.' -ForegroundColor Yellow
    Write-Host ''
    exit 0
}

if ($RunArgs -contains '--remove-schedule') {
    Write-Tag 'INFO' 'Unregistering daily PIM task...'
    & powershell.exe -NonInteractive -NoProfile -ExecutionPolicy Bypass `
        -File $_SchedScript -Action Unregister -ScriptRoot $RepoRoot
    exit $LASTEXITCODE
}

if ($RunArgs -contains '--schedule-status') {
    Write-Tag 'INFO' 'Querying daily PIM task status...'
    $_statusJson = & powershell.exe -NonInteractive -NoProfile -ExecutionPolicy Bypass `
        -File $_SchedScript -Action Status -ScriptRoot $RepoRoot
    $_statusJson   # echo the raw JSON

    # Best-effort heartbeat check: only possible once the venv exists.
    if (Test-Path $VenvPy) {
        Write-Host ''
        Write-Tag 'INFO' 'Checking heartbeat (last run record)...'
        $env:PYTHONPATH = if ($env:PYTHONPATH) { "$RepoRoot;$env:PYTHONPATH" } else { $RepoRoot }
        & $VenvPy -c @"
import sys
sys.path.insert(0, r'$RepoRoot')
from shared.schedule import read_heartbeat, is_stale
hb = read_heartbeat()
if hb is None:
    print('[schedule] No heartbeat file found -- task has not run yet (or heartbeat path is missing).')
else:
    stale = is_stale(hb)
    ts    = hb.get('timestamp', 'unknown')
    code  = hb.get('exit_code', 'unknown')
    roles = hb.get('roles_activated', 'unknown')
    label = 'STALE (>26h) -- re-authenticate: .\\run.ps1 --pim' if stale else 'OK'
    print(f'[schedule] Last run: {ts}  exit={code}  roles={roles}  status={label}')
"@
    } else {
        Write-Tag 'INFO' 'Venv not yet created -- skip heartbeat check (run .\run.ps1 once to bootstrap).'
    }
    exit 0
}

# ---- Dev-mode interpreter + venv setup ---------------------------------------
# Skipped entirely in an installed tree (fix-101): {app}\python\ is already a complete,
# offline-provisioned runtime, so probing for a system Python and building a .venv beside
# it can only produce a second, emptier interpreter that shadows the good one. $VenvPy was
# re-pointed at the bundled runtime above; everything downstream uses it unchanged.
if (-not $IsInstalledTree) {

# ---- Locate Python 3.11+ -----------------------------------------------------
# PyManager first-run guard: Microsoft Store App-Execution-Alias shims with no managed
# runtime enter PyManager's first-run path on an unguarded probe and HANG --
# input("Install CPython now?") on a TTY, or the PyManager-OperationInProgress named
# semaphore under redirected stdio. PYTHON_MANAGER_AUTOMATIC_INSTALL=false makes the
# shim raise AutomaticInstallDisabledError and exit nonzero BEFORE either block;
# harmless when a real runtime exists. PYTHON_MANAGER_CONFIRM=false is the WRONG knob
# (silently auto-installs). Restored in finally.
$BasePy              = $null
[string[]] $BasePyArgs = @()
$script:_LastPyErr   = $null   # last interpreter probe error (A1: surfaced if no Python found)
$_aiPriorExists = Test-Path Env:PYTHON_MANAGER_AUTOMATIC_INSTALL
$_aiPriorValue  = if ($_aiPriorExists) { $env:PYTHON_MANAGER_AUTOMATIC_INSTALL } else { $null }
try {
    $env:PYTHON_MANAGER_AUTOMATIC_INSTALL = 'false'

    # Step 1 -- py launcher: enumerate all registered installs, pick newest 3.11+
    if (Get-Command py -ErrorAction SilentlyContinue) {
        $lpOut = & py -0p 2>$null
        $bestMinor = -1; $bestExe = $null
        foreach ($ln in $lpOut) {
            # Matches lines like:  -3.13-64   C:\...\Python313\python.exe *
            if ($ln -match '-3\.(\d+)(?:-\d+)?\s+(.+)') {
                $minor = [int]$Matches[1]
                $exe   = $Matches[2].Trim().TrimEnd('*').Trim()
                if ($minor -ge 11 -and $minor -gt $bestMinor -and (Test-Path $exe)) {
                    $bestMinor = $minor; $bestExe = $exe
                }
            }
        }
        if ($bestExe) { $BasePy = $bestExe; [string[]] $BasePyArgs = @() }
    }

    # Step 2 -- py version flags (newest first; covers installs not yet on PATH)
    if (-not $BasePy -and (Get-Command py -ErrorAction SilentlyContinue)) {
        foreach ($ver in @('3.14', '3.13', '3.12', '3.11')) {
            [string[]] $vf = "-$ver"
            if (_TestPy 'py' $vf) { $BasePy = 'py'; [string[]] $BasePyArgs = $vf; break }
        }
    }

    # Step 3 -- versioned PATH executables
    if (-not $BasePy) {
        foreach ($name in @('python3.14', 'python3.13', 'python3.12', 'python3.11', 'python3')) {
            if (_TestPy $name) { $BasePy = $name; [string[]] $BasePyArgs = @(); break }
        }
    }

    # Step 4 -- Windows registry (HKCU -> HKLM 64-bit -> HKLM WOW64), newest 3.11+ first
    if (-not $BasePy) {
        $regHives = @(
            'HKCU:\SOFTWARE\Python\PythonCore',
            'HKLM:\SOFTWARE\Python\PythonCore',
            'HKLM:\SOFTWARE\WOW6432Node\Python\PythonCore'
        )
        :regSearch foreach ($hive in $regHives) {
            if (-not (Test-Path $hive)) { continue }
            $regKeys = Get-ChildItem $hive -ErrorAction SilentlyContinue |
                Where-Object { $_.PSChildName -match '^3\.(\d+)$' } |
                Where-Object { [int]($_.PSChildName -split '\.')[1] -ge 11 } |
                Sort-Object  { [int]($_.PSChildName -split '\.')[1] } -Descending
            foreach ($rk in $regKeys) {
                $ipPath = "$($rk.PSPath)\InstallPath"
                if (-not (Test-Path $ipPath)) { continue }
                $ip = Get-ItemProperty $ipPath -ErrorAction SilentlyContinue
                if (-not $ip) { continue }
                $exe = $null
                if ($ip.PSObject.Properties['ExecutablePath'] -and $ip.ExecutablePath) {
                    $exe = $ip.ExecutablePath
                } elseif ($ip.PSObject.Properties['(default)'] -and $ip.'(default)') {
                    $exe = Join-Path $ip.'(default)' 'python.exe'
                }
                if ($exe -and (Test-Path $exe) -and (_TestPy $exe)) {
                    $BasePy = $exe; [string[]] $BasePyArgs = @(); break regSearch
                }
            }
        }
    }

    # Step 5 -- common install directories (Python.org + winget + Windows Store, newest first)
    if (-not $BasePy) {
        $exeCandidates = @(14..11) | ForEach-Object {
            $m = $_
            @(
                (Join-Path $env:LOCALAPPDATA "Programs\Python\Python3${m}\python.exe"),
                (Join-Path $env:ProgramFiles  "Python3${m}\python.exe"),
                (Join-Path $env:ProgramFiles  "Python\Python3${m}\python.exe"),
                # Windows Store / App Execution Alias -- versioned shim (python3.13.exe etc.)
                # Non-versioned python.exe / python3.exe are PyManager shims; avoid -- Step 6 covers PATH.
                (Join-Path $env:LOCALAPPDATA "Microsoft\WindowsApps\python3.${m}.exe"),
                "C:\Python3${m}\python.exe"
            )
        }
        foreach ($exe in $exeCandidates) {
            if ((Test-Path $exe) -and (_TestPy $exe)) {
                $BasePy = $exe; [string[]] $BasePyArgs = @(); break
            }
        }
    }

    # Step 6 -- generic python / python3 on PATH (last resort)
    if (-not $BasePy) {
        foreach ($name in @('python', 'python3')) {
            if (_TestPy $name) { $BasePy = $name; [string[]] $BasePyArgs = @(); break }
        }
    }

} finally {
    # Restore env var to exact prior state -- absent if it was absent (never leak 'false').
    if ($_aiPriorExists) { $env:PYTHON_MANAGER_AUTOMATIC_INSTALL = $_aiPriorValue }
    else { Remove-Item Env:PYTHON_MANAGER_AUTOMATIC_INSTALL -ErrorAction SilentlyContinue }
}

if (-not $BasePy) {
    Write-Tag 'ERROR' 'Python 3.11+ not found.'
    Write-Host '        Install Python 3.13 (recommended):'
    Write-Host '          winget install Python.Python.3.13'
    Write-Host '        Or: https://python.org  (check "Add to PATH" + "Register with py launcher")'
    Write-Host '        Verify after install: py --list-paths'
    Write-Host '        Run  .\run.ps1 -Help  for the full troubleshooting guide.'
    if ($script:_LastPyErr) {
        Write-Host ''
        Write-Host '        Last interpreter probe error (a candidate exists but failed):'
        Write-Host "          $($script:_LastPyErr)"
        Write-Host '        If this is a Microsoft Store python.exe shim, disable its App Execution Alias.'
    }
    exit 1
}
$_pyInfo = if ($BasePyArgs) { "$BasePy ($($BasePyArgs -join ' '))" } else { $BasePy }
Write-Tag ' OK ' "Python found: $_pyInfo"

# ---- Create virtual environment ----------------------------------------------
if (-not (Test-Path $VenvPy)) {
    Write-Tag 'INFO' 'Creating virtual environment...'
    # Use stored $BasePyArgs (e.g. @('-3.13') for py launcher, @() for direct exe paths).
    # [string[]] type constraint is critical -- see _TestPy comment for the splat-scalar trap.
    [string[]] $venvArgs = $BasePyArgs + @('-m', 'venv', $VenvDir)
    & $BasePy @venvArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Tag 'ERROR' 'Failed to create .venv -- check Python installation.'
        exit 1
    }
    Write-Tag ' OK ' 'Virtual environment created.'
}

# ---- Activate virtual environment --------------------------------------------
Write-Tag 'INFO' 'Activating virtual environment...'
. $VenvAct
Write-Tag ' OK ' 'Virtual environment activated (.venv).'

# ---- Upgrade pip -------------------------------------------------------------
python -m pip install --upgrade --quiet pip
if ($LASTEXITCODE -ne 0) { Write-Tag 'WARN' 'pip upgrade failed -- continuing.' }

}  # end: dev-mode interpreter + venv setup (fix-101)

# ---- Encrypt mode: set a password for a NEW archive (must be done in run.ps1) ----
# Why here and not in Python: getpass() hangs when Python runs as a PowerShell child
# (see decrypt note below). Because we are SETTING a password (not entering an existing
# one), a typo would silently lock the bundle — so prompt twice and confirm a match.
$_isEncrypt     = ($RunArgs -contains '--encrypt') -or ($RunArgs -contains '-e')
$_wantsPassword = ($RunArgs -contains '--password') -or ($RunArgs -contains '-p')
if ($_isEncrypt -and $_wantsPassword -and (-not $env:VAULT_PASSWORD)) {
    Write-Tag 'INFO' 'Set a password for the new encrypted archive (input hidden).'
    $_e1 = Read-Host -Prompt '       New archive password' -AsSecureString
    $_e2 = Read-Host -Prompt '       Confirm password'     -AsSecureString
    $_b1 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($_e1)
    $_b2 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($_e2)
    try {
        $_s1 = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($_b1)
        $_s2 = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($_b2)
        if (-not $_s1)     { Write-Tag 'ERROR' 'Password cannot be empty.';          exit 1 }
        if ($_s1 -ne $_s2) { Write-Tag 'ERROR' 'Passwords do not match — aborted.';  exit 1 }
        $env:VAULT_PASSWORD = $_s1
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($_b1)
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($_b2)
    }
} elseif ($_isEncrypt -and $_wantsPassword -and $env:VAULT_PASSWORD) {
    # A lingering VAULT_PASSWORD (prior session / scheduled task) silently becomes the
    # archive password with no prompt and no confirm-match. Surface it so the admin
    # knows which secret was used (and can unset it to be prompted instead).
    Write-Tag 'INFO' 'Encrypting with VAULT_PASSWORD from the environment (no prompt). Unset it to be prompted.'
}

# ---- Prompt for vault password if a legacy .env.7z will be processed --------
# secrets-ro.7z decrypts zero-touch via an embedded derived key -- no prompt needed.
# secrets-rw.7z is unlocked on-demand inside individual IR scripts (unlock_rw()).
# getpass.getpass() hangs when Python runs as a PowerShell child process;
# Read-Host -AsSecureString is reliable in all interactive contexts.
$_7zPath = $null
if ($RunArgs.Count -eq 0) {
    # Auto-detect: only legacy .env.7z requires a vault password at this level
    $c = Join-Path $RepoRoot '.env.7z'
    if (Test-Path $c) { $_7zPath = $c }
} elseif ($RunArgs.Count -ge 1 -and $RunArgs[0] -match '\.7z$') {
    # Explicit archive: skip the prompt only for the zero-touch RO bundle
    if ((Test-Path $RunArgs[0]) -and $RunArgs[0] -notmatch 'secrets-ro\.7z$') {
        $_7zPath = $RunArgs[0]
    }
}
if ($_7zPath -and (-not $env:VAULT_PASSWORD)) {
    Write-Tag 'INFO' "Found $(Split-Path $_7zPath -Leaf) -- enter vault password."
    $_sp = Read-Host -Prompt '       Vault password' -AsSecureString
    $BSTR = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($_sp)
    try   { $env:VAULT_PASSWORD = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($BSTR) }
    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR) }
}

# ---- kql subcommand: delegate to query_runner.cli ----------------------------
# Usage: .\run.ps1 kql <file.kql> [kql-run options]
# Passes all arguments after 'kql' directly to query_runner.cli.
if ($RunArgs.Count -ge 1 -and $RunArgs[0] -eq 'kql') {
    [string[]] $KqlArgs = if ($RunArgs.Count -gt 1) { $RunArgs[1..($RunArgs.Count - 1)] } else { @('--help') }
    Write-Tag 'INFO' "Delegating to kql-run: $($KqlArgs -join ' ')"
    & $VenvPy -m query_runner.cli @KqlArgs
    $_rc = $LASTEXITCODE
    if ($env:VAULT_PASSWORD) { Remove-Item Env:VAULT_PASSWORD -ErrorAction SilentlyContinue }
    exit $_rc
}

# ---- Delegate to run.py ------------------------------------------------------
$env:PYTHONUNBUFFERED = '1'
& $VenvPy $RunPy @RunArgs
$_rc = $LASTEXITCODE
# Clear vault password from this PS session -- Python's os.environ.pop cleared only its copy.
if ($env:VAULT_PASSWORD) { Remove-Item Env:VAULT_PASSWORD -ErrorAction SilentlyContinue }

# ---- Self-heal: reconcile PIM schedule task after normal bootstrap -----------
# If PIM_SCHEDULE_ENABLED is truthy in the current environment, best-effort
# re-register the scheduled task so the schedule survives reinstalls or accidental
# task deletion.  Register is idempotent (-Force in pim-schedule.ps1).
#
# NOTE: run.py persists schedule config via setx (HKCU\Environment), which only
# takes effect in NEW sessions -- not the current one.  PIM_SCHEDULE_ENABLED here
# is whatever was already in the environment before this run.ps1 invocation.
# The reconcile therefore takes effect on the NEXT bootstrap, which is intentional:
# the task is self-healing across sessions, not within a single run.
$_schedEnabled = ($env:PIM_SCHEDULE_ENABLED -and `
    $env:PIM_SCHEDULE_ENABLED.ToLower() -notin @('0', 'false', 'no', 'off'))
if ($_schedEnabled) {
    $_schedTime2 = if ($env:PIM_SCHEDULE_TIME -and
        $env:PIM_SCHEDULE_TIME -match '^([01]\d|2[0-3]):[0-5]\d$') {
        $env:PIM_SCHEDULE_TIME
    } else { '07:00' }
    try {
        Write-Tag 'INFO' "Self-heal: re-registering PIM schedule task at $_schedTime2..."
        & powershell.exe -NonInteractive -NoProfile -ExecutionPolicy Bypass `
            -File $_SchedScript -Action Register -Time $_schedTime2 -ScriptRoot $RepoRoot `
            2>&1 | Out-Null
    } catch {
        Write-Tag 'WARN' "Self-heal schedule re-register failed (non-fatal): $_"
    }
}

exit $_rc

} finally {
    if ($_transcriptStarted) { try { Stop-Transcript | Out-Null } catch {} }
}
