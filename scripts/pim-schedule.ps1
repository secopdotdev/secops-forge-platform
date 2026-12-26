#Requires -Version 5.1
<#
.SYNOPSIS
    Register, unregister, or query the SECOPS-FORGE-PIM-Daily scheduled task.

.DESCRIPTION
    Single source of truth for the daily PIM auto-activation Windows Scheduled Task.
    Both run.ps1 (CLI path) and the FORGE web API (subprocess path) call this script.
    Never called directly by the task itself — that is run-pim-scheduled.ps1.

    PRINCIPAL / DPAPI RATIONALE
    ============================
    The task runs as the current interactive user with -LogonType Interactive ("run
    only when the user is logged on").  This is MANDATORY because:

      1. The MSAL token cache (~/.secops-forge/token_cache.bin) is DPAPI-encrypted
         with the current user's identity.  A SYSTEM task CANNOT decrypt it.
      2. "Run whether logged on or not" would require storing the user's password —
         a hard invariant violation (never-store-password contract).

    HONEST CONSEQUENCE: if the user is not logged on at the trigger time, the run is
    MISSED.  -StartWhenAvailable fires the task at next logon — not at the exact time.
    Document this plainly; it is a real dent in "guaranteed daily" that cannot be
    eliminated without changing the auth mechanism.  See the plan ADR for alternatives
    that were considered and rejected.

    SELF-HEAL: Register is idempotent (-Force). run.ps1 / FORGE startup should call
    Register whenever PIM_SCHEDULE_ENABLED is true but the task is absent or stale,
    to survive reinstalls or accidental task deletion.

.PARAMETER Action
    Register    — Create or update the scheduled task (idempotent via -Force).
    Unregister  — Remove the task if present; no error if already absent.
    Status      — Return task registration + last/next run info as JSON.

.PARAMETER Time
    HH:MM (24-hour local) daily trigger time.  Defaults to "07:00".
    Read from PimConfig.schedule_time at runtime; passed in by the caller.
    Ignored when -Times is also supplied.

.PARAMETER Times
    PIM-03: comma-separated list of HH:MM (24-hour local) daily trigger times,
    e.g. "07:00,13:00,19:00" -- registers one daily trigger per entry on the
    SAME task (Task Scheduler natively supports multiple triggers per task).
    Read from PimConfig.schedule_times at runtime (falls back to schedule_time
    when unset). Takes precedence over -Time when both are passed.

.PARAMETER ScriptRoot
    Root directory of the toolkit repo (where run.py, run.ps1, and .venv live).
    Defaults to the parent of the scripts\ directory (i.e. $PSScriptRoot\.. resolved).

.PARAMETER DryRun
    Switch. When passed, the wrapper (run-pim-scheduled.ps1) is invoked with
    --dry-run so it lists eligible roles but activates NOTHING.  Useful for the
    pre-merge verification fire described in the locked design decisions.

.EXAMPLE
    # Register the task for 07:00 (default)
    .\scripts\pim-schedule.ps1 -Action Register

    # Register for 08:30
    .\scripts\pim-schedule.ps1 -Action Register -Time "08:30"

    # Check current status (returns JSON)
    .\scripts\pim-schedule.ps1 -Action Status

    # Remove the task
    .\scripts\pim-schedule.ps1 -Action Unregister

    # Fire a dry-run immediately (for verification; activates nothing)
    .\scripts\pim-schedule.ps1 -Action Register -DryRun

.NOTES
    Task name : SECOPS-FORGE-PIM-Daily
    Task path : \SECOPS\
    Requires  : PowerShell 5.1+, Windows Task Scheduler service running.
    The scheduled action runs scripts\run-pim-scheduled.ps1 (the thin wrapper).
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Register', 'Unregister', 'Status')]
    [string] $Action,

    [ValidatePattern('^([01]\d|2[0-3]):[0-5]\d$')]
    [string] $Time = '07:00',

    # PIM-03: comma-separated HH:MM list, e.g. "07:00,19:00". Each entry is
    # validated individually below (a single ValidatePattern can't express a
    # variable-length comma list). Empty/unset -> single-time mode via -Time.
    [string] $Times = '',

    [string] $ScriptRoot = '',

    [switch] $DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ── Constants ──────────────────────────────────────────────────────────────────
$TaskName = 'SECOPS-FORGE-PIM-Daily'
$TaskPath = '\SECOPS\'

# ── PIM-03: resolve effective trigger times ──────────────────────────────────
# -Times (comma-separated) wins when supplied; otherwise falls back to the
# single legacy -Time. Each entry is validated against the same HH:MM pattern
# -Time already enforces via [ValidatePattern] (can't apply that attribute to
# a variable-length list, so it's re-checked here).
$TimeRegex = '^([01]\d|2[0-3]):[0-5]\d$'
if ($Times) {
    $TimesArray = @($Times -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    foreach ($t in $TimesArray) {
        if ($t -notmatch $TimeRegex) {
            throw "Invalid -Times entry '$t' -- each entry must be HH:MM (24-hour, zero-padded)."
        }
    }
    if ($TimesArray.Count -eq 0) {
        throw "-Times was supplied but contained no valid entries."
    }
} else {
    $TimesArray = @($Time)
}

# Resolve repo root: caller may pass -ScriptRoot; else derive from this script's location.
if (-not $ScriptRoot) {
    $ScriptRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
}
$WrapperScript = Join-Path $ScriptRoot 'scripts\run-pim-scheduled.ps1'

# ── Register ──────────────────────────────────────────────────────────────────
function Invoke-Register {
    [CmdletBinding()]
    param()

    if (-not (Test-Path $WrapperScript)) {
        throw "Wrapper script not found: $WrapperScript"
    }

    # Build the action: PowerShell runs the wrapper script.
    # -NonInteractive: no prompts. -ExecutionPolicy Bypass: respect site policy without
    # requiring a signed wrapper (the wrapper is part of the toolkit, not a user script).
    $WrapperArgs = "-NonInteractive -ExecutionPolicy Bypass -File `"$WrapperScript`""
    if ($DryRun) {
        $WrapperArgs += ' -DryRun'
    }

    $action = New-ScheduledTaskAction `
        -Execute 'powershell.exe' `
        -Argument $WrapperArgs `
        -WorkingDirectory $ScriptRoot

    # Daily trigger(s) at the configured local time(s). PIM-03: one Daily trigger
    # per entry in $TimesArray, all on the SAME task -- Task Scheduler natively
    # accepts an array of triggers via -Trigger. A single-time schedule (the
    # default / legacy case) produces a 1-element array, identical to before.
    $triggers = @($TimesArray | ForEach-Object { New-ScheduledTaskTrigger -Daily -At $_ })

    # PRINCIPAL: current interactive user, run-only-when-logged-on.
    # DPAPI / MSAL token cache is scoped to this user's Windows identity.
    # -LogonType Interactive = "run only when user is logged on" in the Task Scheduler UI.
    # We use USERDOMAIN\USERNAME to handle both domain and local accounts.
    $principal = New-ScheduledTaskPrincipal `
        -UserId "$env:USERDOMAIN\$env:USERNAME" `
        -LogonType Interactive

    # Settings: reliability flags per the locked design decisions.
    #   StartWhenAvailable  : catch missed runs (machine off / sleep at trigger time)
    #   RestartCount/Interval: retry up to 3× at 60-minute intervals on transient failure
    #   ExecutionTimeLimit  : 1 hour — a hung run must not block the next day's task
    #   RunOnlyIfNetworkAvailable: PIM requires network; skip if offline
    $settings = New-ScheduledTaskSettingsSet `
        -StartWhenAvailable `
        -RestartCount 3 `
        -RestartInterval (New-TimeSpan -Minutes 60) `
        -ExecutionTimeLimit (New-TimeSpan -Hours 1) `
        -RunOnlyIfNetworkAvailable `
        -MultipleInstances IgnoreNew

    # Ensure the task folder exists (Register-ScheduledTask does NOT auto-create it).
    $schedulerSvc = New-Object -ComObject 'Schedule.Service'
    $schedulerSvc.Connect()
    $rootFolder = $schedulerSvc.GetFolder('\')
    try {
        $rootFolder.GetFolder('SECOPS') | Out-Null
    } catch {
        $rootFolder.CreateFolder('SECOPS') | Out-Null
    }
    [System.Runtime.InteropServices.Marshal]::ReleaseComObject($schedulerSvc) | Out-Null

    Register-ScheduledTask `
        -TaskName $TaskName `
        -TaskPath $TaskPath `
        -Action   $action `
        -Trigger  $triggers `
        -Principal $principal `
        -Settings $settings `
        -Description "Daily PIM role activation via SECOPS FORGE. Managed by scripts/pim-schedule.ps1 — do not edit manually." `
        -Force | Out-Null

    Write-Host "[pim-schedule] Task '$($TaskPath)$($TaskName)' registered for $($TimesArray -join ', ') daily." -ForegroundColor Green
}

# ── Unregister ────────────────────────────────────────────────────────────────
function Invoke-Unregister {
    [CmdletBinding()]
    param()

    $existing = Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath `
        -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        Write-Host "[pim-schedule] Task '$($TaskPath)$($TaskName)' not found — nothing to remove." -ForegroundColor Yellow
        return
    }
    Unregister-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -Confirm:$false
    Write-Host "[pim-schedule] Task '$($TaskPath)$($TaskName)' removed." -ForegroundColor Green
}

# ── Status ────────────────────────────────────────────────────────────────────
function Invoke-Status {
    [CmdletBinding()]
    param()

    $task = Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath `
        -ErrorAction SilentlyContinue

    if ($null -eq $task) {
        $out = [ordered]@{
            registered      = $false
            task_name       = "$($TaskPath)$($TaskName)"
            last_run_time   = $null
            last_task_result = $null
            next_run_time   = $null
        }
        return ($out | ConvertTo-Json -Depth 3)
    }

    try {
        $info = Get-ScheduledTaskInfo -TaskName $TaskName -TaskPath $TaskPath `
            -ErrorAction Stop
        $lastRun  = if ($info.LastRunTime  -and $info.LastRunTime  -gt [datetime]::MinValue) { $info.LastRunTime.ToUniversalTime().ToString('o') } else { $null }
        $nextRun  = if ($info.NextRunTime  -and $info.NextRunTime  -gt [datetime]::MinValue) { $info.NextRunTime.ToUniversalTime().ToString('o') } else { $null }
        $lastResult = $info.LastTaskResult
    } catch {
        $lastRun = $null; $nextRun = $null; $lastResult = $null
    }

    $out = [ordered]@{
        registered       = $true
        task_name        = "$($TaskPath)$($TaskName)"
        task_state       = $task.State.ToString()
        trigger_time     = $TimesArray[0]   # as-configured; not necessarily what's on the task
        trigger_times    = $TimesArray      # PIM-03: full as-configured multi-time list
        last_run_time    = $lastRun
        last_task_result = $lastResult
        next_run_time    = $nextRun
    }
    return ($out | ConvertTo-Json -Depth 3)
}

# ── Dispatch ──────────────────────────────────────────────────────────────────
switch ($Action) {
    'Register'   { Invoke-Register }
    'Unregister' { Invoke-Unregister }
    'Status'     { Invoke-Status }
}
