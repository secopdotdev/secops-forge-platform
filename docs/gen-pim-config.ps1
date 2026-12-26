# gen-pim-config.ps1 -- generate pim-config.js from .env PIM_* variables
# Run once after editing .env, or wire into run.ps1 bootstrap.
# Output: docs/pim-config.js -- loaded by app-prototype.html as read-only defaults.
# localStorage still overrides these values (user changes in UI always win).
#
# .env variables (all optional, non-sensitive -- safe to commit in env-template.env):
#
#   PIM_DEFAULT_SELECTIONS=1,2        # role IDs to pre-check (comma-separated, 1-4)
#   PIM_DEFAULT_GLOBAL_DUR=4          # default duration in hours: 1 | 2 | 4 | 8
#   PIM_ROLE_1_DUR=4                  # per-role override, role ID 1
#   PIM_ROLE_2_DUR=2                  # per-role override, role ID 2
#   PIM_ROLE_3_DUR=1                  # per-role override, role ID 3
#   PIM_ROLE_4_DUR=8                  # per-role override, role ID 4
#
# To clear user localStorage and reset to .env defaults, open browser console:
#   localStorage.removeItem('secops-pim-prefs'); location.reload();

$ErrorActionPreference = 'Stop'

$scriptDir = $PSScriptRoot
$envFile   = Join-Path $scriptDir '..\\.env'
$outFile   = Join-Path $scriptDir 'pim-config.js'

$vars = @{}
if (Test-Path $envFile) {
    Get-Content $envFile -Encoding UTF8 | Where-Object {
        $_ -match '^PIM_' -and $_ -notmatch '^\s*#'
    } | ForEach-Object {
        $parts = $_ -split '=', 2
        if ($parts.Count -eq 2) {
            $vars[$parts[0].Trim()] = $parts[1].Trim().Trim('"').Trim("'")
        }
    }
} else {
    Write-Warning "No .env found at $envFile -- generating empty config (all defaults apply)"
}

# PIM_DEFAULT_SELECTIONS -> array of ints
$selections = @()
if ($vars.ContainsKey('PIM_DEFAULT_SELECTIONS') -and $vars['PIM_DEFAULT_SELECTIONS']) {
    $selections = $vars['PIM_DEFAULT_SELECTIONS'] -split ',' |
        Where-Object { $_ -match '^\d+$' } |
        ForEach-Object { [int]$_.Trim() }
}

# PIM_DEFAULT_GLOBAL_DUR -> int, valid values: 1 2 4 8
$globalDur = 4
if ($vars.ContainsKey('PIM_DEFAULT_GLOBAL_DUR')) {
    $v = [int]$vars['PIM_DEFAULT_GLOBAL_DUR']
    if ($v -in 1,2,4,8) { $globalDur = $v }
}

# PIM_ROLE_N_DUR -> per-role overrides, fall back to globalDur
$roleDurs = [ordered]@{}
1..4 | ForEach-Object {
    $key = "PIM_ROLE_${_}_DUR"
    if ($vars.ContainsKey($key) -and [int]$vars[$key] -in 1,2,4,8) {
        $roleDurs["$_"] = [int]$vars[$key]
    } else {
        $roleDurs["$_"] = $globalDur
    }
}

# Build JSON-like output (no ConvertTo-Json to stay PS 5.1 compatible without BOM issues)
$selStr  = '[' + (($selections | ForEach-Object { "$_" }) -join ',') + ']'
$durPairs = ($roleDurs.Keys | ForEach-Object { '"' + $_ + '":' + $roleDurs[$_] }) -join ','
$durStr  = '{' + $durPairs + '}'
$output  = 'window.PIM_CFG={"selections":' + $selStr + ',"globalDur":' + $globalDur + ',"roleDurs":' + $durStr + '};'

Set-Content -Path $outFile -Value $output -Encoding UTF8
Write-Host "Generated $outFile"
Write-Host "  selections : $selStr"
Write-Host "  globalDur  : $globalDur"
Write-Host "  roleDurs   : $durStr"
