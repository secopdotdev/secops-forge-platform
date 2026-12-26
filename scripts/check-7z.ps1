#Requires -Version 5.1
<#
.SYNOPSIS
    Run the 7z / decrypt / secrets test subset (Windows-native manual runner).
.DESCRIPTION
    Windows-PowerShell mirror of scripts/check-7z.sh. The py7zr floor in requirements.txt
    is intentionally unbounded (">=1.1"), so every dependency bump must re-prove that the
    header-encrypted decrypt path still round-trips. The .githooks/pre-push hook enforces
    this automatically on dependency changes; run this by hand any time:

        pwsh scripts/check-7z.ps1

    Resolves the project venv interpreter first, falls back to PATH python. Exits with the
    pytest exit code.
#>
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$py   = Join-Path $repo '.venv\Scripts\python.exe'
if (-not (Test-Path $py)) {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) { $py = $cmd.Source }
    else { Write-Error 'check-7z: no Python interpreter found (.venv or PATH)'; exit 2 }
}
Write-Host "check-7z: running 7z/decrypt/secrets suite with $py"
& $py -m pytest -k '7z or decrypt or secrets' -q
exit $LASTEXITCODE
