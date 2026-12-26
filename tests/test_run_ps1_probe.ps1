# Verification for run.ps1 _TestPy stderr surfacing (A1).
# Run foreground:  pwsh -NoProfile -File tests/test_run_ps1_probe.ps1
# Extracts _TestPy from run.ps1 (run.ps1 has top-level bootstrap code that must NOT execute).
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$runps1 = Join-Path $repo 'run.ps1'

$src = Get-Content -Raw $runps1
$m = [regex]::Match($src, '(?ms)^function _TestPy .*?^\}')
if (-not $m.Success) { Write-Host 'FAIL: could not extract _TestPy from run.ps1'; exit 1 }
Invoke-Expression $m.Value

$fail = 0

# 1. real venv python (>= 3.11) -> true
$venvPy = Join-Path $repo '.venv\Scripts\python.exe'
$script:_LastPyErr = $null
if ((Test-Path $venvPy) -and (_TestPy $venvPy)) { Write-Host 'PASS: venv python detected as 3.11+' }
elseif (-not (Test-Path $venvPy)) { Write-Host 'SKIP: no .venv python present' }
else { Write-Host 'FAIL: venv python not detected'; $fail = 1 }

# 2. non-existent command -> false, nothing stashed
$script:_LastPyErr = $null
if (-not (_TestPy 'definitely-not-a-real-python-xyz')) { Write-Host 'PASS: missing command -> false' }
else { Write-Host 'FAIL: missing command returned true'; $fail = 1 }

# 3. a candidate that EXISTS but errors -> false AND stderr captured (the A1 fix)
$broken = Join-Path $env:TEMP 'fakepy_a1.cmd'
Set-Content -Path $broken -Value "@echo Simulated broken interpreter 1>&2`r`n@exit /b 1" -Encoding ascii
$script:_LastPyErr = $null
$r = _TestPy $broken
if (-not $r -and $script:_LastPyErr -and ($script:_LastPyErr -match 'Simulated broken interpreter')) {
    Write-Host "PASS: broken interpreter stderr captured"
} else {
    Write-Host "FAIL: broken interpreter stderr not surfaced (r=$r err=$($script:_LastPyErr))"; $fail = 1
}
Remove-Item $broken -ErrorAction SilentlyContinue

if ($fail -eq 0) { Write-Host "`nALL PASS" } else { Write-Host "`nFAILURES" }
exit $fail
