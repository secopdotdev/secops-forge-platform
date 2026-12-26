<#
Windows-side health probe. Appends one line per second to -Out:
  "<UTC ISO> win <status> <ms>"   status = ok (HTTP 200) or FAIL:<reason> (no spaces), ms = integer milliseconds.
Usage: powershell -File health_probe_win.ps1 [-Out <file>] [-Seconds 900] [-Port 7113]
#>
param(
  [string]$Out = (Join-Path $env:TEMP 'forge-health-win.log'),
  [int]$Seconds = 900,
  [int]$Port = 7113
)
$end = (Get-Date).AddSeconds($Seconds)
while ((Get-Date) -lt $end) {
  $t = Get-Date
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $r = 'ok'
  try {
    $resp = Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 "http://127.0.0.1:$Port/api/health"
    if ($resp.StatusCode -ne 200) { $r = "FAIL:http=$($resp.StatusCode)" }
  } catch {
    $code = $null
    if ($_.Exception.Response) { try { $code = [int]$_.Exception.Response.StatusCode } catch { $code = $null } }
    if ($code) { $r = "FAIL:http=$code" }
    else {
      $m = ($_.Exception.GetType().Name + ':' + $_.Exception.Message) -replace '\s+', '_'
      $r = 'FAIL:' + $m.Substring(0, [Math]::Min(80, $m.Length))
    }
  }
  $ms = [int]$sw.ElapsedMilliseconds
  Add-Content -Path $Out -Value ("{0:o} win {1} {2}" -f $t.ToUniversalTime(), $r, $ms)
  Start-Sleep -Milliseconds 1000
}
