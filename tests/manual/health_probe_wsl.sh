#!/usr/bin/env bash
# WSL-side health probe. Appends one line per second to OUT:
#   "<UTC ISO> wsl <status> <ms>"   status = ok (HTTP 200), FAIL:rc=<n> (curl failed) or FAIL:http=<code>; ms = integer.
# Usage: health_probe_wsl.sh OUT [SECONDS=900] [PORT=7114]   (host = the Windows gateway; PROBE_HOST overrides it)
out=${1:?usage: health_probe_wsl.sh OUT [SECONDS] [PORT]}; secs=${2:-900}; port=${3:-7114}
host=${PROBE_HOST:-$(ip route | awk '/default/ {print $3}')}
end=$((SECONDS+secs))
while [ $SECONDS -lt $end ]; do
  t=$(date -u +%FT%T.%NZ)
  res=$(curl -s -m 5 -o /dev/null -w "%{http_code} %{time_total}" "http://$host:$port/api/health"); rc=$?
  code=${res%% *}; ms=$(awk -v t="${res##* }" 'BEGIN{printf "%d", t*1000+0.5}')
  if [ $rc -ne 0 ]; then st="FAIL:rc=$rc"; elif [ "$code" != "200" ]; then st="FAIL:http=$code"; else st=ok; fi
  echo "$t wsl $st $ms" >> "$out"
  sleep 1
done
