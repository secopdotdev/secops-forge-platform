#!/bin/sh
# check-7z.sh -- run the 7z / decrypt / secrets test subset.
#
# This is the safety net for the *intentionally unbounded* py7zr floor documented in
# requirements.txt: the dependency is pinned only as ">=1.1", so every bump must re-prove
# that the header-encrypted decrypt path still round-trips. The .githooks/pre-push hook
# calls this automatically whenever requirements.txt or uv.lock changes; you can also run
# it by hand at any time:  sh scripts/check-7z.sh
#
# Resolves the project venv interpreter first, falls back to PATH python. Exits non-zero
# (propagated by exec) if the suite fails.
set -e

if [ -x .venv/Scripts/python.exe ]; then
    PY=.venv/Scripts/python.exe          # Windows venv layout
elif [ -x .venv/bin/python ]; then
    PY=.venv/bin/python                  # POSIX venv layout
elif command -v python >/dev/null 2>&1; then
    PY=python                            # PATH fallback
else
    echo "check-7z: no Python interpreter found (.venv or PATH)" >&2
    exit 2
fi

echo "check-7z: running 7z/decrypt/secrets suite with $PY"
exec "$PY" -m pytest -k "7z or decrypt or secrets" -q
