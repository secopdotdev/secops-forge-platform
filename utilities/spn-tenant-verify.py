#!/usr/bin/env python3
"""Packaging-time check: which Entra app (client id) exists in which tenant (design 2026-10-17).

Same shared code as the runtime discovery (shared/platform/spn_discovery.py). Prints client ids,
tenant ids, states and AADSTS codes only; never a secret or token. A credential that is NOT
attempted is listed with its reason (`skipped <label>: ...`): the public client, a FALCON
client (not an Entra app), a locked tier, ARM_CLIENT_ID without a secret. A packager ARM app WITH a
secret is attempted by --discover and listed as skipped (packaging app: --discover only) otherwise.

usage: python3 utilities/spn-tenant-verify.py [--discover]
  default     print the stored map for the configured pairs
  --discover  sign in once per configured pair that is not a recorded permanent negative and not
              yet attempted in this process, INCLUDING the packager ARM app when it has a secret
              (the packaging host is its only path)
output: skipped lines, then one line per pair `client<TAB>tenant<TAB>state<TAB>code`
        (state ok | absent | error | unattempted), then `note:` lines (circuit breaker, hints,
        a state file that is corrupt or cannot be read in default mode)
        A tenant that is neither a GUID nor <name>.onmicrosoft.com, or a client id that is not a GUID, stops the
        run before any sign-in (exit 2, one stderr line naming the variable only; the skip lines still print).
exit: 0 every configured pair settled (ok / absent); 1 some pair is 'error' or unattempted, a state
      file that cannot be read (--discover), a config that cannot be loaded, or a code error (one
      stderr line); 2 no tenant list, no SPN credentials, or a tenant (GUID or <name>.onmicrosoft.com) /
      client id (GUID) that is not valid
A recorded permanent negative (AADSTS700016 / 700011) is never attempted again and this tool has
no flag that removes one.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import re
import sys

# No import-path bootstrap here: `pip install -e .` makes shared/ importable from any cwd
# (tests/test_syspath_removed.py forbids one in utilities/).
from shared.config import ensure_secrets_loaded, load as load_config
from shared.platform import spn_discovery as sd
from shared.platform import tenancy

GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
# A tenant is a GUID or <name>.onmicrosoft.com: tenancy.is_discovery_tenant is the one definition (shared with
# the automatic post-unlock discovery); GUID here is for client ids.
_TENANT_VARS = ("AZURE_TENANT_IDS", "DEFENDER_TENANT_ID", "AZURE_TENANT_ID")   # the keys tenancy.tenant_ids reads


def _tenant_var(env, tenant: str) -> str:
    """The variable that holds this tenant token (a name, never the value)."""
    for var in _TENANT_VARS:
        value = (env.get(var) or "").strip().lower()
        if tenant in {value, *re.split(r"[,;\s]+", value)}:
            return var
    return _TENANT_VARS[0]


def _malformed(env, tenants, secrets) -> str | None:
    """The one-line refusal for the first tenant (GUID or <name>.onmicrosoft.com) or client id (GUID) that is not valid,
    else None. Names the variable only: a value (a secret pasted into an id field, say) is never printed."""
    for t in tenants:
        if not tenancy.is_discovery_tenant(t):
            var = _tenant_var(env, t)
            return (f"{var} holds a value that is not a tenant GUID or <name>.onmicrosoft.com. "
                    f"Fix: set {var} to tenant GUIDs (custom domains are not accepted here), then rerun.")
    labels = sd.spn_labels(env, packager=True)
    for c in secrets:
        if not GUID.fullmatch(c):
            var = f"{labels.get(c, 'an Entra app')}_CLIENT_ID"
            return f"{var} holds a value that is not a GUID. Fix: set {var} to the Entra app's GUID, then rerun."
    return None


async def _verify(discover: bool, cfg) -> int:
    env = dict(os.environ)
    tenants = [t.lower() for t in tenancy.tenant_ids(env)]
    secrets = sd.spn_credentials(env, packager=True)
    reasons = sd.spn_skip_reasons(env)
    if discover:                                   # the packaging app is attempted in this mode: no skip for it
        reasons = {k: v for k, v in reasons.items() if v != sd.SKIP_PACKAGER}
    for line in sd.skip_lines(reasons):            # printed even when an id is refused: they carry no values
        print(line)
    bad = _malformed(env, tenants, secrets)
    if bad:
        print(f"spn-tenant-verify: {bad}", file=sys.stderr)
        return 2
    if not tenants:
        print("spn-tenant-verify: no tenant list: AZURE_TENANT_IDS is empty. "
              "Fix: set AZURE_TENANT_IDS in app-packager.env.", file=sys.stderr)
        return 2
    if not secrets:
        print("spn-tenant-verify: no Entra app credentials loaded: the RO bundle is locked or empty. "
              "Fix: run with the RO bundle available and unlock it.", file=sys.stderr)
        return 2
    state_file = sd.state_path()
    status, stored = sd._snapshot(state_file)     # the shared reader (private): missing | ok | corrupt | unreadable
    notes: list[str] = []
    if status == "unreadable" and discover:
        print(f"spn-tenant-verify: state file {state_file.name} cannot be read: nothing attempted. "
              "Fix: make it readable (its permissions, or another program holding it), then rerun.", file=sys.stderr)
        return 1
    if discover:
        res = await sd.discover(list(secrets), tenants, sd.make_msal_attempt(secrets, cfg), unlock=False,
                                notes=notes, labels=sd.spn_labels(env, packager=True))
    else:
        res = stored.pairs
        if status == "unreadable":
            notes.append(f"state file {state_file.name} cannot be read: no pair is known from it. "
                         "Fix: make it readable (its permissions, or another program holding it), then rerun.")
        elif status == "corrupt":
            notes.append(f"state file {state_file.name} is corrupt: only the negatives salvaged from it are shown. "
                         "Fix: run --discover on the packaging host to rewrite it.")
    settled = True
    for c in sorted(secrets):
        for t in sorted(tenants):
            o = res.get((c, t))
            if o is None or (o.state == "error" and o.checked_at == ""):   # not attempted, or a breaker placeholder
                state, code = "unattempted", "-"
            else:
                state, code = o.state, (o.aadsts if o.aadsts is not None else "-")
            print(f"{c}\t{t}\t{state}\t{code}")
            settled = settled and state in ("ok", "absent")
    for n in notes:
        print(f"note: {n}")
    return 0 if settled else 1


async def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Which Entra app exists in which tenant (ids and AADSTS codes only).")
    ap.add_argument("--discover", action="store_true", help="attempt every configured pair not yet settled")
    args = ap.parse_args(argv)
    try:
        await ensure_secrets_loaded()
        cfg = load_config() if args.discover else None
    except Exception as exc:  # noqa: BLE001 - one line; a config message may carry a value, so only its type
        print(f"spn-tenant-verify: config could not be loaded ({type(exc).__name__}). "
              "Fix: correct config.local.toml, then rerun.", file=sys.stderr)
        return 1
    try:
        return await _verify(args.discover, cfg)
    except Exception as exc:  # noqa: BLE001 - one line; an exception message may carry a value, so only its type
        what = "discovery stopped" if args.discover else "verify stopped"
        print(f"spn-tenant-verify: {what} on a code error ({type(exc).__name__}). "
              "Fix: report this line to the FORGE maintainers, then rerun.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
