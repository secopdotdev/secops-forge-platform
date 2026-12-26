"""Credential health panel model (Requirement B). Pure: no network, no token content.

Exact names only: every missing permission is listed by name with a one-line fix. Requirements the vendor docs did not
confirm, and verified ones the token cannot enforce (Defender roles, informational rows), are static: they stay under
"unverified" with their state, their source and a "needs ..." wording, and never become "missing".
Sources: shared.credential_expiry (every known *_EXPIRES), shared.platform.scope_manifest (the one cited manifest),
token-claim observations (permission names only) and the last health-check run, passed in by the caller.
"""
from __future__ import annotations

import re
from dataclasses import asdict
from typing import Mapping, Optional

from shared.platform import scope_manifest, user_probes
from shared.platform.tenancy import MAX_LINE, tenant_label

PRODUCT_LABEL = {"sentinel": "Sentinel", "defender": "Defender", "graph": "Microsoft Graph",
                 "crowdstrike": "CrowdStrike", "sentinel_data_lake": "Sentinel data lake",
                 "sentinel_ingest": "Sentinel ingest", "arm": "Azure Resource Manager", "mail": "Mail",
                 "netbox": "NetBox", "azure": "Azure sign-in"}
# OD-22b: machine status word -> what an administrator reads. tests/test_health_view.py pins this to the probe
# vocabulary plus "locked", and a word with no label is shown as "Unknown status: <word>", never defaulted.
STATUS_LABELS = {"ok": "Working", "missing-access": "Missing permission", "auth_error": "Sign-in failed",
                 "expired": "Secret expired", "transient": "Temporary problem", "error": "Error",
                 "not-checkable": "Could not check", "skipped": "Not tested", "unavailable": "Not set up",
                 "locked": "Locked: unlock to test"}
TIER_LABELS = {"tested": "Tested", "not tested": "Unlocked, not tested yet", "locked": "Locked: unlock to test"}
# scope_manifest.scope_status "status" words (a platform's passive token-claim verdict).
CLAIMS_LABELS = {"ok": "Permissions match", "missing": "Missing permission",
                 "not-observed": "Credential not exercised yet in this session. Fix: run Test or Run all", "not-checkable": "Could not check"}
# Audience URL -> analyst label for the `via` lists; an audience with no label renders as the audience string.
AUDIENCE_LABEL = {"https://graph.microsoft.com": "Microsoft Graph",
                  "https://api.security.microsoft.com": "Defender XDR API",
                  "https://api.securitycenter.microsoft.com": "Defender for Endpoint API",
                  "https://api.loganalytics.io": "Log Analytics", "https://management.azure.com": "Azure Resource Manager",
                  "https://monitor.azure.com": "Azure Monitor"}
NO_IMPACT = "none"
# Worst first: the health-check words in the probe order, then "locked" (a bundle state, never a result).
_SEVERITY = ("expired", "auth_error", "missing-access", "error", "not-checkable", "transient", "unavailable",
             "skipped", "ok", "locked")
_KIND = {"role": ("an application permission", " and grant admin consent"),
         "scp": ("a delegated permission", " and grant admin consent"),
         "rbac": ("an Azure RBAC role", " on the workspace or resource"),
         "vendor-scope": ("an API scope", " on the API client")}
_STATIC_WORDING = {"unverified": "needs {p}: a static requirement the vendor docs do not confirm yet, not a result",
                   "not_enforced": "needs {p}: a static requirement this token cannot confirm, not a result"}


# A stored or serialised row can violate the probe row shape (a hand-edited store, a version skew, a bug). Such a row is
# replaced by one fixed "Could not check" row that never carries the original's content (no names, no ids).
UNREADABLE_CREDENTIAL = "UNREADABLE_RESULT"
UNREADABLE_LINE = "Health check result not read: its data is malformed. Fix: run the health check again."
_KNOWN_BUNDLES = ("ro", "rw", "packager", user_probes.USER_BUNDLE)


def _tuples(value, size: int, kinds=None) -> bool:
    """A list/tuple (JSON turns tuples into lists) of lists/tuples that are `size` long; `kinds` (one type per
    position) also checks each element's type."""
    return isinstance(value, (list, tuple)) and all(
        isinstance(v, (list, tuple)) and len(v) == size and (kinds is None or all(isinstance(x, k) for x, k in zip(v, kinds)))
        for v in value)


def row_is_valid(row) -> bool:
    """True when `row` has the shape every consumer reads. Pure; never raises."""
    if not isinstance(row, dict):
        return False
    if not (isinstance(row.get("product"), str) and isinstance(row.get("status"), str)
            and row["status"] in _SEVERITY and row["status"] != "locked" and isinstance(row.get("detail"), str)):
        return False
    if not all(row.get(k) is None or isinstance(row[k], str)
               for k in ("credential", "bundle", "tenant_id", "tenant_name", "app_name", "app_name_source")):
        return False
    return (_tuples(row.get("required", ()), 3, (str, str, (bool, int))) and _tuples(row.get("via", ()), 3, (str,) * 3)
            and _tuples(row.get("untested", ()), 2, (str,) * 2))


def _unreadable_row(bundle) -> dict:
    return {"product": "health-check", "tenant_id": None, "workspace_id": None, "status": "not-checkable",
            "detail": UNREADABLE_LINE, "latency_ms": None, "required": (), "tenant_name": None,
            "credential": UNREADABLE_CREDENTIAL, "bundle": bundle if bundle in _KNOWN_BUNDLES else None,
            "app_name": "Health check result", "app_name_source": "configured label", "impact": "",
            "verified": True, "code": "", "via": (), "untested": ()}


def sanitize_rows(rows) -> list:
    """`rows` with every malformed row replaced by one fixed "Could not check" row per bundle (the bundle is kept only
    when it is a known word, so a lock still drops it). Valid rows are returned unchanged and in order."""
    out, seen = [], set()
    for r in rows:
        if row_is_valid(r):
            out.append(r)
            continue
        bundle = r.get("bundle") if isinstance(r, dict) else None
        key = bundle if bundle in _KNOWN_BUNDLES else None
        if key not in seen:
            seen.add(key)
            out.append(_unreadable_row(key))
    return out


def fix_line(product: str, permission: str, kind: str, tenant_id: Optional[str],
             tenant_name: Optional[str] = None) -> str:
    """One line, '<label> permission check failed: <cause>. Fix: <action>.', at most MAX_LINE characters.
    The tenant is named by its friendly name (``tenant_name``, else the configured one), else 'in one tenant';
    its id is never printed."""
    label = PRODUCT_LABEL.get(product, product)
    what, where = _KIND.get(kind, (f"a {kind} requirement", ""))
    alts = permission.split(" | ")
    grant = alts[0] if len(alts) == 1 else "one of " + ", ".join(alts)
    name = tenant_label(tenant_id, tenant_name) if tenant_id else None
    scope = (f" in tenant {name}" if name else " in one tenant") if tenant_id else ""
    head = f"{label} permission check failed: the app lacks {what} {permission}"
    for line in (f"{head}{scope}. Fix: grant {grant}{where}.",
                 f"{head}. Fix: grant {grant}{where}.",
                 f"{label} permission check failed: {what} is missing. Fix: grant {grant}{where}."):
        if len(line) <= MAX_LINE:
            return line
    # The names do not fit on one line: the Fix shows them clipped. The exact name stays in the entry's permission.
    prefix = f"{label} permission check failed: {what} is missing. Fix: grant "
    suffix = f"{where}."
    room = MAX_LINE - len(prefix) - len(suffix)
    return prefix + (grant if len(grant) <= room else grant[: room - 1] + "…") + suffix


def _status_label(word: str) -> str:
    return STATUS_LABELS.get(word) or f"Unknown status: {word}"


def _tier_label(word: str) -> str:
    return TIER_LABELS.get(word) or f"Unknown status: {word}"


def _expiry_label(s, rw_unlocked: bool) -> str:
    if s.state == "none":
        return "no expiry recorded" + ("" if s.tier == "ro" or rw_unlocked else " (RW values appear after an RW unlock)")
    if s.state == "invalid":
        return (f"{s.key} expiry is not a valid YYYY-MM-DD date. "
                "Fix: set it as YYYY-MM-DD in the credential bundle and re-import")
    if s.state == "expired":
        return f"expired {-s.days_left} day(s) ago ({s.expires})"
    return f"{s.expires}, {s.days_left} day(s) left"


_UNTESTED_REASON = {"scp": "needs a signed-in user", "role": "no application role held"}


def _via(items, missing) -> list:
    """Names, credential prefixes and audience URLs only. `also_missing` is true when the same permission is still
    listed as missing (another tenant lacks it): the UI reads that as 'held in at least one tenant', not everywhere."""
    out = []
    for v in items:
        a = v.get("audience", "")
        out.append({"permission": v["permission"], "key": v["key"], "audience": a,
                    "flow": v.get("flow", ""),
                    "audience_label": AUDIENCE_LABEL.get(a) or a, "also_missing": v["permission"] in missing})
    return out


_CARD_KEYS = ("bundle", "product", "app_name", "app_name_source", "status", "detail", "missing", "unverified")


def _card_is_valid(c) -> bool:
    """A credential summary entry the card builder can read: every key present, a known status, list-shaped names."""
    try:
        return (isinstance(c, Mapping) and all(k in c for k in _CARD_KEYS) and isinstance(c["status"], str)
                and isinstance(c["detail"], str) and (c["bundle"] is None or isinstance(c["bundle"], str))
                and all(isinstance(c[k], (list, tuple)) for k in ("missing", "unverified"))
                and all(isinstance(v, Mapping) and {"permission", "key"} <= v.keys() for v in c.get("via", ()))
                and all(isinstance(u, Mapping) and {"permission", "kind"} <= u.keys() for u in c.get("untested", ())))
    except TypeError:       # via/untested is None or not iterable
        return False


def _unreadable_card() -> dict:
    return {"credential": UNREADABLE_CREDENTIAL, "bundle": "ro", "product": "health-check",
            "app_name": "Health check result", "app_name_source": "configured label", "app_name_note": "",
            "status": "not-checkable", "status_label": _status_label("not-checkable"),
            "detail": UNREADABLE_LINE, "verified": False, "missing": [], "unverified": [],
            "untested": [], "impact": NO_IMPACT, "via": [], "expiry": None}


def credential_cards(credentials: Mapping[str, dict], expiry: list, expiry_keys: Mapping[str, str],
                     rw_unlocked: bool = False) -> list:
    """One card per tested credential: Enterprise App name, status label, exact missing names, impact, expiry.
    A row whose probe is UNVERIFIED (verified False) never shows its names as missing: they are unverified."""
    by_key = {e.key: e for e in expiry}
    cards = []
    unreadable = False
    for prefix, c in credentials.items():
        if not _card_is_valid(c):
            unreadable = True        # shown once as "Could not check" with a fixed line; the entry's content is never echoed
            continue
        e = by_key.get(expiry_keys.get(prefix, ""))
        verified = c.get("verified", True)
        missing, unverified = list(c["missing"]), list(c["unverified"])
        if not verified:
            missing, unverified = [], list(dict.fromkeys(unverified + list(c["missing"])))
        skipped = c["status"] == "skipped"
        untested = [{"permission": u["permission"], "kind": u["kind"],
                     "reason": _UNTESTED_REASON.get(u["kind"], "not tested")}
                    for u in c.get("untested", ()) if skipped and u["permission"] not in missing]
        cards.append({
            "credential": prefix, "bundle": c["bundle"], "product": c["product"],
            "app_name": c["app_name"], "app_name_source": c["app_name_source"],
            "app_name_note": "" if c["app_name_source"] == "entra" else
            "Configured label: the app's own name could not be read (Entra needs Application.Read.All).",
            "status": c["status"], "status_label": _status_label(c["status"]), "detail": c["detail"],
            "verified": verified, "missing": missing, "unverified": unverified, "untested": untested,
            "impact": NO_IMPACT if skipped else (c.get("impact") or NO_IMPACT), "via": _via(c.get("via", ()), missing),
            "expiry": None if e is None else {"key": e.key, "state": e.state, "label": _expiry_label(e, rw_unlocked)},
        })
    if unreadable and UNREADABLE_CREDENTIAL not in credentials:
        cards.append(_unreadable_card())
    return sorted(cards, key=lambda x: (x["bundle"] != "ro", _SEVERITY.index(x["status"])
                                        if x["status"] in _SEVERITY else 0, x["credential"]))


def _unverified(product: str, manifest, static: Mapping[str, dict]) -> dict:
    """Static requirements of this product, from the manifest alone (never from a run): rows the vendor docs do not
    confirm (state unverified) and verified rows the token cannot enforce (state not_enforced: Defender roles,
    UNVERIFIED audiences, informational groups). Keyed by (permission, state); the credentials of every row with
    that key are unioned. Never missing."""
    not_enforced = set(static.get(product, {}).get("not_enforced", []))
    entries: dict = {}
    for r in manifest:
        if r.product != product or r.optional:
            continue
        if not r.verified:
            state = "unverified"
        elif r.permission in not_enforced or (r.kind in ("role", "scp") and r.group.startswith("informational")):
            state = "not_enforced"
        else:
            continue
        entry = entries.setdefault((r.permission, state), {
            "permission": r.permission, "kind": r.kind, "source": r.source, "state": state, "static": True,
            "wording": _STATIC_WORDING[state].format(p=r.permission), "credentials": []})
        entry["credentials"] = list(dict.fromkeys(entry["credentials"] + list(r.credentials)))
    return entries


def _add_probe_unverified(entries: dict, row: dict, name: str, kind: str) -> None:
    """A name a 401/403 reports that is UNVERIFIED (the row or the name): listed as unverified, never missing."""
    source = "probe 401/403" + ("" if row.get("verified", True) else " (probe UNVERIFIED)")
    entry = entries.setdefault((name, "unverified"), {"permission": name, "kind": kind, "source": source,
                                                      "state": "unverified", "static": False, "credentials": []})
    if row.get("credential"):
        entry["credentials"] = list(dict.fromkeys(entry["credentials"] + [row["credential"]]))


def _merge_missing(entries: list) -> list:
    """One entry per (permission, tenant, credential). A name that both token claims and a 401/403 report lists
    both sources."""
    merged: dict = {}
    for e in entries:
        key = (e["permission"], e["tenant_id"], e["credential"])
        if key not in merged:
            merged[key] = {**e, "sources": [e["source"]]}
            continue
        m = merged[key]
        if e["source"] not in m["sources"]:
            m["sources"].append(e["source"])
        m["source"] = " and ".join(m["sources"])
        if m.get("client_id") is None:
            m["client_id"] = e.get("client_id")
    return list(merged.values())


# ---- the signed-in user's observed O365 section: reads the stored user rows, never a token cache --------
# Labels of what FORGE tries; whether a name is held comes only from the rows (decision 7).
O365_FEATURES = (("Mail send", "Mail.Send"), ("Mail write", "Mail.ReadWrite"), ("Shared send", "Mail.Send.Shared"),
                 ("Shared write", "Mail.ReadWrite.Shared"), ("Files", "Files.ReadWrite.All"),
                 ("Sites", "Sites.Selected"), ("Profile", "User.Read"))
_GRAPH_AUDIENCE = "https://graph.microsoft.com"
_MAIL_KEY = "MAIL_CLIENT_ID"
_MAIL_HEAD = 'MAIL app "'
_GRANT_HEADS = (_MAIL_HEAD, 'FORGE sign-in app "')         # the two app-grant rows; every other user row is an audience row
_NOT_READ_MARK = "Delegated grants"                         # the untested name a failed delegated-grants read leaves
_SIGN_IN_APP = "FORGE sign-in app"
_GRAPH_ROW = "Microsoft Graph via signed-in user"           # the Graph .default audience row (user_probes.outcome_line)
_SEND_DECIDES = "the send itself is decided at send time by the call result"
_NONE_GRANTED = re.compile(r"(?:delegated grants not read \([^)]*\); )?no application permission granted")
_SOME_GRANTED = re.compile(r"(?:delegated grants not read \([^)]*\); )?\d+ application permissions granted")


def _names(row: dict, key: str, audience: Optional[str] = None) -> set:
    return {v[0] for v in row.get("via") or () if v[1] == key and (audience is None or v[2] == audience)}


def _mail_app(row: Optional[dict], app_names) -> dict:
    """What the MAIL application row (delegated grants and application-permission count, both read-only) says."""
    rest = (row.get("detail") or "").partition('" (home tenant): ')[2] if row else ""   # a tenant-controlled name sits before it
    unread = row is None or any(u[0] == _NOT_READ_MARK for u in row.get("untested") or ())
    grants = None if unread else sorted(_names(row, _MAIL_KEY))
    if app_names:
        perms = "granted"
    elif _NONE_GRANTED.match(rest):
        perms = "none-granted"
    elif _SOME_GRANTED.match(rest):
        perms = "granted"
    else:
        perms = "not-tested"
    if row is None:
        line = "MAIL app: delegated grants not tested (the last run read no MAIL app grants). Fix: sign in to FORGE, then run the health check"
    else:
        line = row["detail"]
        if unread and "not tested" not in line and "not read" not in line:
            line += " Delegated grants: not tested."
    return {"application_permissions": perms, "delegated_grants": grants, "line": line}


def o365_view(user_rows: list, mail_app_names=None, at: Optional[str] = None, mail_app_some=None) -> dict:
    """The O365 section from the last run's signed-in user rows and the MAIL app-only token's permission names
    (None = never observed). Held = in a row's via, absent = in a row's verified required (observed not-consented),
    anything else is not-tested: a manifest name only labels a row. Pure; the flow is advisory, the send decides.
    N tenants: ``mail_app_names`` is what EVERY observed tenant's MAIL token holds, ``mail_app_some`` what at least
    one holds (a superset; default = the same set). A name only some tenants hold reads "partial", never "held"."""
    rows = [r for r in sanitize_rows(user_rows) if r.get("bundle") == user_probes.USER_BUNDLE]
    mail_row = next((r for r in rows if (r.get("detail") or "").startswith(_MAIL_HEAD)), None)
    audience_rows = [r for r in rows if not (r.get("detail") or "").startswith(_GRANT_HEADS)]
    held, refused = set(), set()
    for r in audience_rows:
        held |= _names(r, user_probes.SIGNED_IN_USER, _GRAPH_AUDIENCE)
        refused |= {n[0] for n in r.get("required") or () if n[2]}
    refused -= held
    # The Graph row decides: Conditional Access can expire one audience and not another, so another audience's ok
    # never says the Graph sign-in works. Without a Graph row, any ok audience row counts.
    graph_rows = [r for r in audience_rows if (r.get("detail") or "").startswith(_GRAPH_ROW)]
    observed = bool(held or refused) or any(r.get("status") == "ok" for r in graph_rows or audience_rows)
    label = next((r["app_name"] for r in audience_rows if r.get("app_name")), _SIGN_IN_APP)
    if observed:
        reason = ""
    elif not rows:
        reason = "run the health check"
    else:
        reason = "sign in to FORGE" if any("sign in to FORGE" in (r.get("detail") or "") for r in rows) \
            else "the signed-in user check did not succeed: see its credential card"
    app = None if mail_app_names is None else set(mail_app_names)
    some = app if app is None or mail_app_some is None else set(mail_app_some) | app
    wanted = [*O365_FEATURES, *((n, n) for n in sorted(held - {p for _f, p in O365_FEATURES}))]
    optional = user_probes.optional_scope_names()
    features = [{"feature": f, "permission": p,
                 "delegated": "held" if p in held else "absent" if p in refused else "not-tested",
                 "application": "not-tested" if app is None else "held" if p in app else "partial" if p in some else "absent",
                 "application_key": _MAIL_KEY,
                 "line": f"{p} via delegated: signed-in user token ({label}) | application: {_MAIL_KEY}"}
                for f, p in wanted]
    features = [f for f in features if f["permission"] not in optional or f["delegated"] == "held"
                or f["application"] in ("held", "partial")]
    if app is not None and "Mail.Send" in app:
        flow, note = "application", "Mail.Send is held by the MAIL application token"
    elif "Mail.Send" in held:
        flow, note = "delegated", "Mail.Send is held by the signed-in user token"
    elif "Mail.Send" in refused:
        flow, note = "none", f"ask an admin to consent Mail.Send on {label}"
    elif some is not None and "Mail.Send" in some:    # held by the MAIL token in some tenants only (not in `app`)
        flow, note = "none", "Mail.Send is held by the MAIL application token in some tenants only"
    elif observed:      # the sign-in works: signing in again would not help
        flow, note = "none", "Mail.Send could not be confirmed: run the health check again"
    else:
        flow, note = "none", "Mail.Send was not observed: sign in to FORGE, then run the health check"
    return {"delegated": {"state": "observed" if observed else "not-tested", "reason": reason, "app_label": label,
                          "at": at or ""},
            "features": features, "mail_app": _mail_app(mail_row, some),
            "flow_used": flow, "flow_note": f"{note}; {_SEND_DECIDES}"}


def _named_row(row: dict, names: Mapping[str, str]) -> dict:
    """A probe row whose ``tenant_name`` is a real name or empty: a name that is an id (or no name read) never reaches the
    panel; the configured friendly name fills the gap."""
    tid = row.get("tenant_id")
    if not tid:
        return row
    name = tenant_label(tid, row.get("tenant_name") or names.get(tid.lower()))
    return row if name == row.get("tenant_name") else {**row, "tenant_name": name}


def build_view(expiry: list, scopes: list, last_run: dict, manifest=None, rw_unlocked: bool = False,
               expiry_keys: Optional[Mapping[str, str]] = None, mail_app_names=None, mail_app_some=None,
               tenant_names: Optional[Mapping[str, str]] = None) -> dict:
    """``tenant_names`` is ``{tenant_id.lower(): friendly name}``: the only way a tenant is named in a line."""
    manifest = scope_manifest.MANIFEST if manifest is None else manifest
    names = tenant_names or {}
    static = {e["product"]: e for e in scope_manifest.scope_status({}, manifest)}   # the manifest alone
    kinds = {r.permission: r.kind for r in manifest}
    ran = sanitize_rows(last_run.get("results", [])) if last_run.get("ran") else []
    # The signed-in user is not a platform: its rows are shown by its credential card and the O365 section.
    results = [r for r in ran if r.get("bundle") != user_probes.USER_BUNDLE]
    products = list(dict.fromkeys([r.product for r in manifest] + [s["product"] for s in scopes]
                                  + [r["product"] for r in results if r.get("product")]))
    by_scope = {s["product"]: s for s in scopes}
    platforms = []
    for product in products:
        s = by_scope.get(product, {})
        obs = s.get("observations", [])
        found = []
        for o in obs:
            for name in o["missing"]:
                kind = kinds.get(name.split(" | ")[0], "role")
                found.append({"permission": name, "kind": kind, "tenant_id": o["tenant_id"], "client_id": o["client_id"],
                              "credential": o["credential"], "source": "token claims",
                              "fix": fix_line(product, name, kind, o["tenant_id"],
                                                 names.get((o["tenant_id"] or "").lower()))})
        unverified = _unverified(product, manifest, static)
        probe_rows = [_named_row(r, names) for r in results if r["product"] == product]
        for row in probe_rows:
            if row["status"] != "missing-access":
                continue
            for name, kind, verified in row.get("required", []):
                if verified and row.get("verified", True):
                    found.append({"permission": name, "kind": kind, "tenant_id": row.get("tenant_id"), "client_id": None,
                                  "credential": row.get("credential"), "source": "probe 401/403",
                                  "fix": fix_line(product, name, kind, row.get("tenant_id"),
                                                     names.get((row.get("tenant_id") or "").lower()))})
                else:
                    _add_probe_unverified(unverified, row, name, kind)
        merged = _merge_missing(found)
        seen = list(dict.fromkeys((v["permission"], v["key"], o["audience"], v.get("flow", ""))
                                  for o in obs for v in o.get("via", ())))
        via = _via([{"permission": p, "key": k, "audience": a, "flow": f} for p, k, a, f in seen], {m["permission"] for m in merged})
        unchecked = [{"tenant_id": o["tenant_id"], "client_id": o["client_id"], "credential": o["credential"]}
                     for o in obs if not o.get("checked")]
        claims = s.get("status", "not-checkable")
        if claims == "ok" and unchecked:
            claims = "not-checkable"     # a vacuous observation is not "ok" (.checked)
        platforms.append({"product": product, "label": PRODUCT_LABEL.get(product, product),
                          "claims_status": claims,
                          "claims_label": CLAIMS_LABELS.get(claims) or f"Unknown status: {claims}",
                          "unchecked": unchecked, "missing": merged, "via": via,
                          "unverified": list(unverified.values()), "probe": probe_rows})
    return {
        "expiry": [{**asdict(e), "label": _expiry_label(e, rw_unlocked)} for e in expiry],
        "platforms": platforms,
        "health_check": {k: last_run.get(k) for k in ("ran", "trigger", "at", "detail")},
        "credentials": credential_cards(last_run.get("credentials") or {}, expiry, expiry_keys or {}, rw_unlocked),
        "tiers": {b: {"state": s, "label": _tier_label(s)} for b, s in (last_run.get("tiers") or {}).items()},
        "o365": o365_view(ran, mail_app_names, last_run.get("user_at") or last_run.get("at"), mail_app_some),   # when the user rows were observed
    }
