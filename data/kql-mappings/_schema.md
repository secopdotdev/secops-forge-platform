# Mapping File JSON Contract

This document defines the exact JSON shapes loaded by `shared/kql_translate/mapping.py`.
All three files live under `data/kql-mappings/`. Do not rename columns or change types
without updating both this contract and the translator code in the same commit.

---

## table-map.json

A **JSON array** of objects. Each object represents one directed (or bidirectional)
relationship between a Sentinel/LA table and a Defender XDR table.

```json
[
  {
    "sentinel": "SigninLogs",
    "xdr": "EntraIdSignInEvents",
    "confidence": "high",
    "bidirectional": true,
    "closest_equivalent": false,
    "notes": "Partial overlap only — different columns/coverage. Not a drop-in replacement.",
    "provenance": "https://learn.microsoft.com/defender-xdr/advanced-hunting-entraidsigninevents-table"
  }
]
```

| Field | Type | Values | Required |
|-------|------|--------|----------|
| `sentinel` | string | Sentinel/LA table name, or `null` for XDR-only tables | yes |
| `xdr` | string | XDR table name, or `null` for Sentinel-only tables | yes |
| `confidence` | string | `"high"` / `"medium"` / `"low"` | yes |
| `bidirectional` | bool | `true` = translator may rewrite in either direction; `false` = one-way hint only | yes |
| `closest_equivalent` | bool | `true` = tables are NOT equivalent but are the closest available substitute (different schema, different data population) | yes |
| `notes` | string | Human-readable caveat | yes |
| `provenance` | string | URL to authoritative documentation | yes |

**Semantics:**
- `closest_equivalent: false` = documented overlap (may still be partial).
- `closest_equivalent: true` = best-available substitute with known gaps; translator MUST emit a `// WARNING:` annotation.
- `bidirectional: false` + `closest_equivalent: true` = one-universe table; no reverse translation is safe.

---

## column-map.json

A **JSON object**. Keys are `"SentinelTable->XdrTable"` (ASCII `->`, no Unicode arrows).
Values are arrays of column-mapping objects.

```json
{
  "SigninLogs->EntraIdSignInEvents": [
    {
      "sentinel": "TimeGenerated",
      "xdr": "Timestamp",
      "confidence": "high",
      "notes": "Time column rule: Sentinel/LA tables use TimeGenerated; XDR-native use Timestamp.",
      "provenance": "https://learn.microsoft.com/defender-xdr/advanced-hunting-microsoft-defender#what-to-expect-for-defender-xdr-tables-streamed-to-microsoft-sentinel"
    }
  ]
}
```

| Field | Type | Required |
|-------|------|----------|
| `sentinel` | string (column name) | yes |
| `xdr` | string (column name) | yes |
| `confidence` | `"high"` / `"medium"` / `"low"` | yes |
| `notes` | string | no (omit if obvious) |
| `provenance` | string URL | yes |

**Special key `"*->*"`** (star-star): universal column renames that apply across ALL table pairs
(e.g. `TimeGenerated->Timestamp`). The translator applies star-star rules first, then
table-specific rules which override.

---

## value-map.json

A **JSON object**. Keys are either a **semantic name** (lowercase, no spaces) for
cross-table transforms, or `"Table.Col->Table.Col"` for a column-specific transform.

```json
{
  "boolean": {
    "description": "XDR-native boolean columns changed from 1/0 to True/False on 2026-02-25.",
    "scope": "XDR-native tables only. NOT Sentinel/LA pass-through tables.",
    "exceptions": ["EntraIdSignInEvents.IsManaged", "EntraIdSignInEvents.IsCompliant"],
    "transforms": [
      {"from": 1, "to": "True"},
      {"from": 0, "to": "False"}
    ],
    "confidence": "high",
    "provenance": "https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-changes#november-2025"
  },
  "SigninLogs.ResultType->EntraIdSignInEvents.ErrorCode": {
    "description": "ResultType (string) in SigninLogs maps to ErrorCode (int) in EntraIdSignInEvents. Same error codes, different types.",
    "transforms": [
      {"from": ""0"", "to": 0, "meaning": "success"},
      {"from": "string-code", "to": "int-code", "note": "All non-zero codes share the same numeric value; cast required."}
    ],
    "confidence": "high",
    "provenance": "https://learn.microsoft.com/defender-xdr/advanced-hunting-entraidsigninevents-table"
  }
}
```

| Field | Type | Required |
|-------|------|----------|
| `description` | string | yes |
| `scope` | string | no (include when scope-limited) |
| `exceptions` | array of strings | no |
| `transforms` | array of `{from, to, ...}` objects | yes |
| `confidence` | `"high"` / `"medium"` / `"low"` | yes |
| `provenance` | string URL | yes |

---

## Translator load order

1. Load `table-map.json` → build bidirectional lookup dict.
2. Load `column-map.json` → build per-table-pair rename dict; apply `*->*` as base, overlay table-specific.
3. Load `value-map.json` → register value transform handlers keyed by semantic name or table.col path.
4. On translate: table rename → column renames → value transforms → emit warnings for `closest_equivalent: true` and type-change renames.
