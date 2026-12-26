# SecOps Forge

SecOps Forge is an extensible platform for running Defender and CrowdStrike API tasks, not a pack
of ready-made hunts.

It gives you a local web page and a set of command-line scripts, one credential and permission
model for both, and a small plug-in shape for adding your own tasks. The tasks and queries that ship
with it are examples and starting points. Several of them have never been run against a live tenant;
see [What has and has not been run live](#what-has-and-has-not-been-run-live).

Copyright (C) 2026 secopdotdev. Licensed under GPL-3.0-only (see `LICENSE`). No warranty.

## Safety: read this first

Some tasks change your tenant: isolate or contain devices, run Live Response scripts, close
incidents and alerts, disable users, push indicators, create detections and analytics rules, send
mail, and activate or deactivate privileged roles (Entra and Azure PIM). Try them in a test tenant
first, and give the write credentials only the permissions you need.

**In the web page**, write tasks run in two steps. STAGE is a preview. SUBMIT performs the change,
and needs a confirmation and the read-write unlock (the NetBox push uses a stored automation
credential instead). `emailer` has no preview.

**Role activation is different.** It uses your own sign-in, not the read-write unlock, and **Activate
Selected submits by itself after 4 seconds unless you cancel**. `scripts/pim-schedule.ps1` registers a
scheduled task that activates roles unless you pass `-DryRun`.

**On the command line the defaults differ from script to script.** Check before you run one.

| Writes only when you ask | Writes **unless** you pass `--dry-run` | No preview |
|---|---|---|
| `close-incidents.py` (`--execute --yes`) | `bulk-alert-triage.py` | `emailer.py` |
| `defender-machine-action.py` (`--execute`) | `defender-unisolate-devices.py` | |
| `defender-rtr-script.py` (`--execute`) | `disable-entra-user.py` | |
| `falcon-rtr-run.py` (`--execute`) | `falcon-contain-device.py` | |
| `sentinel-analytics-import.py` (`--submit`) | `ioc-pusher.py` | |
| `defender-custom-detection-upload.py` (`--submit`) | `netbox-sentinel-push.py` | |
| | `utilities/azure-pim-requestor.py` (activates roles) | |
| | `run.py --pim`, `run.ps1 --pim` (activate roles) | |

The server listens on `127.0.0.1` only. It has no user accounts: anyone who can use your session on
that machine can use it. Do not expose it through a proxy or a port forward to other people.

## Supported systems

- **Windows 10 or 11** is the main target: `run.ps1`, the tray icon, lock-on-sign-out, DPAPI
  keyring storage and scheduled tasks are Windows features.
- **Linux (including WSL2)**: the test suite and server start-up were checked on WSL2 with
  Python 3.13. The Windows features above are not available.
- **macOS**: not tried.
- Python 3.12 or later. Only 3.13 was tested for this release.

## Install and run

Windows, in PowerShell:

```powershell
.\run.ps1            # creates .venv, installs requirements, checks the setup
.\.venv\Scripts\python.exe server.py
```

Linux:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -e .
python server.py
```

`-e .` matters: the scripts import the `shared` package from it.

Open <http://127.0.0.1:7113>. If the port is taken the server picks another and prints it.
It starts with no configuration; tasks then report which credential is missing.

The page loads the Monaco editor from `cdn.jsdelivr.net` and fonts from Google Fonts.

### Configure

Copy the templates and fill in only what you use. They are all blank apart from harmless defaults.

| Template | Copy to | Holds |
|---|---|---|
| `env-template.env` | `.env` | non-secret settings |
| `app-packager-template.env` | `app-packager.env` | non-secret tenant and app IDs for sign-in |
| `ro-template.env` | your own file | read-only credentials |
| `rw-template.env` | `rw.env` | write credentials |

Two ways to give the tools their credentials:

1. **Environment variables** (simplest): export the names from the templates, for example
   `FALCON_RO_CLIENT_ID`, in the shell that starts the server or a script. Never put secrets in
   `.env`.
2. **Encrypted bundles**: `secrets-ro.7z` and `secrets-rw.7z`. Make the write bundle with
   `python utilities/make-rw-bundle.py --source rw.env` (you choose a passphrase). The read-only
   bundle can be bound to your tenant with `utilities/arm-ro-bundle.py` (Azure Key Vault) or
   `utilities/arm-ro-bundle-group.py` (group membership); see each script's `--help`. Delete the
   filled plaintext file afterwards. Never commit any of these files.

### Command line

```bash
python investigations/falcon-intel-enrich.py --value example.com --type domain
python utilities/kql-translate.py --help
python threat-hunting/run-hunt.py --help
```

`utilities/azure-pim-requestor.py` activates Entra and Azure PIM roles.

### Editor highlighting (optional)

The KQL editor opens as plain text. Kusto highlighting and completion come from
[monaco-kusto](https://github.com/Azure/monaco-kusto) (MIT), which is not bundled. To add it, put
the `release/min/` files of `@kusto/monaco-kusto` 14.2.3 in `docs/vendor/monaco-kusto/`, copy
`bridge.min.js`, `kusto.javascript.client.min.js`, `newtonsoft.json.min.js` and
`Kusto.Language.Bridge.min.js` also to `docs/vendor/monaco-kusto/vs/language/kusto/`, and add
Monaco 0.52.2's editor worker as `editor-workerMain.js`. This route was not tried with this release.

## Add a task

A task is one file named `*_addon.py` that defines `ADDON`. Put it in `investigations/`,
`kpi-reporting/`, `incident-response/`, `utilities/` or `shared/hunt/addons/`, then restart the
server. For example, `utilities/hello_addon.py`:

```python
"""Smallest possible task: echoes a greeting, needs no credentials."""
from __future__ import annotations

from shared.addons.spec import AddonSpec, ParamSpec


async def run(ctx, *, name: str = "world"):
    return [{"greeting": f"hello {name}", "status": "ok"}]


ADDON = AddonSpec(
    id="hello",
    title="Hello",
    category="utility",
    run=run,
    summary="Example task.",
    params=(ParamSpec("name", "str", "Name", default="world"),),
)
```

It appears in the page's task list, and `POST /api/actions/hello/run` with the headers
`X-Forge-Request: 1` and an allowed `Origin` returns the rows.

For a real task:

- Get API clients from `ctx`: `ctx.client("defender")`, `ctx.client("falcon")`,
  `ctx.client("graph")`, `ctx.client("sentinel")`. Do not build your own.
- List what it cannot run without, for example `requires=("falcon",)`, so a missing credential is
  an error and never an empty result.
- A task that changes something sets `tier="rw"` and a `confirm_phrase`, takes `dry_run`, makes no
  write call when `dry_run` is true, and asks for `ctx.client(name, write=True)` only otherwise.
- A broken `*_addon.py` stops the server at start-up, on purpose. Two tasks cannot share an `id`.
- See `shared/addons/spec.py` for parameters, target lists and script inputs.
- Add the permissions it needs to `shared/platform/scope_manifest.py` and
  `docs/api-permissions.md` together (a test compares them).

## API permissions

Grant only what the tasks you use need. The full list, with which names were confirmed in vendor
documentation and which are unverified, is in [`docs/api-permissions.md`](docs/api-permissions.md).
The main ones:

| Use | Defender (WindowsDefenderATP / Graph) | CrowdStrike API client scope |
|---|---|---|
| Alerts and incidents (read) | `SecurityAlert.Read.All`, `SecurityIncident.Read.All`, `Alert.Read.All` | Alerts: Read |
| Hunting | `AdvancedQuery.Read.All` or `AdvancedHunting.Read.All`; `ThreatHunting.Read.All` (Graph) | Hosts: Read |
| Vulnerabilities | `Vulnerability.Read.All` | Spotlight Vulnerabilities: Read |
| Intel | | Falcon Intelligence Actors and Indicators: Read |
| Device actions | `Machine.Isolate`, `Machine.Scan`, `Machine.RestrictExecution`, `Machine.LiveResponse`, `Library.Manage` | Hosts: Write |
| Indicators | `Ti.ReadWrite.All` | IOC Management: Write |
| Live response | `Machine.LiveResponse` | Real Time Response (and Admin) |

Sentinel needs the Log Analytics Reader role (plus Sentinel Reader or Contributor for analytics
rules). NetBox and Microsoft Graph mail are optional extras.

## What has and has not been run live

"Ran" means an earlier, private version of the task returned a successful result against a real
tenant, and no later recorded attempt failed. **The code in this repository, as published, has not
been run against any tenant.** A successful run says the calls worked, not that the results were
checked for correctness.

**Ran, read-only:**

- `mdca-alerts-export` (returned alerts).
- `defender-identity-alerts`, `identity-risk-correlate`, `secops-metrics`,
  `shift-handoff-brief`: the last recorded run returned no rows. `shift-handoff-brief` has
  since lost a third data source and has not run in this form. The
  CrowdStrike part of `shift-handoff-brief` calls an API that CrowdStrike has retired, so do not
  read an empty CrowdStrike section as "no detections".
- `kql-translate` ran offline; its translations were not compared live.
- The editor's Sentinel schema fetch and the web page's CrowdStrike connectivity test.

**Ran, and changes roles:** PIM role activation and deactivation.

The latest changes (PIM error handling and settings saves, the justification length limit, logging
of failed responses, the keyboard and layout pass) are tested against mocks only.

**Ran once, then failed on a later or larger run:**

- Server error (HTTP 502) on the last attempt: `sentinel-alert-export`, `signin-analytics`,
  `sentinel-analytics-export`, `azure-sentinel-query` (it had only run trivial queries).
- API scope not granted on the last attempt: `falcon-identity-detections`, `falcon-intel-enrich`.
- Server error after deep paging: `defender-mdvm-export`.

**Never succeeded live:** `vuln-report`, `mdo-email-hunt`, `risky-user-check`,
`falcon-spotlight-export`, `netbox-ipam-export`, `netbox-sentinel-push`, `ioc-enrich`,
`falcon-rtr-run`, `defender-poll-to-csv`.

**Never run live:**

- Every built-in hunt query: `hunt-identity`, `hunt-host`, `hunt-url`, `hunt-ip`, `hunt-hash`,
  `hunt-alerts-rollup`, `hunt-lateral-movement`, smart search, `threat_hunting.ipynb` and
  `run-hunt.py` (all use `shared/hunt/`).
- Every campaign workflow in `threat-hunting/workflows/`: phishing, persistence, credential
  access, lateral movement, exfiltration, C2 beaconing, ransomware precursors and the campaign
  runner. They are tested against mocks only.
- The editor's default query.
- Every write action: `close-incidents`, `bulk-alert-triage`, `defender-machine-action`,
  `defender-rtr-script`, `defender-unisolate-devices`, `disable-entra-user`,
  `falcon-contain-device`, `falcon-rtr-script`, `ioc-pusher`, `emailer`,
  `defender-custom-detection-upload`, `sentinel-analytics-import --submit`.
- `sentinel-analytics-bridge`, `spn-risk-check.py`, `spn-tenant-verify.py`.

Treat every query as a draft: check the tables, columns and thresholds against your own data before
you rely on an empty result.

## Tests

```bash
pip install pytest pytest-asyncio pytest-timeout pytest-xdist
python -m pytest -n auto --dist loadfile
```

The tests use mocks and need no tenant. Some use `node` or `pwsh`.
A few timing-sensitive tests can fail in a parallel run or on a slow machine; run them alone.
`tests/test_run_ps1_probe.ps1` is Windows-only.

## Third-party content

`data/defender_ah_schema.json` and `data/kql-mappings/` are derived from Microsoft Learn
documentation (<https://learn.microsoft.com>), licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/); they were converted to JSON and
shortened. The icons drawn in the web page come from Feather (MIT) and Lucide (ISC); their notices
are in [`NOTICE`](NOTICE).

## Known problems

See the repository's issues.
