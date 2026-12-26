"""One-off manual probe: feed a synthetic 429 through HttpTroubleshooter.

Two modes controlled by PROBE_MODE env var:
  dry-run  (default) — no writebacks, no toasts, just log
  real            — actually rewrite pim.env.bat and setx (revert manually after!)

Usage:
    .venv\\Scripts\\python.exe tests\\manual\\probe_429.py
    set PROBE_MODE=real && .venv\\Scripts\\python.exe tests\\manual\\probe_429.py
"""
import os
import sys
from pathlib import Path

# Add utilities/ to sys.path so the module imports.
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "utilities"))

from azure_pim_troubleshooter import HttpTroubleshooter, TroubleshooterConfig  # type: ignore[import-not-found]


class FakeResp:
    def __init__(self, status: int, text: str = ""):
        self.status_code = status
        self.text = text
        self.headers = {}
        self.url = "https://probe.example/test"


mode = os.environ.get("PROBE_MODE", "dry-run").lower()
dry_run = mode != "real"

cfg = TroubleshooterConfig(
    env_file=ROOT / "utilities" / "pim.env.bat",
    state_file=Path.home() / ".azure-pim-troubleshooter-state.json",
    log_file=ROOT / "utilities" / "azure-pim-troubleshooter.log",
    dry_run=dry_run,
    enable_toast=False,  # skip toast in probe to avoid Windows popup
)
ts = HttpTroubleshooter(cfg)

print(f"[probe] mode={'real' if not dry_run else 'dry-run'}")
print(f"[probe] env_file={cfg.env_file}")
print(f"[probe] state_file={cfg.state_file}")
print(f"[probe] log_file={cfg.log_file}")
print()

# Fire a 429 first
print("[probe] firing synthetic 429...")
ts.observe(FakeResp(429), ctx={"url": "https://probe.example/test", "tenant_id": "probe-tenant"})

# Then a 403 InsufficientPrivileges
print("[probe] firing synthetic 403 InsufficientPrivileges...")
ts.observe(
    FakeResp(403, text='{"error":{"code":"InsufficientPrivileges","message":"caller lacks role"}}'),
    ctx={"url": "https://management.azure.com/subscriptions/probe", "tenant_id": "probe-tenant"},
)

# Then a 400 with AADSTS90002
print("[probe] firing synthetic 400 AADSTS90002...")
ts.observe(
    FakeResp(400, text="AADSTS90002: Tenant 'probe-bad-tenant' not found."),
    ctx={"url": "https://login.microsoftonline.com/probe-bad-tenant/oauth2/token", "tenant_id": "probe-bad-tenant"},
)

print()
print(f"[probe] Done. Check {cfg.log_file}")
if not dry_run:
    print(f"[probe] Check {cfg.env_file} for updated PIM_POLL_INTERVAL_SECONDS")
    print(f"[probe] Check HKCU: [Environment]::GetEnvironmentVariable('PIM_POLL_INTERVAL_SECONDS', 'User')")
