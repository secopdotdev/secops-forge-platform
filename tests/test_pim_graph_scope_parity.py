"""CLI GRAPH_ENTRA_READ_SCOPES: order and multi-tenant fallback coverage.

RoleAssignmentSchedule.ReadWrite.Directory + RoleManagement.Read.Directory -- the pair
the web page asks for -- are tried FIRST. The CLI keeps a broader multi-tenant
fallback list than the web page. This CLI supports
multi-tenant runs against one AZURE_CLIENT_ID app made multi-tenant, where each
tenant's admin consents independently -- a tenant that granted a DIFFERENT (but still
safe, read-only) scope than the preferred pair must still find a working fallback.
An earlier version of this fix incorrectly narrowed the list to exactly the 2
preferred scopes (a real correctness regression caught by adversarial review, since a
tenant consenting only e.g. RoleEligibilitySchedule.Read.Directory would then exhaust
the fallback list and fail outright where it previously succeeded). The corrected
policy: permanently DROP only the two genuinely dangerous scopes
(RoleEligibilitySchedule.ReadWrite.Directory, RoleManagement.ReadWrite.Directory --
admin-grant-only, a cause of AADSTS65004); KEEP every other
read-only candidate as a fallback probe, with the preferred pair tried first.
"""
from __future__ import annotations

import importlib.util
import pathlib
import sys as _sys

# Load the hyphenated script via importlib (same pattern as test_pim_scope_diagnostic.py).
_SCRIPT = pathlib.Path(__file__).parent.parent / "utilities" / "azure-pim-requestor.py"
_spec = importlib.util.spec_from_file_location("azure_pim_requestor_scope_parity", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
_sys.modules.setdefault("azure_pim_requestor_scope_parity", _mod)
_spec.loader.exec_module(_mod)

PIMActivator = _mod.PIMActivator

_ADMIN_CONSENT_SCOPES = {
    "https://graph.microsoft.com/RoleEligibilitySchedule.ReadWrite.Directory",
    "https://graph.microsoft.com/RoleManagement.ReadWrite.Directory",
}
_PREFERRED_SET = {
    "https://graph.microsoft.com/RoleAssignmentSchedule.ReadWrite.Directory",
    "https://graph.microsoft.com/RoleManagement.Read.Directory",
}
# Safe (read-only, no admin-grant requirement) fallback candidates for OTHER tenants
# whose admin consented a different scope than the preferred pair.
_MULTI_TENANT_FALLBACK_CANDIDATES = {
    "https://graph.microsoft.com/RoleEligibilitySchedule.Read.Directory",
    "https://graph.microsoft.com/RoleManagement.Read.All",
}


def test_fallback_scopes_include_preferred_set():
    """The preferred pair is present (both tried, ReadWrite first -- see below)."""
    assert _PREFERRED_SET <= set(PIMActivator.GRAPH_ENTRA_READ_SCOPES)


def test_fallback_scopes_never_request_admin_consent_scopes():
    """The two admin-grant scopes must never be probed."""
    assert not (set(PIMActivator.GRAPH_ENTRA_READ_SCOPES) & _ADMIN_CONSENT_SCOPES)


def test_fallback_scopes_keep_multi_tenant_read_only_candidates():
    """The other read-only candidates are KEPT (not dropped) for multi-tenant coverage
    -- a tenant that consented a different safe scope than the preferred pair must still find
    a working fallback. (An earlier version of this fix incorrectly dropped these,
    caught by adversarial review -- see module docstring.)"""
    assert _MULTI_TENANT_FALLBACK_CANDIDATES <= set(PIMActivator.GRAPH_ENTRA_READ_SCOPES)


def test_readwrite_scope_probed_before_read_only_scope():
    """ReadWrite is tried first so the cached scope also covers the activation POST."""
    scopes = PIMActivator.GRAPH_ENTRA_READ_SCOPES
    rw_idx = scopes.index(
        "https://graph.microsoft.com/RoleAssignmentSchedule.ReadWrite.Directory"
    )
    ro_idx = scopes.index("https://graph.microsoft.com/RoleManagement.Read.Directory")
    assert rw_idx < ro_idx


def test_web_pim_activator_inherits_same_corrected_scope_list():
    """shared.pim_engine.WebPIMActivator (FORGE web engine) shares the same class
    attribute -- fixing the CLI list fixes the FORGE probe fallback too."""
    from shared.pim_engine import WebPIMActivator

    assert WebPIMActivator.GRAPH_ENTRA_READ_SCOPES == PIMActivator.GRAPH_ENTRA_READ_SCOPES
