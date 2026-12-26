"""A deliberately-violating fixture — imports requests directly instead of through shared.http.
Used only by tests/test_check_addon_imports.py; never executed for real."""
import requests  # noqa: F401

from shared.addons.spec import AddonSpec


def _run(ctx, **params):
    return requests.get("https://example.com")


ADDON = AddonSpec(id="bad", title="Bad", category="utility", run=_run, summary="violates the rule")
