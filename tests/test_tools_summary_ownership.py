"""Tile ownership: a platform tile follows the credentials that own the platform, not a sibling's extra read."""
from __future__ import annotations

from dataclasses import asdict

from api.tools import _summary
from shared.platform import health_probes as hp

_DENIED = "Graph read failed: Organization.Read.All missing. Fix: grant it."


def _row(product, cred, status, detail="read succeeded.", tid="t1"):
    return asdict(hp.ProbeResult(product, tid, None, status, detail, 5, (), "Contoso", cred, "ro", "App", "entra"))


def test_defender_ro_graph_403_does_not_paint_the_graph_tile():
    rows = [_row("graph", "GRAPH_RO", "ok"), _row("graph", "GRAPH_RO", "ok", tid="t2"),
            _row("graph", "DEFENDER_RO", "missing-access", _DENIED),
            _row("defender", "DEFENDER_RO", "missing-access", "Defender read failed: HTTP 403. Fix: grant it.")]
    s = _summary(rows)
    assert s["graph"]["status"] == "ok" and s["graph"]["detail"] == "read succeeded."
    assert s["defender"]["status"] == "missing-access"


def test_graph_ro_failing_paints_the_graph_tile():
    rows = [_row("graph", "GRAPH_RO", "missing-access", _DENIED), _row("graph", "GRAPH_RO", "ok", tid="t2"),
            _row("graph", "DEFENDER_RO", "ok")]
    assert _summary(rows)["graph"]["status"] == "missing-access"


def test_no_owning_rows_falls_back_to_all_rows():
    rows = [_row("graph", "DEFENDER_RO", "missing-access", _DENIED)]
    s = _summary(rows)
    assert s["graph"]["status"] == "missing-access" and s["graph"]["detail"] == _DENIED
