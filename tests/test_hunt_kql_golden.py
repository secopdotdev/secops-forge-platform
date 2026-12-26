"""Lock async hunt queries to captured sync KQL/FQL and source order."""
import json
from pathlib import Path

import pytest

from shared.addons.context import AddonContext
from shared.hunt.context import HuntContext
from shared.hunt.hunts import HUNTS

GOLDEN = json.loads((Path(__file__).parent / "fixtures" / "hunt_kql_golden.json").read_text())
CTX = dict(
    upn="a.b@corp.com", hostname="ws-1", url="https://evil.example/x",
    ip_address="10.0.0.5", file_hash="a" * 64,
    window_start="2026-01-01T00:00:00Z", window_end="2026-01-08T00:00:00Z",
)


# NOTE: the golden entries for "Lateral Movement" Falcon queries (both the
# 'Lateral Movement' and 'Credential Access' tactics) were intentionally changed
# on 2026-10-08 to be scoped by host/UPN pivots; they are
# no longer pre-port bytes. All other entries remain pre-port bytes.


def _recording_ctx(sink, **overrides):
    class Graph:
        async def run_hunting_query(self, query, *, timespan):
            assert timespan == "2026-01-01T00:00:00Z/2026-01-08T00:00:00Z"
            sink.append(["Defender", query])
            return []

    class Sentinel:
        async def run_kql(self, query, timespan=None):
            sink.append(["Sentinel", query])
            return []

    class Falcon:
        async def call(self, service, method, **kwargs):
            if method in ("query_alerts_v2", "query_devices_by_filter"):
                sink.append([
                    "falcon-alerts" if "alerts" in method else "falcon-devices",
                    kwargs["filter"],
                ])
            return []

    return AddonContext(
        graph=Graph(), sentinel=Sentinel(), falcon=Falcon(),
        env={"HUNT_ROW_LIMIT": "50"}, hunt_ctx=HuntContext.from_globals(**{**CTX, **overrides}),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("hunt", HUNTS, ids=lambda hunt: hunt._hunt_name)
async def test_port_sends_byte_identical_queries_in_source_order(hunt):
    sink = []
    await hunt(_recording_ctx(sink))
    assert sink == GOLDEN[hunt._hunt_name]


_T = "created_timestamp:>'2026-01-01T00:00:00Z'+created_timestamp:<'2026-01-08T00:00:00Z'"


@pytest.mark.asyncio
@pytest.mark.parametrize("pivots,suffix", [
    ({"hostname": "ws-1", "upn": ""}, "+device.hostname:'ws-1'"),
    ({"hostname": "", "upn": "a.b@corp.com"},
     "+(user_name:'a.b@corp.com',user_id:'a.b@corp.com')"),
    ({"hostname": "ws-1", "upn": "a.b@corp.com"},
     "+device.hostname:'ws-1'+(user_name:'a.b@corp.com',user_id:'a.b@corp.com')"),
    ({"hostname": "", "upn": ""}, None),
])
async def test_lateral_movement_falcon_scoped_to_pivots(pivots, suffix):
    hunt = next(h for h in HUNTS if h._hunt_name == "Lateral Movement")
    sink = []
    await hunt(_recording_ctx(sink, **pivots))
    falcon = [q for src, q in sink if src == "falcon-alerts"]
    if suffix is None:  # ip/url/hash only: fql_alert_filter() cannot scope -> no Falcon leg
        assert falcon == []
        return
    assert falcon == [f"tactic:'{t}'+{_T}{suffix}"
                      for t in ("Lateral Movement", "Credential Access")]
