"""Record KQL/FQL sent by the sync hunts before their AddonContext port."""
import json
import logging
import types
from pathlib import Path

import pandas as pd

from shared.hunt.context import HuntContext
from shared.hunt.hunts import HUNTS

CTX = dict(
    upn="a.b@corp.com",
    hostname="ws-1",
    url="https://evil.example/x",
    ip_address="10.0.0.5",
    file_hash="a" * 64,
    window_start="2026-01-01T00:00:00Z",
    window_end="2026-01-08T00:00:00Z",
)


class Rec:
    def __init__(self, sink, tag):
        self.sink, self.tag = sink, tag

    def run_kql(self, query):
        self.sink.append([self.tag, query])
        return pd.DataFrame()

    def get_alerts_df(self, fql=""):
        self.sink.append(["falcon-alerts", fql])
        return pd.DataFrame()

    def get_devices_df(self, fql=""):
        self.sink.append(["falcon-devices", fql])
        return pd.DataFrame()


def main():
    out = {}
    for hunt in HUNTS:
        sink = []
        session = types.SimpleNamespace(
            ctx=HuntContext.from_globals(**CTX),
            results={},
            row_limit=50,
            log=logging.getLogger("x"),
            cs=Rec(sink, "falcon"),
            defender=Rec(sink, "Defender"),
            sentinel=Rec(sink, "Sentinel"),
        )
        hunt(session)
        out[hunt._hunt_name] = sink
    Path(__file__).with_name("hunt_kql_golden.json").write_text(
        json.dumps(out, indent=1) + "\n"
    )


if __name__ == "__main__":
    main()
