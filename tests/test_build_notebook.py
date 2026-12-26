import json, subprocess, sys, pathlib

NB     = pathlib.Path("threat-hunting/threat_hunting.ipynb")
MD_SRC = pathlib.Path("threat-hunting/notebook_markdown.json")
BUILD  = "threat-hunting/build_notebook.py"

DROPPED = {
    "## HuntContext",
    "## Microsoft authentication (MSAL)",
    "## CrowdStrike FalconClient (FalconPy)",
    "## Microsoft Defender XDR client",
    "## Microsoft Sentinel / Log Analytics client",
}


def _cells(kind):
    nb = json.loads(NB.read_text(encoding="utf-8"))
    return ["".join(c["source"]) for c in nb["cells"] if c["cell_type"] == kind]


def test_build_is_idempotent():
    subprocess.run([sys.executable, BUILD], check=True)
    first = NB.read_text(encoding="utf-8")
    subprocess.run([sys.executable, BUILD], check=True)
    assert NB.read_text(encoding="utf-8") == first


def test_no_prose_lost():
    src_items = json.loads(MD_SRC.read_text(encoding="utf-8"))
    regen = set(_cells("markdown"))
    missing = [it["heading"] for it in src_items
               if it["heading"] not in DROPPED and it["source"] not in regen]
    assert not missing, f"analyst-facing markdown lost: {missing}"


def test_dropped_are_only_implementation_docs():
    src_items = json.loads(MD_SRC.read_text(encoding="utf-8"))
    regen = set(_cells("markdown"))
    dropped = {it["heading"] for it in src_items if it["source"] not in regen}
    assert dropped == DROPPED, f"unexpected drop set: {dropped ^ DROPPED}"


def test_no_logic_in_notebook():
    for src in _cells("code"):
        assert "def " not in src and "class " not in src, "notebook must contain no defs/classes"


def test_outputs_stripped():
    nb = json.loads(NB.read_text(encoding="utf-8"))
    for c in nb["cells"]:
        if c["cell_type"] == "code":
            assert c.get("outputs") == [] and c.get("execution_count") is None


def test_restart_clear_warning_retained():
    intro = _cells("markdown")[0]
    assert "Restart & Clear All Outputs" in intro


def test_notebook_has_no_hunt_session_and_awaits_hunts():
    import json
    from pathlib import Path
    nb = json.loads((Path(__file__).resolve().parents[1] / "threat-hunting" / "threat_hunting.ipynb").read_text())
    code = "\n".join("".join(c["source"]) for c in nb["cells"] if c["cell_type"] == "code")
    assert "HuntSession" not in code and "session." not in code
    for h in ("hunt_identity", "hunt_host", "hunt_url", "hunt_ip", "hunt_hash",
              "hunt_alerts_rollup", "hunt_lateral_movement"):
        assert f"await {h}(actx, results=RESULTS)" in code


def test_session_cell_fails_loudly_when_pivots_set_and_no_platform():
    import json
    from pathlib import Path
    nb = json.loads((Path(__file__).resolve().parents[1] / "threat-hunting" / "threat_hunting.ipynb").read_text())
    code = "\n".join("".join(c["source"]) for c in nb["cells"] if c["cell_type"] == "code")
    sess = next(s for s in ("".join(c["source"]) for c in nb["cells"] if c["cell_type"] == "code")
                if "print_availability(actx)" in s)
    assert "active_pivots()" in sess and "raise RuntimeError" in sess
    assert "no hunting platform configured" in sess
    assert sess.index("print_availability(actx)") < sess.index("raise RuntimeError")
    for h in ("hunt_identity", "hunt_host", "hunt_url", "hunt_ip", "hunt_hash",
              "hunt_alerts_rollup", "hunt_lateral_movement"):
        assert f"await {h}(actx, results=RESULTS)" in code


def test_notebook_names_graph_threathunting_permission_not_advancedhunting():
    text = "\n".join(_cells("markdown"))
    assert "ThreatHunting.Read.All" in text
    assert "AdvancedHunting.Read.All" not in text
