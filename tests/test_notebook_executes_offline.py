"""Executes the generated notebook headless with NO credentials — proves top-level `await`
cells run under the same kernel papermill uses (api/hunt.py::_KERNEL_NAME)."""
import os
import shutil
from pathlib import Path

import pytest

nbclient = pytest.importorskip("nbclient")
nbformat = pytest.importorskip("nbformat")

ROOT = Path(__file__).resolve().parents[1]
NB = ROOT / "threat-hunting" / "threat_hunting.ipynb"
_SCRUB = ("FALCON_", "DEFENDER_", "SENTINEL_", "AZURE_", "GRAPH_", "HUNT_")


def test_generated_notebook_executes_offline(tmp_path, monkeypatch):
    from jupyter_client.kernelspec import KernelSpecManager
    if "python3" not in KernelSpecManager().find_kernel_specs():
        pytest.skip("python3 kernelspec not installed")
    for k in list(os.environ):
        if k.startswith(_SCRUB):
            monkeypatch.delenv(k)
    monkeypatch.delenv("AZURE_AUTH_MODE", raising=False)  # default must be app: no device flow
    monkeypatch.setenv("PYTHONPATH", str(ROOT))
    work = tmp_path / "nb.ipynb"
    shutil.copy(NB, work)
    nb = nbformat.read(work, as_version=4)
    # the RW-unlock cell must not run headless here (it prompts); drop it for this test only
    nb.cells = [c for c in nb.cells if "unlock_rw" not in "".join(c.source)]
    client = nbclient.NotebookClient(nb, kernel_name="python3", timeout=120,
                                     resources={"metadata": {"path": str(ROOT)}})
    client.execute()
    text = "\n".join(o.get("text", "") for c in nb.cells if c.cell_type == "code" for o in c.get("outputs", []))
    assert text.count("[SKIP]") >= 7 and "Traceback" not in text


def test_generated_notebook_fails_loudly_with_pivots_and_no_platform(tmp_path, monkeypatch):
    from jupyter_client.kernelspec import KernelSpecManager
    if "python3" not in KernelSpecManager().find_kernel_specs():
        pytest.skip("python3 kernelspec not installed")
    for k in list(os.environ):
        if k.startswith(_SCRUB):
            monkeypatch.delenv(k)
    monkeypatch.delenv("AZURE_AUTH_MODE", raising=False)
    monkeypatch.setenv("PYTHONPATH", str(ROOT))
    work = tmp_path / "nb.ipynb"
    shutil.copy(NB, work)
    nb = nbformat.read(work, as_version=4)
    nb.cells = [c for c in nb.cells if "unlock_rw" not in "".join(c.source)]
    # set pivots in the in-memory copy only
    for c in nb.cells:
        if c.cell_type == "code" and "UPN " in c.source and "IP_ADDRESS" in c.source:
            c.source = (c.source.replace('UPN          = ""', 'UPN          = "a@b.com"')
                        .replace('HOSTNAME     = ""', 'HOSTNAME     = "ws-1"')
                        .replace('IP_ADDRESS   = ""', 'IP_ADDRESS   = "10.0.0.5"'))
    client = nbclient.NotebookClient(nb, kernel_name="python3", timeout=120,
                                     resources={"metadata": {"path": str(ROOT)}})
    with pytest.raises(nbclient.exceptions.CellExecutionError) as ei:
        client.execute()
    assert "no hunting platform configured" in str(ei.value)
    assert "pivots are set" in str(ei.value)
