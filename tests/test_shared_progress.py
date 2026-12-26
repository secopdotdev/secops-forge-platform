import asyncio
import json

import pytest

from shared.progress import progress_sink, report


def test_report_without_sink_prints_legacy_json_line(capsys):
    report("t1", "ok", "x" * 300, resolved_target_id="tenant:d1")
    line = capsys.readouterr().out.strip()
    assert json.loads(line) == {"target_id": "t1", "status": "ok", "detail": "x" * 200,
                                "resolved_target_id": "tenant:d1"}


def test_report_with_sink_does_not_print(capsys):
    got = []
    with progress_sink(lambda tid, st, d="", **ex: got.append((tid, st, d, ex))):
        report("t1", "error", "bad", hostname="h")
    assert got == [("t1", "error", "bad", {"hostname": "h"})]
    assert capsys.readouterr().out == ""


@pytest.mark.asyncio
async def test_sink_reaches_gathered_tasks_and_does_not_leak_between_jobs():
    a, b = [], []

    async def job(sink, tag):
        with progress_sink(lambda tid, st, d="", **ex: sink.append(tid)):
            await asyncio.gather(*(asyncio.sleep(0, result=None) for _ in range(2)))
            await asyncio.gather(*(asyncio.to_thread(lambda: None) for _ in range(1)))

            async def inner(i):
                await asyncio.sleep(0)
                report(f"{tag}{i}", "ok")
            await asyncio.gather(*(inner(i) for i in range(3)))

    await asyncio.gather(job(a, "a"), job(b, "b"))
    assert sorted(a) == ["a0", "a1", "a2"] and sorted(b) == ["b0", "b1", "b2"]
