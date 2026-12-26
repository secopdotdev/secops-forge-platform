"""Tests for shared/fail_back.py: the fail-back schedule and the TTL memo.

All timing uses a fake clock; nothing sleeps for real time.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time

import pytest

from shared.fail_back import FailBackSchedule, TtlMemo


class _Clock:
    t = 1_000_000.0

    def __call__(self):
        return self.t


def _write(path, keys, version=1):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": version, "keys": keys}), encoding="utf-8")


def _keys(path):
    return json.loads(path.read_text(encoding="utf-8"))["keys"]


def test_windows_grow_by_factor_and_fire_exactly_on_the_boundary():
    c = _Clock()
    s = FailBackSchedule(first_s=600, factor=2, cap_s=21600, clock=c)
    assert s.allow("k")  # t=0 fires
    c.t += 599.999
    assert not s.allow("k")
    c.t += 0.001
    assert s.allow("k")  # t=600 fires; window now 1200
    c.t += 1199
    assert not s.allow("k")
    c.t += 1
    assert s.allow("k")  # t=1800; window now 2400
    assert s.window_s("k") == 2400 and s.suppressed("k") == 0


def test_first_event_fires():
    s = FailBackSchedule(clock=_Clock())
    assert s.fires("k") == 0
    assert s.allow("k") is True
    assert s.fires("k") == 1


def test_repeat_inside_first_window_is_suppressed_and_counted():
    c = _Clock()
    s = FailBackSchedule(clock=c)
    assert s.allow("k")
    for _ in range(3):
        c.t += 1
        assert s.allow("k") is False
    assert s.suppressed("k") == 3


def test_window_is_capped():
    c = _Clock()
    s = FailBackSchedule(first_s=600, factor=2, cap_s=3600, clock=c)
    for _ in range(4):
        assert s.allow("k")
        c.t += s.window_s("k")
    assert s.fires("k") == 4
    assert s.window_s("k") == 3600
    for _ in range(2):
        assert s.allow("k")
        c.t += s.window_s("k")
    assert s.fires("k") == 6
    assert s.window_s("k") == 3600


def test_huge_fire_count_does_not_overflow(tmp_path):
    p = tmp_path / "fb.json"
    c = _Clock()
    _write(p, {FailBackSchedule.key_hash("k"): {"last": c.t - 10, "fires": 5000}})
    # 5000 would overflow 2.0 ** 4999 (OverflowError); 10_000 is the loader ceiling.
    s = FailBackSchedule(clock=c, persist_path=p)
    s.load()
    assert s.allow("k") in (True, False)
    assert s.window_s("k") == 21600.0


def test_reset_restarts_schedule():
    c = _Clock()
    s = FailBackSchedule(clock=c)
    assert s.allow("k")
    c.t += 5
    assert not s.allow("k")
    assert s.reset("k") is True
    assert s.reset("k") is False
    assert s.allow("k")
    assert s.fires("k") == 1 and s.suppressed("k") == 0


def test_keys_are_independent():
    c = _Clock()
    s = FailBackSchedule(clock=c)
    assert s.allow("a")
    assert s.allow("b")
    c.t += 1
    assert not s.allow("a")
    assert s.suppressed("a") == 1 and s.suppressed("b") == 0
    assert s.next_allowed_in("a") == pytest.approx(599)
    assert s.next_allowed_in("never-seen") == 0.0


def test_clock_going_backwards_suppresses_once_then_resumes():
    c = _Clock()
    s = FailBackSchedule(clock=c)
    assert s.allow("k")
    c.t -= 3600  # wall clock jumps back
    assert s.allow("k") is False  # suppressed once, window restarts from now
    c.t += 599
    assert s.allow("k") is False
    c.t += 1
    assert s.allow("k") is True


def test_concurrent_allow_fires_exactly_once():
    s = FailBackSchedule(clock=_Clock())
    barrier = threading.Barrier(32)
    results = []
    lock = threading.Lock()

    def worker():
        barrier.wait()
        r = s.allow("k")
        with lock:
            results.append(r)

    threads = [threading.Thread(target=worker) for _ in range(32)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(results) == 32
    assert sum(results) == 1


def test_persisted_state_survives_new_instance(tmp_path):
    p = tmp_path / "fb.json"
    c = _Clock()
    a = FailBackSchedule(clock=c, persist_path=p)
    assert a.allow("k")
    a.save()
    c.t += 5
    b = FailBackSchedule(clock=c, persist_path=p)
    b.load()
    assert b.allow("k") is False  # still inside the first window
    assert b.fires("k") == 1
    c.t += 600
    assert b.allow("k") is True
    assert b.fires("k") == 2


def test_persisted_keys_are_hashed_not_raw(tmp_path):
    p = tmp_path / "fb.json"
    s = FailBackSchedule(clock=_Clock(), persist_path=p)
    s.allow("secret-raw-key")
    s.save()
    text = p.read_text(encoding="utf-8")
    assert "secret-raw-key" not in text
    data = json.loads(text)
    assert data["version"] == 1
    h = FailBackSchedule.key_hash("secret-raw-key")
    assert len(h) == 16 and list(data["keys"]) == [h]
    assert set(data["keys"][h]) == {"last", "fires"}


def test_corrupt_or_missing_persist_file_is_ignored_with_one_warning(tmp_path, caplog):
    corrupt = ["{not json", json.dumps({"version": 2, "keys": {}}),
               json.dumps({"version": 1, "keys": []}), json.dumps([1, 2])]
    p = tmp_path / "fb.json"
    s = FailBackSchedule(clock=_Clock(), persist_path=p)
    with caplog.at_level(logging.WARNING, logger="shared.fail_back"):
        s.load()  # missing file: silent
    assert [r for r in caplog.records if r.levelno == logging.WARNING] == []
    for content in corrupt:
        caplog.clear()
        p.write_text(content, encoding="utf-8")
        s = FailBackSchedule(clock=_Clock(), persist_path=p)
        with caplog.at_level(logging.WARNING, logger="shared.fail_back"):
            s.load()
        warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
        assert len(warnings) == 1, content
        msg = warnings[0].getMessage()
        assert msg.startswith("fail-back state ignored: ") and "Fix:" in msg
        assert "\n" not in msg
        assert s.allow("k") is True  # state is empty


def test_load_drops_entries_with_out_of_range_fires(tmp_path):
    p = tmp_path / "fb.json"
    c = _Clock()
    h = FailBackSchedule.key_hash
    _write(p, {
        h("zero"): {"last": c.t, "fires": 0},
        h("big"): {"last": c.t, "fires": 20000},
        h("ok"): {"last": c.t, "fires": 3},
        h("nan"): {"last": float("nan"), "fires": 3},
        h("bool"): {"last": c.t, "fires": True},
    })
    s = FailBackSchedule(clock=c, persist_path=p)
    s.load()
    assert s.fires("zero") == 0 and s.fires("big") == 0
    assert s.fires("nan") == 0 and s.fires("bool") == 0
    assert s.fires("ok") == 3


def test_save_failure_never_raises_and_keeps_tombstones(tmp_path, monkeypatch, caplog):
    p = tmp_path / "fb.json"
    s = FailBackSchedule(clock=_Clock(), persist_path=p)
    s.allow("k")
    s.allow("keep")
    s.save()
    assert FailBackSchedule.key_hash("k") in _keys(p)
    s.reset("k")

    real_replace = os.replace

    def boom(*a, **kw):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", boom)
    with caplog.at_level(logging.WARNING, logger="shared.fail_back"):
        s.save()  # must not raise
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "Fix:" in warnings[0].getMessage()
    assert "\n" not in warnings[0].getMessage()
    assert getattr(warnings[0], "ui_status", None) == "suppress"

    monkeypatch.setattr(os, "replace", real_replace)
    s.save()
    keys = _keys(p)
    assert FailBackSchedule.key_hash("k") not in keys
    assert FailBackSchedule.key_hash("keep") in keys


def test_save_does_not_hold_the_schedule_lock_during_io(tmp_path, monkeypatch):
    p = tmp_path / "fb.json"
    s = FailBackSchedule(clock=_Clock(), persist_path=p)
    s.allow("k")
    in_replace = threading.Event()
    release = threading.Event()
    real_replace = os.replace

    def slow_replace(src, dst):
        in_replace.set()
        assert release.wait(10)
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", slow_replace)
    a = threading.Thread(target=s.save)
    a.start()
    try:
        assert in_replace.wait(5)
        t0 = time.perf_counter()
        s.reset("k")
        assert time.perf_counter() - t0 < 0.05
        t0 = time.perf_counter()
        assert s.allow("j") is True
        assert time.perf_counter() - t0 < 0.05
    finally:
        release.set()
        a.join(10)
    assert not a.is_alive()


def test_save_keeps_unadopted_persisted_entries(tmp_path):
    p = tmp_path / "fb.json"
    c = _Clock()
    h = FailBackSchedule.key_hash
    _write(p, {h("a"): {"last": c.t, "fires": 1}, h("b"): {"last": c.t, "fires": 2}})
    s = FailBackSchedule(clock=c, persist_path=p)
    s.load()
    s.allow("c")
    s.save()
    assert set(_keys(p)) == {h("a"), h("b"), h("c")}


def test_save_unions_with_another_writer_by_newest_last(tmp_path):
    p = tmp_path / "fb.json"
    c = _Clock()
    a = FailBackSchedule(clock=c, persist_path=p)
    b = FailBackSchedule(clock=c, persist_path=p)
    a.allow("ka")
    b.allow("kb")
    a.save()
    b.save()
    h = FailBackSchedule.key_hash
    assert set(_keys(p)) == {h("ka"), h("kb")}
    # Newest `last` wins for the same key.
    c.t += 100
    a.reset("ka")
    a.allow("ka")
    a.save()
    assert _keys(p)[h("ka")]["last"] == c.t


def test_reset_key_is_not_resurrected_by_merge(tmp_path):
    p = tmp_path / "fb.json"
    a = FailBackSchedule(clock=_Clock(), persist_path=p)
    a.allow("k")
    a.save()
    h = FailBackSchedule.key_hash("k")
    assert h in _keys(p)
    a.reset("k")
    a.save()
    assert h not in _keys(p)


@pytest.mark.parametrize("kwargs", [
    {"factor": 0.5},
    {"first_s": 600, "cap_s": 100},
    {"first_s": -1},
    {"first_s": float("inf"), "cap_s": float("inf")},
])
def test_invalid_parameters_raise_one_line_errors(kwargs):
    with pytest.raises(ValueError) as ei:
        FailBackSchedule(**kwargs)
    msg = str(ei.value)
    assert "\n" not in msg and "Fix:" in msg
    assert msg.startswith("fail-back: first_s/factor/cap_s out of range")


def test_first_s_zero_always_allows():
    c = _Clock()
    s = FailBackSchedule(first_s=0, factor=1, cap_s=0, clock=c)
    assert all(s.allow("k") for _ in range(5))


def test_now_returns_the_injected_clock():
    c = _Clock()
    s = FailBackSchedule(clock=c)
    assert s.now() == c.t
    c.t += 42
    assert s.now() == c.t


def test_save_creates_the_parent_directory(tmp_path, caplog):
    p = tmp_path / "a" / "b" / "fb.json"
    s = FailBackSchedule(clock=_Clock(), persist_path=p)
    s.allow("k")
    with caplog.at_level(logging.WARNING, logger="shared.fail_back"):
        s.save()
    assert p.exists()
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []


def test_memo_returns_value_until_ttl_then_none():
    c = _Clock()
    m = TtlMemo(ttl_s=10, clock=c)
    assert m.get("k") is None
    m.put("k", {"v": 1})
    c.t += 9.999
    assert m.get("k") == {"v": 1}
    c.t += 0.001
    assert m.get("k") is None
    assert len(m) == 0


def test_memo_evicts_oldest_over_max_entries():
    c = _Clock()
    m = TtlMemo(ttl_s=100, clock=c, max_entries=2)
    m.put("a", 1)
    c.t += 1
    m.put("b", 2)
    c.t += 1
    m.put("c", 3)
    assert len(m) == 2
    assert m.get("a") is None and m.get("b") == 2 and m.get("c") == 3


def test_memo_discard_and_clear():
    m = TtlMemo(ttl_s=100, clock=_Clock())
    m.put("a", 1)
    m.put("b", 2)
    m.discard("a")
    m.discard("missing")  # no error
    assert m.get("a") is None and m.get("b") == 2
    m.clear()
    assert len(m) == 0


def test_huge_int_last_in_file_is_ignored_by_load_and_save(tmp_path, caplog):
    p = tmp_path / "fb.json"
    h = FailBackSchedule.key_hash
    # A 400-digit `last` makes math.isfinite raise OverflowError; it must count as corrupt.
    p.write_text('{"version": 1, "keys": {"%s": {"last": %s, "fires": 3}}}' % (h("x"), "9" * 400),
                 encoding="utf-8")
    s = FailBackSchedule(clock=_Clock(), persist_path=p)
    with caplog.at_level(logging.WARNING, logger="shared.fail_back"):
        s.load()  # must not raise
        assert s.fires("x") == 0
        s.allow("k")
        s.save()  # must not raise
    assert list(_keys(p)) == [h("k")]


def test_deeply_nested_file_is_ignored_by_load_and_save_with_one_warning_each(tmp_path, caplog):
    p = tmp_path / "fb.json"
    p.write_text("[" * 200_000, encoding="utf-8")  # json.loads raises RecursionError
    s = FailBackSchedule(clock=_Clock(), persist_path=p)
    with caplog.at_level(logging.WARNING, logger="shared.fail_back"):
        s.load()  # must not raise
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1 and "Fix:" in warnings[0].getMessage()
    s.allow("k")
    s.save()  # must not raise; the corrupt file is treated as empty and rewritten
    assert list(_keys(p)) == [FailBackSchedule.key_hash("k")]


def test_tombstones_survive_a_failed_save_of_any_kind(tmp_path, monkeypatch, caplog):
    p = tmp_path / "fb.json"
    s = FailBackSchedule(clock=_Clock(), persist_path=p)
    s.allow("k")
    s.allow("keep")
    s.save()
    s.reset("k")
    real_replace = os.replace

    def boom(*a, **kw):
        raise RecursionError("not an OSError")

    monkeypatch.setattr(os, "replace", boom)
    with caplog.at_level(logging.WARNING, logger="shared.fail_back"):
        s.save()  # must not raise
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1 and "Fix:" in warnings[0].getMessage()
    monkeypatch.setattr(os, "replace", real_replace)
    s.save()
    keys = _keys(p)
    assert FailBackSchedule.key_hash("k") not in keys
    assert FailBackSchedule.key_hash("keep") in keys
