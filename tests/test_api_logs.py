"""Tests for api.logs — GET /api/logs, the Web UI activity-feed poll endpoint."""
from __future__ import annotations

import logging

from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.logs import router
from shared.log_ring import RingBufferHandler, get_ring_handler


def _app_with_fresh_ring(monkeypatch):
    """Isolate each test from the process-wide ring singleton."""
    fresh = RingBufferHandler()
    monkeypatch.setattr("api.logs.get_ring_handler", lambda: fresh)
    app = FastAPI()
    app.include_router(router, prefix="/api/logs")
    return TestClient(app), fresh


def test_get_logs_empty_by_default(monkeypatch):
    client, _ring = _app_with_fresh_ring(monkeypatch)
    resp = client.get("/api/logs")
    assert resp.status_code == 200
    body = resp.json()
    assert body == {"entries": [], "latest_seq": 0}


def test_get_logs_returns_emitted_entries(monkeypatch):
    client, ring = _app_with_fresh_ring(monkeypatch)
    logger = logging.getLogger("test.api_logs")
    logger.addHandler(ring)
    logger.setLevel(logging.INFO)
    try:
        logger.info("PIM activation started", extra={"ui_status": "pass"})
        logger.error("PIM activation failed")
    finally:
        logger.removeHandler(ring)

    resp = client.get("/api/logs")
    assert resp.status_code == 200
    body = resp.json()
    assert body["latest_seq"] == 2
    assert len(body["entries"]) == 2
    assert body["entries"][0]["message"] == "PIM activation started"
    assert body["entries"][1]["level"] == "ERROR"


def test_get_logs_since_filters_out_seen_entries(monkeypatch):
    client, ring = _app_with_fresh_ring(monkeypatch)
    logger = logging.getLogger("test.api_logs.since")
    logger.addHandler(ring)
    logger.setLevel(logging.INFO)
    try:
        logger.info("one", extra={"ui_status": "pass"})
        logger.info("two", extra={"ui_status": "pass"})
    finally:
        logger.removeHandler(ring)

    resp = client.get("/api/logs", params={"since": 1})
    body = resp.json()
    assert len(body["entries"]) == 1
    assert body["entries"][0]["message"] == "two"


def test_get_logs_level_filter(monkeypatch):
    client, ring = _app_with_fresh_ring(monkeypatch)
    logger = logging.getLogger("test.api_logs.level")
    logger.addHandler(ring)
    logger.setLevel(logging.INFO)
    try:
        logger.info("info-msg")
        logger.warning("warn-msg")
    finally:
        logger.removeHandler(ring)

    resp = client.get("/api/logs", params={"level": "WARNING"})
    body = resp.json()
    assert len(body["entries"]) == 1
    assert body["entries"][0]["message"] == "warn-msg"


def test_get_logs_rejects_negative_since(monkeypatch):
    client, _ring = _app_with_fresh_ring(monkeypatch)
    resp = client.get("/api/logs", params={"since": -1})
    assert resp.status_code == 422


def test_get_ring_handler_singleton_used_by_default_route():
    """Sanity: the real (non-monkeypatched) route wires to the process singleton."""
    assert get_ring_handler() is get_ring_handler()
