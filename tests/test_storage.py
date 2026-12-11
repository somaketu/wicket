"""Phase 5 acceptance tests: storage layer."""

from __future__ import annotations

import json

import pytest

from integrations.schemas import ExecutionResult, NormalizedRecord
from storage.db import StorageError, WicketStore


def make_result(**overrides) -> ExecutionResult:
    base = dict(
        task_hash="a" * 64,
        adapter="dnsx",
        target="lab01.example.local",
        argv=["dnsx", "-j", "-silent", "-a"],
        exit_code=0,
        duration_s=1.2345,
        raw_sha256="b" * 64,
        truncated=False,
        records=[
            NormalizedRecord(
                adapter="dnsx",
                target="lab01.example.local",
                record_type="dns",
                data={"host": "lab01.example.local", "a": ["192.168.56.14"]},
            )
        ],
        raw_excerpt='{"host":"lab01.example.local"}',
        stderr_excerpt="",
    )
    base.update(overrides)
    return ExecutionResult(**base)


def test_execution_roundtrip(tmp_path):
    store = WicketStore(tmp_path / "t.db")
    try:
        store.insert_execution(make_result(), args={"type": "A"}, risk="low")
        rows = store.executions()
        assert len(rows) == 1
        row = rows[0]
        assert row["task_hash"] == "a" * 64
        assert row["adapter"] == "dnsx"
        assert row["risk"] == "low"
        assert json.loads(row["args_json"]) == {"type": "A"}
        assert json.loads(row["argv_json"])[0] == "dnsx"

        recs = store.records()
        assert len(recs) == 1
        assert recs[0]["record_type"] == "dns"
        assert recs[0]["data"]["a"] == ["192.168.56.14"]
    finally:
        store.close()


def test_record_filters(tmp_path):
    store = WicketStore(tmp_path / "t.db")
    try:
        store.insert_execution(make_result(), args={"type": "A"}, risk="low")
        store.insert_execution(
            make_result(
                task_hash="b" * 64,
                adapter="nmap",
                target="192.168.56.14",
                records=[],
            ),
            args={"ports": "22"},
            risk="medium",
        )
        store.insert_records(
            "b" * 64,
            [
                NormalizedRecord(
                    adapter="nmap",
                    target="192.168.56.14",
                    record_type="host_ports",
                    data={"ip": "192.168.56.14"},
                )
            ],
        )
        assert len(store.records()) == 2
        assert len(store.records(record_type="host_ports")) == 1
        assert len(store.records(task_hash="a" * 64)) == 1
        assert store.records(task_hash="c" * 64) == []
    finally:
        store.close()


def test_duplicate_task_hash_rejected(tmp_path):
    store = WicketStore(tmp_path / "t.db")
    try:
        store.insert_execution(make_result(), args={}, risk="low")
        with pytest.raises(StorageError, match="single-use"):
            store.insert_execution(make_result(), args={}, risk="low")
    finally:
        store.close()


def test_wal_mode_enabled(tmp_path):
    store = WicketStore(tmp_path / "t.db")
    try:
        mode = store._conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode == "wal"
    finally:
        store.close()
