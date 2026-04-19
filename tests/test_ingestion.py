"""Unit tests for Phase 1: ingestion + normalization.

Run with:
    pytest tests/test_ingestion.py -v
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ingestion.log_parser import (
    parse_firewall,
    parse_linux_auth,
    parse_web_access,
    parse_windows_jsonl,
)
from ingestion.normaliser import NormalizedEvent, compute_event_id


# ----------------------------------------------------------------------
# NormalizedEvent basics
# ----------------------------------------------------------------------


def _make_event(**overrides) -> NormalizedEvent:
    defaults = {
        "timestamp": datetime(2026, 4, 1, 12, 0, 0),
        "source_type": "linux_auth",
        "source_ip": "10.0.0.1",
        "destination_ip": None,
        "username": "alice",
        "event_type": "linux_ssh_success",
        "severity": "low",
        "raw": "raw-line",
    }
    defaults.update(overrides)
    return NormalizedEvent(**defaults)


def test_normalized_event_timestamp_is_always_utc() -> None:
    naive = datetime(2026, 4, 1, 12, 0, 0)
    event = _make_event(timestamp=naive)
    assert event.timestamp.tzinfo is timezone.utc


def test_normalized_event_to_dict_roundtrip() -> None:
    event = _make_event()
    d = event.to_dict()
    assert set(d.keys()) == {
        "event_id",
        "timestamp",
        "source_type",
        "source_ip",
        "destination_ip",
        "username",
        "event_type",
        "severity",
        "raw",
    }
    assert d["timestamp"].endswith("+00:00")
    assert len(d["event_id"]) == 36


def test_event_id_is_deterministic() -> None:
    """Same logical input yields the same event_id -> idempotent ingestion."""
    ts = datetime(2026, 4, 1, 12, 0, 0, tzinfo=timezone.utc)
    a = compute_event_id("linux_auth", ts, "the raw line")
    b = compute_event_id("linux_auth", ts, "the raw line")
    c = compute_event_id("linux_auth", ts, "DIFFERENT raw line")
    assert a == b
    assert a != c
    assert len(a) == 36


# ----------------------------------------------------------------------
# parse_linux_auth
# ----------------------------------------------------------------------


LINUX_AUTH_SAMPLE = """Apr 01 10:00:00 web01 sshd[100]: Failed password for bob from 203.0.113.5 port 50001 ssh2
Apr 01 10:00:05 web01 sshd[101]: Accepted password for alice from 203.0.113.6 port 50002 ssh2
Apr 01 10:00:10 web01 sudo: eve : TTY=pts/0 ; PWD=/home/eve ; USER=root ; COMMAND=/bin/su -
Apr 01 10:00:15 web01 useradd[200]: new user: name=mallory, UID=1001
this line is deliberately malformed and must be skipped
Apr 01 10:00:20 web01 sshd[102]: Failed password for invalid user test from 10.1.1.1 port 50003 ssh2
"""


def test_parse_linux_auth_success_fail_sudo_useradd(tmp_path: Path) -> None:
    f = tmp_path / "auth.log"
    f.write_text(LINUX_AUTH_SAMPLE, encoding="utf-8")

    events = parse_linux_auth(f)
    types = {e.event_type for e in events}
    assert {"linux_ssh_failed", "linux_ssh_success", "linux_sudo_command", "linux_useradd"} <= types
    assert len(events) == 5  # 4 valid lines + 1 'invalid user' SSH fail; the garbage line is skipped


def test_parse_linux_auth_skips_malformed_without_crashing(tmp_path: Path) -> None:
    f = tmp_path / "auth.log"
    f.write_text("not-a-syslog-line-at-all\n\n\n", encoding="utf-8")
    events = parse_linux_auth(f)
    assert events == []


# ----------------------------------------------------------------------
# parse_web_access + SQLi flagging
# ----------------------------------------------------------------------

ACCESS_SAMPLE = (
    '1.2.3.4 - - [01/Apr/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "ua"\n'
    '198.51.100.42 - - [01/Apr/2026:10:00:01 +0000] "GET /products?id=1 UNION SELECT 1,2,3-- HTTP/1.1" 200 500 "-" "sqlmap"\n'
    '198.51.100.42 - - [01/Apr/2026:10:00:02 +0000] "GET /products?id=1\' OR 1=1-- HTTP/1.1" 200 500 "-" "sqlmap"\n'
    '5.6.7.8 - - [01/Apr/2026:10:00:03 +0000] "GET /files?name=../../etc/passwd HTTP/1.1" 404 0 "-" "ua"\n'
)


def test_parse_web_access_flags_sqli_including_space_patterns(tmp_path: Path) -> None:
    f = tmp_path / "access.log"
    f.write_text(ACCESS_SAMPLE, encoding="utf-8")

    events = parse_web_access(f)
    assert len(events) == 4

    sqli = [e for e in events if e.event_type == "web_sqli_attempt"]
    assert len(sqli) == 3, "UNION SELECT, ' OR 1=1, and ../ must all be flagged"
    assert all(e.severity == "high" for e in sqli)


# ----------------------------------------------------------------------
# parse_firewall
# ----------------------------------------------------------------------

FIREWALL_SAMPLE = (
    "timestamp,src_ip,dst_ip,action,port,protocol\n"
    "2026-04-01T10:00:00+00:00,10.0.0.1,8.8.8.8,allow,443,TCP\n"
    "2026-04-01T10:00:01+00:00,203.0.113.88,10.0.1.1,deny,22,TCP\n"
    ",bad-row,with-missing-src,deny,22,TCP\n"
)


def test_parse_firewall_csv_and_skips_bad_rows(tmp_path: Path) -> None:
    f = tmp_path / "firewall.csv"
    f.write_text(FIREWALL_SAMPLE, encoding="utf-8")
    events = parse_firewall(f)
    assert len(events) == 2
    assert events[0].source_type == "firewall"
    assert events[0].event_type == "firewall_allow"
    assert events[1].event_type == "firewall_deny"


# ----------------------------------------------------------------------
# parse_windows_jsonl
# ----------------------------------------------------------------------


def test_parse_windows_jsonl_maps_event_ids(tmp_path: Path) -> None:
    f = tmp_path / "windows_events.jsonl"
    records = [
        {
            "EventID": 4624,
            "TimeCreated": "2026-04-01T10:00:00+00:00",
            "SubjectUserName": "alice",
            "IpAddress": "10.0.0.5",
            "Computer": "WIN-DC01",
        },
        {
            "EventID": 4625,
            "TimeCreated": "2026-04-01T10:00:01+00:00",
            "SubjectUserName": "bob",
            "IpAddress": "10.0.0.6",
            "Computer": "WIN-DC01",
        },
        {
            "EventID": 9999,  # unmapped -> must be skipped
            "TimeCreated": "2026-04-01T10:00:02+00:00",
        },
        {"broken": "no timecreated"},
    ]
    f.write_text(
        "\n".join(json.dumps(r) for r in records) + "\n{not json}\n",
        encoding="utf-8",
    )

    events = parse_windows_jsonl(f)
    assert len(events) == 2
    types = {e.event_type for e in events}
    assert "windows_logon_success" in types
    assert "windows_logon_failed" in types
    for e in events:
        assert e.source_type == "windows_evtx"
        assert e.timestamp.tzinfo is timezone.utc


# ----------------------------------------------------------------------
# Idempotency end-to-end (via DB helpers)
# ----------------------------------------------------------------------


def test_insert_events_is_idempotent(tmp_path: Path, monkeypatch) -> None:
    """Re-inserting the same events yields zero new rows."""
    from importlib import reload

    from ingestion import db as db_module

    monkeypatch.setenv("IR_TEST_MODE", "1")

    # point SQLAlchemy at an isolated DB file in tmp_path
    test_db = tmp_path / "test.db"
    monkeypatch.setattr(db_module, "_ENGINE", db_module.create_engine(
        f"sqlite:///{test_db.as_posix()}", future=True
    ))
    db_module.init_db()

    batch = [
        _make_event(timestamp=datetime(2026, 4, 1, 10, 0, i), raw=f"line-{i}")
        for i in range(10)
    ]
    attempted1, inserted1 = db_module.insert_events(batch)
    attempted2, inserted2 = db_module.insert_events(batch)
    attempted3, inserted3 = db_module.insert_events(batch)

    assert attempted1 == 10 and inserted1 == 10
    assert attempted2 == 10 and inserted2 == 0
    assert attempted3 == 10 and inserted3 == 0
    assert db_module.count_events() == 10

    # cleanup so the next test gets a fresh engine import
    reload(db_module)
