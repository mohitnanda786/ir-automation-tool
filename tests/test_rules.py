"""Unit tests for Phase 2: rule-based detection.

Covers R1 (SSH brute force), R3 (sudo abuse), R7 (port scan), R8 (SQLi).
Uses an isolated in-memory SQLite engine so tests never touch events.db.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Iterable

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from detection.rules import (
    PortScanRule,
    SQLiAttemptRule,
    SSHBruteForceRule,
    SudoAbuseRule,
)
from ingestion.db import Base, EventORM
from ingestion.normaliser import NormalizedEvent, compute_event_id


# ----------------------------------------------------------------------
# Shared fixtures
# ----------------------------------------------------------------------


@pytest.fixture()
def session() -> Iterable[Session]:
    """Return a session wired to a fresh in-memory SQLite DB."""
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def _insert(
    session: Session,
    *,
    ts: datetime,
    source_type: str,
    event_type: str,
    severity: str = "low",
    source_ip: str | None = None,
    destination_ip: str | None = None,
    username: str | None = None,
    raw: dict | str | None = None,
) -> str:
    """Insert a crafted event and return its event_id."""
    if raw is None:
        raw = {"note": "synthetic"}
    event = NormalizedEvent(
        timestamp=ts,
        source_type=source_type,
        source_ip=source_ip,
        destination_ip=destination_ip,
        username=username,
        event_type=event_type,
        severity=severity,
        raw=raw,
    )
    row = EventORM(
        event_id=event.event_id,
        timestamp=event.timestamp,
        source_type=event.source_type,
        source_ip=event.source_ip,
        destination_ip=event.destination_ip,
        username=event.username,
        event_type=event.event_type,
        severity=event.severity,
        raw=json.dumps(event.raw, ensure_ascii=True, default=str),
    )
    session.add(row)
    session.commit()
    return event.event_id


CONFIG = {
    "general": {"timezone": "UTC"},
    "detection": {
        "admins": ["root", "administrator", "mohit", "svc_backup"],
        "brute_force": {"min_failures": 5, "window_minutes": 5},
        "windows_brute_force": {"min_failures": 5, "window_minutes": 10},
        "cred_stuffing": {"prior_failures": 3, "lookback_minutes": 15},
        "off_hours": {"start_hour": 22, "end_hour": 6},
        "admin_endpoint": {"path_contains": "/admin", "new_ip_days": 30},
        "port_scan": {"distinct_ports": 20, "window_seconds": 60},
        "priv_esc": {"follow_up_minutes": 5},
        "impossible_travel": {"window_minutes": 60},
    },
}


# ----------------------------------------------------------------------
# R1 - SSH brute force
# ----------------------------------------------------------------------


def test_r1_ssh_brute_force_fires_when_threshold_crossed(session: Session) -> None:
    base = datetime(2026, 4, 1, 10, 0, 0, tzinfo=timezone.utc)
    attacker_ip = "45.142.120.44"

    for i in range(6):
        _insert(
            session,
            ts=base + timedelta(seconds=i * 30),
            source_type="linux_auth",
            event_type="linux_ssh_failed",
            severity="medium",
            source_ip=attacker_ip,
            username="root",
            raw=f"Failed password for root from {attacker_ip}",
        )

    _insert(
        session,
        ts=base + timedelta(seconds=5),
        source_type="linux_auth",
        event_type="linux_ssh_failed",
        severity="medium",
        source_ip="10.0.0.1",
        username="admin",
    )

    alerts = SSHBruteForceRule().run(session, CONFIG)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_id == "R1"
    assert alert.source_ip == attacker_ip
    assert alert.severity == "high"
    assert len(alert.evidence_event_ids) >= 5


def test_r1_ssh_brute_force_silent_below_threshold(session: Session) -> None:
    base = datetime(2026, 4, 1, 10, 0, 0, tzinfo=timezone.utc)

    for i in range(4):
        _insert(
            session,
            ts=base + timedelta(seconds=i * 10),
            source_type="linux_auth",
            event_type="linux_ssh_failed",
            severity="medium",
            source_ip="10.10.10.10",
        )

    alerts = SSHBruteForceRule().run(session, CONFIG)
    assert alerts == []


# ----------------------------------------------------------------------
# R3 - Sudo abuse (non-admin running sudo)
# ----------------------------------------------------------------------


def test_r3_sudo_abuse_fires_for_non_admin(session: Session) -> None:
    ts = datetime(2026, 4, 1, 10, 0, 0, tzinfo=timezone.utc)

    _insert(
        session,
        ts=ts,
        source_type="linux_auth",
        event_type="linux_sudo_command",
        severity="medium",
        source_ip=None,
        username="alice",
        raw="sudo: alice : TTY=pts/0 ; USER=root ; COMMAND=/bin/su -",
    )
    _insert(
        session,
        ts=ts + timedelta(seconds=30),
        source_type="linux_auth",
        event_type="linux_sudo_command",
        severity="medium",
        source_ip=None,
        username="root",
    )
    _insert(
        session,
        ts=ts + timedelta(seconds=60),
        source_type="linux_auth",
        event_type="linux_sudo_command",
        severity="medium",
        source_ip=None,
        username="mohit",
    )

    alerts = SudoAbuseRule().run(session, CONFIG)

    assert len(alerts) == 1
    assert alerts[0].username == "alice"
    assert alerts[0].rule_id == "R3"


def test_r3_sudo_abuse_admin_list_is_case_insensitive(session: Session) -> None:
    ts = datetime(2026, 4, 1, 10, 0, 0, tzinfo=timezone.utc)
    _insert(
        session,
        ts=ts,
        source_type="linux_auth",
        event_type="linux_sudo_command",
        severity="medium",
        username="ROOT",
    )
    alerts = SudoAbuseRule().run(session, CONFIG)
    assert alerts == []


# ----------------------------------------------------------------------
# R7 - Port scan
# ----------------------------------------------------------------------


def test_r7_port_scan_fires_on_wide_port_sweep(session: Session) -> None:
    base = datetime(2026, 4, 1, 10, 0, 0, tzinfo=timezone.utc)
    attacker = "203.0.113.88"

    for i in range(25):
        _insert(
            session,
            ts=base + timedelta(seconds=i),
            source_type="firewall",
            event_type="firewall_deny",
            severity="low",
            source_ip=attacker,
            destination_ip="10.0.1.5",
            raw={
                "timestamp": (base + timedelta(seconds=i)).isoformat(),
                "src_ip": attacker,
                "dst_ip": "10.0.1.5",
                "action": "deny",
                "port": 1000 + i,
                "protocol": "TCP",
            },
        )

    for port in (22, 80, 443):
        _insert(
            session,
            ts=base + timedelta(seconds=port),
            source_type="firewall",
            event_type="firewall_allow",
            severity="low",
            source_ip="10.0.0.5",
            destination_ip="10.0.1.5",
            raw={"port": port, "src_ip": "10.0.0.5"},
        )

    alerts = PortScanRule().run(session, CONFIG)

    assert len(alerts) == 1
    assert alerts[0].source_ip == attacker
    assert alerts[0].rule_id == "R7"
    assert len(alerts[0].evidence_event_ids) >= 20


def test_r7_port_scan_silent_when_ports_spread_too_wide(session: Session) -> None:
    base = datetime(2026, 4, 1, 10, 0, 0, tzinfo=timezone.utc)
    attacker = "203.0.113.88"
    for i in range(25):
        _insert(
            session,
            ts=base + timedelta(seconds=i * 10),
            source_type="firewall",
            event_type="firewall_deny",
            severity="low",
            source_ip=attacker,
            raw={"port": 1000 + i},
        )

    alerts = PortScanRule().run(session, CONFIG)
    assert alerts == []


# ----------------------------------------------------------------------
# R8 - SQLi attempts
# ----------------------------------------------------------------------


def test_r8_sqli_groups_alerts_by_source_ip(session: Session) -> None:
    base = datetime(2026, 4, 1, 10, 0, 0, tzinfo=timezone.utc)

    for i in range(3):
        _insert(
            session,
            ts=base + timedelta(seconds=i),
            source_type="web_access",
            event_type="web_sqli_attempt",
            severity="high",
            source_ip="198.51.100.42",
            raw=f'GET /products?id=1 UNION SELECT {i}',
        )
    _insert(
        session,
        ts=base + timedelta(seconds=30),
        source_type="web_access",
        event_type="web_sqli_attempt",
        severity="high",
        source_ip="198.51.100.99",
        raw="GET /foo?x=1' OR 1=1--",
    )
    _insert(
        session,
        ts=base + timedelta(seconds=40),
        source_type="web_access",
        event_type="web_access",
        severity="low",
        source_ip="198.51.100.42",
    )

    alerts = SQLiAttemptRule().run(session, CONFIG)

    assert len(alerts) == 2
    by_ip = {a.source_ip: a for a in alerts}
    assert set(by_ip.keys()) == {"198.51.100.42", "198.51.100.99"}
    assert len(by_ip["198.51.100.42"].evidence_event_ids) == 3
    assert len(by_ip["198.51.100.99"].evidence_event_ids) == 1
    assert all(a.rule_id == "R8" for a in alerts)


def test_r8_sqli_empty_when_no_matches(session: Session) -> None:
    assert SQLiAttemptRule().run(session, CONFIG) == []


# ----------------------------------------------------------------------
# Determinism sanity check
# ----------------------------------------------------------------------


def test_alert_id_is_deterministic_for_same_evidence() -> None:
    """Same evidence set yields the same alert_id (idempotency guarantee)."""
    from detection.alert import Alert

    ts = datetime(2026, 4, 1, 10, 0, 0, tzinfo=timezone.utc)
    evidence = [compute_event_id("linux_auth", ts, f"line {i}") for i in range(3)]

    a1 = Alert(
        rule_id="R1",
        rule_name="SSHBruteForceRule",
        severity="high",
        source_ip="1.2.3.4",
        username=None,
        evidence_event_ids=list(evidence),
        description="x",
    )
    a2 = Alert(
        rule_id="R1",
        rule_name="SSHBruteForceRule",
        severity="high",
        source_ip="1.2.3.4",
        username=None,
        evidence_event_ids=list(reversed(evidence)),
        description="x (different order but same set)",
    )
    assert a1.alert_id == a2.alert_id
