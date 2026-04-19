"""Unit tests for Phase 6: automated playbook engine (SOAR).

Coverage:
    * YAML loading + schema validation
    * Trigger matching (rule_ids, attack_techniques, min_severity)
    * block_ip: write + dedupe
    * notify_slack: local fallback JSONL, webhook POST (with responses mock)
    * create_ticket: append + dedupe by ticket_id
    * snapshot_evidence: copies raw rows to <evidence>/<alert_prefix>/
    * PlaybookEngine: run-once idempotency, success/partial/failed statuses
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

import pytest
import responses
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from detection.alert import Alert
from ingestion.db import Base, EventORM
from ingestion.normaliser import NormalizedEvent
from playbooks.actions import (
    ACTION_REGISTRY,
    ActionContext,
    BlockIPAction,
    CreateTicketAction,
    NotifySlackAction,
    PlaybookPaths,
    SnapshotEvidenceAction,
    build_paths,
)
from playbooks.engine import (
    Playbook,
    PlaybookEngine,
    SEVERITY_RANK,
    _parse_playbook,
    load_playbooks,
)
from playbooks.run_store import (
    RUN_STATUS_FAILED,
    RUN_STATUS_SUCCESS,
    count_playbook_runs,
    playbook_already_ran,
)


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def paths(tmp_path: Path) -> PlaybookPaths:
    """Return PlaybookPaths rooted in tmp_path."""
    return PlaybookPaths(
        blocklist_path=tmp_path / "blocklist.txt",
        incidents_path=tmp_path / "evidence" / "incidents.jsonl",
        slack_out_path=tmp_path / "evidence" / "slack_sent.jsonl",
        evidence_dir=tmp_path / "evidence",
    )


@pytest.fixture()
def sample_alert() -> Alert:
    return Alert(
        rule_id="R1",
        rule_name="SSHBruteForceRule",
        severity="high",
        source_ip="203.0.113.88",
        username="alice",
        evidence_event_ids=["e1", "e2", "e3"],
        description="5 failed SSH logins from 203.0.113.88 in 90s",
    )


def _ctx(alert: Alert, paths: PlaybookPaths) -> ActionContext:
    return ActionContext(alert=alert, paths=paths, config={})


@pytest.fixture()
def isolated_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterable[Path]:
    """Point the shared SQLAlchemy engine at a throwaway SQLite file."""
    db_file = tmp_path / "test.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", future=True)
    Base.metadata.create_all(engine)

    # Patch every module that captured the engine at import time.
    from ingestion import db as db_mod
    from detection import alert as alert_mod
    from playbooks import actions as actions_mod
    from playbooks import run_store as runs_mod

    monkeypatch.setattr(db_mod, "_ENGINE", engine, raising=True)
    monkeypatch.setattr(alert_mod, "_ENGINE", engine, raising=True)
    monkeypatch.setattr(actions_mod, "_ENGINE", engine, raising=True)
    monkeypatch.setattr(runs_mod, "_ENGINE", engine, raising=True)

    yield db_file
    engine.dispose()


# ---------------------------------------------------------------------------
# YAML loading + schema
# ---------------------------------------------------------------------------


def test_load_playbooks_valid_yamls_ships_with_project() -> None:
    root = Path(__file__).resolve().parents[1]
    playbooks = load_playbooks(root / "playbooks")
    names = {p.name for p in playbooks}
    assert "brute_force_response" in names
    assert "c2_beacon_response" in names
    assert "privilege_escalation_response" in names
    # All actions should be known
    for pb in playbooks:
        for act in pb.actions:
            assert act in ACTION_REGISTRY


def test_parse_playbook_rejects_unknown_action(tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text(
        "name: bogus\ntrigger:\n  rule_ids: [R1]\nactions:\n  - nuke_production\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unknown actions"):
        _parse_playbook(path)


def test_parse_playbook_empty_trigger_falls_back_to_default(tmp_path: Path) -> None:
    path = tmp_path / "floor.yaml"
    path.write_text(
        "name: floor\nactions:\n  - create_ticket\n",
        encoding="utf-8",
    )
    pb = _parse_playbook(path, default_min_severity="high")
    assert pb.min_severity == "high"


# ---------------------------------------------------------------------------
# Matching logic
# ---------------------------------------------------------------------------


def test_playbook_matches_by_rule_id(sample_alert: Alert) -> None:
    pb = Playbook(
        name="x",
        description="",
        trigger_rule_ids=["R1", "R2"],
        trigger_attack_techniques=[],
        min_severity=None,
        actions=["create_ticket"],
    )
    assert pb.matches(sample_alert) is True
    sample_alert.rule_id = "R99"
    assert pb.matches(sample_alert) is False


def test_playbook_min_severity_floor(sample_alert: Alert) -> None:
    pb = Playbook(
        name="x",
        description="",
        trigger_rule_ids=[],
        trigger_attack_techniques=[],
        min_severity="critical",
        actions=["create_ticket"],
    )
    assert SEVERITY_RANK[sample_alert.severity] < SEVERITY_RANK["critical"]
    assert pb.matches(sample_alert) is False

    sample_alert.severity = "critical"
    assert pb.matches(sample_alert) is True


def test_playbook_subtechnique_matches_parent(sample_alert: Alert) -> None:
    sample_alert.attack_technique = "T1110.001"
    pb = Playbook(
        name="x",
        description="",
        trigger_rule_ids=[],
        trigger_attack_techniques=["T1110"],
        min_severity=None,
        actions=["create_ticket"],
    )
    assert pb.matches(sample_alert) is True


# ---------------------------------------------------------------------------
# block_ip
# ---------------------------------------------------------------------------


def test_block_ip_writes_and_dedupes(sample_alert: Alert, paths: PlaybookPaths) -> None:
    action = BlockIPAction()
    r1 = action.run(_ctx(sample_alert, paths))
    assert r1.ok
    assert "blocked" in r1.detail
    lines = [
        ln
        for ln in paths.blocklist_path.read_text("utf-8").splitlines()
        if ln and not ln.startswith("#")
    ]
    assert lines == ["203.0.113.88"]

    r2 = action.run(_ctx(sample_alert, paths))
    assert r2.ok
    assert r2.data.get("duplicate") is True
    # Still only one entry
    lines = [
        ln
        for ln in paths.blocklist_path.read_text("utf-8").splitlines()
        if ln and not ln.startswith("#")
    ]
    assert lines == ["203.0.113.88"]


def test_block_ip_fails_cleanly_without_source_ip(
    sample_alert: Alert, paths: PlaybookPaths
) -> None:
    sample_alert.source_ip = None
    r = BlockIPAction().run(_ctx(sample_alert, paths))
    assert r.ok is False
    assert "no source_ip" in r.detail


# ---------------------------------------------------------------------------
# notify_slack
# ---------------------------------------------------------------------------


def test_notify_slack_local_fallback(
    sample_alert: Alert,
    paths: PlaybookPaths,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    r = NotifySlackAction().run(_ctx(sample_alert, paths))
    assert r.ok
    assert r.data["channel"] == "local_file"
    entries = [
        json.loads(line)
        for line in paths.slack_out_path.read_text("utf-8").splitlines()
        if line.strip()
    ]
    assert len(entries) == 1
    entry = entries[0]
    assert entry["alert_id"] == sample_alert.alert_id
    assert "HIGH" in entry["text"]
    assert "attachments" in entry


@responses.activate
def test_notify_slack_webhook_posts(
    sample_alert: Alert,
    paths: PlaybookPaths,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    webhook = "https://hooks.slack.com/services/TEST/ABC/XYZ"
    monkeypatch.setenv("SLACK_WEBHOOK_URL", webhook)
    responses.add(responses.POST, webhook, json={"ok": True}, status=200)

    r = NotifySlackAction().run(_ctx(sample_alert, paths))
    assert r.ok
    assert r.data["channel"] == "webhook"
    assert len(responses.calls) == 1
    body = json.loads(responses.calls[0].request.body)
    assert "HIGH" in body["text"]
    assert body["attachments"][0]["fields"][0]["value"] == "HIGH"


@responses.activate
def test_notify_slack_webhook_failure_falls_back_to_file(
    sample_alert: Alert,
    paths: PlaybookPaths,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    webhook = "https://hooks.slack.com/services/TEST/DEAD/BEEF"
    monkeypatch.setenv("SLACK_WEBHOOK_URL", webhook)
    responses.add(responses.POST, webhook, json={"error": "invalid_token"}, status=403)

    r = NotifySlackAction().run(_ctx(sample_alert, paths))
    assert r.ok, "action should still return OK once the fallback file is written"
    assert r.data["channel"] == "local_file"
    assert paths.slack_out_path.exists()


# ---------------------------------------------------------------------------
# create_ticket
# ---------------------------------------------------------------------------


def test_create_ticket_appends_and_dedupes(
    sample_alert: Alert, paths: PlaybookPaths
) -> None:
    action = CreateTicketAction()
    r1 = action.run(_ctx(sample_alert, paths))
    assert r1.ok
    expected_id = r1.data["ticket_id"]
    assert expected_id.startswith("INC-")

    r2 = action.run(_ctx(sample_alert, paths))
    assert r2.ok
    assert r2.data.get("duplicate") is True

    tickets = [
        json.loads(line)
        for line in paths.incidents_path.read_text("utf-8").splitlines()
        if line.strip()
    ]
    assert len(tickets) == 1
    assert tickets[0]["ticket_id"] == expected_id
    assert tickets[0]["priority"] == "P2"  # high severity -> P2
    assert tickets[0]["status"] == "OPEN"
    assert tickets[0]["evidence_count"] == 3


# ---------------------------------------------------------------------------
# snapshot_evidence (requires DB)
# ---------------------------------------------------------------------------


def test_snapshot_evidence_copies_raw_events(
    isolated_db: Path, sample_alert: Alert, paths: PlaybookPaths
) -> None:
    """Seed the events table with 3 rows matching the alert's evidence_event_ids."""
    from ingestion.db import _ENGINE

    ts = datetime(2026, 4, 20, 3, 14, 15, tzinfo=timezone.utc)
    rows = []
    for eid in sample_alert.evidence_event_ids:
        event = NormalizedEvent(
            timestamp=ts,
            source_type="linux_auth",
            source_ip="203.0.113.88",
            destination_ip=None,
            username="alice",
            event_type="login_failed",
            severity="medium",
            raw={"note": f"synthetic-{eid}"},
            event_id=eid,
        )
        rows.append(event)

    with Session(_ENGINE) as session:
        for ev in rows:
            session.add(
                EventORM(
                    event_id=ev.event_id,
                    timestamp=ev.timestamp,
                    source_type=ev.source_type,
                    source_ip=ev.source_ip,
                    destination_ip=ev.destination_ip,
                    username=ev.username,
                    event_type=ev.event_type,
                    severity=ev.severity,
                    raw=json.dumps(ev.raw),
                )
            )
        session.commit()

    r = SnapshotEvidenceAction().run(_ctx(sample_alert, paths))
    assert r.ok
    assert r.data["preserved_count"] == 3

    target_dir = Path(r.data["path"])
    events_file = target_dir / "events.jsonl"
    alert_file = target_dir / "alert.json"
    assert events_file.exists()
    assert alert_file.exists()

    snapshots = [
        json.loads(line)
        for line in events_file.read_text("utf-8").splitlines()
        if line.strip()
    ]
    assert {s["event_id"] for s in snapshots} == set(sample_alert.evidence_event_ids)
    assert all(s["source_type"] == "linux_auth" for s in snapshots)

    alert_dump = json.loads(alert_file.read_text("utf-8"))
    assert alert_dump["alert_id"] == sample_alert.alert_id


def test_snapshot_evidence_no_evidence_is_soft_fail(
    isolated_db: Path, sample_alert: Alert, paths: PlaybookPaths
) -> None:
    sample_alert.evidence_event_ids = []
    r = SnapshotEvidenceAction().run(_ctx(sample_alert, paths))
    assert r.ok is False


# ---------------------------------------------------------------------------
# PlaybookEngine - end-to-end w/ idempotency
# ---------------------------------------------------------------------------


def test_engine_run_twice_is_idempotent(
    isolated_db: Path,
    sample_alert: Alert,
    paths: PlaybookPaths,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Running the same playbook on the same alert twice yields exactly one DB run."""
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)

    pb = Playbook(
        name="test_brute_force",
        description="",
        trigger_rule_ids=["R1"],
        trigger_attack_techniques=[],
        min_severity=None,
        actions=["block_ip", "notify_slack", "create_ticket"],
    )
    engine = PlaybookEngine(
        config={},
        project_root=tmp_path,
        playbooks_override=[pb],
        paths_override=paths,
    )

    reports1 = engine.run_for_alert(sample_alert)
    assert len(reports1) == 1
    assert reports1[0].status == RUN_STATUS_SUCCESS
    assert count_playbook_runs() == 1

    reports2 = engine.run_for_alert(sample_alert)
    assert len(reports2) == 1
    assert reports2[0].status == "skipped"
    assert reports2[0].skipped_reason == "already_ran"
    assert count_playbook_runs() == 1, "second run must not insert another row"
    assert playbook_already_ran(sample_alert.alert_id, pb.name) is True


def test_engine_records_failed_status_when_all_actions_fail(
    isolated_db: Path,
    sample_alert: Alert,
    paths: PlaybookPaths,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Alert with no source_ip + no evidence -> block_ip + snapshot both fail."""
    sample_alert.source_ip = None
    sample_alert.evidence_event_ids = []

    pb = Playbook(
        name="fail_test",
        description="",
        trigger_rule_ids=["R1"],
        trigger_attack_techniques=[],
        min_severity=None,
        actions=["block_ip", "snapshot_evidence"],
    )
    engine = PlaybookEngine(
        config={},
        project_root=tmp_path,
        playbooks_override=[pb],
        paths_override=paths,
    )
    reports = engine.run_for_alert(sample_alert)
    assert len(reports) == 1
    assert reports[0].status == RUN_STATUS_FAILED
    assert all(not a.ok for a in reports[0].actions)
