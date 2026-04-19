"""Unit tests for Phase 7: Elasticsearch shipping.

The Elasticsearch client is fully mocked - these tests never touch
a real ES cluster and therefore run in the same ~4s suite as every
other phase.

Coverage:
    * Document builders (_event_doc / _alert_doc / _run_doc) produce
      the expected shape and types.
    * ESShipper.ping() reflects the underlying client.
    * put_index_templates registers all three templates.
    * ship_events / ship_alerts / ship_runs use deterministic IDs
      equal to event_id / alert_id / '<alert_id>::<playbook_name>'.
    * ship_all() refreshes all three indices and returns a ShipReport.
    * setup_kibana.import_objects() POSTs with the right headers/params.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from unittest.mock import MagicMock, patch

import pytest
import responses
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from detection.alert import Alert, AlertORM, insert_alert
from elk.shipper import (
    ALERTS_TEMPLATE,
    EVENTS_TEMPLATE,
    RUNS_TEMPLATE,
    ESShipper,
    ShipReport,
    _alert_doc,
    _event_doc,
    _run_doc,
)
from ingestion.db import Base, EventORM
from ingestion.normaliser import NormalizedEvent
from playbooks.run_store import PlaybookRun


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def isolated_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterable[Path]:
    db_file = tmp_path / "test.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", future=True)
    Base.metadata.create_all(engine)
    from detection import alert as alert_mod
    from elk import shipper as shipper_mod
    from ingestion import db as db_mod
    from playbooks import run_store as runs_mod

    monkeypatch.setattr(db_mod, "_ENGINE", engine, raising=True)
    monkeypatch.setattr(alert_mod, "_ENGINE", engine, raising=True)
    monkeypatch.setattr(runs_mod, "_ENGINE", engine, raising=True)
    # shipper imports fetch_events / fetch_alerts / fetch_playbook_runs which
    # look up the engine through their own modules; nothing to patch on it.
    _ = shipper_mod  # keep import for linter
    yield db_file
    engine.dispose()


@pytest.fixture()
def fake_client() -> MagicMock:
    """A MagicMock stand-in for elasticsearch.Elasticsearch."""
    client = MagicMock(name="FakeES")
    client.ping.return_value = True
    return client


@pytest.fixture()
def config() -> dict[str, Any]:
    return {
        "elk": {
            "elasticsearch_url": "http://localhost:9200",
            "events_index": "ir-events",
            "alerts_index": "ir-alerts",
            "runs_index": "ir-playbook-runs",
            "bulk_chunk_size": 500,
            "request_timeout_seconds": 10,
        }
    }


# ---------------------------------------------------------------------------
# Document builders
# ---------------------------------------------------------------------------


def test_event_doc_routes_hostname_to_host_field() -> None:
    """Windows events store hostnames in destination_ip; must not break ES ip mapping."""
    event = NormalizedEvent(
        timestamp=datetime(2026, 4, 20, 10, 0, tzinfo=timezone.utc),
        source_type="windows_evtx",
        source_ip="10.0.0.5",
        destination_ip="WIN-DC01",          # hostname, not IP
        username="admin",
        event_type="login_success",
        severity="low",
        raw="evt",
    )
    doc = _event_doc(event)
    assert doc["source_ip"] == "10.0.0.5"
    assert doc["source_host"] is None
    assert doc["destination_ip"] is None     # rejected -> routed out
    assert doc["destination_host"] == "WIN-DC01"


def test_event_doc_shape() -> None:
    event = NormalizedEvent(
        timestamp=datetime(2026, 4, 20, 12, 0, tzinfo=timezone.utc),
        source_type="linux_auth",
        source_ip="10.0.0.1",
        destination_ip=None,
        username="alice",
        event_type="login_failed",
        severity="medium",
        raw={"msg": "bad creds"},
    )
    doc = _event_doc(event)
    assert doc["event_id"] == event.event_id
    assert doc["timestamp"].startswith("2026-04-20T12:00")
    assert doc["source_ip"] == "10.0.0.1"
    assert doc["severity"] == "medium"
    # raw is always serialized to string for ES text fields
    assert isinstance(doc["raw"], str)
    assert "bad creds" in doc["raw"]


def test_alert_doc_preserves_enrichment_summary() -> None:
    alert = Alert(
        rule_id="R1",
        rule_name="SSHBruteForceRule",
        severity="high",
        source_ip="198.51.100.1",
        username="bob",
        evidence_event_ids=["a", "b", "c"],
        description="5 failures",
        attack_technique="T1110",
        enrichment={"risk_score": 85, "risk_tier": "malicious", "providers": {}},
    )
    doc = _alert_doc(alert)
    assert doc["rule_id"] == "R1"
    assert doc["attack_technique"] == "T1110"
    assert doc["evidence_count"] == 3
    assert doc["evidence_event_ids"] == ["a", "b", "c"]
    assert doc["enrichment"] == {"risk_score": 85, "risk_tier": "malicious"}


def test_alert_doc_handles_missing_enrichment() -> None:
    alert = Alert(
        rule_id="R2",
        rule_name="X",
        severity="low",
        source_ip=None,
        username=None,
        evidence_event_ids=[],
        description="",
    )
    doc = _alert_doc(alert)
    assert doc["enrichment"] is None
    assert doc["evidence_count"] == 0


def test_run_doc_flattens_actions() -> None:
    run = PlaybookRun(
        alert_id="abc123",
        playbook_name="brute_force_response",
        status="success",
        actions=[
            {"action": "block_ip", "ok": True, "detail": "blocked 1.2.3.4"},
            {"action": "notify_slack", "ok": True, "detail": "wrote jsonl"},
        ],
    )
    doc = _run_doc(run)
    assert doc["status"] == "success"
    assert doc["action_count"] == 2
    assert doc["actions"][0] == {
        "action": "block_ip",
        "ok": True,
        "detail": "blocked 1.2.3.4",
    }


# ---------------------------------------------------------------------------
# ESShipper
# ---------------------------------------------------------------------------


def test_shipper_reads_config(config: dict[str, Any], fake_client: MagicMock) -> None:
    s = ESShipper(config, client=fake_client)
    assert s.url == "http://localhost:9200"
    assert s.events_index == "ir-events"
    assert s.alerts_index == "ir-alerts"
    assert s.runs_index == "ir-playbook-runs"
    assert s.chunk_size == 500


def test_shipper_respects_env_override(
    config: dict[str, Any],
    fake_client: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ELASTICSEARCH_URL", "http://es.internal:9200")
    s = ESShipper(config, client=fake_client)
    assert s.url == "http://es.internal:9200"


def test_shipper_ping_delegates(config: dict[str, Any], fake_client: MagicMock) -> None:
    fake_client.ping.return_value = True
    assert ESShipper(config, client=fake_client).ping() is True

    fake_client.ping.return_value = False
    assert ESShipper(config, client=fake_client).ping() is False


def test_shipper_put_templates_hits_all_three(
    config: dict[str, Any], fake_client: MagicMock
) -> None:
    ESShipper(config, client=fake_client).put_index_templates()
    calls = fake_client.indices.put_index_template.call_args_list
    assert len(calls) == 3
    names = sorted(c.kwargs["name"] for c in calls)
    assert names == [
        "ir-alerts-template",
        "ir-events-template",
        "ir-playbook-runs-template",
    ]
    bodies = [c.kwargs["body"] for c in calls]
    assert EVENTS_TEMPLATE in bodies
    assert ALERTS_TEMPLATE in bodies
    assert RUNS_TEMPLATE in bodies


def test_shipper_ship_events_uses_event_id_as_doc_id(
    isolated_db: Path,
    config: dict[str, Any],
    fake_client: MagicMock,
) -> None:
    """Seed a couple of events, verify _bulk calls use event_id as _id."""
    from ingestion.db import _ENGINE

    ts = datetime(2026, 4, 20, 3, 14, 15, tzinfo=timezone.utc)
    events = [
        NormalizedEvent(
            timestamp=ts,
            source_type="linux_auth",
            source_ip="10.0.0.1",
            destination_ip=None,
            username="alice",
            event_type="login_failed",
            severity="low",
            raw={"n": i},
            event_id=f"evt-{i}",
        )
        for i in range(3)
    ]
    with Session(_ENGINE) as session:
        for ev in events:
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

    captured: list[dict[str, Any]] = []

    def fake_bulk(client, actions, **kw):  # noqa: ARG001
        actions_list = list(actions)
        captured.extend(actions_list)
        return (len(actions_list), [])

    with patch("elasticsearch.helpers.bulk", side_effect=fake_bulk):
        indexed, errors = ESShipper(config, client=fake_client).ship_events()

    assert indexed == 3
    assert errors == 0
    assert [a["_id"] for a in captured] == ["evt-0", "evt-1", "evt-2"]
    assert all(a["_index"] == "ir-events" for a in captured)


def test_shipper_ship_alerts_uses_alert_id_as_doc_id(
    isolated_db: Path,
    config: dict[str, Any],
    fake_client: MagicMock,
) -> None:
    alert = Alert(
        rule_id="R1",
        rule_name="SSHBruteForceRule",
        severity="high",
        source_ip="203.0.113.88",
        username="alice",
        evidence_event_ids=["e1"],
        description="bf",
    )
    insert_alert(alert)

    captured: list[dict[str, Any]] = []

    def fake_bulk(client, actions, **kw):  # noqa: ARG001
        actions_list = list(actions)
        captured.extend(actions_list)
        return (len(actions_list), [])

    with patch("elasticsearch.helpers.bulk", side_effect=fake_bulk):
        indexed, errors = ESShipper(config, client=fake_client).ship_alerts()

    assert indexed == 1
    assert errors == 0
    assert captured[0]["_id"] == alert.alert_id
    assert captured[0]["_index"] == "ir-alerts"
    assert captured[0]["_source"]["rule_id"] == "R1"


def test_shipper_ship_runs_uses_composite_id(
    isolated_db: Path,
    config: dict[str, Any],
    fake_client: MagicMock,
) -> None:
    from playbooks.run_store import insert_playbook_run

    insert_playbook_run(
        PlaybookRun(
            alert_id="alert-xyz",
            playbook_name="brute_force_response",
            status="success",
            actions=[{"action": "block_ip", "ok": True, "detail": "ok"}],
        )
    )

    captured: list[dict[str, Any]] = []

    def fake_bulk(client, actions, **kw):  # noqa: ARG001
        actions_list = list(actions)
        captured.extend(actions_list)
        return (len(actions_list), [])

    with patch("elasticsearch.helpers.bulk", side_effect=fake_bulk):
        indexed, errors = ESShipper(config, client=fake_client).ship_runs()

    assert indexed == 1
    assert errors == 0
    assert captured[0]["_id"] == "alert-xyz::brute_force_response"
    assert captured[0]["_index"] == "ir-playbook-runs"


def test_ship_all_returns_combined_report(
    isolated_db: Path,
    config: dict[str, Any],
    fake_client: MagicMock,
) -> None:
    with patch("elasticsearch.helpers.bulk", return_value=(0, [])):
        report = ESShipper(config, client=fake_client).ship_all()

    assert isinstance(report, ShipReport)
    assert report.events_indexed == 0
    assert report.alerts_indexed == 0
    assert report.runs_indexed == 0
    assert report.errors == 0
    # Index templates were written and all three indices were refreshed
    assert fake_client.indices.put_index_template.call_count == 3
    refresh_indices = sorted(
        c.kwargs["index"] for c in fake_client.indices.refresh.call_args_list
    )
    assert refresh_indices == ["ir-alerts", "ir-events", "ir-playbook-runs"]


# ---------------------------------------------------------------------------
# setup_kibana
# ---------------------------------------------------------------------------


@responses.activate
def test_kibana_import_posts_ndjson_with_xsrf_header(tmp_path: Path) -> None:
    """Kibana requires the 'kbn-xsrf' header and multipart upload."""
    from elk.setup_kibana import import_objects

    ndjson = tmp_path / "objects.ndjson"
    ndjson.write_text(
        '{"attributes":{"title":"ir-events*"},"id":"x","type":"index-pattern"}\n',
        encoding="utf-8",
    )

    responses.add(
        responses.POST,
        "http://localhost:5601/api/saved_objects/_import",
        json={"success": True, "successCount": 1, "errors": []},
        status=200,
    )

    result = import_objects("http://localhost:5601", ndjson, overwrite=True)
    assert result == {"success": True, "successCount": 1, "errors": []}

    req = responses.calls[0].request
    assert req.headers.get("kbn-xsrf") == "true"
    assert "overwrite=true" in (req.url or "")
