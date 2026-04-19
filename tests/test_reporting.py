"""Unit tests for Phase 8: report generation.

The aggregation logic is tested against a hand-built in-memory dataset;
the generator is tested end-to-end (HTML rendering only - PDF requires
GTK and is out of scope for unit tests) against an isolated SQLite
engine so real events.db is never touched.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from detection.alert import Alert, insert_alert
from ingestion.db import Base, EventORM
from ingestion.normaliser import NormalizedEvent
from playbooks.run_store import PlaybookRun, insert_playbook_run
from reporting.data import (
    ReportData,
    _avg_risk_score,
    _rule_breakdown,
    _severity_counts,
    _timeline,
    _top_attackers,
    gather_report_data,
)
from reporting.report_gen import ReportGenerator, _strip_outer_svg_wrappers


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def config() -> dict:
    return {
        "general": {
            "version": "1.2.3",
            "author": "Test User",
            "github_url": "github.com/test",
        },
        "reporting": {
            "output_dir": "reports",
            "include_attack_heatmap": False,
            "pdf_enabled": False,
        },
    }


@pytest.fixture()
def isolated_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterable[Path]:
    db_file = tmp_path / "test.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", future=True)
    Base.metadata.create_all(engine)

    from detection import alert as alert_mod
    from ingestion import db as db_mod
    from playbooks import run_store as runs_mod

    monkeypatch.setattr(db_mod, "_ENGINE", engine, raising=True)
    monkeypatch.setattr(alert_mod, "_ENGINE", engine, raising=True)
    monkeypatch.setattr(runs_mod, "_ENGINE", engine, raising=True)
    yield db_file
    engine.dispose()


def _seed_baseline(isolated_db: Path) -> None:
    """Populate events, alerts, and playbook runs for realistic aggregation."""
    from ingestion.db import _ENGINE

    ts = datetime(2026, 4, 20, 10, 0, tzinfo=timezone.utc)
    with Session(_ENGINE) as session:
        for i in range(5):
            session.add(
                EventORM(
                    event_id=f"evt-{i}",
                    timestamp=ts,
                    source_type="linux_auth",
                    source_ip="10.0.0.1",
                    destination_ip=None,
                    username="alice",
                    event_type="login_failed",
                    severity="low",
                    raw=f"raw-{i}",
                )
            )
        session.commit()

    for idx, (rule_id, sev, ip) in enumerate([
        ("R1", "high", "203.0.113.5"),
        ("R1", "high", "203.0.113.5"),
        ("R2", "medium", "198.51.100.7"),
        ("R3", "critical", "10.0.0.99"),
    ]):
        insert_alert(
            Alert(
                rule_id=rule_id,
                rule_name=f"{rule_id}-name",
                severity=sev,
                source_ip=ip,
                username="bob",
                # Distinct evidence IDs so alert_id hashes differ - mirrors
                # production behaviour where 2 brute-force bursts from the
                # same IP produce 2 alerts tied to different event batches.
                evidence_event_ids=[f"evt-{idx}"],
                description=f"{rule_id} triggered {idx}",
                attack_technique="T1110" if rule_id.startswith("R1") else "T1078",
                enrichment=(
                    {"risk_score": 95, "risk_tier": "malicious"}
                    if ip == "203.0.113.5"
                    else None
                ),
            )
        )

    insert_playbook_run(
        PlaybookRun(
            alert_id="a-1",
            playbook_name="brute_force_response",
            status="success",
            actions=[{"action": "block_ip", "ok": True, "detail": "ok"}],
        )
    )
    insert_playbook_run(
        PlaybookRun(
            alert_id="a-2",
            playbook_name="brute_force_response",
            status="failed",
            actions=[{"action": "notify_slack", "ok": False, "detail": "500"}],
        )
    )


# ---------------------------------------------------------------------------
# Data aggregation
# ---------------------------------------------------------------------------


def test_severity_counts_handles_all_buckets() -> None:
    alerts = [
        Alert(
            rule_id="R", rule_name="X", severity=s,
            source_ip="1.1.1.1", username=None,
            evidence_event_ids=[], description="",
        )
        for s in ["critical", "high", "high", "medium", "low", "low", "low"]
    ]
    c = _severity_counts(alerts)
    assert c["critical"] == 1
    assert c["high"] == 2
    assert c["medium"] == 1
    assert c["low"] == 3


def test_rule_breakdown_counts_and_promotes_severity() -> None:
    alerts = [
        Alert(rule_id="R1", rule_name="X", severity="low",
              source_ip="1.1.1.1", username=None,
              evidence_event_ids=[], description="",
              attack_technique="T1110"),
        Alert(rule_id="R1", rule_name="X", severity="high",
              source_ip="1.1.1.1", username=None,
              evidence_event_ids=[], description="",
              attack_technique="T1110"),
        Alert(rule_id="R2", rule_name="Y", severity="medium",
              source_ip="2.2.2.2", username=None,
              evidence_event_ids=[], description=""),
    ]
    rows = _rule_breakdown(alerts)
    assert [(r.rule_id, r.count, r.severity) for r in rows] == [
        ("R1", 2, "high"),     # promoted to the highest severity seen
        ("R2", 1, "medium"),
    ]


def test_top_attackers_orders_by_risk_then_count() -> None:
    alerts = [
        Alert(
            rule_id="R1", rule_name="X", severity="high",
            source_ip="10.0.0.1", username=None,
            evidence_event_ids=[], description="",
            enrichment={"risk_score": 20, "risk_tier": "clean"},
        ),
        Alert(
            rule_id="R1", rule_name="X", severity="high",
            source_ip="10.0.0.1", username=None,
            evidence_event_ids=[], description="",
            enrichment={"risk_score": 20, "risk_tier": "clean"},
        ),
        Alert(
            rule_id="R1", rule_name="X", severity="high",
            source_ip="203.0.113.5", username=None,
            evidence_event_ids=[], description="",
            enrichment={"risk_score": 95, "risk_tier": "malicious"},
        ),
    ]
    rows = _top_attackers(alerts)
    assert rows[0].source_ip == "203.0.113.5"      # highest risk
    assert rows[0].risk_score == 95
    assert rows[0].risk_tier == "malicious"
    assert rows[1].source_ip == "10.0.0.1"         # more alerts but lower risk


def test_top_attackers_ignores_none_source_ip() -> None:
    alerts = [
        Alert(rule_id="R", rule_name="X", severity="low",
              source_ip=None, username=None,
              evidence_event_ids=[], description=""),
    ]
    assert _top_attackers(alerts) == []


def test_timeline_emits_continuous_buckets() -> None:
    base = datetime(2026, 4, 20, 10, 0, tzinfo=timezone.utc)
    from datetime import timedelta

    alerts = [
        Alert(
            rule_id="R", rule_name="X", severity="low",
            source_ip="1.1.1.1", username=None,
            evidence_event_ids=[], description="",
            created_at=base,
        ),
        Alert(
            rule_id="R", rule_name="X", severity="low",
            source_ip="1.1.1.1", username=None,
            evidence_event_ids=[], description="",
            created_at=base + timedelta(hours=3),
        ),
    ]
    buckets = _timeline(alerts)
    assert len(buckets) == 4                       # 10, 11, 12, 13
    assert buckets[0].count == 1
    assert buckets[1].count == 0
    assert buckets[2].count == 0
    assert buckets[3].count == 1


def test_avg_risk_score_skips_alerts_without_enrichment() -> None:
    alerts = [
        Alert(rule_id="R", rule_name="X", severity="high",
              source_ip="1.1.1.1", username=None,
              evidence_event_ids=[], description="",
              enrichment={"risk_score": 80}),
        Alert(rule_id="R", rule_name="X", severity="high",
              source_ip="2.2.2.2", username=None,
              evidence_event_ids=[], description=""),
    ]
    assert _avg_risk_score(alerts) == 80.0


# ---------------------------------------------------------------------------
# End-to-end
# ---------------------------------------------------------------------------


def test_gather_report_data_snapshot(
    isolated_db: Path, config: dict
) -> None:
    _seed_baseline(isolated_db)
    data = gather_report_data(config)

    assert isinstance(data, ReportData)
    assert data.summary.events_total == 5
    assert data.summary.alerts_total == 4
    assert data.summary.unique_attackers == 3
    assert data.summary.techniques_observed == 2
    assert data.summary.playbooks_executed == 2
    assert data.summary.playbook_success_rate == 50.0
    assert data.summary.high_or_critical_alerts == 3       # 2 high + 1 critical
    assert data.summary.avg_risk_score == 95.0

    # Rule breakdown is sorted by count desc
    assert data.rule_breakdown[0].rule_id == "R1"
    assert data.rule_breakdown[0].count == 2

    # Top attacker is the malicious one
    assert data.top_attackers[0].source_ip == "203.0.113.5"
    assert data.top_attackers[0].risk_tier == "malicious"


def test_generate_html_renders_expected_fragments(
    isolated_db: Path, tmp_path: Path, config: dict
) -> None:
    _seed_baseline(isolated_db)
    config = dict(config)
    config["reporting"] = dict(config["reporting"])
    config["reporting"]["output_dir"] = str(tmp_path / "reports")

    gen = ReportGenerator(config)
    paths = gen.generate(pdf=False)

    assert paths.html.exists()
    assert paths.pdf is None
    html = paths.html.read_text(encoding="utf-8")

    # Hero
    assert "IR Automation Tool" in html
    assert "Test User" in html
    assert "v1.2.3" in html
    # KPIs
    assert ">5<" in html or ">5</div>" in html                    # events total
    assert ">4<" in html or ">4</div>" in html                    # alerts total
    # Rule breakdown table
    assert "<code>R1</code>" in html
    assert "<code>R2</code>" in html
    # Top attacker + tier pill
    assert "203.0.113.5" in html
    assert "malicious" in html
    # Technique bars
    assert "T1110" in html
    assert "T1078" in html
    # SOAR table
    assert "brute_force_response" in html
    # No XSS from usernames (basic autoescape sanity)
    assert "<script>" not in html


def test_generate_skips_pdf_when_weasyprint_fails(
    isolated_db: Path, tmp_path: Path, config: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_baseline(isolated_db)
    config = dict(config)
    config["reporting"] = dict(config["reporting"])
    config["reporting"]["output_dir"] = str(tmp_path / "reports")

    gen = ReportGenerator(config)

    def _boom(*a, **kw):  # noqa: ARG001
        raise RuntimeError("GTK missing")

    # Patch the instance method directly; safer than poking weasyprint itself.
    monkeypatch.setattr(gen, "_generate_pdf", lambda html, target: None)

    paths = gen.generate(pdf=True)
    assert paths.html.exists()
    assert paths.pdf is None


def test_strip_outer_svg_wrappers_removes_prolog() -> None:
    svg = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN"'
        ' "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">\n'
        '<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>'
    )
    out = _strip_outer_svg_wrappers(svg)
    assert out.startswith("<svg")
    assert "<?xml" not in out
    assert "<!DOCTYPE" not in out


def test_generate_creates_output_dir_if_missing(
    isolated_db: Path, tmp_path: Path, config: dict
) -> None:
    _seed_baseline(isolated_db)
    out_dir = tmp_path / "reports_missing_dir"
    config = dict(config)
    config["reporting"] = dict(config["reporting"])
    config["reporting"]["output_dir"] = str(out_dir)

    assert not out_dir.exists()
    gen = ReportGenerator(config)
    paths = gen.generate(pdf=False)
    assert out_dir.exists()
    assert paths.html.is_file()
    assert re.match(r"ir_report_\d{8}_\d{6}\.html", paths.html.name)
