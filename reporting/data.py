"""Aggregate incident-response metrics for the Phase 8 report.

Pulls raw data out of the SQLite store (events / alerts / playbook runs)
and massages it into the view-model the Jinja template expects. Kept
free of any rendering concerns so unit tests can exercise the
aggregation logic in isolation.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from detection.alert import Alert, fetch_alerts
from ingestion.db import fetch_events
from playbooks.run_store import PlaybookRun, fetch_playbook_runs


SEVERITY_ORDER = ["critical", "high", "medium", "low"]

SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}


# ---------------------------------------------------------------------------
# View-model dataclasses
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class SummaryCards:
    """KPI tiles rendered at the top of the report."""

    events_total: int
    alerts_total: int
    unique_attackers: int
    techniques_observed: int
    playbooks_executed: int
    playbook_success_rate: float
    high_or_critical_alerts: int
    avg_risk_score: float | None


@dataclass(slots=True)
class TopAttacker:
    source_ip: str
    alert_count: int
    severities: list[str]
    risk_score: int | None
    risk_tier: str | None
    example_rule: str


@dataclass(slots=True)
class RuleBreakdown:
    rule_id: str
    rule_name: str
    count: int
    severity: str
    attack_technique: str | None


@dataclass(slots=True)
class TimelineBucket:
    """One slot on the histogram - 1-hour granularity."""

    hour_label: str
    count: int


@dataclass(slots=True)
class PlaybookSummary:
    playbook_name: str
    total_runs: int
    success: int
    partial: int
    failed: int
    skipped: int


@dataclass(slots=True)
class ReportData:
    """Everything the Jinja template needs. Fully JSON-serializable."""

    generated_at: datetime
    data_start: datetime | None
    data_end: datetime | None
    tool_version: str
    author: str
    github_url: str

    summary: SummaryCards
    severity_counts: dict[str, int]
    rule_breakdown: list[RuleBreakdown]
    top_attackers: list[TopAttacker]
    timeline: list[TimelineBucket]
    technique_counts: list[tuple[str, int]]          # (technique_id, count)
    playbook_summaries: list[PlaybookSummary]
    alerts_by_severity: dict[str, list[Alert]] = field(default_factory=dict)
    attack_heatmap_svg: str | None = None


# ---------------------------------------------------------------------------
# Aggregation helpers
# ---------------------------------------------------------------------------


def _severity_counts(alerts: list[Alert]) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for a in alerts:
        sev = (a.severity or "low").lower()
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _alerts_by_severity(alerts: list[Alert]) -> dict[str, list[Alert]]:
    grouped: dict[str, list[Alert]] = {s: [] for s in SEVERITY_ORDER}
    for a in alerts:
        sev = (a.severity or "low").lower()
        grouped.setdefault(sev, []).append(a)
    # Sort each bucket: newest first
    for sev in grouped:
        grouped[sev].sort(key=lambda a: a.created_at, reverse=True)
    return grouped


def _rule_breakdown(alerts: list[Alert]) -> list[RuleBreakdown]:
    """Aggregate alerts per rule for the "by rule" table."""
    by_rule: dict[str, dict[str, Any]] = {}
    for a in alerts:
        key = a.rule_id
        entry = by_rule.setdefault(
            key,
            {
                "rule_id": a.rule_id,
                "rule_name": a.rule_name,
                "count": 0,
                "severity": a.severity,
                "attack_technique": a.attack_technique,
            },
        )
        entry["count"] += 1
        # Promote severity to the most severe seen
        if (
            SEVERITY_WEIGHT.get(str(a.severity).lower(), 0)
            > SEVERITY_WEIGHT.get(str(entry["severity"]).lower(), 0)
        ):
            entry["severity"] = a.severity
    rows = [RuleBreakdown(**r) for r in by_rule.values()]
    rows.sort(key=lambda r: r.count, reverse=True)
    return rows


def _top_attackers(alerts: list[Alert], *, limit: int = 10) -> list[TopAttacker]:
    """Top-N source IPs by alert count, enriched with risk score if present."""
    by_ip: dict[str, dict[str, Any]] = {}
    for a in alerts:
        if not a.source_ip:
            continue
        entry = by_ip.setdefault(
            a.source_ip,
            {
                "source_ip": a.source_ip,
                "alert_count": 0,
                "severities": set(),
                "risk_score": None,
                "risk_tier": None,
                "example_rule": a.rule_id,
            },
        )
        entry["alert_count"] += 1
        entry["severities"].add(a.severity)
        if isinstance(a.enrichment, dict):
            score = a.enrichment.get("risk_score")
            tier = a.enrichment.get("risk_tier")
            if score is not None and (
                entry["risk_score"] is None or int(score) > int(entry["risk_score"])
            ):
                entry["risk_score"] = int(score)
                entry["risk_tier"] = tier

    rows: list[TopAttacker] = []
    for v in by_ip.values():
        rows.append(
            TopAttacker(
                source_ip=v["source_ip"],
                alert_count=v["alert_count"],
                severities=sorted(
                    (s for s in v["severities"] if s),
                    key=lambda s: -SEVERITY_WEIGHT.get(str(s).lower(), 0),
                ),
                risk_score=v["risk_score"],
                risk_tier=v["risk_tier"],
                example_rule=v["example_rule"],
            )
        )
    rows.sort(
        key=lambda r: (r.risk_score or 0, r.alert_count),
        reverse=True,
    )
    return rows[:limit]


def _timeline(alerts: list[Alert], *, hours: int = 24 * 7) -> list[TimelineBucket]:
    """Hourly histogram of the last ``hours`` worth of alerts.

    Uses the alerts' own created_at range so the report stays sensible
    on synthetic demo data that doesn't align with ``now()``.
    """
    if not alerts:
        return []

    times = [a.created_at for a in alerts]
    start = min(times).replace(minute=0, second=0, microsecond=0)
    end = max(times).replace(minute=0, second=0, microsecond=0)
    # Cap the span to ``hours`` of the most recent data so the chart
    # doesn't become a sliver when the dataset spans weeks.
    from datetime import timedelta

    max_start = end - timedelta(hours=hours)
    if start < max_start:
        start = max_start

    buckets: dict[str, int] = defaultdict(int)
    for t in times:
        if t < start:
            continue
        key = t.replace(minute=0, second=0, microsecond=0).strftime("%Y-%m-%d %H:00")
        buckets[key] += 1

    # Fill gaps so the histogram is continuous
    cursor = start
    out: list[TimelineBucket] = []
    while cursor <= end:
        key = cursor.strftime("%Y-%m-%d %H:00")
        out.append(TimelineBucket(hour_label=key, count=buckets.get(key, 0)))
        cursor += timedelta(hours=1)
    return out


def _technique_counts(alerts: list[Alert]) -> list[tuple[str, int]]:
    tc: Counter[str] = Counter()
    for a in alerts:
        if a.attack_technique:
            tc[a.attack_technique] += 1
    return tc.most_common()


def _playbook_summaries(runs: list[PlaybookRun]) -> list[PlaybookSummary]:
    by_pb: dict[str, dict[str, int]] = {}
    for r in runs:
        entry = by_pb.setdefault(
            r.playbook_name,
            {"success": 0, "partial": 0, "failed": 0, "skipped": 0, "total": 0},
        )
        entry["total"] += 1
        entry[r.status] = entry.get(r.status, 0) + 1
    rows = [
        PlaybookSummary(
            playbook_name=name,
            total_runs=d["total"],
            success=d.get("success", 0),
            partial=d.get("partial", 0),
            failed=d.get("failed", 0),
            skipped=d.get("skipped", 0),
        )
        for name, d in by_pb.items()
    ]
    rows.sort(key=lambda p: p.total_runs, reverse=True)
    return rows


def _avg_risk_score(alerts: list[Alert]) -> float | None:
    scores = [
        int(a.enrichment["risk_score"])
        for a in alerts
        if isinstance(a.enrichment, dict) and a.enrichment.get("risk_score") is not None
    ]
    return round(sum(scores) / len(scores), 1) if scores else None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def gather_report_data(
    config: dict[str, Any],
    *,
    attack_heatmap_svg: str | None = None,
) -> ReportData:
    """Build the full ReportData view-model from SQLite + config."""
    alerts = fetch_alerts()
    events = fetch_events()
    runs = fetch_playbook_runs()

    alert_times = [a.created_at for a in alerts]
    data_start = min(alert_times) if alert_times else None
    data_end = max(alert_times) if alert_times else None

    sev_counts = _severity_counts(alerts)
    hi_crit = sev_counts["high"] + sev_counts["critical"]

    pb_total = len(runs)
    pb_success = sum(1 for r in runs if r.status == "success")
    pb_success_rate = round(100 * pb_success / pb_total, 1) if pb_total else 0.0

    unique_attackers = len({a.source_ip for a in alerts if a.source_ip})
    technique_counts = _technique_counts(alerts)

    summary = SummaryCards(
        events_total=len(events),
        alerts_total=len(alerts),
        unique_attackers=unique_attackers,
        techniques_observed=len(technique_counts),
        playbooks_executed=pb_total,
        playbook_success_rate=pb_success_rate,
        high_or_critical_alerts=hi_crit,
        avg_risk_score=_avg_risk_score(alerts),
    )

    general = (config.get("general", {}) or {})

    return ReportData(
        generated_at=datetime.now(timezone.utc),
        data_start=data_start,
        data_end=data_end,
        tool_version=str(general.get("version", "0.0.0")),
        author=str(general.get("author", "Unknown")),
        github_url=str(general.get("github_url", "")),
        summary=summary,
        severity_counts=sev_counts,
        rule_breakdown=_rule_breakdown(alerts),
        top_attackers=_top_attackers(alerts),
        timeline=_timeline(alerts),
        technique_counts=technique_counts,
        playbook_summaries=_playbook_summaries(runs),
        alerts_by_severity=_alerts_by_severity(alerts),
        attack_heatmap_svg=attack_heatmap_svg,
    )
