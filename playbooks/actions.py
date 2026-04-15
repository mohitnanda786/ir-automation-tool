"""Playbook action implementations (Phase 6 SOAR).

Each action is self-contained, idempotent, and fail-soft:
* ``block_ip`` appends to a blocklist file, skipping IPs already present.
* ``notify_slack`` posts to ``SLACK_WEBHOOK_URL`` if set, else writes a JSONL
  fallback (``evidence/slack_sent.jsonl``) for offline demos.
* ``create_ticket`` appends a JSON incident to ``evidence/incidents.jsonl``,
  skipping tickets whose ``ticket_id`` is already in the file.
* ``snapshot_evidence`` copies every referenced raw event to a timestamped
  folder under ``evidence/<alert_id_prefix>/`` for chain-of-custody.

Design notes
------------
Actions return ``ActionResult`` objects (not exceptions) so the engine can
record partial failures without aborting the playbook. Real SOAR platforms
behave the same way: one broken connector should not kill the rest of the
response workflow.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from loguru import logger
from sqlalchemy import select
from sqlalchemy.orm import Session

from detection.alert import Alert
from ingestion.db import EventORM, _ENGINE
from ingestion.normaliser import ensure_utc


@dataclass(slots=True)
class PlaybookPaths:
    """All filesystem paths a playbook action may write to."""

    blocklist_path: Path
    incidents_path: Path
    slack_out_path: Path
    evidence_dir: Path


def build_paths(config: dict[str, Any], project_root: Path) -> PlaybookPaths:
    """Resolve playbook output paths relative to the project root."""
    pb = (config.get("playbooks", {}) or {})

    def _abs(rel: str) -> Path:
        p = Path(rel)
        return p if p.is_absolute() else project_root / p

    return PlaybookPaths(
        blocklist_path=_abs(pb.get("blocklist_path", "blocklist.txt")),
        incidents_path=_abs(pb.get("incidents_path", "evidence/incidents.jsonl")),
        slack_out_path=_abs(pb.get("slack_out_path", "evidence/slack_sent.jsonl")),
        evidence_dir=_abs(pb.get("evidence_dir", "evidence")),
    )


@dataclass(slots=True)
class ActionResult:
    """Outcome of a single playbook action."""

    action: str
    ok: bool
    detail: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "ok": self.ok,
            "detail": self.detail,
            "data": self.data,
        }


@dataclass(slots=True)
class ActionContext:
    """Everything an action needs to run."""

    alert: Alert
    paths: PlaybookPaths
    config: dict[str, Any]


class BaseAction:
    """Base class for a playbook action."""

    name: str = ""

    def run(self, ctx: ActionContext) -> ActionResult:  # pragma: no cover - abstract
        raise NotImplementedError


# ---------------------------------------------------------------------------
# block_ip
# ---------------------------------------------------------------------------


class BlockIPAction(BaseAction):
    """Append ``alert.source_ip`` to the blocklist (deduped)."""

    name = "block_ip"

    def run(self, ctx: ActionContext) -> ActionResult:
        ip = ctx.alert.source_ip
        if not ip:
            logger.warning(
                "[action block_ip] alert {} has no source_ip; skipping",
                ctx.alert.alert_id[:10],
            )
            return ActionResult(self.name, False, "no source_ip on alert")

        path = ctx.paths.blocklist_path
        path.parent.mkdir(parents=True, exist_ok=True)
        existing: set[str] = set()
        if path.exists():
            existing = {
                line.strip()
                for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.strip().startswith("#")
            }

        if ip in existing:
            logger.info("[action block_ip] {} already in blocklist", ip)
            return ActionResult(
                self.name, True, f"already blocked {ip}", {"duplicate": True, "ip": ip}
            )

        with path.open("a", encoding="utf-8") as f:
            if not existing:
                f.write(
                    "# IR Automation Tool - simulated firewall blocklist.\n"
                    "# Each line is an attacker IP appended by a playbook action.\n"
                )
            f.write(f"{ip}\n")

        logger.info(
            "[action block_ip] blocked {} (alert={})",
            ip,
            ctx.alert.alert_id[:10],
        )
        return ActionResult(self.name, True, f"blocked {ip}", {"ip": ip})


# ---------------------------------------------------------------------------
# notify_slack
# ---------------------------------------------------------------------------


def _build_slack_payload(alert: Alert) -> dict[str, Any]:
    """Render an alert as a Slack-friendly message."""
    color_map = {
        "critical": "#8B0000",
        "high": "#E01E5A",
        "medium": "#ECB22E",
        "low": "#2EB67D",
    }
    color = color_map.get(alert.severity, "#808080")
    rule = f"{alert.rule_id}-{alert.rule_name}"
    fields = [
        {"title": "Severity", "value": alert.severity.upper(), "short": True},
        {"title": "Source IP", "value": alert.source_ip or "-", "short": True},
        {"title": "User", "value": alert.username or "-", "short": True},
        {
            "title": "ATT&CK",
            "value": alert.attack_technique or "-",
            "short": True,
        },
    ]
    enrichment = alert.enrichment or {}
    if enrichment:
        fields.append(
            {
                "title": "Risk",
                "value": f"{enrichment.get('risk_score', '-')} "
                f"({enrichment.get('risk_tier', '-')})",
                "short": True,
            }
        )
    return {
        "text": f":rotating_light: [{alert.severity.upper()}] {rule}",
        "attachments": [
            {
                "color": color,
                "title": rule,
                "text": alert.description,
                "fields": fields,
                "ts": int(ensure_utc(alert.created_at).timestamp()),
            }
        ],
    }


class NotifySlackAction(BaseAction):
    """POST to ``SLACK_WEBHOOK_URL`` if set, else append JSONL fallback."""

    name = "notify_slack"

    def run(self, ctx: ActionContext) -> ActionResult:
        payload = _build_slack_payload(ctx.alert)
        webhook = os.getenv("SLACK_WEBHOOK_URL") or ""

        if webhook:
            try:
                import requests

                resp = requests.post(webhook, json=payload, timeout=5)
                resp.raise_for_status()
                logger.info(
                    "[action notify_slack] posted to webhook (HTTP {})",
                    resp.status_code,
                )
                return ActionResult(
                    self.name,
                    True,
                    f"posted to webhook (HTTP {resp.status_code})",
                    {"channel": "webhook", "status": resp.status_code},
                )
            except Exception as exc:  # network/timeout/auth -> fall through to file
                logger.warning(
                    "[action notify_slack] webhook failed ({}); falling back to file",
                    exc,
                )
                payload["_webhook_error"] = str(exc)

        # Local JSONL fallback - perfect for offline portfolio demos.
        path = ctx.paths.slack_out_path
        path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "alert_id": ctx.alert.alert_id,
            **payload,
        }
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, default=str) + "\n")
        logger.info(
            "[action notify_slack] wrote local fallback for alert={} -> {}",
            ctx.alert.alert_id[:10],
            path.name,
        )
        return ActionResult(
            self.name,
            True,
            f"wrote local fallback JSONL ({path.name})",
            {"channel": "local_file", "path": str(path)},
        )


# ---------------------------------------------------------------------------
# create_ticket
# ---------------------------------------------------------------------------


def _ticket_id_for_alert(alert: Alert) -> str:
    return f"INC-{alert.alert_id[:10].upper()}"


class CreateTicketAction(BaseAction):
    """Append a JSON incident ticket to ``evidence/incidents.jsonl``."""

    name = "create_ticket"

    def run(self, ctx: ActionContext) -> ActionResult:
        ticket_id = _ticket_id_for_alert(ctx.alert)
        path = ctx.paths.incidents_path
        path.parent.mkdir(parents=True, exist_ok=True)

        # Idempotency: skip if this ticket_id is already recorded.
        if path.exists():
            with path.open("r", encoding="utf-8") as f:
                for line in f:
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if row.get("ticket_id") == ticket_id:
                        logger.info(
                            "[action create_ticket] {} already exists; skipping",
                            ticket_id,
                        )
                        return ActionResult(
                            self.name,
                            True,
                            f"already filed {ticket_id}",
                            {"duplicate": True, "ticket_id": ticket_id},
                        )

        priority_map = {
            "critical": "P1",
            "high": "P2",
            "medium": "P3",
            "low": "P4",
        }
        ticket = {
            "ticket_id": ticket_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "status": "OPEN",
            "priority": priority_map.get(ctx.alert.severity, "P3"),
            "alert_id": ctx.alert.alert_id,
            "rule": f"{ctx.alert.rule_id}-{ctx.alert.rule_name}",
            "severity": ctx.alert.severity,
            "attack_technique": ctx.alert.attack_technique,
            "source_ip": ctx.alert.source_ip,
            "username": ctx.alert.username,
            "evidence_event_ids": list(ctx.alert.evidence_event_ids),
            "evidence_count": len(ctx.alert.evidence_event_ids or []),
            "description": ctx.alert.description,
            "enrichment": ctx.alert.enrichment,
            "analyst_notes": "",
        }

        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(ticket, default=str) + "\n")

        logger.info(
            "[action create_ticket] filed {} for alert={}",
            ticket_id,
            ctx.alert.alert_id[:10],
        )
        return ActionResult(
            self.name,
            True,
            f"filed {ticket_id}",
            {"ticket_id": ticket_id, "path": str(path)},
        )


# ---------------------------------------------------------------------------
# snapshot_evidence
# ---------------------------------------------------------------------------


class SnapshotEvidenceAction(BaseAction):
    """Copy referenced raw events into a per-alert evidence folder."""

    name = "snapshot_evidence"

    def run(self, ctx: ActionContext) -> ActionResult:
        evidence_ids = list(ctx.alert.evidence_event_ids or [])
        if not evidence_ids:
            logger.warning(
                "[action snapshot_evidence] alert {} has no evidence_event_ids",
                ctx.alert.alert_id[:10],
            )
            return ActionResult(self.name, False, "no evidence_event_ids on alert")

        alert_prefix = ctx.alert.alert_id[:10]
        target_dir = ctx.paths.evidence_dir / alert_prefix
        target_dir.mkdir(parents=True, exist_ok=True)
        events_path = target_dir / "events.jsonl"
        alert_path = target_dir / "alert.json"

        # Chunk the IN-clause because SQLite caps SQL variables at ~32,766.
        CHUNK = 500
        rows: list[EventORM] = []
        with Session(_ENGINE) as session:
            for start in range(0, len(evidence_ids), CHUNK):
                chunk = evidence_ids[start : start + CHUNK]
                stmt = select(EventORM).where(EventORM.event_id.in_(chunk))
                rows.extend(session.execute(stmt).scalars().all())

        with events_path.open("w", encoding="utf-8") as f:
            for r in rows:
                ts = r.timestamp
                ts_str = (
                    ts.isoformat() if hasattr(ts, "isoformat") else str(ts)
                )
                f.write(
                    json.dumps(
                        {
                            "event_id": r.event_id,
                            "timestamp": ts_str,
                            "source_type": r.source_type,
                            "source_ip": r.source_ip,
                            "destination_ip": r.destination_ip,
                            "username": r.username,
                            "event_type": r.event_type,
                            "severity": r.severity,
                            "raw": r.raw,
                        },
                        default=str,
                    )
                    + "\n"
                )

        alert_path.write_text(
            json.dumps(ctx.alert.to_dict(), indent=2, default=str),
            encoding="utf-8",
        )

        logger.info(
            "[action snapshot_evidence] alert={} -> {} ({} events preserved)",
            alert_prefix,
            target_dir,
            len(rows),
        )
        return ActionResult(
            self.name,
            True,
            f"snapshotted {len(rows)}/{len(evidence_ids)} events to {target_dir.name}/",
            {
                "path": str(target_dir),
                "requested_count": len(evidence_ids),
                "preserved_count": len(rows),
            },
        )


ACTION_REGISTRY: dict[str, type[BaseAction]] = {
    "block_ip": BlockIPAction,
    "notify_slack": NotifySlackAction,
    "create_ticket": CreateTicketAction,
    "snapshot_evidence": SnapshotEvidenceAction,
}
