"""Alert model + SQLite persistence for Phase 2 rule-based detection.

Design notes
------------
* `alert_id` is a deterministic SHA-256 hash of (rule_id + sorted evidence
  event_ids). Two rules that emit the same alert for the same evidence
  yield the same alert_id, so re-running `--detect` does NOT duplicate
  rows (the DB uses INSERT OR IGNORE on primary key).
* Timestamps are always UTC.
* `attack_technique` is reserved for Phase 5 (MITRE ATT&CK mapping).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import DateTime, String, Text, delete, func, inspect, select, text, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Mapped, Session, mapped_column

from ingestion.db import Base, _ENGINE
from ingestion.normaliser import ensure_utc

VALID_SEVERITIES = ("low", "medium", "high", "critical")

_INSERT_BATCH_SIZE = 500


def _compute_alert_id(rule_id: str, evidence_event_ids: list[str]) -> str:
    """Return a 36-char deterministic id from rule_id + sorted evidence."""
    payload = f"{rule_id}|" + ",".join(sorted(evidence_event_ids))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:36]


@dataclass(slots=True)
class Alert:
    """An alert produced by a detection rule.

    `alert_id` is auto-derived from rule_id + evidence if not supplied,
    making alert ingestion idempotent across re-runs of the detection
    engine on the same event store.
    """

    rule_id: str
    rule_name: str
    severity: str
    source_ip: str | None
    username: str | None
    evidence_event_ids: list[str]
    description: str
    attack_technique: str | None = None
    enrichment: dict[str, Any] | None = None
    created_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    alert_id: str = field(default="")

    def __post_init__(self) -> None:
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(
                f"Invalid severity '{self.severity}'. "
                f"Must be one of {VALID_SEVERITIES}"
            )
        self.created_at = ensure_utc(self.created_at)
        if not self.alert_id:
            self.alert_id = _compute_alert_id(
                self.rule_id, list(self.evidence_event_ids)
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "alert_id": self.alert_id,
            "created_at": self.created_at.isoformat(),
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "username": self.username,
            "evidence_event_ids": list(self.evidence_event_ids),
            "description": self.description,
            "attack_technique": self.attack_technique,
            "enrichment": self.enrichment,
        }


class AlertORM(Base):
    """SQLAlchemy ORM model for persisted alerts."""

    __tablename__ = "alerts"

    alert_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    rule_id: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    rule_name: Mapped[str] = mapped_column(String(128), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    evidence_event_ids: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    attack_technique: Mapped[str | None] = mapped_column(String(32), nullable=True)
    enrichment: Mapped[str | None] = mapped_column(Text, nullable=True)


def _ensure_alerts_schema() -> None:
    """Add late-introduced columns to the alerts table if an older DB is in use.

    SQLAlchemy's create_all() never alters an existing table, so we manually
    add the Phase-3 `enrichment` column to DBs created before this phase.
    """
    inspector = inspect(_ENGINE)
    if not inspector.has_table("alerts"):
        return
    existing_cols = {c["name"] for c in inspector.get_columns("alerts")}
    if "enrichment" not in existing_cols:
        with _ENGINE.begin() as conn:
            conn.execute(text("ALTER TABLE alerts ADD COLUMN enrichment TEXT"))


def init_alerts_db() -> None:
    """Create the alerts table if missing and migrate older schemas."""
    Base.metadata.create_all(_ENGINE)
    _ensure_alerts_schema()


def _alert_to_row(alert: Alert) -> dict[str, Any]:
    return {
        "alert_id": alert.alert_id,
        "created_at": ensure_utc(alert.created_at),
        "rule_id": alert.rule_id,
        "rule_name": alert.rule_name,
        "severity": alert.severity,
        "source_ip": alert.source_ip,
        "username": alert.username,
        "evidence_event_ids": json.dumps(alert.evidence_event_ids),
        "description": alert.description,
        "attack_technique": alert.attack_technique,
        "enrichment": (
            json.dumps(alert.enrichment, default=str)
            if alert.enrichment is not None
            else None
        ),
    }


def insert_alert(alert: Alert) -> bool:
    """Insert a single alert (idempotent). Returns True if a new row was added."""
    init_alerts_db()
    with Session(_ENGINE) as session:
        stmt = (
            sqlite_insert(AlertORM)
            .values([_alert_to_row(alert)])
            .on_conflict_do_nothing(index_elements=["alert_id"])
        )
        result = session.execute(stmt)
        session.commit()
        return bool(result.rowcount)


def insert_alerts(alerts: list[Alert]) -> tuple[int, int]:
    """Insert a batch of alerts idempotently.

    Returns:
        (attempted, newly_inserted)
    """
    init_alerts_db()
    if not alerts:
        return (0, 0)

    rows = [_alert_to_row(a) for a in alerts]
    with Session(_ENGINE) as session:
        before = int(
            session.execute(select(func.count(AlertORM.alert_id))).scalar() or 0
        )
        for start in range(0, len(rows), _INSERT_BATCH_SIZE):
            chunk = rows[start : start + _INSERT_BATCH_SIZE]
            stmt = (
                sqlite_insert(AlertORM)
                .values(chunk)
                .on_conflict_do_nothing(index_elements=["alert_id"])
            )
            session.execute(stmt)
        session.commit()
        after = int(
            session.execute(select(func.count(AlertORM.alert_id))).scalar() or 0
        )
    return (len(alerts), after - before)


def fetch_alerts(filters: dict[str, Any] | None = None) -> list[Alert]:
    """Fetch alerts from SQLite as Alert objects."""
    init_alerts_db()
    stmt = select(AlertORM).order_by(AlertORM.created_at.desc())
    for key, value in (filters or {}).items():
        column = getattr(AlertORM, key, None)
        if column is not None:
            stmt = stmt.where(column == value)

    with Session(_ENGINE) as session:
        records = session.execute(stmt).scalars().all()

    alerts: list[Alert] = []
    for rec in records:
        try:
            evidence = json.loads(rec.evidence_event_ids)
        except json.JSONDecodeError:
            evidence = []

        enrichment_payload: dict[str, Any] | None = None
        raw_enr = getattr(rec, "enrichment", None)
        if raw_enr:
            try:
                enrichment_payload = json.loads(raw_enr)
            except json.JSONDecodeError:
                enrichment_payload = None

        alerts.append(
            Alert(
                alert_id=rec.alert_id,
                created_at=ensure_utc(rec.created_at),
                rule_id=rec.rule_id,
                rule_name=rec.rule_name,
                severity=rec.severity,
                source_ip=rec.source_ip,
                username=rec.username,
                evidence_event_ids=evidence,
                description=rec.description,
                attack_technique=rec.attack_technique,
                enrichment=enrichment_payload,
            )
        )
    return alerts


def fetch_unenriched_alerts() -> list[Alert]:
    """Return alerts where enrichment IS NULL, ordered oldest first."""
    init_alerts_db()
    stmt = (
        select(AlertORM)
        .where(AlertORM.enrichment.is_(None))
        .order_by(AlertORM.created_at.asc())
    )
    with Session(_ENGINE) as session:
        records = session.execute(stmt).scalars().all()

    alerts: list[Alert] = []
    for rec in records:
        try:
            evidence = json.loads(rec.evidence_event_ids)
        except json.JSONDecodeError:
            evidence = []
        alerts.append(
            Alert(
                alert_id=rec.alert_id,
                created_at=ensure_utc(rec.created_at),
                rule_id=rec.rule_id,
                rule_name=rec.rule_name,
                severity=rec.severity,
                source_ip=rec.source_ip,
                username=rec.username,
                evidence_event_ids=evidence,
                description=rec.description,
                attack_technique=rec.attack_technique,
                enrichment=None,
            )
        )
    return alerts


def update_alert_enrichment(alert_id: str, enrichment: dict[str, Any]) -> bool:
    """Persist an enrichment payload onto an existing alert row.

    Returns True iff a row was actually updated.
    """
    init_alerts_db()
    payload = json.dumps(enrichment, default=str)
    with Session(_ENGINE) as session:
        result = session.execute(
            update(AlertORM)
            .where(AlertORM.alert_id == alert_id)
            .values(enrichment=payload)
        )
        session.commit()
        return bool(result.rowcount)


def update_alert_attack_technique(alert_id: str, technique_id: str | None) -> bool:
    """Set the attack_technique (MITRE ID) for an existing alert row."""
    init_alerts_db()
    with Session(_ENGINE) as session:
        result = session.execute(
            update(AlertORM)
            .where(AlertORM.alert_id == alert_id)
            .values(attack_technique=technique_id)
        )
        session.commit()
        return bool(result.rowcount)


def clear_alerts() -> int:
    """Delete all alerts. Returns number of rows removed."""
    init_alerts_db()
    with Session(_ENGINE) as session:
        result = session.execute(delete(AlertORM))
        session.commit()
        return int(result.rowcount or 0)


def count_alerts() -> int:
    """Return the current number of rows in the alerts table."""
    init_alerts_db()
    with Session(_ENGINE) as session:
        return int(
            session.execute(select(func.count(AlertORM.alert_id))).scalar() or 0
        )
