"""SQLite-backed persistence for playbook executions (Phase 6 SOAR).

Every (alert_id, playbook_name) pair is unique: re-running ``--run-playbooks``
on the same alert is a no-op. This mirrors how a real SOAR platform avoids
re-blocking an IP or re-filing the same ticket when an analyst clicks
"replay" on a workflow.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    DateTime,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    select,
)
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Mapped, Session, mapped_column

from ingestion.db import Base, _ENGINE
from ingestion.normaliser import ensure_utc

RUN_STATUS_SUCCESS = "success"
RUN_STATUS_PARTIAL = "partial"
RUN_STATUS_FAILED = "failed"
RUN_STATUS_SKIPPED = "skipped"

VALID_RUN_STATUSES = (
    RUN_STATUS_SUCCESS,
    RUN_STATUS_PARTIAL,
    RUN_STATUS_FAILED,
    RUN_STATUS_SKIPPED,
)


@dataclass(slots=True)
class PlaybookRun:
    """A single execution of one playbook against one alert."""

    alert_id: str
    playbook_name: str
    status: str
    actions: list[dict[str, Any]]
    executed_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    def __post_init__(self) -> None:
        if self.status not in VALID_RUN_STATUSES:
            raise ValueError(
                f"Invalid status '{self.status}'. Must be one of {VALID_RUN_STATUSES}"
            )
        self.executed_at = ensure_utc(self.executed_at)

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "playbook_name": self.playbook_name,
            "status": self.status,
            "actions": self.actions,
            "executed_at": self.executed_at.isoformat(),
        }


class PlaybookRunORM(Base):
    """ORM model for ``playbook_runs`` rows."""

    __tablename__ = "playbook_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    playbook_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    actions_json: Mapped[str] = mapped_column(Text, nullable=False)
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )

    __table_args__ = (
        UniqueConstraint("alert_id", "playbook_name", name="uq_alert_playbook"),
    )


def init_playbook_runs_db() -> None:
    """Create the ``playbook_runs`` table if missing."""
    Base.metadata.create_all(_ENGINE)


def insert_playbook_run(run: PlaybookRun) -> bool:
    """Insert a run, idempotent on (alert_id, playbook_name). Returns True if new."""
    init_playbook_runs_db()
    row = {
        "alert_id": run.alert_id,
        "playbook_name": run.playbook_name,
        "status": run.status,
        "actions_json": json.dumps(run.actions, default=str),
        "executed_at": ensure_utc(run.executed_at),
    }
    with Session(_ENGINE) as session:
        stmt = (
            sqlite_insert(PlaybookRunORM)
            .values([row])
            .on_conflict_do_nothing(index_elements=["alert_id", "playbook_name"])
        )
        result = session.execute(stmt)
        session.commit()
        return bool(result.rowcount)


def playbook_already_ran(alert_id: str, playbook_name: str) -> bool:
    """Return True iff (alert_id, playbook_name) is already recorded."""
    init_playbook_runs_db()
    with Session(_ENGINE) as session:
        exists = session.execute(
            select(PlaybookRunORM.id)
            .where(PlaybookRunORM.alert_id == alert_id)
            .where(PlaybookRunORM.playbook_name == playbook_name)
        ).first()
    return exists is not None


def fetch_playbook_runs(limit: int | None = None) -> list[PlaybookRun]:
    """Return recent playbook runs (newest first)."""
    init_playbook_runs_db()
    stmt = select(PlaybookRunORM).order_by(PlaybookRunORM.executed_at.desc())
    if limit:
        stmt = stmt.limit(limit)
    with Session(_ENGINE) as session:
        records = session.execute(stmt).scalars().all()

    runs: list[PlaybookRun] = []
    for rec in records:
        try:
            actions = json.loads(rec.actions_json)
        except json.JSONDecodeError:
            actions = []
        runs.append(
            PlaybookRun(
                alert_id=rec.alert_id,
                playbook_name=rec.playbook_name,
                status=rec.status,
                actions=actions,
                executed_at=ensure_utc(rec.executed_at),
            )
        )
    return runs


def count_playbook_runs() -> int:
    """Return the total number of rows in ``playbook_runs``."""
    init_playbook_runs_db()
    with Session(_ENGINE) as session:
        return int(
            session.execute(select(func.count(PlaybookRunORM.id))).scalar() or 0
        )
