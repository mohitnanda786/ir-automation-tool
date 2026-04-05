"""Database helpers for storing normalized events.

Uses SQLAlchemy 2.x ORM with SQLite backend. Ingestion is idempotent:
`insert_events` uses SQLite `INSERT OR IGNORE` on the primary key
(which is a content hash from `compute_event_id`), so re-running
`--ingest` does NOT create duplicates.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import DateTime, String, Text, create_engine, delete, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from ingestion.normaliser import NormalizedEvent, ensure_utc

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = PROJECT_ROOT / "config.yaml"
DEFAULT_DB_PATH = "events.db"


def _load_db_path() -> str:
    """Read SQLite path from config.yaml general.db_path with fallback."""
    if not CONFIG_PATH.exists():
        return DEFAULT_DB_PATH
    with CONFIG_PATH.open("r", encoding="utf-8") as file:
        data = yaml.safe_load(file) or {}
    general = data.get("general", {}) if isinstance(data, dict) else {}
    configured = general.get("db_path", DEFAULT_DB_PATH)
    return str(configured or DEFAULT_DB_PATH)


def _db_url() -> str:
    db_path = Path(_load_db_path())
    if not db_path.is_absolute():
        db_path = PROJECT_ROOT / db_path
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{db_path.as_posix()}"


class Base(DeclarativeBase):
    """Base class for SQLAlchemy ORM models."""


class EventORM(Base):
    """ORM model for persisted normalized events."""

    __tablename__ = "events"

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    source_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    raw: Mapped[str] = mapped_column(Text, nullable=False)


_ENGINE = create_engine(_db_url(), future=True)


def init_db() -> None:
    """Create tables if they do not already exist."""
    Base.metadata.create_all(_ENGINE)


def clear_events() -> int:
    """Delete all rows from the events table. Returns number of rows removed."""
    with Session(_ENGINE) as session:
        result = session.execute(delete(EventORM))
        session.commit()
        return int(result.rowcount or 0)


def count_events() -> int:
    """Return the current number of rows in the events table."""
    init_db()
    with Session(_ENGINE) as session:
        from sqlalchemy import func

        return int(session.execute(select(func.count(EventORM.event_id))).scalar() or 0)


_INSERT_BATCH_SIZE = 500  # 500 rows * 9 cols = 4500 params, well below SQLite's 32766 limit


def insert_events(events: list[NormalizedEvent]) -> tuple[int, int]:
    """Insert normalized events into SQLite using INSERT OR IGNORE.

    Rows are batched to stay below SQLite's 32,766-parameter statement
    limit. Duplicates (by event_id primary key) are silently ignored,
    making repeated ingestion runs idempotent.

    Returns:
        (attempted, inserted) - attempted is len(events); inserted is
        the number of NEW rows actually added to the database.
    """
    if not events:
        return (0, 0)

    rows = [
        {
            "event_id": event.event_id,
            "timestamp": ensure_utc(event.timestamp),
            "source_type": event.source_type,
            "source_ip": event.source_ip,
            "destination_ip": event.destination_ip,
            "username": event.username,
            "event_type": event.event_type,
            "severity": event.severity,
            "raw": json.dumps(event.raw, ensure_ascii=True, default=str),
        }
        for event in events
    ]

    before = count_events()
    with Session(_ENGINE) as session:
        for start in range(0, len(rows), _INSERT_BATCH_SIZE):
            chunk = rows[start : start + _INSERT_BATCH_SIZE]
            stmt = sqlite_insert(EventORM).values(chunk).on_conflict_do_nothing(
                index_elements=["event_id"]
            )
            session.execute(stmt)
        session.commit()
    after = count_events()

    return (len(events), after - before)


def fetch_events_df(
    *,
    start: datetime | None = None,
    end: datetime | None = None,
    exclude_event_ids: set[str] | None = None,
):
    """Return all events (optionally filtered by time window) as a pandas DataFrame.

    Imported lazily so `pandas` is only required where it's actually used
    (the ML engine). If `exclude_event_ids` is provided, those rows are
    dropped - useful for excluding already-flagged malicious events from
    ML training data.
    """
    import pandas as pd

    init_db()
    query = select(EventORM)
    if start is not None:
        query = query.where(EventORM.timestamp >= ensure_utc(start))
    if end is not None:
        query = query.where(EventORM.timestamp < ensure_utc(end))
    query = query.order_by(EventORM.timestamp.asc())

    with Session(_ENGINE) as session:
        records = session.execute(query).scalars().all()

    if not records:
        return pd.DataFrame(
            columns=[
                "event_id",
                "timestamp",
                "source_type",
                "source_ip",
                "destination_ip",
                "username",
                "event_type",
                "severity",
                "raw",
            ]
        )

    rows: list[dict[str, Any]] = []
    exclude = exclude_event_ids or set()
    for record in records:
        if record.event_id in exclude:
            continue
        rows.append(
            {
                "event_id": record.event_id,
                "timestamp": ensure_utc(record.timestamp),
                "source_type": record.source_type,
                "source_ip": record.source_ip,
                "destination_ip": record.destination_ip,
                "username": record.username,
                "event_type": record.event_type,
                "severity": record.severity,
                "raw": record.raw,
            }
        )
    df = pd.DataFrame(rows)
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    return df


def fetch_events(filters: dict[str, Any] | None = None) -> list[NormalizedEvent]:
    """Fetch events from SQLite and return as NormalizedEvent objects."""
    query = select(EventORM)
    for key, value in (filters or {}).items():
        column = getattr(EventORM, key, None)
        if column is not None:
            query = query.where(column == value)

    with Session(_ENGINE) as session:
        records = session.execute(query).scalars().all()

    events: list[NormalizedEvent] = []
    for record in records:
        try:
            raw_payload: dict[str, Any] | str = json.loads(record.raw)
        except json.JSONDecodeError:
            raw_payload = record.raw
        events.append(
            NormalizedEvent(
                event_id=record.event_id,
                timestamp=ensure_utc(record.timestamp),
                source_type=record.source_type,
                source_ip=record.source_ip,
                destination_ip=record.destination_ip,
                username=record.username,
                event_type=record.event_type,
                severity=record.severity,
                raw=raw_payload,
            )
        )
    return events
