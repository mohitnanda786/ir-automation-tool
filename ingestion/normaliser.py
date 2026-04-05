"""Normalized event model used across ingestion parsers.

Design notes
------------
event_id is derived as a SHA-256 hash of the identifying fields
(source_type + iso_timestamp + raw). This makes ingestion idempotent:
re-parsing the same source events yields the same IDs, and the DB's
primary-key constraint silently drops duplicates (see ingestion.db).
Callers may still pass an explicit event_id to override the hash.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def ensure_utc(ts: datetime) -> datetime:
    """Return a timezone-aware UTC datetime."""
    if ts.tzinfo is None:
        return ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def _stable_repr(raw: Any) -> str:
    """Return a deterministic string for any raw payload (dict or str)."""
    if isinstance(raw, str):
        return raw
    try:
        return json.dumps(raw, sort_keys=True, default=str)
    except TypeError:
        return str(raw)


def compute_event_id(
    source_type: str, timestamp: datetime, raw: Any
) -> str:
    """Compute a deterministic 36-char event id from identifying fields."""
    ts = ensure_utc(timestamp).isoformat()
    payload = f"{source_type}|{ts}|{_stable_repr(raw)}"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return digest[:36]


@dataclass(slots=True)
class NormalizedEvent:
    """Unified event schema for all log sources.

    `event_id` defaults to a content hash for idempotency. Pass an
    explicit value only in tests or when you deliberately want a unique
    record per logical event.
    """

    timestamp: datetime
    source_type: str
    source_ip: str | None
    destination_ip: str | None
    username: str | None
    event_type: str
    severity: str
    raw: dict[str, Any] | str
    event_id: str = field(default="")

    def __post_init__(self) -> None:
        self.timestamp = ensure_utc(self.timestamp)
        if not self.event_id:
            self.event_id = compute_event_id(
                self.source_type, self.timestamp, self.raw
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "source_type": self.source_type,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "username": self.username,
            "event_type": self.event_type,
            "severity": self.severity,
            "raw": self.raw,
        }
