"""Elasticsearch shipper (Phase 7).

Bulk-indexes normalised events, alerts, and playbook runs from the local
SQLite store into Elasticsearch so Kibana can visualise them.

Design notes
------------
* Uses the official ``elasticsearch`` Python client (v8.x) against a
  security-disabled single-node cluster on ``http://localhost:9200``.
* Deterministic document IDs (``event_id``, ``alert_id``,
  ``<alert_id>::<playbook_name>``) make shipping idempotent - re-running
  ``--ship-to-elk`` replaces rather than duplicates.
* Rich JSON mappings are declared via explicit index templates so Kibana
  parses the ``timestamp``/``created_at`` fields as dates out of the box.
* Import is lazy: the ``elasticsearch`` package is only needed when
  ``--ship-to-elk`` actually runs, so unit tests for other phases don't
  need the extra dependency.
"""

from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable

from loguru import logger

from detection.alert import fetch_alerts
from ingestion.db import fetch_events
from playbooks.run_store import fetch_playbook_runs

PROJECT_ELK_NAMESPACE = "ir-automation-tool"


# ---------------------------------------------------------------------------
# Index templates
# ---------------------------------------------------------------------------


EVENTS_TEMPLATE: dict[str, Any] = {
    "index_patterns": ["ir-events*"],
    "priority": 100,
    "template": {
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 0,
            "refresh_interval": "5s",
        },
        "mappings": {
            "properties": {
                "event_id": {"type": "keyword"},
                "timestamp": {"type": "date"},
                "source_type": {"type": "keyword"},
                "source_ip": {"type": "ip"},
                "source_host": {"type": "keyword"},
                "destination_ip": {"type": "ip"},
                "destination_host": {"type": "keyword"},
                "username": {"type": "keyword"},
                "event_type": {"type": "keyword"},
                "severity": {"type": "keyword"},
                "raw": {"type": "text"},
                "ingested_at": {"type": "date"},
            }
        },
    },
}


ALERTS_TEMPLATE: dict[str, Any] = {
    "index_patterns": ["ir-alerts*"],
    "priority": 100,
    "template": {
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 0,
            "refresh_interval": "5s",
        },
        "mappings": {
            "properties": {
                "alert_id": {"type": "keyword"},
                "created_at": {"type": "date"},
                "rule_id": {"type": "keyword"},
                "rule_name": {"type": "keyword"},
                "severity": {"type": "keyword"},
                "source_ip": {"type": "ip"},
                "source_host": {"type": "keyword"},
                "username": {"type": "keyword"},
                "attack_technique": {"type": "keyword"},
                "description": {"type": "text"},
                "evidence_count": {"type": "integer"},
                "evidence_event_ids": {"type": "keyword"},
                "enrichment": {
                    "properties": {
                        "risk_score": {"type": "integer"},
                        "risk_tier": {"type": "keyword"},
                    }
                },
                "ingested_at": {"type": "date"},
            }
        },
    },
}


RUNS_TEMPLATE: dict[str, Any] = {
    "index_patterns": ["ir-playbook-runs*"],
    "priority": 100,
    "template": {
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 0,
        },
        "mappings": {
            "properties": {
                "alert_id": {"type": "keyword"},
                "playbook_name": {"type": "keyword"},
                "status": {"type": "keyword"},
                "executed_at": {"type": "date"},
                "action_count": {"type": "integer"},
                "actions": {
                    "properties": {
                        "action": {"type": "keyword"},
                        "ok": {"type": "boolean"},
                        "detail": {"type": "text"},
                    }
                },
                "ingested_at": {"type": "date"},
            }
        },
    },
}


# ---------------------------------------------------------------------------
# Document builders
# ---------------------------------------------------------------------------


def _to_iso(value: Any) -> str:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat()
    return str(value)


def _split_ip_or_host(value: str | None) -> tuple[str | None, str | None]:
    """Return ``(ip, host)`` - only one of the two is populated.

    Windows event logs frequently record a workstation name (``WIN-DC01``)
    in the ``destination_ip`` slot. ES's ``type: ip`` mapping rejects
    such docs, so we route non-IP strings into a sibling ``_host``
    keyword field. Tracking both cleanly is standard SOC schema practice.
    """
    if not value:
        return None, None
    try:
        ipaddress.ip_address(value)
        return value, None
    except ValueError:
        return None, value


def _event_doc(event: Any) -> dict[str, Any]:
    raw = event.raw
    if isinstance(raw, (dict, list)):
        raw = json.dumps(raw, default=str)
    src_ip, src_host = _split_ip_or_host(event.source_ip)
    dst_ip, dst_host = _split_ip_or_host(event.destination_ip)
    return {
        "event_id": event.event_id,
        "timestamp": _to_iso(event.timestamp),
        "source_type": event.source_type,
        "source_ip": src_ip,
        "source_host": src_host,
        "destination_ip": dst_ip,
        "destination_host": dst_host,
        "username": event.username,
        "event_type": event.event_type,
        "severity": event.severity,
        "raw": raw if isinstance(raw, str) else str(raw),
        "ingested_at": datetime.now(timezone.utc).isoformat(),
    }


def _alert_doc(alert: Any) -> dict[str, Any]:
    enrichment = alert.enrichment or {}
    simple_enr: dict[str, Any] = {}
    if isinstance(enrichment, dict):
        if "risk_score" in enrichment:
            try:
                simple_enr["risk_score"] = int(enrichment.get("risk_score") or 0)
            except (TypeError, ValueError):
                simple_enr["risk_score"] = 0
        if "risk_tier" in enrichment:
            simple_enr["risk_tier"] = str(enrichment.get("risk_tier"))
    src_ip, src_host = _split_ip_or_host(alert.source_ip)
    return {
        "alert_id": alert.alert_id,
        "created_at": _to_iso(alert.created_at),
        "rule_id": alert.rule_id,
        "rule_name": alert.rule_name,
        "severity": alert.severity,
        "source_ip": src_ip,
        "source_host": src_host,
        "username": alert.username,
        "attack_technique": alert.attack_technique,
        "description": alert.description,
        "evidence_count": len(alert.evidence_event_ids or []),
        "evidence_event_ids": list(alert.evidence_event_ids or []),
        "enrichment": simple_enr or None,
        "ingested_at": datetime.now(timezone.utc).isoformat(),
    }


def _run_doc(run: Any) -> dict[str, Any]:
    actions = run.actions or []
    return {
        "alert_id": run.alert_id,
        "playbook_name": run.playbook_name,
        "status": run.status,
        "executed_at": _to_iso(run.executed_at),
        "action_count": len(actions),
        "actions": [
            {
                "action": str(a.get("action", "")),
                "ok": bool(a.get("ok", False)),
                "detail": str(a.get("detail", "")),
            }
            for a in actions
            if isinstance(a, dict)
        ],
        "ingested_at": datetime.now(timezone.utc).isoformat(),
    }


# ---------------------------------------------------------------------------
# Shipper
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ShipReport:
    """Counts of documents indexed per category."""

    events_indexed: int
    alerts_indexed: int
    runs_indexed: int
    errors: int

    def total(self) -> int:
        return self.events_indexed + self.alerts_indexed + self.runs_indexed

    def as_dict(self) -> dict[str, int]:
        return {
            "events_indexed": self.events_indexed,
            "alerts_indexed": self.alerts_indexed,
            "runs_indexed": self.runs_indexed,
            "errors": self.errors,
            "total": self.total(),
        }


class ESShipper:
    """Wrap an Elasticsearch client with IR-Automation conventions."""

    def __init__(
        self,
        config: dict[str, Any],
        *,
        client: Any | None = None,
    ) -> None:
        self.config = config
        elk_cfg = (config.get("elk", {}) or {})
        self.url = os.getenv("ELASTICSEARCH_URL") or elk_cfg.get(
            "elasticsearch_url", "http://localhost:9200"
        )
        self.events_index = str(elk_cfg.get("events_index", "ir-events"))
        self.alerts_index = str(elk_cfg.get("alerts_index", "ir-alerts"))
        self.runs_index = str(elk_cfg.get("runs_index", "ir-playbook-runs"))
        self.chunk_size = int(elk_cfg.get("bulk_chunk_size", 500))
        self.timeout = int(elk_cfg.get("request_timeout_seconds", 30))

        if client is not None:
            self.client = client
        else:
            self.client = self._make_client()

    def _make_client(self) -> Any:
        from elasticsearch import Elasticsearch

        api_key = os.getenv("ELASTICSEARCH_API_KEY")
        kwargs: dict[str, Any] = {
            "hosts": [self.url],
            "request_timeout": self.timeout,
        }
        if api_key:
            kwargs["api_key"] = api_key
        return Elasticsearch(**kwargs)

    # -------- cluster plumbing --------

    def ping(self) -> bool:
        """Return True iff the cluster responds."""
        try:
            return bool(self.client.ping())
        except Exception as exc:
            logger.error("[es] ping failed: {}", exc)
            return False

    def put_index_templates(self) -> None:
        """Register index templates idempotently (no-op if already identical)."""
        self.client.indices.put_index_template(
            name=f"{self.events_index}-template", body=EVENTS_TEMPLATE
        )
        self.client.indices.put_index_template(
            name=f"{self.alerts_index}-template", body=ALERTS_TEMPLATE
        )
        self.client.indices.put_index_template(
            name=f"{self.runs_index}-template", body=RUNS_TEMPLATE
        )
        logger.info("[es] index templates registered (events/alerts/playbook-runs)")

    # -------- bulk helpers --------

    def _bulk(
        self, index: str, id_field: str, docs: Iterable[dict[str, Any]]
    ) -> tuple[int, int]:
        """Bulk-index ``docs`` with deterministic IDs from ``id_field``.

        Returns ``(indexed, errors)``.
        """
        from elasticsearch.helpers import bulk

        actions = (
            {"_index": index, "_id": d[id_field], "_source": d} for d in docs
        )
        indexed, errors_list = bulk(
            self.client,
            actions,
            chunk_size=self.chunk_size,
            raise_on_error=False,
            request_timeout=self.timeout,
        )
        errors = len(errors_list) if isinstance(errors_list, list) else int(errors_list or 0)
        return (int(indexed), errors)

    # -------- public shipping methods --------

    def ship_events(self) -> tuple[int, int]:
        events = fetch_events()
        if not events:
            logger.warning("[es] no events in SQLite - skipping events shipping")
            return (0, 0)
        docs = (_event_doc(e) for e in events)
        indexed, errors = self._bulk(self.events_index, "event_id", docs)
        logger.info(
            "[es] events indexed={} errors={} target_index={}",
            indexed,
            errors,
            self.events_index,
        )
        return (indexed, errors)

    def ship_alerts(self) -> tuple[int, int]:
        alerts = fetch_alerts()
        if not alerts:
            logger.warning("[es] no alerts in SQLite - skipping alerts shipping")
            return (0, 0)
        docs = (_alert_doc(a) for a in alerts)
        indexed, errors = self._bulk(self.alerts_index, "alert_id", docs)
        logger.info(
            "[es] alerts indexed={} errors={} target_index={}",
            indexed,
            errors,
            self.alerts_index,
        )
        return (indexed, errors)

    def ship_runs(self) -> tuple[int, int]:
        runs = fetch_playbook_runs()
        if not runs:
            logger.warning("[es] no playbook runs - skipping runs shipping")
            return (0, 0)

        def _docs() -> Iterable[dict[str, Any]]:
            for r in runs:
                d = _run_doc(r)
                d["_composite_id"] = f"{r.alert_id}::{r.playbook_name}"
                yield d

        # Composite ID = alert_id::playbook_name so re-ships replace in place.
        from elasticsearch.helpers import bulk

        actions = (
            {
                "_index": self.runs_index,
                "_id": d.pop("_composite_id"),
                "_source": d,
            }
            for d in _docs()
        )
        indexed, errors_list = bulk(
            self.client,
            actions,
            chunk_size=self.chunk_size,
            raise_on_error=False,
            request_timeout=self.timeout,
        )
        errors = (
            len(errors_list) if isinstance(errors_list, list) else int(errors_list or 0)
        )
        logger.info(
            "[es] playbook_runs indexed={} errors={} target_index={}",
            indexed,
            errors,
            self.runs_index,
        )
        return (int(indexed), errors)

    def ship_all(self) -> ShipReport:
        """Register templates, then ship events + alerts + runs."""
        self.put_index_templates()
        ev, ev_err = self.ship_events()
        al, al_err = self.ship_alerts()
        rn, rn_err = self.ship_runs()
        # Refresh indices so Kibana sees data immediately.
        for idx in (self.events_index, self.alerts_index, self.runs_index):
            try:
                self.client.indices.refresh(index=idx)
            except Exception as exc:
                logger.debug("[es] refresh({}) raised: {}", idx, exc)
        return ShipReport(
            events_indexed=ev,
            alerts_indexed=al,
            runs_indexed=rn,
            errors=ev_err + al_err + rn_err,
        )
