"""Programmatically build the IR-Automation Kibana dashboard.

Creates 5 visualisations + 1 dashboard via Kibana's saved-objects REST
API. Deterministic IDs make it idempotent - re-running overwrites the
same objects in place, never duplicates.

Panels produced
---------------
1. Alert Timeline             - date_histogram of alerts by severity
2. Top Attacking IPs          - table: top-10 source_ip by alert count
3. ATT&CK Technique Frequency - horizontal bar: top-10 attack_technique
4. Severity Breakdown         - pie chart of alerts by severity
5. Playbook Runs by Status    - bar: playbook_name broken down by status

Usage:
    python elk/build_dashboard.py
    python elk/build_dashboard.py --url http://localhost:5601
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

import requests
from loguru import logger


# ---------------------------------------------------------------------------
# Deterministic object IDs
# ---------------------------------------------------------------------------

ALERTS_VIEW_ID = "ir-alerts-view"
EVENTS_VIEW_ID = "ir-events-view"
RUNS_VIEW_ID = "ir-playbook-runs-view"

VIZ_TIMELINE = "ir-viz-alert-timeline"
VIZ_TOP_IPS = "ir-viz-top-ips"
VIZ_ATTACK = "ir-viz-attack-techniques"
VIZ_SEVERITY = "ir-viz-severity-pie"
VIZ_RUNS = "ir-viz-playbook-runs"

DASHBOARD_ID = "ir-automation-soc-dashboard"


# ---------------------------------------------------------------------------
# Kibana client helpers
# ---------------------------------------------------------------------------


def _headers() -> dict[str, str]:
    return {"kbn-xsrf": "true", "Content-Type": "application/json"}


def wait_for_kibana(url: str, *, timeout_seconds: int = 180) -> bool:
    deadline = time.time() + timeout_seconds
    last_err = ""
    while time.time() < deadline:
        try:
            resp = requests.get(f"{url}/api/status", timeout=5)
            if resp.ok:
                level = (
                    (resp.json().get("status", {}) or {}).get("overall", {}) or {}
                ).get("level")
                if level == "available":
                    return True
                last_err = f"Kibana level={level}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(3)
    logger.error("[kibana] not ready after {}s: {}", timeout_seconds, last_err)
    return False


def put_saved_object(
    url: str, *, obj_type: str, obj_id: str, body: dict[str, Any]
) -> None:
    """Create-or-overwrite a saved object. Retries once on 409 conflict."""
    endpoint = f"{url}/api/saved_objects/{obj_type}/{obj_id}?overwrite=true"
    resp = requests.post(endpoint, headers=_headers(), json=body, timeout=30)
    if resp.status_code >= 400:
        logger.error(
            "[kibana] {} {} failed: HTTP {} - {}",
            obj_type,
            obj_id,
            resp.status_code,
            resp.text[:400],
        )
        resp.raise_for_status()
    logger.info("[kibana] upserted {}/{}", obj_type, obj_id)


# ---------------------------------------------------------------------------
# Visualisation builders
# ---------------------------------------------------------------------------
# Each returns a (attributes, references) tuple. Schemas follow the legacy
# "visualization" plugin which has a much simpler JSON shape than Lens and
# has been supported continuously since 7.x.


def _search_source_json(query: str = "") -> str:
    return json.dumps(
        {
            "query": {"language": "kuery", "query": query},
            "filter": [],
            "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
        }
    )


def _index_ref(view_id: str) -> dict[str, str]:
    return {
        "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
        "type": "index-pattern",
        "id": view_id,
    }


def viz_alert_timeline() -> dict[str, Any]:
    vis_state = {
        "title": "Alert Timeline (by severity)",
        "type": "histogram",
        "params": {
            "type": "histogram",
            "grid": {"categoryLines": False},
            "categoryAxes": [
                {
                    "id": "CategoryAxis-1",
                    "type": "category",
                    "position": "bottom",
                    "show": True,
                    "scale": {"type": "linear"},
                    "labels": {"show": True, "truncate": 100},
                    "title": {},
                }
            ],
            "valueAxes": [
                {
                    "id": "ValueAxis-1",
                    "name": "LeftAxis-1",
                    "type": "value",
                    "position": "left",
                    "show": True,
                    "scale": {"type": "linear", "mode": "normal"},
                    "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                    "title": {"text": "Alerts"},
                }
            ],
            "seriesParams": [
                {
                    "show": True,
                    "type": "histogram",
                    "mode": "stacked",
                    "data": {"label": "Count", "id": "1"},
                    "valueAxis": "ValueAxis-1",
                    "drawLinesBetweenPoints": True,
                    "lineWidth": 2,
                    "showCircles": True,
                }
            ],
            "addTooltip": True,
            "addLegend": True,
            "legendPosition": "right",
            "times": [],
            "addTimeMarker": False,
            "labels": {"show": False},
            "thresholdLine": {
                "show": False,
                "value": 10,
                "width": 1,
                "style": "full",
                "color": "#E7664C",
            },
        },
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
            {
                "id": "2",
                "enabled": True,
                "type": "date_histogram",
                "schema": "segment",
                "params": {
                    "field": "created_at",
                    "timeRange": {"from": "now-7d", "to": "now"},
                    "useNormalizedEsInterval": True,
                    "interval": "auto",
                    "drop_partials": False,
                    "min_doc_count": 1,
                    "extended_bounds": {},
                },
            },
            {
                "id": "3",
                "enabled": True,
                "type": "terms",
                "schema": "group",
                "params": {
                    "field": "severity",
                    "orderBy": "1",
                    "order": "desc",
                    "size": 5,
                    "otherBucket": False,
                    "otherBucketLabel": "Other",
                    "missingBucket": False,
                    "missingBucketLabel": "Missing",
                },
            },
        ],
    }
    return {
        "attributes": {
            "title": "IR - Alert Timeline (by severity)",
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": "Stacked bar histogram of alerts over time, broken down by severity.",
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": _search_source_json()},
        },
        "references": [_index_ref(ALERTS_VIEW_ID)],
    }


def viz_top_ips() -> dict[str, Any]:
    vis_state = {
        "title": "Top Attacking IPs",
        "type": "table",
        "params": {
            "perPage": 10,
            "showPartialRows": False,
            "showMetricsAtAllLevels": False,
            "showTotal": False,
            "totalFunc": "sum",
            "percentageCol": "",
        },
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "Alert count"}},
            {
                "id": "2",
                "enabled": True,
                "type": "terms",
                "schema": "bucket",
                "params": {
                    "field": "source_ip",
                    "orderBy": "1",
                    "order": "desc",
                    "size": 10,
                    "otherBucket": False,
                    "missingBucket": False,
                    "customLabel": "Source IP",
                },
            },
        ],
    }
    return {
        "attributes": {
            "title": "IR - Top 10 Attacking IPs",
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": "Top 10 source_ip values by alert count.",
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": _search_source_json()},
        },
        "references": [_index_ref(ALERTS_VIEW_ID)],
    }


def viz_attack_techniques() -> dict[str, Any]:
    vis_state = {
        "title": "ATT&CK Technique Frequency",
        "type": "horizontal_bar",
        "params": {
            "type": "histogram",
            "grid": {"categoryLines": False},
            "categoryAxes": [
                {
                    "id": "CategoryAxis-1",
                    "type": "category",
                    "position": "left",
                    "show": True,
                    "scale": {"type": "linear"},
                    "labels": {"show": True, "rotate": 0, "truncate": 200},
                    "title": {},
                }
            ],
            "valueAxes": [
                {
                    "id": "ValueAxis-1",
                    "name": "BottomAxis-1",
                    "type": "value",
                    "position": "bottom",
                    "show": True,
                    "scale": {"type": "linear", "mode": "normal"},
                    "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                    "title": {"text": "Alerts"},
                }
            ],
            "seriesParams": [
                {
                    "show": True,
                    "type": "histogram",
                    "mode": "normal",
                    "data": {"label": "Count", "id": "1"},
                    "valueAxis": "ValueAxis-1",
                }
            ],
            "addTooltip": True,
            "addLegend": False,
            "legendPosition": "right",
            "times": [],
            "addTimeMarker": False,
            "labels": {"show": True},
        },
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
            {
                "id": "2",
                "enabled": True,
                "type": "terms",
                "schema": "segment",
                "params": {
                    "field": "attack_technique",
                    "orderBy": "1",
                    "order": "desc",
                    "size": 15,
                    "otherBucket": False,
                    "missingBucket": False,
                    "customLabel": "ATT&CK technique",
                },
            },
        ],
    }
    return {
        "attributes": {
            "title": "IR - ATT&CK Technique Frequency",
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": "Most frequently observed MITRE ATT&CK techniques.",
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": _search_source_json()},
        },
        "references": [_index_ref(ALERTS_VIEW_ID)],
    }


def viz_severity_pie() -> dict[str, Any]:
    vis_state = {
        "title": "Severity Breakdown",
        "type": "pie",
        "params": {
            "type": "pie",
            "addTooltip": True,
            "addLegend": True,
            "legendPosition": "right",
            "isDonut": True,
            "labels": {"show": True, "values": True, "last_level": True, "truncate": 100},
        },
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
            {
                "id": "2",
                "enabled": True,
                "type": "terms",
                "schema": "segment",
                "params": {
                    "field": "severity",
                    "orderBy": "1",
                    "order": "desc",
                    "size": 5,
                    "otherBucket": False,
                    "missingBucket": False,
                },
            },
        ],
    }
    return {
        "attributes": {
            "title": "IR - Severity Breakdown",
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": "Distribution of alerts by severity.",
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": _search_source_json()},
        },
        "references": [_index_ref(ALERTS_VIEW_ID)],
    }


def viz_playbook_runs() -> dict[str, Any]:
    vis_state = {
        "title": "Playbook Runs by Status",
        "type": "histogram",
        "params": {
            "type": "histogram",
            "grid": {"categoryLines": False},
            "categoryAxes": [
                {
                    "id": "CategoryAxis-1",
                    "type": "category",
                    "position": "bottom",
                    "show": True,
                    "scale": {"type": "linear"},
                    "labels": {"show": True, "truncate": 100},
                    "title": {},
                }
            ],
            "valueAxes": [
                {
                    "id": "ValueAxis-1",
                    "name": "LeftAxis-1",
                    "type": "value",
                    "position": "left",
                    "show": True,
                    "scale": {"type": "linear", "mode": "normal"},
                    "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                    "title": {"text": "Runs"},
                }
            ],
            "seriesParams": [
                {
                    "show": True,
                    "type": "histogram",
                    "mode": "stacked",
                    "data": {"label": "Count", "id": "1"},
                    "valueAxis": "ValueAxis-1",
                }
            ],
            "addTooltip": True,
            "addLegend": True,
            "legendPosition": "right",
            "labels": {"show": True},
        },
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
            {
                "id": "2",
                "enabled": True,
                "type": "terms",
                "schema": "segment",
                "params": {
                    "field": "playbook_name",
                    "orderBy": "1",
                    "order": "desc",
                    "size": 10,
                    "otherBucket": False,
                    "missingBucket": False,
                },
            },
            {
                "id": "3",
                "enabled": True,
                "type": "terms",
                "schema": "group",
                "params": {
                    "field": "status",
                    "orderBy": "1",
                    "order": "desc",
                    "size": 5,
                    "otherBucket": False,
                    "missingBucket": False,
                },
            },
        ],
    }
    return {
        "attributes": {
            "title": "IR - Playbook Runs by Status",
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": "Playbook execution outcomes grouped by playbook.",
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": _search_source_json()},
        },
        "references": [_index_ref(RUNS_VIEW_ID)],
    }


# ---------------------------------------------------------------------------
# Dashboard assembly
# ---------------------------------------------------------------------------


def build_dashboard() -> dict[str, Any]:
    """Compose the dashboard with fixed grid positions for the 5 panels."""
    # Kibana grid: 48 columns, height rows of 40px each.
    # Layout (chosen for readability on a 1440x900 screen):
    #   row 1: Timeline (full width 48 x 15)
    #   row 2: Top IPs (24 x 15) | Severity pie (24 x 15)
    #   row 3: ATT&CK (24 x 15)  | Playbook runs (24 x 15)
    panels = [
        {
            "version": "8.15.3",
            "type": "visualization",
            "gridData": {"x": 0, "y": 0, "w": 48, "h": 15, "i": "1"},
            "panelIndex": "1",
            "embeddableConfig": {"enhancements": {}},
            "panelRefName": "panel_1",
            "title": "Alert Timeline (by severity)",
        },
        {
            "version": "8.15.3",
            "type": "visualization",
            "gridData": {"x": 0, "y": 15, "w": 24, "h": 15, "i": "2"},
            "panelIndex": "2",
            "embeddableConfig": {"enhancements": {}},
            "panelRefName": "panel_2",
            "title": "Top 10 Attacking IPs",
        },
        {
            "version": "8.15.3",
            "type": "visualization",
            "gridData": {"x": 24, "y": 15, "w": 24, "h": 15, "i": "3"},
            "panelIndex": "3",
            "embeddableConfig": {"enhancements": {}},
            "panelRefName": "panel_3",
            "title": "Severity Breakdown",
        },
        {
            "version": "8.15.3",
            "type": "visualization",
            "gridData": {"x": 0, "y": 30, "w": 24, "h": 15, "i": "4"},
            "panelIndex": "4",
            "embeddableConfig": {"enhancements": {}},
            "panelRefName": "panel_4",
            "title": "ATT&CK Technique Frequency",
        },
        {
            "version": "8.15.3",
            "type": "visualization",
            "gridData": {"x": 24, "y": 30, "w": 24, "h": 15, "i": "5"},
            "panelIndex": "5",
            "embeddableConfig": {"enhancements": {}},
            "panelRefName": "panel_5",
            "title": "Playbook Runs by Status",
        },
    ]
    references = [
        {"name": "panel_1", "type": "visualization", "id": VIZ_TIMELINE},
        {"name": "panel_2", "type": "visualization", "id": VIZ_TOP_IPS},
        {"name": "panel_3", "type": "visualization", "id": VIZ_SEVERITY},
        {"name": "panel_4", "type": "visualization", "id": VIZ_ATTACK},
        {"name": "panel_5", "type": "visualization", "id": VIZ_RUNS},
    ]
    return {
        "attributes": {
            "title": "IR Automation - SOC Dashboard",
            "hits": 0,
            "description": (
                "End-to-end SOC view: alert timeline, top attackers, MITRE "
                "ATT&CK frequency, severity mix, and SOAR playbook outcomes."
            ),
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps(
                {"useMargins": True, "syncColors": False, "hidePanelTitles": False}
            ),
            "version": 1,
            "timeRestore": True,
            "timeTo": "now",
            "timeFrom": "now-7d",
            "refreshInterval": {"pause": True, "value": 0},
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {"query": {"language": "kuery", "query": ""}, "filter": []}
                )
            },
        },
        "references": references,
    }


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://localhost:5601")
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args(argv)

    logger.info("[kibana] waiting for {} ...", args.url)
    if not wait_for_kibana(args.url, timeout_seconds=args.timeout):
        return 1

    # Ensure data views exist first. Re-using the NDJSON import keeps a
    # single source of truth for data-view configuration.
    ndjson = Path(__file__).resolve().parent / "kibana_objects.ndjson"
    if ndjson.exists():
        logger.info("[kibana] ensuring data views via {}", ndjson.name)
        with ndjson.open("rb") as f:
            files = {"file": (ndjson.name, f, "application/ndjson")}
            r = requests.post(
                f"{args.url}/api/saved_objects/_import?overwrite=true",
                headers={"kbn-xsrf": "true"},
                files=files,
                timeout=30,
            )
            r.raise_for_status()

    # Visualisations
    viz_defs = [
        (VIZ_TIMELINE, viz_alert_timeline()),
        (VIZ_TOP_IPS, viz_top_ips()),
        (VIZ_ATTACK, viz_attack_techniques()),
        (VIZ_SEVERITY, viz_severity_pie()),
        (VIZ_RUNS, viz_playbook_runs()),
    ]
    for viz_id, body in viz_defs:
        put_saved_object(args.url, obj_type="visualization", obj_id=viz_id, body=body)

    # Dashboard
    put_saved_object(
        args.url, obj_type="dashboard", obj_id=DASHBOARD_ID, body=build_dashboard()
    )

    dash_link = f"{args.url}/app/dashboards#/view/{DASHBOARD_ID}"
    logger.info("[kibana] dashboard ready: {}", dash_link)
    print(f"\n  Open your dashboard:  {dash_link}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
