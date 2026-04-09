"""Export alerts as a MITRE ATT&CK Navigator v4.5 layer JSON.

The output is uploadable at https://mitre-attack.github.io/attack-navigator/
to render a red-shaded heatmap of detected techniques.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from loguru import logger

from attack_mapping.mapper import RULE_TO_TECHNIQUE, load_technique
from detection.alert import fetch_alerts

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LAYER_PATH = PROJECT_ROOT / "docs" / "attack_layer.json"

LAYER_NAME = "IR Automation Tool Detections"
LAYER_DESCRIPTION = (
    "Heatmap of MITRE ATT&CK techniques detected by the IR Automation Tool "
    "rule engine and ML detectors. Score = alert count per technique."
)


def _techniques_payload(
    technique_counts: Counter[str],
    comments_per_tech: dict[str, list[str]],
) -> list[dict[str, Any]]:
    """Build the `techniques` array for the layer."""
    entries: list[dict[str, Any]] = []
    for tech_id, count in technique_counts.most_common():
        meta = load_technique(tech_id) or {"name": tech_id, "tactic": ""}
        sample_comments = comments_per_tech.get(tech_id, [])[:3]
        comment = (
            f"{meta.get('name', tech_id)} - {count} alert"
            f"{'s' if count != 1 else ''}"
        )
        if sample_comments:
            comment += " | " + " | ".join(
                c[:120].replace("\n", " ") for c in sample_comments
            )
        entries.append(
            {
                "techniqueID": tech_id,
                "score": int(count),
                "color": "",
                "comment": comment,
                "enabled": True,
                "metadata": [
                    {"name": "tactic", "value": meta.get("tactic", "")},
                ],
            }
        )
    return entries


def build_layer(*, alerts_override: list[Any] | None = None) -> dict[str, Any]:
    """Build the layer dict. If `alerts_override` is None, reads the DB."""
    alerts = (
        alerts_override if alerts_override is not None else fetch_alerts()
    )

    technique_counts: Counter[str] = Counter()
    comments_per_tech: dict[str, list[str]] = defaultdict(list)
    unmapped_rules: Counter[str] = Counter()

    for alert in alerts:
        tech_id = getattr(alert, "attack_technique", None) or RULE_TO_TECHNIQUE.get(
            alert.rule_id
        )
        if not tech_id:
            unmapped_rules[alert.rule_id] += 1
            continue
        technique_counts[tech_id] += 1
        comments_per_tech[tech_id].append(alert.description or alert.rule_name)

    max_score = max(technique_counts.values()) if technique_counts else 1
    # Gradient design:
    #   - minValue is 1 (not 0) so that ANY detected technique is visibly coloured.
    #     With minValue=0 and a single hot technique (e.g. T1078 = 74), a score of 1
    #     lands at ~1% of the gradient and renders nearly white -> recruiter sees
    #     only one red tile and thinks the pipeline is broken.
    #   - Gradient uses a yellow -> orange -> dark-red ramp (colour-blind friendly
    #     YlOrRd palette) so low-count techniques show yellow and high-count ones
    #     show deep red. An all-white start makes score=1 invisible against the
    #     empty matrix background.
    #   - maxValue clamps at max(max_score, 3) so a single-alert matrix still has
    #     a readable gradient (otherwise min==max and Navigator paints everything
    #     the max colour).
    gradient_max = max(max_score, 3)

    layer: dict[str, Any] = {
        "name": LAYER_NAME,
        "description": LAYER_DESCRIPTION,
        "versions": {"attack": "14", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "filters": {"platforms": ["Windows", "Linux", "macOS", "Network"]},
        "sorting": 3,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": False,
            "showName": True,
            "showAggregateScores": True,
            "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": _techniques_payload(technique_counts, comments_per_tech),
        "gradient": {
            "colors": ["#ffe766", "#fd8d3c", "#800026"],
            "minValue": 1,
            "maxValue": gradient_max,
        },
        "legendItems": [
            {"label": "Detected (1 alert)", "color": "#ffe766"},
            {"label": "Moderate", "color": "#fd8d3c"},
            {"label": f"Hot ({gradient_max}+ alerts)", "color": "#800026"},
        ],
        "metadata": [
            {"name": "generated_at", "value": datetime.now(timezone.utc).isoformat()},
            {"name": "alerts_total", "value": str(len(alerts))},
            {"name": "techniques_mapped", "value": str(len(technique_counts))},
            {
                "name": "unmapped_rule_ids",
                "value": ",".join(sorted(unmapped_rules)) or "(none)",
            },
        ],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }
    return layer


def export_navigator_layer(
    output_path: str | Path | None = None,
) -> Path:
    """Generate the layer JSON and write it to `output_path`."""
    path = Path(output_path) if output_path else DEFAULT_LAYER_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    layer = build_layer()
    path.write_text(json.dumps(layer, indent=2, default=str), encoding="utf-8")
    logger.info(
        "[layer] wrote {} ({} techniques, max_score={})",
        path,
        len(layer["techniques"]),
        layer["gradient"]["maxValue"],
    )
    return path
