"""Phase 5: ATT&CK Mapping."""
from __future__ import annotations

from typing import Any

from loguru import logger
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from attack_mapping.mapper import enrich_all_alerts, load_technique
from attack_mapping.navigator_export import export_navigator_layer
from attack_mapping.stix import ensure_bundle, index_source
from detection.alert import count_alerts, init_alerts_db


def run_map_attack(config: dict[str, Any]) -> int:
    """Populate alert.attack_technique via the RULE_TO_TECHNIQUE mapping."""
    init_alerts_db()
    if count_alerts() == 0:
        logger.error("alerts table is empty - run --detect before --map-attack.")
        return 1

    ensure_bundle(offline_ok=True)
    summary = enrich_all_alerts(only_missing=False)
    logger.info("[map-attack] bundle_source={}", index_source())

    console = Console()
    table = Table(title="MITRE ATT&CK mapping summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="magenta")
    table.add_row("alerts total", str(summary["alerts_total"]))
    table.add_row("alerts mapped", str(summary["alerts_updated"]))
    table.add_row("rule_ids without mapping", str(summary["skipped_missing_mapping"]))
    table.add_row("STIX bundle source", index_source())
    console.print(table)

    if summary["by_technique"]:
        hits = Table(title="Alerts by technique")
        hits.add_column("Technique", style="cyan")
        hits.add_column("Name")
        hits.add_column("Count", justify="right")

        for tech_id, count in sorted(
            summary["by_technique"].items(), key=lambda x: -x[1]
        ):
            meta = load_technique(tech_id) or {"name": "(unknown)"}
            hits.add_row(tech_id, meta.get("name", ""), str(count))
        console.print(hits)
    return 0


def run_export_layer(config: dict[str, Any]) -> int:
    """Write docs/attack_layer.json from the current alerts."""
    init_alerts_db()
    if count_alerts() == 0:
        logger.error("alerts table is empty - run --detect before --export-layer.")
        return 1

    path = export_navigator_layer()
    Console().print(
        Panel.fit(
            f"Navigator layer written to [bold cyan]{path}[/bold cyan]\n\n"
            "Upload at:\n"
            "  [bold]https://mitre-attack.github.io/attack-navigator/[/bold]\n"
            "  -> Open Existing Layer -> Upload from local\n"
            "You should see red-highlighted technique cells.",
            title="Phase 5 - ATT&CK Navigator Layer",
            border_style="cyan",
        )
    )
    return 0
