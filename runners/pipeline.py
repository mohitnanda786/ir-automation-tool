"""Phase-assembling pipeline runner."""
from __future__ import annotations

from typing import Any

from loguru import logger
from rich.console import Console
from rich.panel import Panel

from runners.attack import run_export_layer, run_map_attack
from runners.detect import run_detection
from runners.enrich import run_enrichment
from runners.ingest import run_ingestion
from runners.ml import ml_model_exists, run_detect_ml
from runners.playbooks import run_playbooks
from runners.report import run_report
from runners.status import touch_last_run


def run_pipeline(config: dict[str, Any], target: str) -> int:
    """End-to-end demo: runs every phase that doesn't need a human in the loop."""
    steps: list[tuple[str, Any]] = [
        ("ingest", lambda: run_ingestion(target)),
        ("detect", lambda: run_detection(config)),
        ("enrich", lambda: run_enrichment(config)),
        ("detect-ml", lambda: run_detect_ml(config) if ml_model_exists(config) else 0),
        ("map-attack", lambda: run_map_attack(config)),
        ("export-layer", lambda: run_export_layer(config)),
        ("run-playbooks", lambda: run_playbooks(config, force=False)),
        ("report", lambda: run_report(config, pdf=False)),
    ]

    total = len(steps)
    for idx, (name, fn) in enumerate(steps, start=1):
        logger.info("[pipeline] step {}/{}: {}", idx, total, name)
        rc = fn()
        if rc not in (0, None):
            logger.error("[pipeline] step '{}' exited with rc={} - aborting", name, rc)
            return rc

    touch_last_run()
    Console().print(
        Panel.fit(
            "[bold green]Pipeline complete.[/bold green]\n"
            "Inspect results with [cyan]python main.py --status[/cyan] "
            "or open the HTML report listed above.",
            title="Phase 1-8 complete",
            border_style="green",
        )
    )
    return 0
