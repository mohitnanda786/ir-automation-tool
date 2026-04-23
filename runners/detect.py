"""Phase 2: Detection runner."""
from __future__ import annotations

from collections import Counter
from typing import Any

from loguru import logger
from rich.console import Console
from rich.table import Table
from rich.text import Text

from detection.alert import Alert
from detection.rules import RuleEngine
from ingestion.db import count_events

SEVERITY_COLORS = {
    "low": "green",
    "medium": "yellow",
    "high": "red",
    "critical": "bold red on yellow",
}


def _render_alerts_table(alerts: list[Alert]) -> Table:
    """Build a Rich table summarizing alerts for CLI display."""
    table = Table(title=f"Rule-Based Alerts ({len(alerts)} total)")
    table.add_column("Alert ID", style="dim", no_wrap=True)
    table.add_column("Rule", style="cyan", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Source IP", style="magenta", no_wrap=True)
    table.add_column("User", style="yellow", no_wrap=True)
    table.add_column("Description", style="white")

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    sorted_alerts = sorted(
        alerts,
        key=lambda a: (sev_order.get(a.severity, 9), a.rule_id, a.created_at),
    )
    for a in sorted_alerts:
        color = SEVERITY_COLORS.get(a.severity, "white")
        table.add_row(
            a.alert_id[:10],
            f"{a.rule_id}-{a.rule_name}",
            Text(a.severity.upper(), style=color),
            a.source_ip or "-",
            a.username or "-",
            a.description,
        )
    return table


def run_detection(config: dict[str, Any]) -> int:
    """Execute all rules and store alerts. Returns a shell exit code."""
    if count_events() == 0:
        logger.error(
            "events.db is empty - run `--ingest sample_logs` before `--detect`."
        )
        return 1

    engine = RuleEngine(config)
    alerts = engine.run_all()

    if not alerts:
        Console().print("[bold yellow]No alerts produced.[/bold yellow]")
    else:
        Console().print(_render_alerts_table(alerts))

    counts = Counter(a.rule_id for a in alerts)
    logger.info("Alerts by rule: {}", dict(counts))
    return 0
