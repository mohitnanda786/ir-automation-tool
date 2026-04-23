"""Phase 6: Playbook runner."""
from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from loguru import logger
from rich.console import Console
from rich.table import Table
from rich.text import Text

from detection.alert import count_alerts, fetch_alerts, init_alerts_db
from playbooks.engine import PlaybookEngine
from playbooks.run_store import init_playbook_runs_db

PROJECT_ROOT = Path(__file__).resolve().parents[1]

_STATUS_STYLE = {
    "success": "bold green",
    "partial": "yellow",
    "failed": "bold red",
    "skipped": "dim",
}


def _summarise_actions(report: Any) -> str:
    """Render a one-line summary of action results for the CLI table."""
    if report.status == "skipped":
        return f"[dim]skipped ({report.skipped_reason})[/dim]"
    parts: list[str] = []
    for a in report.actions:
        mark = "[green]OK[/green]" if a.ok else "[red]FAIL[/red]"
        parts.append(f"{a.action}={mark}")
    return " ".join(parts)


def run_playbooks(config: dict[str, Any], *, force: bool = False) -> int:
    """Execute YAML playbooks against every alert (Phase 6)."""
    init_alerts_db()
    init_playbook_runs_db()
    if count_alerts() == 0:
        logger.error(
            "alerts table is empty - run --detect (and optionally --detect-ml) "
            "before --run-playbooks."
        )
        return 1

    engine = PlaybookEngine(config, PROJECT_ROOT)
    if not engine.playbooks:
        logger.error(
            "No playbooks loaded from {}. "
            "Make sure playbooks/*.yaml exist and parse cleanly.",
            engine.paths.evidence_dir.parent / "playbooks",
        )
        return 1

    logger.info(
        "[playbooks] loaded {} playbook(s): {}",
        len(engine.playbooks),
        [p.name for p in engine.playbooks],
    )

    alerts = fetch_alerts()
    reports = engine.run_for_alerts(alerts, force=force)

    if not reports:
        Console().print(
            "[yellow]No alerts matched any playbook triggers.[/yellow]"
        )
        return 0

    table = Table(title=f"Phase 6 - Playbook Execution ({len(reports)} runs)")
    table.add_column("Alert", style="dim", no_wrap=True)
    table.add_column("Rule", style="cyan", no_wrap=True)
    table.add_column("Playbook", style="magenta", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Actions", style="white")

    alert_by_id = {a.alert_id: a for a in alerts}
    for rep in reports:
        a = alert_by_id.get(rep.alert_id)
        rule = f"{a.rule_id}" if a else "-"
        table.add_row(
            rep.alert_id[:10],
            rule,
            rep.playbook_name,
            Text(rep.status.upper(), style=_STATUS_STYLE.get(rep.status, "white")),
            _summarise_actions(rep),
        )
    Console().print(table)

    summary_counts: Counter[str] = Counter(r.status for r in reports)
    logger.info("[playbooks] runs by status: {}", dict(summary_counts))
    footer = Table(title="Summary", show_header=False)
    footer.add_column("", style="cyan")
    footer.add_column("", justify="right")
    footer.add_row("alerts evaluated", str(len(alerts)))
    footer.add_row("playbook runs", str(len(reports)))
    for status in ("success", "partial", "failed", "skipped"):
        footer.add_row(status, str(summary_counts.get(status, 0)))
    Console().print(footer)
    return 0
