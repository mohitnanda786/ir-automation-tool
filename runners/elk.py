"""Phase 7: ELK shipping runner."""
from __future__ import annotations

from typing import Any

from loguru import logger
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from detection.alert import count_alerts
from ingestion.db import count_events


def run_ship_to_elk(config: dict[str, Any]) -> int:
    """Bulk-index events, alerts, and playbook runs into Elasticsearch."""
    if count_events() == 0 and count_alerts() == 0:
        logger.error(
            "Nothing to ship - run --ingest and --detect (and optionally "
            "--run-playbooks) before --ship-to-elk."
        )
        return 1

    try:
        from elk.shipper import ESShipper
    except ImportError as exc:
        logger.error(
            "[es] elasticsearch client not installed. Run "
            "`pip install -r requirements.txt`. ({})",
            exc,
        )
        return 2

    shipper = ESShipper(config)
    if not shipper.ping():
        Console().print(
            Panel.fit(
                "[bold red]Elasticsearch is not reachable[/bold red] at "
                f"[cyan]{shipper.url}[/cyan].\n\n"
                "Start the ELK stack first:\n"
                "  [bold]docker compose -f elk/docker-compose.yml up -d[/bold]\n\n"
                "Then watch for cluster health:\n"
                "  curl http://localhost:9200/_cluster/health?pretty",
                title="Phase 7 - ELK pre-flight failed",
                border_style="red",
            )
        )
        return 3

    logger.info("[es] cluster reachable at {}; shipping...", shipper.url)
    report = shipper.ship_all()

    table = Table(title="Phase 7 - ELK ship summary")
    table.add_column("Index", style="cyan")
    table.add_column("Docs indexed", justify="right", style="green")
    table.add_row(shipper.events_index, str(report.events_indexed))
    table.add_row(shipper.alerts_index, str(report.alerts_indexed))
    table.add_row(shipper.runs_index, str(report.runs_indexed))
    table.add_row("[bold]TOTAL[/bold]", f"[bold]{report.total()}[/bold]")
    if report.errors:
        table.add_row("[red]errors[/red]", f"[red]{report.errors}[/red]")
    Console().print(table)

    Console().print(
        Panel.fit(
            "Next steps:\n"
            "  1. [bold]python elk/setup_kibana.py[/bold]   "
            "# import data views\n"
            "  2. Open [cyan]http://localhost:5601/app/discover[/cyan]\n"
            "  3. Pick data view [bold]ir-alerts*[/bold] -> you should see "
            f"{report.alerts_indexed} alerts\n"
            "  4. Build your dashboards in Kibana -> Lens (see elk/README.md)",
            title="Shipped to Elasticsearch",
            border_style="green",
        )
    )
    return 0 if report.errors == 0 else 4
