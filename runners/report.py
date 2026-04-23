"""Phase 8: HTML / PDF report generator runner."""
from __future__ import annotations

from typing import Any

from loguru import logger
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from detection.alert import count_alerts
from ingestion.db import count_events
from reporting.report_gen import ReportGenerator


def run_report(config: dict[str, Any], *, pdf: bool = False) -> int:
    """Generate an HTML (and optional PDF) incident-response report."""
    if count_events() == 0 and count_alerts() == 0:
        logger.error(
            "Nothing to report on. Run --ingest and --detect first "
            "(and optionally --enrich / --run-playbooks for richer output)."
        )
        return 1

    reporting_cfg = config.get("reporting", {}) or {}
    pdf_enabled = pdf or bool(reporting_cfg.get("pdf_enabled", False))

    gen = ReportGenerator(config)
    paths = gen.generate(pdf=pdf_enabled)

    size_kb = paths.html.stat().st_size / 1024

    table = Table(title="Phase 8 - Report generation summary")
    table.add_column("Output", style="cyan")
    table.add_column("Path")
    table.add_column("Size", justify="right", style="green")
    table.add_row("HTML", str(paths.html), f"{size_kb:.1f} KB")
    if paths.pdf:
        pdf_kb = paths.pdf.stat().st_size / 1024
        table.add_row("PDF", str(paths.pdf), f"{pdf_kb:.1f} KB")
    elif pdf_enabled:
        table.add_row(
            "[yellow]PDF[/yellow]",
            "[yellow]skipped[/yellow]",
            "[yellow]n/a[/yellow]",
        )
    Console().print(table)

    abs_html = paths.html.resolve()
    Console().print(
        Panel.fit(
            f"Report ready. Open in your browser:\n"
            f"  [cyan]{abs_html.as_uri()}[/cyan]\n\n"
            f"Want a PDF? If WeasyPrint failed, the easiest fallback is:\n"
            f"  [bold]Browser -> Print -> Save as PDF[/bold]",
            title="HTML report generated",
            border_style="green",
        )
    )
    return 0
