"""Phase 9: Terminal status dashboard."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from detection.alert import count_alerts, fetch_alerts
from ingestion.db import count_events
from playbooks.run_store import count_playbook_runs, fetch_playbook_runs

LAST_RUN_FILE = Path(".last_run")


def touch_last_run() -> None:
    """Write the current UTC timestamp so status can show freshness."""
    try:
        LAST_RUN_FILE.write_text(
            datetime.now(timezone.utc).isoformat(timespec="seconds"),
            encoding="utf-8",
        )
    except OSError:
        pass


def _human_delta(iso_timestamp: str | None) -> str:
    """Render a human-friendly "2h 14m ago" for the last-run timestamp."""
    if not iso_timestamp:
        return "never"
    try:
        ts = datetime.fromisoformat(iso_timestamp)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        delta = datetime.now(timezone.utc) - ts
        total_minutes = int(delta.total_seconds() // 60)
        if total_minutes < 1:
            return "just now"
        if total_minutes < 60:
            return f"{total_minutes}m ago"
        hours, minutes = divmod(total_minutes, 60)
        if hours < 24:
            return f"{hours}h {minutes}m ago"
        days, hours = divmod(hours, 24)
        return f"{days}d {hours}h ago"
    except Exception:
        return iso_timestamp


def _count_blocklist_entries(config: dict[str, Any]) -> int:
    path = Path(
        (config.get("playbooks", {}) or {}).get(
            "blocklist_path", "evidence/blocklist.txt"
        )
    )
    if not path.exists():
        return 0
    try:
        return sum(
            1 for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        )
    except OSError:
        return 0


def _count_open_incidents(config: dict[str, Any]) -> int:
    path = Path(
        (config.get("playbooks", {}) or {}).get(
            "incidents_path", "evidence/incidents.jsonl"
        )
    )
    if not path.exists():
        return 0
    try:
        return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())
    except OSError:
        return 0


def _elk_status(config: dict[str, Any]) -> str:
    """Quick ping of the configured Elasticsearch URL - never blocks long."""
    try:
        from urllib.error import URLError
        from urllib.request import Request, urlopen

        url = (config.get("elk", {}) or {}).get(
            "elasticsearch_url", "http://localhost:9200"
        )
        req = Request(f"{url.rstrip('/')}/_cluster/health", headers={"Accept": "application/json"})
        with urlopen(req, timeout=1.5) as resp:  # noqa: S310 - local ES only
            if 200 <= resp.status < 300:
                return "[green]online[/green]"
        return "[yellow]unreachable[/yellow]"
    except URLError:
        return "[dim]offline[/dim]"
    except Exception:
        return "[dim]offline[/dim]"


def run_status(config: dict[str, Any]) -> int:
    """Compact SOC-style dashboard."""
    events_total = count_events()
    alerts_total = count_alerts()
    alerts = fetch_alerts() if alerts_total else []

    alerts_rule = sum(1 for a in alerts if not a.rule_id.startswith("ML-"))
    alerts_ml = sum(1 for a in alerts if a.rule_id.startswith("ML-"))
    techniques = len({a.attack_technique for a in alerts if a.attack_technique})

    pb_total = count_playbook_runs()
    pb_runs = fetch_playbook_runs() if pb_total else []
    pb_success = sum(1 for r in pb_runs if r.status == "success")

    blocked_ips = _count_blocklist_entries(config)
    open_tickets = _count_open_incidents(config)

    last_run = None
    if LAST_RUN_FILE.exists():
        try:
            last_run = LAST_RUN_FILE.read_text(encoding="utf-8").strip()
        except OSError:
            last_run = None

    elk_state = _elk_status(config)
    general = config.get("general", {}) or {}

    table = Table(
        title=f"IR Automation Tool - Status  (v{general.get('version', '0.0')})",
        title_style="bold cyan",
        show_header=False,
        pad_edge=False,
        expand=False,
    )
    table.add_column("Metric", style="bold", width=28)
    table.add_column("Value", justify="right")

    table.add_row("Events ingested", f"[green]{events_total:,}[/green]")
    table.add_row("Alerts (rule-based)", f"[cyan]{alerts_rule}[/cyan]")
    table.add_row(
        "Alerts (ML)",
        f"[magenta]{alerts_ml}[/magenta]" if alerts_ml else "[dim]0 (run --train-ml + --detect-ml)[/dim]",
    )
    table.add_row("ATT&CK techniques seen", f"[yellow]{techniques}[/yellow]")
    table.add_row(
        "Playbooks executed",
        f"[green]{pb_success}[/green]/[white]{pb_total}[/white] success",
    )
    table.add_row("Blocked IPs (firewall sim)", f"{blocked_ips}")
    table.add_row("Open incidents (tickets)", f"{open_tickets}")
    table.add_row("Last pipeline run", _human_delta(last_run))
    table.add_row("ELK shipping", elk_state)

    Console().print(table)

    if events_total == 0:
        Console().print(
            Panel.fit(
                "[yellow]No events yet.[/yellow] Bootstrap the tool with:\n"
                "  [cyan]python main.py --pipeline sample_logs/[/cyan]",
                border_style="yellow",
            )
        )
    return 0
