"""Phase 3: Enrichment runner."""
from __future__ import annotations

from typing import Any

from loguru import logger
from rich.console import Console
from rich.table import Table
from rich.text import Text

from detection.alert import count_alerts, fetch_alerts, init_alerts_db
from enrichment.threat_intel import EnrichmentOrchestrator

TIER_COLORS = {
    "benign": "green",
    "suspicious": "yellow",
    "malicious": "red",
    "critical": "bold red on yellow",
    "unknown": "dim",
}


def _render_enrichment_table(config: dict[str, Any]) -> Table:
    """Render every alert's IP + composite risk + per-provider snippets."""
    table = Table(title="Alert IP Enrichment")
    table.add_column("Alert", style="dim", no_wrap=True)
    table.add_column("Rule", style="cyan", no_wrap=True)
    table.add_column("Source IP", style="magenta", no_wrap=True)
    table.add_column("Risk", justify="right")
    table.add_column("Tier", no_wrap=True)
    table.add_column("AbuseIPDB", no_wrap=True)
    table.add_column("VT", no_wrap=True)
    table.add_column("Shodan", style="white")

    alerts = fetch_alerts()
    enriched = [a for a in alerts if a.enrichment]
    enriched.sort(
        key=lambda a: int((a.enrichment or {}).get("risk_score", 0)), reverse=True
    )
    top = enriched[:25]

    for a in top:
        enr = a.enrichment or {}
        providers = enr.get("providers", {}) or {}
        abuse = providers.get("abuseipdb", {}) or {}
        vt = providers.get("virustotal", {}) or {}
        shodan = providers.get("shodan", {}) or {}
        tier = str(enr.get("risk_tier", "unknown"))

        def _fmt(provider_result: dict[str, Any], key: str) -> str:
            if "error" in provider_result:
                return f"[dim]-{provider_result['error']}[/dim]"
            val = provider_result.get(key)
            return str(val) if val is not None else "-"

        shodan_summary = "-"
        if "error" not in shodan:
            ports = (shodan.get("open_ports") or [])[:5]
            tags = shodan.get("tags") or []
            shodan_summary = f"ports={ports} tags={tags}"
        else:
            shodan_summary = f"[dim]-{shodan.get('error')}[/dim]"

        table.add_row(
            a.alert_id[:10],
            f"{a.rule_id}-{a.rule_name}",
            a.source_ip or "-",
            str(enr.get("risk_score", 0)),
            Text(tier.upper(), style=TIER_COLORS.get(tier, "white")),
            _fmt(abuse, "abuse_confidence_score"),
            _fmt(vt, "malicious_count"),
            shodan_summary,
        )
    return table


def run_enrichment(config: dict[str, Any]) -> int:
    """Run Phase-3 enrichment over all unenriched alerts."""
    init_alerts_db()
    if count_alerts() == 0:
        logger.error("alerts table is empty - run `--detect` before `--enrich`.")
        return 1

    orchestrator = EnrichmentOrchestrator(config)
    enabled = [p.name for p in orchestrator.enabled_providers]
    disabled = [
        f"{p.name}({p.disabled_reason()})"
        for p in orchestrator.providers
        if not p.is_enabled()
    ]
    logger.info(
        "Enrichment providers enabled={} disabled={}", enabled, disabled
    )
    if not enabled:
        Console().print(
            "[yellow]No threat-intel providers are enabled. "
            "Either add API keys to .env, or seed the cache via "
            "`python scripts/seed_enrichment_cache.py` first.[/yellow]"
        )

    summary = orchestrator.enrich_alerts()
    logger.info("Enrichment summary: {}", summary)

    if summary.get("alerts_updated", 0) > 0:
        Console().print(_render_enrichment_table(config))
    return 0
