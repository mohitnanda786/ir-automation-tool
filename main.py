"""
IR Automation Tool - SOC Edition
Entry point. Phase 0 scaffolding.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv
from loguru import logger
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from runners.attack import run_export_layer, run_map_attack
from runners.detect import run_detection
from runners.elk import run_ship_to_elk
from runners.enrich import run_enrichment
from runners.ingest import run_ingestion
from runners.ml import run_detect_ml, run_train_ml
from runners.pipeline import run_pipeline
from runners.playbooks import run_playbooks
from runners.report import run_report
from runners.status import run_status


PROJECT_ROOT = Path(__file__).resolve().parent
CONFIG_PATH = PROJECT_ROOT / "config.yaml"
ENV_PATH = PROJECT_ROOT / ".env"

def load_config(path: Path = CONFIG_PATH) -> dict[str, Any]:
    """Load and return the YAML configuration as a dict."""
    if not path.exists():
        raise FileNotFoundError(
            f"config.yaml not found at {path}. "
            "Copy it from the repo or run Phase 0 scaffolding."
        )
    with path.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict):
        raise ValueError(f"config.yaml must be a mapping, got {type(data).__name__}")
    return data

def configure_logging(config: dict[str, Any]) -> None:
    """Configure loguru with a console sink and a rotating file sink."""
    general = config.get("general", {})
    level = str(general.get("log_level", "INFO")).upper()
    log_file = general.get("log_file", "logs/ir.log")

    logger.remove()
    logger.add(
        sys.stderr,
        level=level,
        format=(
            "<green>{time:YYYY-MM-DD HH:mm:ss}</green> | "
            "<level>{level: <8}</level> | "
            "<cyan>{name}:{function}:{line}</cyan> - "
            "<level>{message}</level>"
        ),
    )

    log_path = PROJECT_ROOT / log_file
    log_path.parent.mkdir(parents=True, exist_ok=True)
    logger.add(
        log_path,
        level=level,
        rotation="10 MB",
        retention="14 days",
        compression="zip",
        enqueue=True,
        backtrace=True,
        diagnose=False,
    )

def print_banner(config: dict[str, Any]) -> None:
    """Render the project banner using Rich."""
    general = config.get("general", {})
    version = general.get("version", "0.0")
    author = general.get("author", "Unknown")
    github = general.get("github_url", "")

    console = Console()
    header = Text("IR Automation Tool", style="bold white")
    header.append("  ", style="white")
    header.append(f"SOC Edition  v{version}", style="bold cyan")

    sub = Text(f"Built by {author}", style="white")
    if github:
        sub.append("  |  ", style="dim")
        sub.append(github, style="blue underline")

    body = Text()
    body.append(header)
    body.append("\n")
    body.append(sub)

    console.print(
        Panel(
            body,
            border_style="cyan",
            padding=(1, 4),
            title="[bold green]IR Automation[/bold green]",
            title_align="left",
        )
    )

def build_parser() -> argparse.ArgumentParser:
    """Return the top-level argument parser."""
    parser = argparse.ArgumentParser(
        prog="ir-automation-tool",
        description="IR Automation Tool - SOC Edition. Run without arguments to display banner."
    )
    parser.add_argument("-v", "--version", action="store_true", help="Print version info and exit.")
    parser.add_argument("--ingest", type=str, default=None, help="Ingest logs from a file/dir into SQLite.")
    parser.add_argument("--detect", action="store_true", help="Run rule-based detection engine over events.db.")
    parser.add_argument("--enrich", action="store_true", help="Enrich alert source IPs via threat-intel providers.")
    parser.add_argument("--train-ml", action="store_true", dest="train_ml", help="Train ML models on last 30 days.")
    parser.add_argument("--detect-ml", action="store_true", dest="detect_ml", help="Score the latest day of events with ML.")
    parser.add_argument("--map-attack", action="store_true", dest="map_attack", help="Populate alert MITRE ATT&CK techniques.")
    parser.add_argument("--export-layer", action="store_true", dest="export_layer", help="Write attack_layer.json for Navigator.")
    parser.add_argument("--run-playbooks", action="store_true", dest="run_playbooks", help="Execute YAML playbooks against alerts.")
    parser.add_argument("--force-playbooks", action="store_true", dest="force_playbooks", help="Re-execute playbooks.")
    parser.add_argument("--ship-to-elk", action="store_true", dest="ship_to_elk", help="Bulk-index to Elasticsearch.")
    parser.add_argument("--report", action="store_true", dest="report", help="Generate an HTML IR report.")
    parser.add_argument("--pdf", action="store_true", dest="pdf", help="Also produce a PDF report.")
    parser.add_argument("--pipeline", type=str, default=None, metavar="SAMPLE_LOGS_DIR", help="End-to-end demo pipeline.")
    parser.add_argument("--status", action="store_true", help="Print compact SOC dashboard.")
    return parser

def main(argv: list[str] | None = None) -> int:
    """Phase 0 entry point."""
    args = build_parser().parse_args(argv)

    if ENV_PATH.exists():
        load_dotenv(ENV_PATH)
    else:
        os.environ.setdefault("IR_ENV_LOADED", "false")

    try:
        config = load_config()
    except Exception as e:
        print(f"[FATAL] Failed to load config.yaml: {e}", file=sys.stderr)
        return 2

    configure_logging(config)

    if args.version:
        print(f"ir-automation-tool v{config.get('general', {}).get('version', '0.0')}")
        return 0
    if args.pipeline:
        return run_pipeline(config, args.pipeline)
    if args.ingest:
        return run_ingestion(args.ingest)
    if args.detect:
        return run_detection(config)
    if args.enrich:
        return run_enrichment(config)
    if args.train_ml:
        return run_train_ml(config)
    if args.detect_ml:
        return run_detect_ml(config)
    if args.map_attack:
        return run_map_attack(config)
    if args.export_layer:
        return run_export_layer(config)
    if args.run_playbooks:
        return run_playbooks(config, force=args.force_playbooks)
    if args.ship_to_elk:
        return run_ship_to_elk(config)
    if args.report:
        return run_report(config, pdf=args.pdf)
    if args.status:
        return run_status(config)

    print_banner(config)
    sys.stdout.flush()
    logger.info("Phase 0 scaffolding loaded.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
