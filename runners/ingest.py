"""Phase 1: Ingestion runner."""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from loguru import logger
from rich.console import Console
from rich.table import Table

from ingestion.db import init_db, insert_events
from ingestion.log_parser import (
    parse_firewall,
    parse_linux_auth,
    parse_web_access,
    parse_windows_evtx,
    parse_windows_jsonl,
)
from ingestion.normaliser import NormalizedEvent

SKIP_SUFFIXES = {".json", ".md", ".py", ".txt", ".pyc"}


def _detect_parser(file_path: Path):
    """Return the parser function to use for a given file, or None."""
    suffix = file_path.suffix.lower()
    name = file_path.name.lower()
    if suffix == ".evtx":
        return parse_windows_evtx
    if suffix == ".jsonl" and ("windows" in name or "_events" in name):
        return parse_windows_jsonl
    if suffix == ".csv":
        return parse_firewall
    if name in {"auth.log", "secure.log"} or "auth" in name:
        return parse_linux_auth
    if name in {"access.log", "nginx.log"} or "access" in name:
        return parse_web_access
    return None


def _collect_sources(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        return [p for p in sorted(target.rglob("*")) if p.is_file()]
    return []


def run_ingestion(target: str) -> int:
    source = Path(target)
    files = _collect_sources(source)
    if not files:
        logger.error("No ingestible files found at {}", source)
        return 1

    all_events: list[NormalizedEvent] = []
    for file_path in files:
        parser = _detect_parser(file_path)
        if parser is None:
            if file_path.suffix.lower() in SKIP_SUFFIXES:
                logger.debug("Ignoring non-log file {}", file_path)
            else:
                logger.warning("Skipping unsupported file {}", file_path)
            continue
        try:
            events = parser(file_path)
            all_events.extend(events)
        except Exception as exc:
            logger.warning("Skipping file {} due to parse error: {}", file_path, exc)

    init_db()
    attempted, newly_inserted = insert_events(all_events)

    summary = Counter(event.source_type for event in all_events)
    table = Table(title="Ingestion Summary")
    table.add_column("Source Type", style="cyan")
    table.add_column("Events", justify="right", style="green")
    for source_type, count in sorted(summary.items()):
        table.add_row(source_type, str(count))
    table.add_row("TOTAL", str(len(all_events)))
    Console().print(table)

    duplicates = attempted - newly_inserted
    logger.info(
        "Ingestion done: attempted={} inserted={} duplicates_skipped={} (idempotent)",
        attempted,
        newly_inserted,
        duplicates,
    )
    return 0
