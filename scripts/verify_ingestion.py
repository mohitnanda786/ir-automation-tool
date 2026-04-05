"""Quick-look verifier for the events.db state.

Usage:
    python scripts/verify_ingestion.py
"""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

DB = Path(__file__).resolve().parent.parent / "events.db"


def main() -> int:
    if not DB.exists():
        print(f"ERROR: {DB} not found. Run `python main.py --ingest sample_logs` first.")
        return 1

    conn = sqlite3.connect(DB)
    c = conn.cursor()

    total = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    print(f"TOTAL events: {total}")
    print()

    print("Counts by source_type:")
    for source, count in c.execute(
        "SELECT source_type, COUNT(*) FROM events GROUP BY source_type ORDER BY source_type"
    ):
        print(f"  {source:<14} {count:>6}")
    print()

    print("Selected event_type counts:")
    for event_type in (
        "web_sqli_attempt",
        "windows_logon_failed",
        "windows_logon_success",
        "linux_ssh_failed",
        "linux_ssh_success",
        "linux_sudo_command",
        "firewall_deny",
    ):
        n = c.execute(
            "SELECT COUNT(*) FROM events WHERE event_type = ?", (event_type,)
        ).fetchone()[0]
        print(f"  {event_type:<24} {n:>6}")
    print()

    lo, hi = c.execute("SELECT MIN(timestamp), MAX(timestamp) FROM events").fetchone()
    print(f"Time range: {lo}  ->  {hi}")

    known_attackers = ("45.142.120.44", "198.51.100.42", "203.0.113.88")
    print()
    print("Known attacker IP hit counts (from demo storylines):")
    for ip in known_attackers:
        n = c.execute("SELECT COUNT(*) FROM events WHERE source_ip = ?", (ip,)).fetchone()[0]
        print(f"  {ip:<16} {n:>6}")

    conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
