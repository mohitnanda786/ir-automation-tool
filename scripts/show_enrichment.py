"""Pretty-print the top enriched alerts from events.db.

Usage (from repo root):
    python scripts/show_enrichment.py
    python scripts/show_enrichment.py --limit 20
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "events.db"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=15)
    parser.add_argument(
        "--tier",
        choices=["critical", "malicious", "suspicious", "benign"],
        default=None,
        help="Only show alerts at this risk tier.",
    )
    args = parser.parse_args()

    if not DB_PATH.exists():
        print(f"events.db not found at {DB_PATH}")
        return 1

    conn = sqlite3.connect(DB_PATH)
    sql = (
        "SELECT rule_id, rule_name, severity, source_ip, username, enrichment "
        "FROM alerts WHERE enrichment IS NOT NULL"
    )
    rows = conn.execute(sql).fetchall()

    parsed = []
    for rule_id, rule_name, severity, src_ip, user, enr_json in rows:
        try:
            enr = json.loads(enr_json)
        except (TypeError, json.JSONDecodeError):
            continue
        tier = enr.get("risk_tier", "unknown")
        if args.tier and tier != args.tier:
            continue
        parsed.append(
            {
                "rule": f"{rule_id}-{rule_name}",
                "sev": severity,
                "src_ip": src_ip or "-",
                "user": user or "-",
                "score": int(enr.get("risk_score", 0)),
                "tier": tier,
                "providers": enr.get("providers", {}),
            }
        )

    parsed.sort(key=lambda r: r["score"], reverse=True)
    parsed = parsed[: args.limit]

    if not parsed:
        print("No enriched alerts match those filters.")
        return 0

    print(f"\n{'Rule':<28} {'Sev':<8} {'Src IP':<18} {'User':<18} {'Score':>5} {'Tier':<12}")
    print("-" * 95)
    for r in parsed:
        print(
            f"{r['rule']:<28} {r['sev']:<8} {r['src_ip']:<18} {r['user']:<18} "
            f"{r['score']:>5} {r['tier']:<12}"
        )

    print("\nPer-provider detail for top result:")
    top = parsed[0]
    for name, data in top["providers"].items():
        clean = {k: v for k, v in data.items() if k != "_cache"}
        print(f"  {name:<12}: {json.dumps(clean)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
