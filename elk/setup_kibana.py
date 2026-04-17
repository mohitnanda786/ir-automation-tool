"""One-shot bootstrap for the local Kibana instance.

Imports ``elk/kibana_objects.ndjson`` (data views for the 3 IR indices)
via Kibana's saved-objects API so the user can open Discover and see
events/alerts/playbook-runs immediately without clicking through the
"Create data view" wizard three times.

Usage:
    python elk/setup_kibana.py
    python elk/setup_kibana.py --url http://localhost:5601

Idempotent - re-running just overwrites the saved objects in place.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Any

import requests
from loguru import logger

PROJECT_ROOT = Path(__file__).resolve().parents[1]
NDJSON_PATH = Path(__file__).resolve().parent / "kibana_objects.ndjson"


def wait_for_kibana(url: str, *, timeout_seconds: int = 180) -> bool:
    """Block until Kibana reports ``available``. Returns False on timeout."""
    deadline = time.time() + timeout_seconds
    last_err = ""
    while time.time() < deadline:
        try:
            resp = requests.get(f"{url}/api/status", timeout=5)
            if resp.ok:
                level = (
                    (resp.json().get("status", {}) or {}).get("overall", {}) or {}
                ).get("level")
                if level == "available":
                    return True
                last_err = f"Kibana status level={level}"
            else:
                last_err = f"HTTP {resp.status_code}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(3)
    logger.error("[kibana] timed out waiting for Kibana: {}", last_err)
    return False


def import_objects(
    url: str, ndjson_path: Path, *, overwrite: bool = True
) -> dict[str, Any]:
    """POST the NDJSON bundle to ``/api/saved_objects/_import``."""
    if not ndjson_path.exists():
        raise FileNotFoundError(f"NDJSON bundle not found: {ndjson_path}")

    params = {"overwrite": "true"} if overwrite else {}
    headers = {"kbn-xsrf": "true"}
    with ndjson_path.open("rb") as f:
        files = {"file": (ndjson_path.name, f, "application/ndjson")}
        resp = requests.post(
            f"{url}/api/saved_objects/_import",
            params=params,
            headers=headers,
            files=files,
            timeout=30,
        )
    resp.raise_for_status()
    return resp.json()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Bootstrap Kibana data views for the IR Automation Tool."
    )
    parser.add_argument(
        "--url",
        default="http://localhost:5601",
        help="Kibana base URL (default: http://localhost:5601).",
    )
    parser.add_argument(
        "--ndjson",
        type=Path,
        default=NDJSON_PATH,
        help=f"Path to NDJSON saved-objects bundle (default: {NDJSON_PATH.name}).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=180,
        help="Seconds to wait for Kibana to come up (default: 180).",
    )
    args = parser.parse_args(argv)

    logger.info("[kibana] waiting for Kibana at {} ...", args.url)
    if not wait_for_kibana(args.url, timeout_seconds=args.timeout):
        logger.error(
            "[kibana] not available. Is `docker compose -f elk/docker-compose.yml up -d` running?"
        )
        return 1

    logger.info("[kibana] importing saved objects from {}", args.ndjson)
    result = import_objects(args.url, args.ndjson, overwrite=True)

    success = bool(result.get("success", False))
    count = int(result.get("successCount", 0))
    errors = result.get("errors", []) or []
    if success and not errors:
        logger.info("[kibana] imported {} saved objects successfully", count)
    else:
        logger.warning(
            "[kibana] import completed with {} error(s): {}", len(errors), errors
        )

    logger.info(
        "[kibana] open http://localhost:5601/app/discover to browse "
        "ir-events / ir-alerts / ir-playbook-runs"
    )
    return 0 if success else 2


if __name__ == "__main__":
    raise SystemExit(main())
