"""Seed plausible threat-intel cache files for the demo attacker IPs.

Use this if you want to exercise `python main.py --enrich` WITHOUT any real
API keys. It writes one JSON cache file per (provider, IP) so the providers
will serve cached data on first call instead of hitting the network.

Run from the repo root:

    python scripts/seed_enrichment_cache.py
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CACHE_ROOT = PROJECT_ROOT / "enrichment" / "cache"


def _fake_providers_for(ip: str) -> dict[str, dict]:
    """Return a plausible per-provider payload for known demo attackers."""
    if ip == "45.142.120.44":
        return {
            "abuseipdb": {
                "abuse_confidence_score": 100,
                "country": "RU",
                "isp": "FASTVPS EESTI OU",
                "total_reports": 184,
                "usage_type": "Data Center/Web Hosting/Transit",
            },
            "virustotal": {
                "malicious_count": 14,
                "suspicious_count": 2,
                "harmless_count": 56,
                "reputation": -47,
            },
            "shodan": {
                "open_ports": [22, 23, 80, 3389],
                "hostnames": [],
                "os": "Linux 4.x",
                "tags": ["tor", "compromised"],
            },
        }
    if ip == "198.51.100.42":
        return {
            "abuseipdb": {
                "abuse_confidence_score": 92,
                "country": "NL",
                "isp": "Datacamp Limited",
                "total_reports": 96,
                "usage_type": "Data Center/Web Hosting/Transit",
            },
            "virustotal": {
                "malicious_count": 8,
                "suspicious_count": 1,
                "harmless_count": 61,
                "reputation": -31,
            },
            "shodan": {
                "open_ports": [80, 443, 8080],
                "hostnames": ["scanner-42.example.net"],
                "os": None,
                "tags": ["vpn"],
            },
        }
    if ip == "203.0.113.88":
        return {
            "abuseipdb": {
                "abuse_confidence_score": 76,
                "country": "SG",
                "isp": "Amazon.com, Inc.",
                "total_reports": 41,
                "usage_type": "Data Center/Web Hosting/Transit",
            },
            "virustotal": {
                "malicious_count": 4,
                "suspicious_count": 0,
                "harmless_count": 64,
                "reputation": -12,
            },
            "shodan": {
                "open_ports": [22, 443],
                "hostnames": [],
                "os": "Linux",
                "tags": [],
            },
        }
    return {
        "abuseipdb": {
            "abuse_confidence_score": 0,
            "country": None,
            "isp": "Generic ISP",
            "total_reports": 0,
            "usage_type": None,
        },
        "virustotal": {
            "malicious_count": 0,
            "suspicious_count": 0,
            "harmless_count": 68,
            "reputation": 0,
        },
        "shodan": {
            "open_ports": [],
            "hostnames": [],
            "os": None,
            "tags": [],
        },
    }


def _write_cache_file(provider: str, ip: str, data: dict, ttl_hours: int = 24) -> Path:
    provider_dir = CACHE_ROOT / provider
    provider_dir.mkdir(parents=True, exist_ok=True)
    path = provider_dir / f"{ip}.json"
    payload = {
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "provider": provider,
        "ip": ip,
        "ttl_seconds": ttl_hours * 3600,
        "data": data,
    }
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return path


def main() -> int:
    demo_ips = [
        "45.142.120.44",
        "198.51.100.42",
        "203.0.113.88",
    ]
    CACHE_ROOT.mkdir(parents=True, exist_ok=True)
    written = 0
    for ip in demo_ips:
        providers = _fake_providers_for(ip)
        for provider_name, data in providers.items():
            path = _write_cache_file(provider_name, ip, data)
            print(f"wrote {path.relative_to(PROJECT_ROOT)}")
            written += 1
    print(f"\nSeeded {written} cache files under {CACHE_ROOT.relative_to(PROJECT_ROOT)}")
    print("Now run:  python main.py --enrich")
    return 0


if __name__ == "__main__":
    sys.exit(main())
