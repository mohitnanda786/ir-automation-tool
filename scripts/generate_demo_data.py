"""
generate_demo_data.py
---------------------
Synthesize realistic multi-source SOC logs for the IR Automation Tool.

Outputs (written to ../sample_logs/):
  - auth.log            Linux SSH + sudo events (syslog format)
  - firewall.csv        Palo Alto-style CSV connection logs
  - access.log          Apache/Nginx combined access log
  - windows_events.jsonl  Synthesized Windows event records (JSONL).
                          Fields mirror the EVTX columns Phase 1's parser
                          needs: EventID, TimeCreated, SubjectUserName,
                          IpAddress, ProcessName. Use this as a fallback
                          to .evtx during development; a real .evtx sample
                          can be swapped in later.

Embedded attack storylines (makes the ML + rules actually detect something):
  A) SSH brute force -> successful login -> sudo privilege escalation ->
     outbound C2 beacon at regular 60s intervals.
  B) Web SQLi scanning -> admin login from brand-new external IP ->
     large data export request (exfiltration).
  C) External port scan -> internal RDP lateral movement -> remote logon.

Usage:
    python scripts/generate_demo_data.py --hours 120
    python scripts/generate_demo_data.py --hours 72 --seed 42

No third-party dependencies. Pure Python 3.9+ stdlib.

This script is idempotent: it OVERWRITES the 4 output files each run.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

# ----------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
OUTPUT_DIR = PROJECT_ROOT / "sample_logs"

# Realistic user pools. "admins" is the small set of privileged accounts;
# "users" is everyone else. Phase 2's SudoAbuseRule checks "is this user
# in the admins list?" so keep these names consistent with config.yaml.
ADMIN_USERS = ["root", "administrator", "mohit", "svc_backup"]
NORMAL_USERS = [
    "alice", "bob", "charlie", "diana", "eric", "fiona",
    "george", "hannah", "ian", "julia", "karan", "leena",
    "neeraj", "priya", "raj", "sonia",
]
ALL_USERS = ADMIN_USERS + NORMAL_USERS

# Internal corporate subnets (trusted baseline traffic originates here).
INTERNAL_IPS = [f"10.0.1.{i}" for i in range(10, 60)] + [
    f"192.168.1.{i}" for i in range(10, 40)
]

# External "trusted" IPs that legitimately SSH in (VPN exits, partners).
EXTERNAL_TRUSTED_IPS = [
    "52.86.12.14", "34.120.7.9", "104.18.22.33", "203.0.113.5",
]

# External attacker IPs used in the storylines.
ATTACKER_SSH_BRUTE = "45.142.120.44"
ATTACKER_WEB_SQLI = "198.51.100.42"
ATTACKER_PORT_SCAN = "203.0.113.88"
C2_SERVER_IP = "185.220.101.7"

# Business hours (local time) for baseline login distribution.
BUSINESS_START_HOUR = 8
BUSINESS_END_HOUR = 19

# Target hosts in the firewall dataset.
INTERNAL_HOSTS = ["10.0.1.5", "10.0.1.12", "10.0.1.20", "10.0.1.33"]


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------


def syslog_ts(dt: datetime) -> str:
    """Return a syslog-style timestamp like 'Apr 23 14:11:02'."""
    return dt.strftime("%b %d %H:%M:%S")


def apache_ts(dt: datetime) -> str:
    """Return an Apache/Nginx access-log timestamp."""
    return dt.strftime("[%d/%b/%Y:%H:%M:%S +0000]")


def iso_ts(dt: datetime) -> str:
    """Return an ISO-8601 UTC timestamp."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def business_hour_offset(rng: random.Random) -> float:
    """Random hour-of-day weighted toward business hours."""
    if rng.random() < 0.85:
        return rng.uniform(BUSINESS_START_HOUR, BUSINESS_END_HOUR)
    return rng.uniform(0, 24)


def random_internal_ip(rng: random.Random) -> str:
    return rng.choice(INTERNAL_IPS)


def random_external_ip(rng: random.Random) -> str:
    return rng.choice(EXTERNAL_TRUSTED_IPS)


# ----------------------------------------------------------------------
# Event buckets (each generator pushes into one of these)
# ----------------------------------------------------------------------


@dataclass
class Buckets:
    auth_lines: list[str] = field(default_factory=list)
    firewall_rows: list[dict] = field(default_factory=list)
    web_lines: list[str] = field(default_factory=list)
    windows_events: list[dict] = field(default_factory=list)


# ----------------------------------------------------------------------
# Baseline (normal) traffic
# ----------------------------------------------------------------------


def generate_baseline_auth(
    buckets: Buckets, start: datetime, end: datetime, rng: random.Random
) -> None:
    """Normal SSH successes, occasional honest failures, routine sudo."""
    hours = (end - start).total_seconds() / 3600
    # ~8 login events per hour of clock time across the org.
    total = int(hours * 8)
    host = "web01"
    for _ in range(total):
        day_offset = rng.randint(0, max(1, int(hours // 24)))
        base_day = start + timedelta(days=day_offset)
        h = business_hour_offset(rng)
        ts = base_day.replace(
            hour=int(h) % 24,
            minute=rng.randint(0, 59),
            second=rng.randint(0, 59),
            microsecond=0,
        )
        if ts > end:
            continue
        user = rng.choice(NORMAL_USERS + ADMIN_USERS)
        ip = random_external_ip(rng) if rng.random() < 0.3 else random_internal_ip(rng)
        pid = rng.randint(1000, 60000)

        if rng.random() < 0.93:
            line = (
                f"{syslog_ts(ts)} {host} sshd[{pid}]: "
                f"Accepted password for {user} from {ip} port "
                f"{rng.randint(40000, 65535)} ssh2"
            )
        else:
            line = (
                f"{syslog_ts(ts)} {host} sshd[{pid}]: "
                f"Failed password for {user} from {ip} port "
                f"{rng.randint(40000, 65535)} ssh2"
            )
        buckets.auth_lines.append(line)

        # Occasional legitimate sudo by admins.
        if user in ADMIN_USERS and rng.random() < 0.15:
            sudo_ts = ts + timedelta(minutes=rng.randint(1, 30))
            if sudo_ts < end:
                buckets.auth_lines.append(
                    f"{syslog_ts(sudo_ts)} {host} sudo: {user} : "
                    f"TTY=pts/0 ; PWD=/home/{user} ; USER=root ; "
                    f"COMMAND=/usr/bin/apt update"
                )


def generate_baseline_firewall(
    buckets: Buckets, start: datetime, end: datetime, rng: random.Random
) -> None:
    """Mostly outbound HTTPS with a smattering of DNS and SMB."""
    hours = (end - start).total_seconds() / 3600
    total = int(hours * 40)
    for _ in range(total):
        delta_seconds = rng.uniform(0, (end - start).total_seconds())
        ts = start + timedelta(seconds=delta_seconds)
        src = random_internal_ip(rng)
        dst_external_octets = f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        dst = dst_external_octets if rng.random() < 0.7 else random_internal_ip(rng)
        port = rng.choice([443, 443, 443, 80, 53, 53, 22, 445, 3389])
        proto = "TCP" if port != 53 else "UDP"
        action = "allow" if rng.random() < 0.97 else "deny"
        buckets.firewall_rows.append(
            {
                "timestamp": iso_ts(ts),
                "src_ip": src,
                "dst_ip": dst,
                "action": action,
                "port": port,
                "protocol": proto,
            }
        )


def generate_baseline_web(
    buckets: Buckets, start: datetime, end: datetime, rng: random.Random
) -> None:
    """Normal web traffic: browsing, static assets, occasional 404."""
    hours = (end - start).total_seconds() / 3600
    total = int(hours * 60)
    paths = [
        "/", "/index.html", "/about", "/products", "/products?id=12",
        "/static/css/main.css", "/static/js/app.js", "/api/user/profile",
        "/login", "/logout", "/favicon.ico", "/robots.txt",
    ]
    agents = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
        "(KHTML, like Gecko) Version/17.2 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    ]
    for _ in range(total):
        delta_seconds = rng.uniform(0, (end - start).total_seconds())
        ts = start + timedelta(seconds=delta_seconds)
        ip = (
            f"{rng.randint(1, 223)}.{rng.randint(0, 255)}."
            f"{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        )
        path = rng.choice(paths)
        status = rng.choices([200, 200, 200, 304, 404, 500], k=1)[0]
        size = rng.randint(300, 20000)
        agent = rng.choice(agents)
        line = (
            f'{ip} - - {apache_ts(ts)} "GET {path} HTTP/1.1" '
            f'{status} {size} "-" "{agent}"'
        )
        buckets.web_lines.append(line)


def generate_baseline_windows(
    buckets: Buckets, start: datetime, end: datetime, rng: random.Random
) -> None:
    """Standard Windows 4624 interactive logons during business hours."""
    hours = (end - start).total_seconds() / 3600
    total = int(hours * 6)
    for _ in range(total):
        day_offset = rng.randint(0, max(1, int(hours // 24)))
        base_day = start + timedelta(days=day_offset)
        h = business_hour_offset(rng)
        ts = base_day.replace(
            hour=int(h) % 24,
            minute=rng.randint(0, 59),
            second=rng.randint(0, 59),
            microsecond=0,
        )
        if ts > end:
            continue
        user = rng.choice(NORMAL_USERS + ADMIN_USERS)
        event_id = rng.choices([4624, 4625, 4624, 4624], k=1)[0]
        buckets.windows_events.append(
            {
                "EventID": event_id,
                "TimeCreated": iso_ts(ts),
                "SubjectUserName": user,
                "IpAddress": random_internal_ip(rng),
                "LogonType": rng.choice([2, 3, 7]),
                "ProcessName": "",
                "Computer": rng.choice(["WIN-DC01", "WIN-FS01", "WIN-WEB01"]),
            }
        )


# ----------------------------------------------------------------------
# Attack storylines
# ----------------------------------------------------------------------


def inject_storyline_a_ssh_bruteforce_c2(
    buckets: Buckets, start: datetime, end: datetime, rng: random.Random
) -> dict:
    """
    SSH brute force -> success -> sudo priv esc -> C2 beacon.

    Trigger window is roughly mid-way through the timeframe so the ML
    model can train on surrounding 'normal' data.
    """
    t0 = start + (end - start) * 0.55
    victim = "mohit"
    src = ATTACKER_SSH_BRUTE
    internal_host = "10.0.1.5"
    pid = rng.randint(1000, 60000)

    # 1) 60 failed SSH attempts over ~5 minutes.
    for i in range(60):
        ts = t0 + timedelta(seconds=i * 5 + rng.randint(-1, 1))
        buckets.auth_lines.append(
            f"{syslog_ts(ts)} web01 sshd[{pid + i}]: Failed password for "
            f"{victim} from {src} port {rng.randint(40000, 65535)} ssh2"
        )

    # 2) One success immediately after.
    t_success = t0 + timedelta(minutes=6)
    buckets.auth_lines.append(
        f"{syslog_ts(t_success)} web01 sshd[{pid + 999}]: Accepted password "
        f"for {victim} from {src} port {rng.randint(40000, 65535)} ssh2"
    )

    # 3) Privilege escalation via sudo.
    t_sudo = t_success + timedelta(minutes=2)
    buckets.auth_lines.append(
        f"{syslog_ts(t_sudo)} web01 sudo: {victim} : TTY=pts/0 ; "
        f"PWD=/home/{victim} ; USER=root ; COMMAND=/bin/su -"
    )

    # 4) Regular 60s beaconing from the compromised host to the C2.
    t_beacon = t_sudo + timedelta(minutes=5)
    jitter = 3  # low variance -> ML will flag as beaconing
    beacon_count = 40
    for i in range(beacon_count):
        ts = t_beacon + timedelta(seconds=i * 60 + rng.randint(-jitter, jitter))
        if ts > end:
            break
        buckets.firewall_rows.append(
            {
                "timestamp": iso_ts(ts),
                "src_ip": internal_host,
                "dst_ip": C2_SERVER_IP,
                "action": "allow",
                "port": 443,
                "protocol": "TCP",
            }
        )

    return {
        "storyline": "A_ssh_brute_force_to_c2",
        "window_start": iso_ts(t0),
        "attacker_ip": src,
        "victim_user": victim,
        "c2_ip": C2_SERVER_IP,
        "fails": 60,
        "beacons": beacon_count,
    }


def inject_storyline_b_web_sqli_exfil(
    buckets: Buckets, start: datetime, end: datetime, rng: random.Random
) -> dict:
    """Web SQLi scan -> admin login from new IP -> simulated exfil."""
    t0 = start + (end - start) * 0.70
    src = ATTACKER_WEB_SQLI
    agent = (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 sqlmap/1.7.2"
    )

    sqli_paths = [
        "/products?id=1' OR 1=1--",
        "/products?id=1 UNION SELECT 1,2,3--",
        "/login?user=admin'--&pass=x",
        "/search?q='; DROP TABLE users;--",
        "/api/item?id=../../../etc/passwd",
        "/products?id=1 UNION SELECT username,password,email FROM users--",
    ]
    for i, path in enumerate(sqli_paths * 3):
        ts = t0 + timedelta(seconds=i * 2)
        buckets.web_lines.append(
            f'{src} - - {apache_ts(ts)} "GET {path} HTTP/1.1" '
            f'{rng.choice([200, 500, 403])} {rng.randint(200, 4000)} '
            f'"-" "{agent}"'
        )

    t_admin = t0 + timedelta(minutes=10)
    buckets.web_lines.append(
        f'{src} - admin {apache_ts(t_admin)} "POST /admin/login HTTP/1.1" '
        f'200 812 "-" "{agent}"'
    )
    buckets.web_lines.append(
        f'{src} - admin {apache_ts(t_admin + timedelta(seconds=5))} '
        f'"GET /admin/dashboard HTTP/1.1" 200 4322 "-" "{agent}"'
    )

    for i in range(4):
        ts = t_admin + timedelta(minutes=2 + i)
        buckets.web_lines.append(
            f'{src} - admin {apache_ts(ts)} '
            f'"GET /api/export?table=users&limit=10000 HTTP/1.1" '
            f'200 {rng.randint(2_000_000, 15_000_000)} "-" "{agent}"'
        )

    return {
        "storyline": "B_web_sqli_to_exfil",
        "window_start": iso_ts(t0),
        "attacker_ip": src,
        "sqli_hits": len(sqli_paths) * 3,
        "exports": 4,
    }


def inject_storyline_c_portscan_lateral(
    buckets: Buckets, start: datetime, end: datetime, rng: random.Random
) -> dict:
    """External port scan -> internal RDP lateral movement -> remote logon."""
    t0 = start + (end - start) * 0.85
    scanner = ATTACKER_PORT_SCAN
    target = "10.0.1.1"
    ports_scanned = rng.sample(range(20, 9000), 35)

    for i, port in enumerate(ports_scanned):
        ts = t0 + timedelta(seconds=i * 1 + rng.uniform(0, 0.3))
        buckets.firewall_rows.append(
            {
                "timestamp": iso_ts(ts),
                "src_ip": scanner,
                "dst_ip": target,
                "action": "deny" if rng.random() < 0.9 else "allow",
                "port": port,
                "protocol": "TCP",
            }
        )

    t_lateral = t0 + timedelta(minutes=15)
    attacker_internal = "10.0.1.1"
    victim_host = "10.0.1.5"
    buckets.firewall_rows.append(
        {
            "timestamp": iso_ts(t_lateral),
            "src_ip": attacker_internal,
            "dst_ip": victim_host,
            "action": "allow",
            "port": 3389,
            "protocol": "TCP",
        }
    )
    buckets.windows_events.append(
        {
            "EventID": 4624,
            "TimeCreated": iso_ts(t_lateral + timedelta(seconds=3)),
            "SubjectUserName": "administrator",
            "IpAddress": attacker_internal,
            "LogonType": 10,
            "ProcessName": "",
            "Computer": "WIN-FS01",
        }
    )
    buckets.windows_events.append(
        {
            "EventID": 4688,
            "TimeCreated": iso_ts(t_lateral + timedelta(seconds=30)),
            "SubjectUserName": "administrator",
            "IpAddress": attacker_internal,
            "LogonType": 10,
            "ProcessName": "C\\Windows\\System32\\whoami.exe",
            "Computer": "WIN-FS01",
        }
    )
    buckets.windows_events.append(
        {
            "EventID": 4672,
            "TimeCreated": iso_ts(t_lateral + timedelta(seconds=45)),
            "SubjectUserName": "administrator",
            "IpAddress": attacker_internal,
            "LogonType": 10,
            "ProcessName": "",
            "Computer": "WIN-FS01",
        }
    )

    return {
        "storyline": "C_port_scan_to_lateral",
        "window_start": iso_ts(t0),
        "scanner_ip": scanner,
        "ports_scanned": len(ports_scanned),
        "lateral_rdp": True,
    }


# ----------------------------------------------------------------------
# Writers
# ----------------------------------------------------------------------


def write_auth_log(lines: Iterable[str], path: Path) -> int:
    """Write syslog-style lines, sorted by parsed timestamp."""
    ordered = sorted(lines, key=_parse_syslog_ts_key)
    path.write_text("\n".join(ordered) + "\n", encoding="utf-8")
    return len(ordered)


def _parse_syslog_ts_key(line: str) -> datetime:
    """Best-effort syslog timestamp parser; unparseable lines sort last."""
    try:
        return datetime.strptime(line[:15], "%b %d %H:%M:%S")
    except ValueError:
        return datetime.max


def write_firewall_csv(rows: list[dict], path: Path) -> int:
    rows_sorted = sorted(rows, key=lambda r: r["timestamp"])
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f, fieldnames=["timestamp", "src_ip", "dst_ip", "action", "port", "protocol"]
        )
        writer.writeheader()
        writer.writerows(rows_sorted)
    return len(rows_sorted)


def write_access_log(lines: Iterable[str], path: Path) -> int:
    ordered = sorted(lines, key=_parse_apache_ts_key)
    path.write_text("\n".join(ordered) + "\n", encoding="utf-8")
    return len(ordered)


def _parse_apache_ts_key(line: str) -> datetime:
    try:
        start = line.index("[") + 1
        end = line.index("]")
        return datetime.strptime(line[start:end], "%d/%b/%Y:%H:%M:%S %z").replace(
            tzinfo=None
        )
    except (ValueError, IndexError):
        return datetime.max


def write_windows_jsonl(events: list[dict], path: Path) -> int:
    events_sorted = sorted(events, key=lambda e: e["TimeCreated"])
    with path.open("w", encoding="utf-8") as f:
        for ev in events_sorted:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    return len(events_sorted)


# ----------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Generate synthesized multi-source SOC log data "
            "(auth.log, firewall.csv, access.log, windows_events.jsonl)."
        )
    )
    parser.add_argument(
        "--hours",
        type=int,
        default=120,
        help="How many hours of data to synthesize. Default 120 (5 days). "
        "Minimum 72. Maximum 720 (30 days).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for reproducibility. Default 42.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=OUTPUT_DIR,
        help=f"Where to write the log files. Default {OUTPUT_DIR}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.hours < 72:
        print(
            f"[!] --hours={args.hours} is below the recommended minimum of 72. "
            "Phase 4 ML will likely underperform.",
            file=sys.stderr,
        )
    if args.hours > 720:
        print("[!] --hours capped at 720.", file=sys.stderr)
        args.hours = 720

    rng = random.Random(args.seed)
    end = datetime.now(timezone.utc).replace(microsecond=0)
    start = end - timedelta(hours=args.hours)

    print(f"[+] Generating {args.hours}h of demo data "
          f"({start.isoformat()} -> {end.isoformat()})")
    print(f"[+] Random seed: {args.seed}")
    print(f"[+] Output dir : {args.output_dir}")

    args.output_dir.mkdir(parents=True, exist_ok=True)

    buckets = Buckets()

    print("[+] Generating baseline traffic ...")
    generate_baseline_auth(buckets, start, end, rng)
    generate_baseline_firewall(buckets, start, end, rng)
    generate_baseline_web(buckets, start, end, rng)
    generate_baseline_windows(buckets, start, end, rng)

    print("[+] Injecting attack storylines ...")
    meta_a = inject_storyline_a_ssh_bruteforce_c2(buckets, start, end, rng)
    meta_b = inject_storyline_b_web_sqli_exfil(buckets, start, end, rng)
    meta_c = inject_storyline_c_portscan_lateral(buckets, start, end, rng)

    print("[+] Writing files ...")
    auth_path = args.output_dir / "auth.log"
    fw_path = args.output_dir / "firewall.csv"
    web_path = args.output_dir / "access.log"
    win_path = args.output_dir / "windows_events.jsonl"

    n_auth = write_auth_log(buckets.auth_lines, auth_path)
    n_fw = write_firewall_csv(buckets.firewall_rows, fw_path)
    n_web = write_access_log(buckets.web_lines, web_path)
    n_win = write_windows_jsonl(buckets.windows_events, win_path)

    meta = {
        "generated_at": iso_ts(datetime.now(timezone.utc)),
        "hours": args.hours,
        "seed": args.seed,
        "counts": {
            "auth_lines": n_auth,
            "firewall_rows": n_fw,
            "web_lines": n_web,
            "windows_events": n_win,
            "total": n_auth + n_fw + n_web + n_win,
        },
        "storylines": [meta_a, meta_b, meta_c],
    }
    (args.output_dir / "demo_data_meta.json").write_text(
        json.dumps(meta, indent=2), encoding="utf-8"
    )

    print()
    print("=" * 60)
    print("  Demo data generation summary")
    print("=" * 60)
    print(f"  auth.log              : {n_auth:>7} lines  -> {auth_path}")
    print(f"  firewall.csv          : {n_fw:>7} rows   -> {fw_path}")
    print(f"  access.log            : {n_web:>7} lines  -> {web_path}")
    print(f"  windows_events.jsonl  : {n_win:>7} events -> {win_path}")
    print(f"  total events          : {n_auth + n_fw + n_web + n_win:>7}")
    print(f"  metadata              : sample_logs/demo_data_meta.json")
    print("=" * 60)
    print("  Storylines embedded:")
    print(f"   A) SSH brute force -> sudo -> C2 beacon (attacker {meta_a['attacker_ip']})")
    print(f"   B) Web SQLi -> admin login -> exfil     (attacker {meta_b['attacker_ip']})")
    print(f"   C) Port scan -> RDP lateral             (attacker {meta_c['scanner_ip']})")
    print("=" * 60)
    print()
    print("Next steps:")
    print("  1. Scaffold Phase 0 of ir-automation-tool.")
    print("  2. After Phase 1 parser exists:  python main.py --ingest sample_logs/")
    print("  3. After Phase 2 rules exist:    python main.py --detect")
    print("  4. After Phase 4 ML exists:      python main.py --train-ml && --detect-ml")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
