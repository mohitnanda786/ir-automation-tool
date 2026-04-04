# IR Automation Tool — SOC Edition

**End-to-end, recruiter-ready Incident Response pipeline in Python 3.11.**
Multi-source log ingestion → 10-rule detection engine + ML anomaly detection →
threat-intel enrichment → MITRE ATT&CK mapping → YAML-driven SOAR playbooks →
ELK-backed dashboards → HTML/PDF reports.

<p>
  <a href="https://github.com/mohitnanda786/ir-automation-tool/actions/workflows/ci.yml">
    <img alt="CI" src="https://github.com/mohitnanda786/ir-automation-tool/actions/workflows/ci.yml/badge.svg">
  </a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.11%20%7C%203.12-blue">
  <img alt="Coverage" src="https://img.shields.io/badge/coverage-72.5%25-brightgreen">
  <img alt="Tests" src="https://img.shields.io/badge/tests-102%20passing-success">
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT-lightgrey"></a>
</p>

Built by **Mohit Nanda** · [github.com/mohitnanda786](https://github.com/mohitnanda786)

![IR Automation Kibana Dashboard](docs/screenshots/kibana_dashboard.png)

> Live SOC dashboard rendered by Kibana 8.15 from **13,813 ingested events**,
> **79 correlated alerts**, and **75 automated playbook runs** — all built by
> the `main.py` pipeline against the generated demo dataset.

---

## What it does

- **Ingests 4 log sources** (Windows EVTX, Linux syslog, firewall CSV, web
  access logs) into a single normalised schema with content-hashed
  `event_id`s for idempotency.
- **Detects 10 threat patterns** via a config-driven rule engine plus an ML
  track (Isolation Forest + DBSCAN + beaconing detector) that flags
  behavioural anomalies no rule could anticipate.
- **Enriches alerts** with AbuseIPDB / VirusTotal / Shodan / MISP reputation
  and computes a composite **0–100 risk score** with on-disk caching.
- **Automates containment** through YAML-defined playbooks that block IPs,
  post to Slack, open tickets, and snapshot evidence — idempotent across
  re-runs via a DB-backed run store.
- **Visualises everything** — live Kibana dashboard (5 panels), MITRE
  ATT&CK Navigator heatmap, and a self-contained HTML incident report.

---

## Screenshots

| Live Kibana dashboard | ATT&CK Navigator heatmap | HTML incident report |
|---|---|---|
| ![Kibana](docs/screenshots/kibana_dashboard.png) | ![ATT&CK](docs/attack_heatmap.svg) | [open sample](docs/sample_report.html) |

---

## Architecture

```mermaid
flowchart LR
    subgraph LS["Log sources"]
        A1["Windows EVTX"]
        A2["Linux auth.log"]
        A3["Firewall CSV"]
        A4["Web access log"]
    end
    ING["Ingestion<br/>(Phase 1)"]
    DB[("SQLite<br/>events.db")]
    DET["Rules + ML<br/>(Phase 2 + 4)"]
    ENR["Threat intel<br/>(Phase 3)"]
    MAP["ATT&CK<br/>mapping<br/>(Phase 5)"]
    SOAR["YAML playbooks<br/>(Phase 6)"]
    OUT1["Slack / tickets /<br/>blocklist / evidence"]
    OUT2["ELK + Kibana<br/>(Phase 7)"]
    OUT3["HTML report +<br/>--status CLI<br/>(Phase 8 + 9)"]

    A1 & A2 & A3 & A4 --> ING --> DB
    DB --> DET --> DB
    DB --> ENR --> DB
    DB --> MAP --> DB
    DB --> SOAR --> OUT1
    DB --> OUT2
    DB --> OUT3
```

Full diagram + design principles in [docs/architecture.md](docs/architecture.md).

---

## Quick start

```powershell
# 1. Clone and enter the project
git clone https://github.com/mohitnanda786/ir-automation-tool.git
cd ir-automation-tool

# 2. Create and activate a virtualenv
python -m venv venv
.\venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. (Optional) fill in API keys for live threat intel
Copy-Item .env.example .env
#   add ABUSEIPDB_KEY / VIRUSTOTAL_KEY / SHODAN_KEY / SLACK_WEBHOOK_URL

# 5. Generate 5 days of synthesized demo logs
python scripts/generate_demo_data.py --hours 120

# 6. Run the entire pipeline end-to-end
python main.py --pipeline sample_logs/

# 7. Check the dashboard
python main.py --status
```

Individual phases can also be run in isolation:

```powershell
python main.py --ingest sample_logs/    # Phase 1 — parse + normalise
python main.py --detect                 # Phase 2 — 10 rule-based detections
python main.py --enrich                 # Phase 3 — threat-intel enrichment
python main.py --train-ml               # Phase 4 — train Isolation Forest
python main.py --detect-ml              # Phase 4 — score anomalies
python main.py --map-attack             # Phase 5 — tag alerts with ATT&CK IDs
python main.py --export-layer           # Phase 5 — Navigator heatmap JSON
python main.py --run-playbooks          # Phase 6 — automated SOAR actions
python main.py --ship-to-elk            # Phase 7 — push to Elasticsearch
python main.py --report                 # Phase 8 — generate HTML report
python main.py --status                 # Phase 9 — compact terminal dashboard
```

---

## MITRE ATT&CK coverage

Every detection is mapped to an official ATT&CK technique. The table below
is generated from [`attack_mapping/mapper.py`](attack_mapping/mapper.py)
and rendered as a heatmap in the
[MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
via `docs/attack_layer.json`.

| Rule ID | Detection | Technique | Description |
|---|---|---|---|
| `R1`  | SSH brute force | [T1110](https://attack.mitre.org/techniques/T1110/) | Brute Force |
| `R2`  | Windows brute force (4625) | [T1110](https://attack.mitre.org/techniques/T1110/) | Brute Force |
| `R3`  | Sudo abuse (non-admin) | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | Abuse Elevation Control Mechanism: Sudo |
| `R4`  | Credential stuffing | [T1110.004](https://attack.mitre.org/techniques/T1110/004/) | Credential Stuffing |
| `R5`  | Off-hours admin login | [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts |
| `R6`  | Admin endpoint, new IP | [T1133](https://attack.mitre.org/techniques/T1133/) | External Remote Services |
| `R7`  | Port scan (firewall) | [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery |
| `R8`  | SQLi attempt | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| `R9`  | Priv-esc after `whoami.exe` | [T1068](https://attack.mitre.org/techniques/T1068/) | Exploitation for Privilege Escalation |
| `R10` | Impossible travel (same user, two IPs) | [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts |
| `ML-IF-001` | Isolation Forest anomaly | [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts |
| `ML-BEACON-001` | Periodic beaconing | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Application Layer Protocol: Web Protocols |

---

## Module overview

| Module | Phase | What it does |
|---|---|---|
| [`ingestion/`](ingestion) | 1 | 4 log parsers feeding a `NormalizedEvent` schema into SQLite via SQLAlchemy |
| [`detection/`](detection) | 2 · 4 | 10 rule classes + Isolation Forest/DBSCAN/beaconing detector |
| [`enrichment/`](enrichment) | 3 | 4 threat-intel providers + cache + composite 0–100 risk score |
| [`attack_mapping/`](attack_mapping) | 5 | STIX-parsed ATT&CK bundle + rule-to-technique mapper + Navigator layer exporter |
| [`playbooks/`](playbooks) | 6 | YAML-defined playbooks + 4 fail-soft actions + idempotent run store |
| [`elk/`](elk) | 7 | `docker-compose` for ES+Kibana + bulk-index shipper + programmatic dashboard builder ([setup guide](elk/README.md)) |
| [`reporting/`](reporting) | 8 | Jinja2-templated HTML report with embedded ATT&CK heatmap; WeasyPrint PDF fallback |
| [`scripts/`](scripts) | all | Demo data generator, cache seeder, verification helpers |
| [`tests/`](tests) | all | 102 pytest cases, 72.5% line coverage |

---

## Phases

- [x] **Phase 0** — Scaffolding (config, logging, banner, folders)
- [x] **Phase 1** — Log ingestion + SQLite event store (4 parsers)
- [x] **Phase 2** — Rule-based detection engine (10 rules)
- [x] **Phase 3** — Threat intel enrichment (AbuseIPDB · VirusTotal · Shodan · MISP)
- [x] **Phase 4** — ML anomaly detection (Isolation Forest + DBSCAN + beaconing) — [design notes](docs/ml_design.md)
- [x] **Phase 5** — MITRE ATT&CK mapping + Navigator layer export — [heatmap](docs/attack_heatmap.svg)
- [x] **Phase 6** — YAML-driven automated playbook engine (SOAR)
- [x] **Phase 7** — ELK stack + Kibana dashboards — [setup guide](elk/README.md)
- [x] **Phase 8** — HTML + PDF report generator — [sample report](docs/sample_report.html)
- [x] **Phase 9** — Tests, CI, docs, GitHub polish

Full phased build plan in `../IR_AUTOMATION_BUILD_PLAN.md`.

---

## Limitations

As a standalone incident response pipeline built for portfolio demonstration and moderate workloads, this tool has the following constraints:
- **Database Scaling (SQLite):** Event logic and playbook tracking currently run on SQLite. This scales fine up to ~1GB (or a few million events) but will hit concurrency and I/O bottlenecks under massive, distributed enterprise workloads. Production scaling would require swapping the SQLAlchemy engine to PostgreSQL/MySQL.
- **Hardcoded Admin Definitions:** Admin users and subnets are statically defined in `config.yaml`. In a dynamic environment, this should be pulled from Active Directory or an Identity Provider (IdP) dynamically to prevent stale definitions.
- **Rate-Limiting Capabilities:** Threat-intel providers (AbuseIPDB, VirusTotal, Shodan) are subject to external API rate limits. While `Phase 3` includes per-provider quota tracking and exponential backoff, exhausting the daily free-tier quota (e.g., 1000 requests/day) will skip further enrichments until the quota resets.

---

## Technologies

**Python 3.11+** · SQLAlchemy · scikit-learn (IsolationForest, DBSCAN) · pandas · numpy · joblib · loguru · rich · Jinja2 · WeasyPrint · PyYAML · python-dotenv · requests · Docker Compose · Elasticsearch / Kibana 8.15 · MITRE ATT&CK (STIX) · Slack webhooks · pytest · pytest-cov · responses · GitHub Actions

---

## Roadmap

- Detections expressed as Sigma rules (so they map 1:1 to SIEMs like Splunk, Wazuh, Elastic Security).
- Prometheus metrics endpoint for the CLI (so Grafana can track ingest rate / alert count / playbook SLA).
- Threat-intel provider for CrowdStrike Falcon X.
- Playbook action: auto-isolate host via EDR API.

---

## License

MIT — see [`LICENSE`](LICENSE).
