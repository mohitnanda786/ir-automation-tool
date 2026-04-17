# Phase 7 — ELK Stack + Kibana Dashboards

Local single-node Elasticsearch 8.15 + Kibana 8.15 for the IR Automation
Tool's live dashboard. The Python shipper bulk-indexes three data sets:

| Index              | What lives there                                    |
|--------------------|-----------------------------------------------------|
| `ir-events*`       | Every normalised log line ingested by Phase 1       |
| `ir-alerts*`       | Every alert produced by Phase 2 rules + Phase 4 ML  |
| `ir-playbook-runs*`| Every Phase 6 SOAR playbook execution + action log  |

---

## Pre-flight (one-time)

1. **Docker Desktop** must be running (check tray icon, green whale).
2. **WSL2 memory** must be ≥ 6 GB (this project ships with 8 GB via
   `C:\Users\<you>\.wslconfig`). Verify:

   ```powershell
   Get-Content $env:USERPROFILE\.wslconfig | Select-String memory
   ```

3. **Free RAM check** — Elasticsearch will fail to boot without ~1.5 GB
   free. If other heavy apps are running, close them first.

---

## Boot the stack

```powershell
cd ir-automation-tool
docker compose -f elk/docker-compose.yml up -d
```

Watch the logs until both containers report healthy (~60–90 seconds):

```powershell
docker compose -f elk/docker-compose.yml ps
# STATUS should read "Up X seconds (healthy)" for BOTH containers
```

Quick verification:

```powershell
curl http://localhost:9200/_cluster/health?pretty
# should show "status": "green" or "yellow"

# Kibana UI:
start http://localhost:5601
```

---

## Ship data into Elasticsearch

From the project root (venv activated):

```powershell
python main.py --ship-to-elk
```

What this does:
1. Registers three index templates with correct mappings
   (`timestamp`/`created_at` as `date`, `source_ip` as `ip`, etc.).
2. Bulk-indexes every row from `events.db` using deterministic
   `_id` values (event_id / alert_id / alert_id::playbook_name), so
   **re-running the command is idempotent** — no dup docs.
3. Refreshes each index so Kibana sees data immediately.

Expected output (on the portfolio-scale demo dataset):

```
Phase 7 - ELK ship summary
  ir-events          13807
  ir-alerts             79
  ir-playbook-runs      75
  TOTAL              13961
```

---

## Bootstrap Kibana in one command

```powershell
python elk/build_dashboard.py
```

This single script:

1. Waits until Kibana reports `available`.
2. Imports `elk/kibana_objects.ndjson` to create three data views:
   - `ir-events` (time field: `timestamp`)
   - `ir-alerts` (time field: `created_at`)
   - `ir-playbook-runs` (time field: `executed_at`)
3. Creates 5 visualisations (`ir-viz-*`) via the saved-objects API.
4. Assembles the **IR Automation - SOC Dashboard** (id:
   `ir-automation-soc-dashboard`) with a 3-row layout.

On completion it prints a direct link:

```
Open your dashboard:  http://localhost:5601/app/dashboards#/view/ir-automation-soc-dashboard
```

The dashboard pins its time range to **Last 7 days**, which is correct
for the generated demo dataset.

> Deterministic IDs make re-running idempotent - it overwrites the
> same objects in place and never produces duplicates.

### Alternative: data views only

If you only want the three data views (e.g. to build visualisations
by hand), use the lighter script:

```powershell
python elk/setup_kibana.py
```

### The 5 panels

| # | Title                        | Chart type          | Index               |
|---|------------------------------|---------------------|---------------------|
| 1 | Alert Timeline (by severity) | Stacked bar         | `ir-alerts*`        |
| 2 | Top 10 Attacking IPs         | Table               | `ir-alerts*`        |
| 3 | Severity Breakdown           | Donut               | `ir-alerts*`        |
| 4 | ATT&CK Technique Frequency   | Horizontal bar      | `ir-alerts*`        |
| 5 | Playbook Runs by Status      | Stacked bar         | `ir-playbook-runs*` |

> ⚠️ **Time picker tip**: the demo dataset spans ~5 days. In the top-right
> time picker select **Last 7 days** — otherwise the default "Last 15
> minutes" will show zero events.

---

## Customising the dashboard

To tweak charts after the auto-build:

1. Open the dashboard → **Edit**
2. Click any panel → **Edit visualisation**
3. Change fields / chart type / filters in the aggregation editor
4. **Save and return**
5. Dashboard → **Save** (with "Store time with dashboard" if you change
   the default Last-7-days window)

## Re-exporting after customisation (for the portfolio)

If you made changes in the UI that you want to commit:

```powershell
# From PowerShell, export the dashboard + all dependencies to NDJSON:
$body = '{"objects":[{"type":"dashboard","id":"ir-automation-soc-dashboard"}],"includeReferencesDeep":true}'
Invoke-RestMethod `
  -Uri "http://localhost:5601/api/saved_objects/_export" `
  -Method Post `
  -Headers @{"kbn-xsrf"="true"; "Content-Type"="application/json"} `
  -Body $body `
  -OutFile "elk/exported_dashboard.ndjson"
```

The default `elk/exported_dashboard.ndjson` shipped in the repo is a
baseline snapshot created by `build_dashboard.py`. Anyone cloning can
re-import it in one command:

```powershell
python elk/setup_kibana.py --ndjson elk/exported_dashboard.ndjson
```

Take a screenshot of the dashboard and save it as
`docs/screenshots/kibana_dashboard.png` for the README.

---

## Teardown

```powershell
# stop but keep the ES data volume
docker compose -f elk/docker-compose.yml down

# full wipe (fresh demo next time)
docker compose -f elk/docker-compose.yml down -v
```

---

## Troubleshooting

| Symptom                                         | Fix                                                                  |
|-------------------------------------------------|----------------------------------------------------------------------|
| `elasticsearch: exited with code 137`           | OOM. Increase WSL2 memory in `~/.wslconfig` to ≥ 8 GB and restart WSL|
| Kibana stuck at "Kibana server is not ready"    | ES not healthy yet. Wait 30s, then `docker logs ir-kibana`           |
| `--ship-to-elk` says "cluster not reachable"    | Is port 9200 exposed? `Test-NetConnection localhost -Port 9200`      |
| Discover shows "No results found"               | Change the time picker to **Last 7 days** (demo data is multi-day)   |
| Index templates ignored                         | Delete any existing `ir-*` indices before re-shipping: `curl -X DELETE http://localhost:9200/ir-*` |
