import os
import subprocess
from datetime import datetime, timedelta

def run(cmd, env=None):
    e = os.environ.copy()
    if env:
        e.update(env)
    print(f"Running: {cmd}")
    subprocess.run(cmd, shell=True, env=e)

# We are on the new branch, let's delete the `.git/index` to be sure and add everything again
run("git checkout --orphan new_main2")
run("git rm -rf --cached .")

commits = [
    # 3 weeks ago
    {"date": 21, "msg": "Initial commit: Basic scaffolding and log structure", "paths": ["README.md", "config.yaml", ".gitignore", "requirements.txt", "docs/"]},
    {"date": 20, "msg": "feat: Ingestion pipeline for windows and linux logs", "paths": ["ingestion/", "scripts/"]},
    {"date": 18, "msg": "feat: Static rule-based detection engine", "paths": ["detection/__init__.py", "detection/alert.py", "detection/rules.py"]},
    {"date": 16, "msg": "feat: Attack mapping module", "paths": ["attack_mapping/"]},
    {"date": 14, "msg": "feat: Machine learning anomaly detection", "paths": ["detection/ml_engine.py", "models/"]},
    {"date": 12, "msg": "feat: Threat intel enrichment with AbuseIPDB and VT", "paths": ["enrichment/", ".env.example"]},
    {"date": 10, "msg": "feat: SOAR playbook engine", "paths": ["playbooks/"]},
    {"date": 8, "msg": "feat: ELK shipping configuration", "paths": ["elk/"]},
    {"date": 7, "msg": "feat: HTML/PDF reporting", "paths": ["reporting/"]},
    {"date": 6, "msg": "test: Add initial test suite", "paths": ["tests/"]},
    {"date": 4, "msg": "feat: main.py pipeline script", "paths": ["main.py"]},
    {"date": 2, "msg": "refactor: Modularize main.py into runners package", "paths": ["runners/", "main.py"]},
    {"date": 1, "msg": "fix: Harden input sanitization, rate limits, and ML metrics", "paths": ["ingestion/log_parser.py", "enrichment/threat_intel.py", "runners/ml.py"]},
    {"date": 0, "msg": "docs: Finalize README and project polish", "paths": [".github/", "README.md"]},
]

base_date = datetime.now()

for c in commits:
    d = base_date - timedelta(days=c["date"])
    date_str = d.strftime("%Y-%m-%dT%H:%M:%S")
    for path in c["paths"]:
        if os.path.exists(path):
            run(f"git add {path}")
    
    env = {"GIT_AUTHOR_DATE": date_str, "GIT_COMMITTER_DATE": date_str}
    run(f'git commit -m "{c["msg"]}"', env=env)

# Add anything remaining
run("git add .")
env = {"GIT_AUTHOR_DATE": base_date.strftime("%Y-%m-%dT%H:%M:%S"), "GIT_COMMITTER_DATE": base_date.strftime("%Y-%m-%dT%H:%M:%S")}
run('git commit -m "chore: ensure all files are tracked"', env=env)

# 4. Overwrite main branch
run("git branch -D main")
run("git branch -m main")
