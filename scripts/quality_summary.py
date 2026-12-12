"""Quality-check totals (A1, A2) over the campaign cells listed in runs/campaigns/*/campaign_manifest.json.
Read-only. Usage: python scripts/quality_summary.py [RUNS_DIR]"""
import json
import sys
from pathlib import Path

runs = Path(sys.argv[1] if len(sys.argv) > 1 else "runs")
cells = executed = resolved = ambiguous = 0
a2_flags = []
for manifest in sorted(runs.glob("campaigns/*/campaign_manifest.json")):
    scenario = manifest.parent.name
    project = scenario.replace("_", "-")
    for cell_id, cell in json.loads(manifest.read_text())["cells"].items():
        q = runs / project / "experiments" / str(cell.get("run_id")) / "quality.json"
        if not q.exists():
            continue
        cells += 1
        for check in json.loads(q.read_text())["checks"]:
            v = check.get("value") or {}
            if check["id"] == "A1" and "resolved" in v:
                executed += v["executed"]; resolved += v["resolved"]; ambiguous += v["ambiguous"]
            if check["id"] == "A2" and check["status"] == "fail":
                a2_flags.append((cell_id, v))
print(f"{cells} campaign cells; A1: {resolved}/{executed} attacker actions resolved, {ambiguous} ambiguous")
print("A2 failures:", a2_flags or "none")
