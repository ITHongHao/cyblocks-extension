"""Extra campaign repetitions (mixed reps 5-14, control reps 3-8), ordered by repetition across the
three scenarios so that stopping early leaves a balanced set. Resumable: completed cells are skipped.

  uv run python scripts/run_extra_campaign.py trial     # fixed + adaptive realistic rep 5 per scenario
  uv run python scripts/run_extra_campaign.py <cell_id> # one cell, e.g. cred_access.fixed.limited.5
  uv run python scripts/run_extra_campaign.py all

Writes runs/campaigns-extra/<scenario>/campaign_manifest.json; experiment folders go to runs/<project>/.
"""
import json
import sys
from pathlib import Path

from backend import common
from backend.experiment import campaign as c

RUNS = common.REPO_ROOT / "runs"
HERE = RUNS / "campaigns-extra"
SCENARIOS = ("cred_access", "db_exfil", "web_exec")
MAX_BAD_IN_A_ROW = 3
expand = c.expand_cells


def problems(scenario, entry, cell):
    if entry["status"] != "completed":
        return [f"status {entry['status']}: {entry['error']}"]
    run = RUNS / scenario.replace("_", "-") / "experiments" / entry["run_id"]
    actions = [json.loads(line) for line in (run / "actions.jsonl").read_text().splitlines()]
    seen = {(a["actor_kind"], a.get("decided_by")) for a in actions}
    found = []
    if cell["attacker"] != "none" and not any(k == "attacker" for k, _ in seen):
        found.append("no attacker action")
    if cell["attacker"] == "adaptive" and ("attacker", "llm") not in seen:
        found.append("no LLM attacker action")
    if not any(k == "benign" for k, _ in seen):
        found.append("no benign action")
    if cell["workload"] == "realistic" and ("benign", "llm") not in seen:
        found.append("no LLM benign action")
    checks = json.loads((run / "quality.json").read_text())["checks"]
    failed = [k["id"] for k in checks if k["status"] == "fail"]
    if set(failed) - {"A2"}:
        found.append(f"quality fail {failed}")
    success = (json.loads((run / "manifest.json").read_text()).get("scenario_result") or {}).get("success")
    if cell["attacker"] == "fixed" and not success:
        found.append("fixed script did not succeed")
    return found


def config(scenario):
    base = json.loads((common.REPO_ROOT / "campaigns" / f"{scenario}.json").read_text())
    base.update(name=base["name"].replace("-full", "-extra"), reps=15, controls_reps=9)
    return base


def run_one(scenario, cell):
    HERE.mkdir(parents=True, exist_ok=True)
    (HERE / f"{scenario}.json").write_text(json.dumps(config(scenario), indent=2) + "\n")
    out = HERE / scenario
    done = out / "campaign_manifest.json"
    if done.exists() and json.loads(done.read_text())["cells"].get(cell["cell_id"], {}).get("status") == "completed":
        return None
    c.expand_cells = lambda cfg: [cell]
    manifest = c.CampaignRunner(HERE / f"{scenario}.json", out).run()
    entry = manifest["cells"][cell["cell_id"]]
    found = problems(scenario, entry, cell)
    result = ""
    if entry["run_id"] and cell["attacker"] != "none":
        path = RUNS / scenario.replace("_", "-") / "experiments" / entry["run_id"] / "manifest.json"
        result = f" success={(json.loads(path.read_text()).get('scenario_result') or {}).get('success')}"
    print(f"CHECK {cell['cell_id']} {entry['run_id']}{result} {'; '.join(found) or 'ok'}", flush=True)
    return found


def plan(mode):
    cells = {s: {x["cell_id"]: x for x in expand(config(s))} for s in SCENARIOS}
    if mode == "trial":
        return [(s, cells[s][f"{s}.{a}.realistic.5"]) for s in SCENARIOS for a in ("fixed", "adaptive")]
    order = []
    for block in range(10):
        for s in SCENARIOS:
            order += [(s, x) for x in cells[s].values()
                      if x["rep"] == (3 + block if x["attacker"] == "none" else 5 + block)
                      and (x["attacker"] != "none" or block < 6)]
    if mode == "all":
        return order
    one = [(s, x) for s, x in order if x["cell_id"] == mode]
    if not one:
        sys.exit(f"not a new cell: {mode}")
    return one


def main(mode):
    order = plan(mode)
    print(f"{mode}: {len(order)} cells", flush=True)
    bad = 0
    for scenario, cell in order:
        found = run_one(scenario, cell)
        if found is None:
            continue
        bad = bad + 1 if found else 0
        if bad >= MAX_BAD_IN_A_ROW:
            print(f"STOP: {bad} unhealthy runs in a row", flush=True)
            return 1
    print("DONE", flush=True)
    return 0


if __name__ == "__main__":
    common.load_cyblocks_env()
    sys.exit(main(sys.argv[1]))
