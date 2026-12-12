"""Run the adaptive-attacker cells (reps 0-4, same seeds as the original campaign) under other models.

  uv run python scripts/model_benchmark.py <model> [<model> ...]   # in the order given

The model replaces LLM_MODEL for both the attacker and the LLM-driven benign users. Everything is
written under runs/model-bench/<model>/, which the dataset export does not read. Resumable.
"""
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

from backend import common
from backend.experiment import orchestrator

spec = importlib.util.spec_from_file_location("run_extra_campaign", Path(__file__).with_name("run_extra_campaign.py"))
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)
c = driver.c
MAX_SILENT_IN_A_ROW = 3


def base_dir(model):
    return common.REPO_ROOT / "runs" / "model-bench" / re.sub(r"[^A-Za-z0-9._-]+", "-", model)


class BenchDeps(c.Deps):
    def __init__(self, base):
        super().__init__()
        self.base = base

    def start_experiment(self, env, attacker=None, benign=(), schedule=None, reset_env=False, deps=None):
        return orchestrator.start_experiment(env, attacker=attacker, benign=benign, schedule=schedule,
                                             reset_env=reset_env, deps=orchestrator.Deps(runs_base=self.base))


def plan():
    cells = {s: c.expand_cells(driver.config(s)) for s in driver.SCENARIOS}
    return [(s, x) for rep in range(5) for s in driver.SCENARIOS for x in cells[s]
            if x["attacker"] == "adaptive" and x["rep"] == rep]


def endpoint_dead(seen):
    """A model that acts badly is a result; no LLM-decided action at all looks like a broken endpoint."""
    return not any(decided == "llm" for _, decided in seen)


def run_one(model, scenario, cell):
    """Run one cell unless done. Returns True if it looks like the endpoint is dead, None if skipped."""
    base = base_dir(model)
    out = base / "campaigns" / scenario
    done = out / "campaign_manifest.json"
    if done.exists() and json.loads(done.read_text())["cells"].get(cell["cell_id"], {}).get("status") == "completed":
        return None
    out.mkdir(parents=True, exist_ok=True)
    config = base / "campaigns" / f"{scenario}.json"
    config.write_text(json.dumps(driver.config(scenario), indent=2) + "\n")
    c.expand_cells, original = (lambda cfg: [cell]), c.expand_cells
    try:
        manifest = c.CampaignRunner(config, out, deps=BenchDeps(base)).run()
    finally:
        c.expand_cells = original
    entry = manifest["cells"][cell["cell_id"]]
    seen, success = [], None
    if entry["run_id"]:
        run = base / scenario.replace("_", "-") / "experiments" / entry["run_id"]
        if (run / "actions.jsonl").exists():
            actions = [json.loads(line) for line in (run / "actions.jsonl").read_text().splitlines()]
            seen = [(a["actor_kind"], a.get("decided_by")) for a in actions]
        success = (json.loads((run / "manifest.json").read_text()).get("scenario_result") or {}).get("success")
    attacker = sum(kind == "attacker" for kind, _ in seen)
    print(f"BENCH {model} {cell['cell_id']} {entry['status']} success={success} attacker_actions={attacker}",
          flush=True)
    return entry["status"] != "completed" or endpoint_dead(seen)


def main(models):
    for model in models:
        os.environ["LLM_MODEL"] = model
        silent = 0
        for scenario, cell in plan():
            dead = run_one(model, scenario, cell)
            if dead is None:
                continue
            silent = silent + 1 if dead else 0
            if silent >= MAX_SILENT_IN_A_ROW:
                print(f"STOP {model}: {silent} runs in a row without an LLM action", flush=True)
                break
    print("DONE", flush=True)
    return 0


if __name__ == "__main__":
    common.load_cyblocks_env()
    sys.exit(main(sys.argv[1:]))
