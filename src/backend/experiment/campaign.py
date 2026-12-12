# Campaign runner (S7): expands a campaign.json into the condition matrix, runs each cell through
# the existing orchestrator, and writes a resumable campaign_manifest.json (cell -> status/run_id/error).
# Contract: project-context/plan/contracts.md "campaign". Re-running always resumes: the manifest is
# read first and any cell already "completed" is skipped.
import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from backend import common

SCENARIOS_DIR = Path(__file__).resolve().parents[1] / "scenarios"
DEFAULT_TIMEOUT_S = 3600.0


def load_campaign(path) -> dict:
    return json.loads(Path(path).read_text())


def _seed(scenario, attacker, workload, rep) -> int:
    text = f"{scenario}|{attacker}|{workload}|{rep}"
    return int(hashlib.sha256(text.encode("utf-8")).hexdigest()[:8], 16)


def expand_cells(campaign: dict) -> list[dict]:
    scenarios = campaign["scenarios"]
    attackers = campaign.get("attackers", ["fixed", "adaptive"])
    workloads = campaign.get("workloads", ["limited", "realistic"])
    reps = int(campaign.get("reps", 5))
    controls_reps = int(campaign.get("controls_reps", 3))
    cells = []
    for scenario in scenarios:
        for attacker in attackers:
            for workload in workloads:
                for rep in range(reps):
                    cells.append({"cell_id": f"{scenario}.{attacker}.{workload}.{rep}", "scenario": scenario,
                                 "attacker": attacker, "workload": workload, "rep": rep,
                                 "seed": _seed(scenario, attacker, workload, rep)})
        for workload in workloads:
            for rep in range(controls_reps):
                cells.append({"cell_id": f"{scenario}.none.{workload}.{rep}", "scenario": scenario,
                             "attacker": "none", "workload": workload, "rep": rep,
                             "seed": _seed(scenario, "none", workload, rep)})
    return cells


class Deps:
    """Side effects beyond the orchestrator: loading a scenario bundle, the (currently stubbed) benign
    workload generator, and the indirection point for starting an experiment, so tests can fake it."""

    def __init__(self, scenarios_dir=None):
        self.scenarios_dir = Path(scenarios_dir or SCENARIOS_DIR)

    def load_scenario(self, name) -> dict:
        d = self.scenarios_dir / name
        return {
            "env": json.loads((d / "env.canvas.json").read_text()),
            "scenario_json": json.loads((d / "scenario.json").read_text()),
            "fixed_graph": json.loads((d / "fixed.graph.json").read_text()),
            "adaptive_graph": json.loads((d / "adaptive.graph.json").read_text()),
        }

    def benign_graphs(self, env, workload, seed) -> list:
        # workload is "limited" or "realistic", exactly the generator's own `level` values. Each
        # generated item carries the real agent graph under "attack"; the orchestrator wants
        # {"actor_id", "graph"} per benign actor.
        from backend.benign import generator
        items = generator.generate(env, level=workload, seed=seed)["graphs"]
        return [{"actor_id": g["actor_id"], "graph": g["attack"]} for g in items]

    def probe(self, container, command) -> str:
        from backend.scenarios import check
        return check.docker_probe(container, command)

    def start_experiment(self, env, attacker=None, benign=(), schedule=None, reset_env=False, deps=None):
        from backend.experiment import orchestrator
        return orchestrator.start_experiment(env, attacker=attacker, benign=benign, schedule=schedule,
                                             reset_env=reset_env, deps=deps)


def run_cell(cell: dict, scenario_bundle: dict, deps: "Deps", out_dir, timeout_s=DEFAULT_TIMEOUT_S,
            schedule=None) -> dict:
    attacker_kind = cell["attacker"]
    if attacker_kind == "none":
        attacker = None
    elif attacker_kind == "fixed":
        attacker = scenario_bundle["fixed_graph"]
    elif attacker_kind == "adaptive":
        attacker = scenario_bundle["adaptive_graph"]
    else:
        raise ValueError(f"unknown attacker kind {attacker_kind!r}")
    benign = deps.benign_graphs(scenario_bundle["env"], cell["workload"], cell["seed"])

    exp = deps.start_experiment(scenario_bundle["env"], attacker=attacker, benign=benign, schedule=schedule,
                               reset_env=True, deps=None)
    exp.wait(timeout_s)
    run_id = exp.run_id
    paths = exp.paths

    from backend.experiment.manifest import Manifest
    manifest = Manifest.load(paths.manifest)
    manifest.scenario = cell["scenario"]
    manifest.condition = {"attacker": attacker_kind, "workload": cell["workload"]}
    manifest.write(paths.manifest)

    if attacker is not None:
        from backend.scenarios import check
        scenario_dir = Path(deps.scenarios_dir) / cell["scenario"]
        check.evaluate_run(scenario_dir, paths.root, probe=deps.probe)

    status = "completed" if manifest.status == "completed" else "failed"
    return {"status": status, "run_id": run_id, "error": manifest.error or ""}


def _atomic_write_json(path: Path, data: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    os.replace(tmp, path)


class CampaignRunner:
    def __init__(self, campaign_path, out_dir, deps=None):
        self.campaign_path = Path(campaign_path)
        self.campaign = load_campaign(self.campaign_path)
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.manifest_path = self.out_dir / "campaign_manifest.json"
        self.deps = deps or Deps()
        self.manifest = self.load_or_init_manifest()

    def load_or_init_manifest(self) -> dict:
        if self.manifest_path.exists():
            return json.loads(self.manifest_path.read_text())
        return {"name": self.campaign.get("name", ""), "cells": {}}

    def _save(self) -> None:
        _atomic_write_json(self.manifest_path, self.manifest)

    def run(self, stop_event=None) -> dict:
        cells = expand_cells(self.campaign)
        cfg_schedule = dict(self.campaign.get("schedule") or {})
        timeout_s = float(cfg_schedule.pop("timeout_s", DEFAULT_TIMEOUT_S))
        bundles = {}
        for cell in cells:
            if stop_event is not None and stop_event.is_set():
                break
            existing = self.manifest["cells"].get(cell["cell_id"])
            if existing and existing.get("status") == "completed":
                continue
            self.manifest["cells"][cell["cell_id"]] = {"status": "running", "run_id": None, "error": None}
            self._save()
            try:
                if cell["scenario"] not in bundles:
                    bundles[cell["scenario"]] = self.deps.load_scenario(cell["scenario"])
                result = run_cell(cell, bundles[cell["scenario"]], self.deps, self.out_dir, timeout_s=timeout_s,
                                  schedule=cfg_schedule or None)
                self.manifest["cells"][cell["cell_id"]] = {"status": result["status"], "run_id": result["run_id"],
                                                           "error": result.get("error") or None}
            except Exception as exc:
                self.manifest["cells"][cell["cell_id"]] = {"status": "failed", "run_id": None,
                                                           "error": f"{type(exc).__name__}: {exc}"}
            self._save()
            entry = self.manifest["cells"][cell["cell_id"]]
            print(f"{cell['cell_id']}: {entry['status']} (run_id={entry['run_id']})")
        return self.manifest


def _counts_by_status(manifest: dict) -> dict:
    counts = {}
    for entry in manifest["cells"].values():
        counts[entry["status"]] = counts.get(entry["status"], 0) + 1
    return counts


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run (or resume) a campaign.")
    parser.add_argument("campaign_path")
    parser.add_argument("--out", required=True)
    parser.add_argument("--resume", action="store_true",
                        help="accepted for clarity; running always resumes since the manifest is read first")
    args = parser.parse_args(argv)
    runner = CampaignRunner(args.campaign_path, args.out)
    manifest = runner.run()
    counts = _counts_by_status(manifest)
    print("totals: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    return 0


if __name__ == "__main__":
    common.load_cyblocks_env()
    sys.exit(main())
