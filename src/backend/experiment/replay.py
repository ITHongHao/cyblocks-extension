# Replay (S7 / A9): re-execute a finished run's recorded attacker actions, in order and roughly at
# their original pacing, through a fresh deployment of the same env -- no LLM calls. Used to check
# that a fixed-script run reproduces its success outcome (A9 replay consistency).
import argparse
import json
import sys
from pathlib import Path

from backend import common
from backend.experiment import orchestrator
from backend.experiment.context import parse_iso
from backend.experiment.manifest import Manifest
from backend.experiment.records import read_jsonl
from backend.experiment.runs import RunPaths
from backend.scenarios import check


def _replayable_actions(run_dir) -> list[dict]:
    paths = RunPaths(Path(run_dir))
    actions = [a for a in read_jsonl(paths.actions)
               if a.get("actor_kind") == "attacker" and a.get("outcome") != "rejected"]
    actions.sort(key=lambda a: a.get("started_at") or "")
    return actions


def _offsets(actions: list[dict]) -> list[float]:
    if not actions:
        return []
    t0 = parse_iso(actions[0]["started_at"])
    return [(parse_iso(a["started_at"]) - t0).total_seconds() for a in actions]


def build_replay_graph(actions: list[dict]) -> dict:
    """A deterministic Human Script-mode attacker graph: Start->Choice->Human(Script)->DataFile->
    Executor->Stop, one Action block per distinct tool, steps replaying the recorded tool/args at
    (roughly) the original pacing. delay_s per step is the gap from the previous step; the first
    step's delay_s is its own offset from the run's start (= 0, since offsets are measured from the
    first action)."""
    offsets = _offsets(actions)
    steps = []
    for i, (action, offset) in enumerate(zip(actions, offsets)):
        delay = offset if i == 0 else offset - offsets[i - 1]
        steps.append({"tool": action.get("tool"), "args": action.get("args") or "", "delay_s": max(0.0, delay)})

    tools = sorted({s["tool"] for s in steps})
    action_blocks = [{"id": f"action-{tool}", "name": "Action", "properties": {"tool": tool}} for tool in tools]
    data_connections = [{"from": b["id"], "to": "choice", "access": "write"} for b in action_blocks]
    data_connections += [
        {"from": "choice", "to": "human", "access": "write"},
        {"from": "human", "to": "datafile", "access": "write"},
        {"from": "datafile", "to": "executor", "access": "read"},
        {"from": "executor", "to": "datafile", "access": "write"},
    ]
    return {
        "name": "replay",
        "start": "start",
        "blocks_on_canvas": [
            {"id": "start", "name": "Start", "properties": {}},
            {"id": "choice", "name": "Choice", "properties": {"name": "tools"}},
            {"id": "human", "name": "Human", "properties": {
                "name": "replay", "mode": "Script", "seed": 0, "jitter_s": 0, "repeat": 1,
                "steps": json.dumps(steps),
            }},
            {"id": "datafile", "name": "DataFile", "properties": {"name": "transcript", "format": "text"}},
            {"id": "executor", "name": "Executor", "properties": {"container": "", "host": "", "user": ""}},
            {"id": "stop", "name": "Stop", "properties": {}},
            *action_blocks,
        ],
        "control_connections": [
            {"from": "start", "to": "human", "label": "next"},
            {"from": "human", "to": "executor", "label": "next"},
            {"from": "human", "to": "stop", "label": "done"},
            {"from": "executor", "to": "human", "label": "next"},
        ],
        "data_connections": data_connections,
    }


def _run_experiment(env, attacker, deps):
    # `deps` is normally orchestrator.Deps (the real side effects) reused as-is; a test fake can
    # instead provide its own `.start_experiment(...)` to avoid touching the real orchestrator.
    if deps is not None and hasattr(deps, "start_experiment"):
        return deps.start_experiment(env, attacker=attacker, benign=[], reset_env=True)
    return orchestrator.start_experiment(env, attacker=attacker, benign=[], reset_env=True, deps=deps)


def replay_run(run_dir, scenario_dir, deps=None, out_dir=None) -> dict:
    run_dir = Path(run_dir)
    original_paths = RunPaths(run_dir)
    env = json.loads((original_paths.inputs / "env.json").read_text())
    original_run_id = original_paths.run_id

    actions = _replayable_actions(run_dir)
    replay_graph = build_replay_graph(actions)

    if deps is None and out_dir is not None:
        deps = orchestrator.Deps(runs_base=Path(out_dir))
    exp = _run_experiment(env, replay_graph, deps)
    exp.wait(None)
    new_paths = exp.paths

    manifest = Manifest.load(new_paths.manifest)
    manifest.replay_of = original_run_id
    manifest.write(new_paths.manifest)

    result = check.evaluate_run(scenario_dir, new_paths.root, probe=getattr(deps, "probe", None))
    return {"run_id": exp.run_id, "replay_of": original_run_id, "scenario_result": result}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Replay a finished run's recorded attacker actions.")
    parser.add_argument("run_dir")
    parser.add_argument("scenario_dir")
    parser.add_argument("--out", dest="out_dir", default=None)
    args = parser.parse_args(argv)
    result = replay_run(args.run_dir, args.scenario_dir, out_dir=args.out_dir)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    common.load_cyblocks_env()
    sys.exit(main())
