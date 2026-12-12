# Headless single benign actor run (the full experiment orchestrator is backend.experiment.run):
#   uv run python -m backend.experiment.run_benign --env <env.json> --graph <graph.json>
#       [--actor-id ID] [--step-cap N] [--no-deploy]
# Deploys the environment (same api functions the IDE uses), creates a run dir + manifest, compiles the graph
# to compiled/<actor>.py, runs it with the benign run context, merges the action records, finalizes the
# manifest and prints the run directory as the last stdout line.
import argparse
import json
import sys
from pathlib import Path

from backend import api, common
from backend.compiler.dsl import to_dsl
from backend.experiment import context, records, runs
from backend.experiment.actors import actor_entry, default_actor_id, run_actor
from backend.experiment.manifest import Manifest, new_manifest
from backend.attack.mapper import run_mapper

ACTOR_KIND = "benign"


def run(raw_env, graph, *, actor_id=None, step_cap=None, deploy=True, base=None, echo=False) -> runs.RunPaths:
    dsl = to_dsl(raw_env)
    project = common.project_name_from_ide_dict(dsl)
    actor_id = runs.safe_actor_id(actor_id or default_actor_id(graph))
    paths = runs.create_run(project, base)
    common.write_json(paths.env_json, dsl)
    common.write_json(paths.graph(actor_id), graph)
    manifest = new_manifest(paths, project)
    actor = actor_entry(actor_id, graph, ACTOR_KIND)
    manifest.actors.append(actor)
    manifest.write(paths.manifest)
    try:
        if deploy:
            manifest.set_state("DEPLOYING")
            manifest.write(paths.manifest)
            state = api.do_deploy(raw_env) or {}
            for warning in state.get("warnings", []):    # services that did not start: warn, keep going
                sys.stderr.write(f"WARNING deploy: {warning}\n")
        script = run_mapper(paths.script(actor_id), graph, step_cap=step_cap)
        manifest.set_state("BENIGN_WARMUP")             # benign-only run: the actor runs in this phase
        actor["started_at"] = context.utc_now_iso()
        manifest.write(paths.manifest)
        env = context.actor_env(paths.root, actor_id, ACTOR_KIND, project)
        actor["exit_code"] = run_actor(script, env, paths.actor_log(actor_id), echo)
        actor["ended_at"] = context.utc_now_iso()
        manifest.set_state("POSTPROCESSING")
        records.merge_actions(paths)
        manifest.status = "completed" if actor["exit_code"] == 0 else "failed"
        if actor["exit_code"] != 0:
            manifest.error = f"actor {actor_id} exited with {actor['exit_code']}"
        manifest.set_state("COMPLETED" if manifest.status == "completed" else "FAILED")
    except BaseException as exc:
        manifest.status, manifest.error = "failed", f"{type(exc).__name__}: {exc}"
        manifest.set_state("FAILED")
        raise
    finally:
        manifest.ended_at = context.utc_now_iso()
        manifest.write(paths.manifest)
    return paths


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m backend.experiment.run_benign",
                                 description="Deploy an environment and run one benign agent graph in it.")
    ap.add_argument("--env", required=True, help="environment JSON (flat IDE export or DSL)")
    ap.add_argument("--graph", required=True, help="agent graph JSON (attack shape, e.g. a generator golden)")
    ap.add_argument("--actor-id", help="default: the graph's generator actor_id, else benign-<graph name>")
    ap.add_argument("--step-cap", type=int, help="bake a block-step cap into the script (default: CYBLOCKS_STEP_CAP)")
    ap.add_argument("--no-deploy", action="store_true", help="the environment is already deployed")
    a = ap.parse_args(argv)
    raw_env = json.loads(Path(a.env).read_text())
    graph = json.loads(Path(a.graph).read_text())
    paths = run(raw_env, graph, actor_id=a.actor_id, step_cap=a.step_cap, deploy=not a.no_deploy, echo=True)
    sys.stdout.write(f"{paths.root}\n")
    return 0 if Manifest.load(paths.manifest).status == "completed" else 1


if __name__ == "__main__":
    common.load_cyblocks_env()
    sys.exit(main())
