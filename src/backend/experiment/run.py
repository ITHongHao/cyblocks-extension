# Headless experiment run:
#   uv run python -m backend.experiment.run --env <env.json> [--attacker <graph>] --benign <graph> [--benign ...]
#       [--warmup 60 --cooldown 30 --max-duration 900] [--reset-env] [--no-canaries]
# Prints each state change ("[experiment] <STATE>") and warnings (stderr); the run directory is the last stdout
# line. Exit code 0 only when the run ends COMPLETED. Ctrl-C (SIGINT) or SIGTERM stops the run cleanly.
import argparse
import json
import signal
import sys
from pathlib import Path

from backend import common
from . import orchestrator


def _load(path):
    return json.loads(Path(path).read_text())


def main(argv=None, deps=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m backend.experiment.run",
                                 description="Deploy an environment and run benign actors (and an attacker) in it "
                                             "with telemetry; writes a run directory with a quality report.")
    ap.add_argument("--env", required=True, help="environment JSON (flat IDE export or DSL)")
    ap.add_argument("--attacker", help="attacker agent graph JSON (omit for a benign-only run)")
    ap.add_argument("--benign", action="append", default=[], help="benign agent graph JSON (repeatable)")
    ap.add_argument("--warmup", type=float, default=orchestrator.DEFAULT_SCHEDULE["benign_warmup_s"],
                    help="seconds benign actors run before the attacker starts")
    ap.add_argument("--cooldown", type=float, default=orchestrator.DEFAULT_SCHEDULE["cooldown_s"],
                    help="seconds benign actors keep running after the attack")
    ap.add_argument("--max-duration", type=float, default=orchestrator.DEFAULT_SCHEDULE["max_duration_s"],
                    help="cap in seconds on the attack (or, benign-only, on the wait for benign actors)")
    ap.add_argument("--reset-env", action="store_true", help="compose down (and remove the attacker) before deploy")
    ap.add_argument("--no-canaries", action="store_true", help="do not run A6 canary actions")
    a = ap.parse_args(argv)
    if not a.benign and not a.attacker:
        ap.error("give at least one --benign or --attacker graph")

    def on_event(kind, value):
        if kind == "state":
            print(f"[experiment] {value}", flush=True)
        else:
            print(f"WARNING {value}", file=sys.stderr, flush=True)

    exp = orchestrator.start_experiment(
        _load(a.env), attacker=_load(a.attacker) if a.attacker else None, benign=[_load(p) for p in a.benign],
        schedule={"benign_warmup_s": a.warmup, "cooldown_s": a.cooldown, "max_duration_s": a.max_duration},
        reset_env=a.reset_env, canaries=not a.no_canaries, deps=deps, on_event=on_event)
    print(f"[experiment] run {exp.run_id} in {exp.paths.root}", flush=True)

    def interrupt(_sig, _frame):
        print("[experiment] stop requested", file=sys.stderr, flush=True)
        exp.stop()

    previous = {sig: signal.signal(sig, interrupt) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        while not exp.wait(0.5):
            pass
    finally:
        for sig, handler in previous.items():
            if handler is not None:
                signal.signal(sig, handler)
    if exp.manifest.error:
        print(f"error: {exp.manifest.error}", file=sys.stderr)
    print(exp.paths.root, flush=True)
    return 0 if exp.state == "COMPLETED" else 1


if __name__ == "__main__":
    common.load_cyblocks_env()
    sys.exit(main())
