# Actor helpers shared by the single-actor benign CLI (run_benign) and the experiment orchestrator:
# the default actor id of a graph, the manifest.actors entry, and running one compiled actor script.
import subprocess
import sys

from backend import common
from . import context, runs


def default_actor_id(graph) -> str:
    gen = graph.get("generator") or {}
    if gen.get("actor_id"):
        return gen["actor_id"]
    return "benign-" + common.slugify(graph.get("name") or "actor")


def graph_mode(graph) -> str:
    # scripted = a Human block in Script mode, or no LLM block at all; otherwise agentic
    blocks = graph.get("blocks_on_canvas", [])
    agents = {b.get("name") for b in blocks}
    scripted = any(b.get("name") == "Human" and (b.get("properties") or {}).get("mode") == "Script" for b in blocks)
    return "scripted" if scripted or "LLM" not in agents else "agentic"


def actor_entry(actor_id, graph, kind="benign") -> dict:
    gen = graph.get("generator")
    entry = {"actor_id": actor_id, "kind": kind, "mode": graph_mode(graph),
             "origin": "generated" if gen else "custom",
             "graph": f"inputs/{runs.safe_actor_id(actor_id)}.graph.json",
             "started_at": "", "ended_at": "", "exit_code": None}
    if gen:
        entry["generator"] = {k: gen.get(k) for k in ("version", "level", "seed")}
        entry["seed"] = gen.get("seed")
    return entry


def run_actor(script, env, log_path, echo=False) -> int:
    # Run an actor to completion: stdout of the actor, one ISO-timestamped line per output line
    # (optionally mirrored to our stderr). The orchestrator uses jobs.Job instead (input, terminate).
    with open(log_path, "a", encoding="utf-8") as log, \
            subprocess.Popen([sys.executable, "-u", str(script)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, env=env, cwd=common.REPO_ROOT) as proc:
        for line in proc.stdout:
            log.write(f"{context.utc_now_iso()} {line}")
            log.flush()
            if echo:
                sys.stderr.write(line)
        return proc.wait()
