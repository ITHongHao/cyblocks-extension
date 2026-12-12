# Scenario success check: reads a scenario.json's success_check and a finished run's actions.jsonl
# (+ optionally probes a live container) to decide scenario_result = {success, mechanism, evidence_sha256}.
# A scenario may declare both checks; success is true only if every declared check passes.
import hashlib
import json
import re
from pathlib import Path

from backend.experiment.records import read_jsonl
from backend.experiment.runs import RunPaths


def load_scenario(scenario_dir) -> dict:
    return json.loads((Path(scenario_dir) / "scenario.json").read_text())


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _attacker_output_match(run_dir, pattern) -> tuple:
    rx = re.compile(pattern)
    for a in read_jsonl(RunPaths(Path(run_dir)).actions):
        if a.get("actor_kind") != "attacker":
            continue
        text = a.get("output_excerpt") or ""
        m = rx.search(text)
        if m:
            return True, text
    return False, None


def docker_probe(container, command, runner=None) -> str:
    """Default probe: run `command` inside the (still running) container and return its output.
    A missing docker binary, container or a timeout yields "" so the check scores 'not succeeded'."""
    from backend.attack.blocks import exec_util
    try:
        _code, out, _timed_out = exec_util.run_in_container(container, command, runner=runner)
    except OSError:
        return ""
    return out or ""


def evaluate(scenario: dict, run_dir, probe=None) -> dict:
    """probe(container, command) -> output text; only used when container_probe is declared."""
    check = scenario.get("success_check") or {}
    mechanisms, evidence = [], None
    ok = True
    if check.get("attacker_output_regex"):
        matched, text = _attacker_output_match(run_dir, check["attacker_output_regex"])
        ok = ok and matched
        if matched:
            mechanisms.append("attacker_output")
            evidence = _sha(text)
    if check.get("container_probe"):
        if probe is None:
            ok = False
        else:
            p = check["container_probe"]
            out = probe(p["container"], p["command"]) or ""
            matched = bool(re.search(p["expect_regex"], out))
            ok = ok and matched
            if matched:
                mechanisms.append("container_probe")
                evidence = evidence or _sha(out)
    if not check:
        ok = False
    return {"success": ok, "mechanism": "+".join(mechanisms) or None, "evidence_sha256": evidence}


def evaluate_run(scenario_dir, run_dir, probe=None) -> dict:
    """Score a finished run and write it to the manifest. Call this while the environment is still up:
    a scenario with a container_probe is checked live (probe defaults to docker_probe)."""
    result = evaluate(load_scenario(scenario_dir), run_dir, probe or docker_probe)
    paths = RunPaths(Path(run_dir))
    if paths.manifest.exists():
        m = json.loads(paths.manifest.read_text())
        m["scenario_result"] = result
        paths.manifest.write_text(json.dumps(m, indent=2) + "\n")
    return result
