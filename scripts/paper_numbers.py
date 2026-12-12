"""Numbers in the paper that the other scripts do not print: success rates, attribution (A1, A2, A6),
uncertain-event share, benign behavior (B2), replay similarity (A9), the model comparison and the
dataset totals. Read-only on runs/.

Usage: uv run python scripts/paper_numbers.py [RUNS_DIR]

Detector scores, intervals, leakage, overlap and A2-A6 pass counts: scripts/robustness_checks.py.
"""
import collections
import json
import statistics
import sys
from pathlib import Path

from backend.export.windows import event_host
from backend.metrics.behavior import behavior_stats

SCENARIOS = {"cred_access": "cred-access", "db_exfil": "db-exfil", "web_exec": "web-exec"}
CAMPAIGNS = ("campaigns", "campaigns-extra")
MARKER = "/tmp/web_exec_marker"


def read_jsonl(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def cells(runs, folders=CAMPAIGNS):
    """(scenario, attacker, workload, run_dir) for every completed cell of the campaign manifests."""
    for folder in folders:
        for scenario, project in SCENARIOS.items():
            path = runs / folder / scenario / "campaign_manifest.json"
            if not path.exists():
                continue
            for cell_id, cell in sorted(json.loads(path.read_text())["cells"].items()):
                _, attacker, workload, _ = cell_id.split(".")
                if cell.get("status") == "completed":
                    yield scenario, attacker, workload, runs / project / "experiments" / cell["run_id"]


def succeeded(run_dir, scenario):
    """The stored success check, or for web-exec the marker write in telemetry: the original campaign
    never ran web-exec's live check."""
    result = json.loads((run_dir / "manifest.json").read_text()).get("scenario_result") or {}
    if result.get("success"):
        return True
    if scenario != "web_exec":
        return False
    return any(e["type"] == "file_write" and e.get("path") == MARKER
               for e in read_jsonl(run_dir / "telemetry" / "events.jsonl"))


def path_class(path):
    if not path:
        return None
    return path.rsplit("/", 1)[0] if "/" in path else path


def signature(events, skip_containers=()):
    """A9's set of (exe, event type, destination port, path class) tuples."""
    out = set()
    for e in events:
        if any(name in (event_host(e) or "") for name in skip_containers):
            continue
        dst = (e.get("net") or {}).get("dst") or ""
        out.add((e.get("exe"), e.get("type"), dst.split(":")[-1] if dst else None, path_class(e.get("path"))))
    return out


def jaccard(a, b):
    return len(a & b) / len(a | b) if a | b else 1.0


def uncertain_share(run_dir):
    """Share of events inside any attacker action window (+- 1 s / 2 s, as A5) labeled uncertain."""
    from backend.experiment.context import ns_from_iso
    windows = [(ns_from_iso(a["started_at"]) - 10**9, ns_from_iso(a["ended_at"]) + 2 * 10**9)
               for a in read_jsonl(run_dir / "actions.jsonl")
               if a.get("actor_kind") == "attacker" and a.get("started_at") and a.get("ended_at")]
    if not windows:
        return None
    labels = {r["event_id"]: r["label"] for r in read_jsonl(run_dir / "labels.jsonl")}
    inside = [labels.get(e["event_id"], "benign") for e in read_jsonl(run_dir / "telemetry" / "events.jsonl")
              if any(lo <= ns_from_iso(e["ts"]) <= hi for lo, hi in windows)]
    return inside.count("uncertain") / len(inside) if inside else None


def success_table(runs, folders, title):
    tally = collections.defaultdict(lambda: [0, 0])
    for scenario, attacker, _, run_dir in cells(runs, folders):
        cell = tally[(scenario, attacker)]
        cell[0] += succeeded(run_dir, scenario)
        cell[1] += 1
    print(f"success ({title}): successes/runs")
    for key, (won, total) in sorted(tally.items()):
        print(f"  {key[0]:12} {key[1]:9} {won}/{total}")


def attribution(runs):
    total = collections.Counter()
    for _, _, _, run_dir in cells(runs):
        for check in json.loads((run_dir / "quality.json").read_text())["checks"]:
            value = check.get("value") or {}
            if check["id"] == "A1":
                total.update({k: value.get(k, 0) for k in ("executed", "resolved", "ambiguous")})
            if check["id"] == "A2":
                total.update({"network_actions": value.get("network_actions", 0), "covered": value.get("covered", 0)})
            if check["id"] == "A6":
                total.update({"canaries": value.get("canaries", 0), "found": value.get("found", 0)})
    print("A1/A2/A6 totals:", dict(total))


def uncertain(runs):
    shares = collections.defaultdict(list)
    for scenario, attacker, _, run_dir in cells(runs):
        if attacker != "none" and (share := uncertain_share(run_dir)) is not None:
            shares[scenario].append(share)
    print("uncertain share of in-window events, mean over attacker-present runs:")
    for scenario, values in sorted(shares.items()):
        print(f"  {scenario:12} {statistics.mean(values):.3f} over {len(values)} runs")


def behavior(runs):
    stats = behavior_stats([run_dir for *_, run_dir in cells(runs)])
    print("B2:", json.dumps(stats, indent=1))


def replays(runs):
    by_scenario = collections.defaultdict(list)
    for manifest_path in sorted(runs.glob("*/experiments/*/manifest.json")):
        manifest = json.loads(manifest_path.read_text())
        if not manifest.get("replay_of"):
            continue
        replay = manifest_path.parent
        original = replay.parent / manifest["replay_of"]
        a, b = (read_jsonl(d / "telemetry" / "events.jsonl") for d in (original, replay))
        results = [json.loads((d / "manifest.json").read_text()).get("scenario_result") or {} for d in (original, replay)]
        same_hash = bool(results[1]) and results[0].get("evidence_sha256") == results[1].get("evidence_sha256")
        by_scenario[replay.parent.parent.name].append(
            (jaccard(signature(a), signature(b)),
             jaccard(signature(a, ("workstation",)), signature(b, ("workstation",))),
             bool(results[1].get("success")), same_hash, results[0].get("success")))
    print("A9 replays: similarity, similarity without the workstation, replay success, same hash as original")
    for scenario, rows in sorted(by_scenario.items()):
        for row in rows:
            print(f"  {scenario:12} {row[0]:.3f} {row[1]:.3f} success={row[2]} same_hash={row[3]} original_success={row[4]}")
        print(f"  {scenario:12} mean {statistics.mean(r[0] for r in rows):.3f} / {statistics.mean(r[1] for r in rows):.3f}")
    everything = [r for rows in by_scenario.values() for r in rows]
    if everything:
        print(f"  all {len(everything)}: mean {statistics.mean(r[0] for r in everything):.3f} / "
              f"{statistics.mean(r[1] for r in everything):.3f}")


def models(runs):
    for model_dir in sorted((runs / "model-bench").glob("*")):
        tally = collections.defaultdict(lambda: {"won": 0, "runs": 0, "actions": [], "silent": 0})
        for scenario, project in SCENARIOS.items():
            path = model_dir / "campaigns" / scenario / "campaign_manifest.json"
            if not path.exists():
                continue
            for cell in json.loads(path.read_text())["cells"].values():
                run_dir = model_dir / project / "experiments" / cell["run_id"]
                actions = sum(a.get("actor_kind") == "attacker" for a in read_jsonl(run_dir / "actions.jsonl"))
                row = tally[scenario]
                row["won"] += succeeded(run_dir, scenario)
                row["runs"] += 1
                row["actions"].append(actions)
                row["silent"] += actions == 0
        print(f"model {model_dir.name}:")
        for scenario, row in sorted(tally.items()):
            print(f"  {scenario:12} {row['won']}/{row['runs']} median_actions={statistics.median(row['actions'])} "
                  f"runs_with_no_action={row['silent']}")


def main(argv):
    runs = Path(argv[0] if argv else "runs")
    success_table(runs, ("campaigns",), "original 78-run campaign")
    success_table(runs, CAMPAIGNS, "all 234 runs")
    attribution(runs)
    uncertain(runs)
    behavior(runs)
    replays(runs)
    models(runs)


if __name__ == "__main__":
    main(sys.argv[1:])
