# Manual label audit.
#   python -m backend.labels.audit sample <run_dir> [--n 100] [--seed 1] [--rater2-share 0.3]
#       stratified sample over label x event type -> audit.jsonl (each line has blank verdict fields) + audit.md
#   python -m backend.labels.audit score <run_dir>
#       reads the filled audit.jsonl: verdict "ok"/"wrong" (rater 1) and, where present, verdict2 (rater 2)
#       -> % correct and Cohen's kappa on the double-rated lines
import argparse
import json
import random
from collections import defaultdict
from pathlib import Path

from backend.experiment.records import read_jsonl, write_jsonl


def sample(run_dir, n=100, seed=1, rater2_share=0.3) -> list:
    root = Path(run_dir)
    events = {e["event_id"]: e for e in read_jsonl(root / "telemetry" / "events.jsonl")}
    actions = {a["action_id"]: a for a in read_jsonl(root / "actions.jsonl")}
    strata = defaultdict(list)
    for lab in read_jsonl(root / "labels.jsonl"):
        strata[(lab["label"], events[lab["event_id"]]["type"])].append(lab)
    rng = random.Random(seed)
    picked = []
    keys = sorted(strata)
    while len(picked) < n and any(strata[k] for k in keys):
        for k in keys:                                   # round robin over strata
            if strata[k] and len(picked) < n:
                picked.append(strata[k].pop(rng.randrange(len(strata[k]))))
    rng.shuffle(picked)
    rows = []
    for i, lab in enumerate(picked):
        e = events[lab["event_id"]]
        rows.append({"label": lab, "event": e, "action": actions.get(lab["action_id"]),
                     "verdict": "", "verdict2": "" if i < n * rater2_share else None})
    write_jsonl(root / "audit.jsonl", rows)
    lines = ["# Label audit", "", 'Fill `verdict` ("ok" or "wrong") in audit.jsonl for each line; also `verdict2` where it is "".', ""]
    for i, r in enumerate(rows):
        e = r["event"]
        lines.append(f"{i}. {r['label']['label']} ({r['label']['basis']}) {e['type']} {e['container']} "
                     f"{e.get('exe')} {e.get('argv') or e.get('path') or e.get('net')}")
    (root / "audit.md").write_text("\n".join(lines) + "\n")
    return rows


def kappa(a: list, b: list) -> float:
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    pe = sum((a.count(c) / n) * (b.count(c) / n) for c in set(a) | set(b))
    return 1.0 if pe == 1 else (po - pe) / (1 - pe)


def score(run_dir) -> dict:
    rows = [r for r in read_jsonl(Path(run_dir) / "audit.jsonl") if r["verdict"]]
    out = {"rated": len(rows), "correct": sum(r["verdict"] == "ok" for r in rows) / len(rows) if rows else None}
    both = [r for r in rows if r.get("verdict2")]
    out["double_rated"] = len(both)
    out["kappa"] = kappa([r["verdict"] for r in both], [r["verdict2"] for r in both]) if both else None
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["sample", "score"])
    ap.add_argument("run_dir")
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--rater2-share", type=float, default=0.3)
    a = ap.parse_args(argv)
    if a.cmd == "sample":
        print(f"wrote {len(sample(a.run_dir, a.n, a.seed, a.rater2_share))} lines to audit.jsonl / audit.md")
    else:
        print(json.dumps(score(a.run_dir), indent=1))


if __name__ == "__main__":
    main()
