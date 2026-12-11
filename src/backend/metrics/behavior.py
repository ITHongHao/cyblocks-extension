# B2: behavioral statistics comparing scripted vs LLM benign actors, across one or more run dirs.
# Pure stdlib, no Docker. CLI: python -m backend.metrics.behavior <run_dir> [<run_dir> ...]
import json
import math
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

from backend.experiment.context import ns_from_iso
from backend.experiment.records import read_jsonl
from backend.experiment.runs import RunPaths

NETWORK_TOOLS = {"browse", "download", "ssh-command", "db-query", "curl", "mysql", "sshpass", "ssh", "nc", "hydra"}


def _mode_of(manifest: dict, actor_id: str) -> str | None:
    for a in manifest.get("actors", []):
        if a.get("actor_id") == actor_id and a.get("kind") == "benign":
            return a.get("mode")       # "scripted" | "agentic"
    return None


def _entropy(counts: Counter) -> float:
    total = sum(counts.values())
    if not total:
        return 0.0
    return -sum((n / total) * math.log2(n / total) for n in counts.values() if n)


def _quantile(sorted_vals: list, q: float) -> float:
    if not sorted_vals:
        return 0.0
    i = q * (len(sorted_vals) - 1)
    lo, hi = int(math.floor(i)), int(math.ceil(i))
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (i - lo)


def _actor_stats(records: list) -> dict:
    records = sorted(records, key=lambda r: r.get("started_at") or "")
    starts = [ns_from_iso(r["started_at"]) for r in records if r.get("started_at")]
    gaps = [(b - a) / 1e9 for a, b in zip(starts, starts[1:])]
    activities = Counter(r.get("activity") or r.get("tool") for r in records)
    network = sum(1 for r in records if (r.get("tool") or "") in NETWORK_TOOLS)
    rejected_or_failed = sum(1 for r in records if r.get("outcome") in ("rejected", "failure"))
    burst = None
    if len(gaps) >= 2 and statistics.mean(gaps):
        mean, sd = statistics.mean(gaps), statistics.pstdev(gaps)
        burst = (sd - mean) / (sd + mean) if (sd + mean) else 0.0
    return {
        "n_actions": len(records), "gap_median_s": statistics.median(gaps) if gaps else None,
        "gap_iqr_s": (_quantile(sorted(gaps), 0.75) - _quantile(sorted(gaps), 0.25)) if gaps else None,
        "burstiness": burst, "activity_entropy": _entropy(activities),
        "network_share": network / len(records) if records else 0.0,
        "failed_or_rejected_share": rejected_or_failed / len(records) if records else 0.0,
        "activity_sequence": tuple(r.get("activity") or r.get("tool") for r in records),
    }


def behavior_stats(run_dirs) -> dict:
    """Per mode ("scripted" | "agentic"): the mean of each per-actor stat, plus a cross-seed
    diversity score (the share of actors whose full activity sequence is not repeated by another)."""
    by_mode = defaultdict(list)
    for run_dir in run_dirs:
        paths = RunPaths(Path(run_dir))
        if not paths.manifest.exists():
            continue
        manifest = json.loads(paths.manifest.read_text())
        by_actor = defaultdict(list)
        for rec in read_jsonl(paths.actions):
            if rec.get("actor_kind") == "benign":
                by_actor[rec["actor_id"]].append(rec)
        for actor_id, records in by_actor.items():
            mode = _mode_of(manifest, actor_id)
            if mode:
                by_mode[mode].append(_actor_stats(records))

    out = {}
    for mode, actors in by_mode.items():
        seqs = Counter(a["activity_sequence"] for a in actors)
        numeric_keys = ("gap_median_s", "gap_iqr_s", "burstiness", "activity_entropy",
                        "network_share", "failed_or_rejected_share")
        means = {}
        for key in numeric_keys:
            vals = [a[key] for a in actors if a[key] is not None]
            means[key] = round(statistics.mean(vals), 4) if vals else None
        out[mode] = {**means, "n_actors": len(actors),
                    "sequence_diversity": round(sum(1 for a in actors if seqs[a["activity_sequence"]] == 1)
                                                / len(actors), 4) if actors else None}
    return out


if __name__ == "__main__":
    print(json.dumps(behavior_stats(sys.argv[1:]), indent=1))
