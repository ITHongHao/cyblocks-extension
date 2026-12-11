# B4: benign/attack overlap on shared feature types, per workload. Reads windows.csv (export.windows).
# Overlap of one feature = the share of attack-window values that fall inside the [min, max] range
# of that workload's benign-window values for the same feature (1.0 = fully indistinguishable on
# that feature alone). The headline number is the mean over features, per workload; the paper's claim
# is that this is higher for "realistic" than for "limited" (benign activity looks more like the attack).
import csv
import statistics
import sys
from collections import defaultdict

from backend.export.windows import FEATURES


def _read(path) -> list:
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def overlap_by_workload(windows_csv) -> dict:
    rows = _read(windows_csv)
    by_workload = defaultdict(lambda: {"attack": [], "benign": []})
    for r in rows:
        if r["label"] not in ("attack", "benign"):
            continue
        by_workload[r["workload"]][r["label"]].append(r)

    out = {}
    for workload, groups in by_workload.items():
        benign_ranges = {}
        for feat in FEATURES:
            vals = [float(r[feat]) for r in groups["benign"]]
            benign_ranges[feat] = (min(vals), max(vals)) if vals else None
        per_feature = {}
        for feat in FEATURES:
            rng = benign_ranges[feat]
            attack_vals = [float(r[feat]) for r in groups["attack"]]
            if not rng or not attack_vals:
                per_feature[feat] = None
                continue
            lo, hi = rng
            per_feature[feat] = round(sum(1 for v in attack_vals if lo <= v <= hi) / len(attack_vals), 4)
        scored = [v for v in per_feature.values() if v is not None]
        out[workload] = {"per_feature": per_feature, "mean_overlap": round(statistics.mean(scored), 4) if scored else None,
                         "n_attack_windows": len(groups["attack"]), "n_benign_windows": len(groups["benign"])}
    return out


if __name__ == "__main__":
    import json
    print(json.dumps(overlap_by_workload(sys.argv[1]), indent=1))
