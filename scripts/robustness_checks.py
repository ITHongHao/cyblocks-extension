"""Robustness numbers for the paper: seed ranges, run-level intervals, benign-only control FPR,
per-scenario overlap and data-quality check counts. Read-only; prints to stdout.

Usage: uv run python scripts/robustness_checks.py [WINDOWS_CSV] [RUNS_DIR]
"""
import collections
import csv
import json
import re
import sys
import tempfile
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier

from backend.eval import run as ev
from backend.metrics.overlap import overlap_by_workload

SEEDS = range(30)
CAMPAIGNS = ("campaigns", "campaigns-extra")
SCENARIOS = {"cred_access": "cred-access", "db_exfil": "db-exfil", "web_exec": "web-exec"}


def seeded(seed):
    def predict(Xtr, ytr, Xte):
        model = RandomForestClassifier(n_estimators=100, random_state=seed)
        return model.fit(Xtr, ytr).predict(Xte).astype(bool)
    return predict


def detector(rows):
    folds = sorted({r["scenario"] for r in rows})
    held_out, control = collections.defaultdict(list), collections.defaultdict(list)
    for seed in SEEDS:
        predict = seeded(seed)
        for cond in ev.CONDITIONS:
            scores, alarms = [], []
            for fold in folds:
                train = [r for r in rows if r["scenario"] != fold and (r["attacker"], r["workload"]) == cond]
                test = [r for r in rows if r["scenario"] == fold and (r["attacker"], r["workload"]) == ev.TEST_COND]
                ctrl = [r for r in rows if r["scenario"] == fold and r["attacker"] == "none"]
                Xtr, ytr = ev.xy(train)
                Xte, yte = ev.xy(test)
                Xc, _ = ev.xy(ctrl)
                pred = predict(Xtr, ytr, np.vstack([Xte, Xc]))
                p, r, fpr = ev.scores(yte, pred[: len(yte)])
                scores.append((p, r, fpr, (r + 1 - fpr) / 2))
                alarms.append(pred[len(yte):].mean())
            held_out[cond].append(np.mean(scores, axis=0))
            control[cond].append(np.mean(alarms))
    held_out = {c: np.array(v) for c, v in held_out.items()}
    control = {c: np.array(v) for c, v in control.items()}

    n = len(SEEDS)
    print(f"held-out test set, mean [min, max] over {n} seeds")
    for cond, v in held_out.items():
        cells = " ".join(f"{name}={v[:, i].mean():.3f}[{v[:, i].min():.3f},{v[:, i].max():.3f}]"
                         for i, name in enumerate(("precision", "recall", "fpr", "bal_acc")))
        print(f"  {'_'.join(cond):19} {cells}")
    for w in ("limited", "realistic"):
        for f in ("limited", "realistic"):
            a, b = held_out[("adaptive", w)], held_out[("fixed", f)]
            print(f"  adaptive_{w} beats fixed_{f}: FPR in {(a[:, 2] < b[:, 2] - 1e-9).sum()}/{n} seeds, "
                  f"precision in {(a[:, 0] > b[:, 0] + 1e-9).sum()}/{n}")
    ctrl_n = sum(r["attacker"] == "none" for r in rows)
    print(f"benign-only control FPR ({ctrl_n} windows), mean [min, max]")
    for cond, v in control.items():
        print(f"  {'_'.join(cond):19} {v.mean():.3f} [{v.min():.3f},{v.max():.3f}]")


def bootstrap(folds, n=2000, seed=0):
    """Resample whole runs (windows of one run are not independent) within each held-out fold.
    folds: per fold, a list of (y, {condition: predictions}) per run. Returns, per condition, an
    (n, 2) array of (FPR, balanced accuracy), each averaged over folds."""
    rng = np.random.default_rng(seed)
    conds = list(folds[0][0][1])
    out = {c: np.zeros((n, 2)) for c in conds}
    for fold in folds:
        pick = rng.integers(len(fold), size=(n, len(fold)))
        for cond in conds:
            counts = np.array([[(p[cond] & y).sum(), y.sum(), (p[cond] & ~y).sum(), (~y).sum()]
                               for y, p in fold])
            tp, pos, fp, neg = counts[pick].sum(axis=1).T
            with np.errstate(invalid="ignore"):
                fpr, recall = fp / neg, tp / pos
            out[cond] += np.column_stack([fpr, (recall + 1 - fpr) / 2]) / len(folds)
    return out


def intervals(rows, n=2000):
    """95% percentile intervals over runs, models trained with seed 0 as in the paper's table."""
    predict = seeded(0)
    scenarios = sorted({r["scenario"] for r in rows})
    for title, wanted in (("held-out test set", lambda r: (r["attacker"], r["workload"]) == ev.TEST_COND),
                          ("benign-only controls", lambda r: r["attacker"] == "none")):
        folds = []
        for held in scenarios:
            test = [r for r in rows if r["scenario"] == held and wanted(r)]
            X, y = ev.xy(test)
            preds = {}
            for cond in ev.CONDITIONS:
                train = [r for r in rows if r["scenario"] != held and (r["attacker"], r["workload"]) == cond]
                preds[cond] = predict(*ev.xy(train), X)
            ids = np.array([r["run_id"] for r in test])
            folds.append([(y[ids == i], {c: p[ids == i] for c, p in preds.items()}) for i in sorted(set(ids))])
        samples = bootstrap(folds, n)
        metrics = ("fpr", "bal_acc") if title == "held-out test set" else ("fpr",)
        ci = lambda v: f"[{np.percentile(v, 2.5):.3f},{np.percentile(v, 97.5):.3f}]"
        print(f"{title}: 95% intervals resampling {sum(map(len, folds))} runs, {n} times")
        for cond, v in samples.items():
            print(f"  {'_'.join(cond):19} " + " ".join(f"{m}={ci(v[:, i])}" for i, m in enumerate(metrics)))
        for w in ("limited", "realistic"):
            for f in ("limited", "realistic"):
                d = samples[("adaptive", w)] - samples[("fixed", f)]
                print(f"  adaptive_{w} - fixed_{f}: " + " ".join(f"{m}={ci(d[:, i])}" for i, m in enumerate(metrics)))


def leakage(rows):
    original, values = ev.rf_predict, []
    try:
        for seed in SEEDS:
            ev.rf_predict = seeded(seed)
            values.append(ev.leakage_probe(rows))
    finally:
        ev.rf_predict = original
    print(f"leakage probe balanced accuracy: {np.mean(values):.3f} [{min(values):.3f},{max(values):.3f}]")


def overlap(windows_csv):
    with open(windows_csv, newline="") as f:
        rows = list(csv.DictReader(f))
    pooled = overlap_by_workload(windows_csv)
    print("overlap pooled:", {w: v["mean_overlap"] for w, v in sorted(pooled.items())})
    with tempfile.TemporaryDirectory() as tmp:
        for scenario in SCENARIOS:
            part = Path(tmp) / f"{scenario}.csv"
            with open(part, "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=list(rows[0]))
                w.writeheader()
                w.writerows([r for r in rows if r["scenario"] == scenario])
            print(f"overlap {scenario}:", {w: v["mean_overlap"] for w, v in sorted(overlap_by_workload(part).items())})


def quality(runs):
    status = collections.defaultdict(collections.Counter)
    n, max_drift = 0, 0.0
    for scenario, project in SCENARIOS.items():
        manifests = [runs / folder / scenario / "campaign_manifest.json" for folder in CAMPAIGNS]
        text = "".join(m.read_text() for m in manifests if m.exists())
        for run_id in sorted(set(re.findall(r"\d{8}T\d{6}Z-[0-9a-f]{6}", text))):
            run_dir = runs / project / "experiments" / run_id
            n += 1
            for check in json.loads((run_dir / "quality.json").read_text())["checks"]:
                status[check["id"]][check["status"]] += 1
                if check["id"] == "A4":
                    max_drift = max(max_drift, abs((check["value"] or {}).get("drift_ms") or 0))
    print(f"quality checks over {n} campaign runs")
    for check, counts in sorted(status.items()):
        print(f"  {check}: {dict(counts)}")
    print(f"  largest clock drift: {max_drift:.1f} ms")


def main(argv):
    windows = argv[0] if argv else "runs/final/windows.csv"
    runs = Path(argv[1] if len(argv) > 1 else "runs")
    rows = [r for r in ev.load(windows) if r["label"] != "uncertain" and r["scenario"]]
    detector(rows)
    intervals(rows)
    leakage(rows)
    overlap(windows)
    quality(runs)


if __name__ == "__main__":
    main(sys.argv[1:])
