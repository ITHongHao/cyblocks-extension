"""Leave-one-scenario-out detector evaluation on windows.csv (needs scikit-learn)."""
import argparse
import csv
from collections import defaultdict
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier

from backend.export.windows import FEATURES

TEST_COND = ("adaptive", "realistic")
CONDITIONS = [(a, w) for a in ("fixed", "adaptive") for w in ("limited", "realistic")]


def load(path):
    with open(path) as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        for k in FEATURES:
            r[k] = float(r[k])
    return rows


def xy(rows):
    return np.array([[r[k] for k in FEATURES] for r in rows]), np.array([r["label"] == "attack" for r in rows])


def scores(y, pred):
    tp = int((y & pred).sum())
    fp = int((~y & pred).sum())
    fn = int((y & ~pred).sum())
    tn = int((~y & ~pred).sum())
    div = lambda a, b: a / b if b else 0.0
    return div(tp, tp + fp), div(tp, tp + fn), div(fp, fp + tn)


def f1(y, pred):
    p, r, _ = scores(y, pred)
    return 2 * p * r / (p + r) if p + r else 0.0


def threshold_predict(Xtr, ytr, Xte):
    col = lambda X: X[:, FEATURES.index("n_process_exec")] + X[:, FEATURES.index("n_net_connect")]
    best = max(range(1, 21), key=lambda t: f1(ytr, col(Xtr) >= t))
    return col(Xte) >= best


def rf_predict(Xtr, ytr, Xte):
    return RandomForestClassifier(n_estimators=100, random_state=0).fit(Xtr, ytr).predict(Xte).astype(bool)


def both_classes(y):
    return y.any() and not y.all()


def evaluate(rows):
    out = []
    for fold in sorted({r["scenario"] for r in rows}):
        test = [r for r in rows if r["scenario"] == fold and (r["attacker"], r["workload"]) == TEST_COND]
        Xte, yte = xy(test)
        if not len(test) or not both_classes(yte):
            print(f"skip fold {fold}: test set lacks both classes")
            continue
        for cond in CONDITIONS:
            train = [r for r in rows if r["scenario"] != fold and (r["attacker"], r["workload"]) == cond]
            Xtr, ytr = xy(train)
            if not len(train) or not both_classes(ytr):
                print(f"skip fold {fold} train {cond[0]}_{cond[1]}: train set lacks both classes")
                continue
            for name, fn in (("rf", rf_predict), ("threshold", threshold_predict)):
                p, r, fpr = scores(yte, fn(Xtr, ytr, Xte))
                out.append({"train_condition": f"{cond[0]}_{cond[1]}", "fold": fold,
                            "model": name, "precision": p, "recall": r, "fpr": fpr})
    return out


def leakage_probe(rows):
    """Balanced accuracy of predicting label from host name and window index only."""
    hosts = sorted({r["host"] for r in rows})
    X = np.array([[r["host"] == h for h in hosts] + [float(r["window"])] for r in rows], dtype=float)
    y = np.array([r["label"] == "attack" for r in rows])
    accs = []
    for fold in sorted({r["scenario"] for r in rows}):
        te = np.array([r["scenario"] == fold for r in rows])
        if not both_classes(y[~te]) or not both_classes(y[te]):
            continue
        pred = rf_predict(X[~te], y[~te], X[te])
        _, recall, fpr = scores(y[te], pred)
        accs.append((recall + 1 - fpr) / 2)
    return float(np.mean(accs)) if accs else float("nan")


def print_means(results):
    groups = defaultdict(list)
    for r in results:
        groups[(r["train_condition"], r["model"])].append(r)
    print(f"{'train_condition':20} {'model':10} {'precision':>9} {'recall':>7} {'fpr':>6}")
    for (cond, model), rs in sorted(groups.items()):
        m = lambda k: sum(r[k] for r in rs) / len(rs)
        print(f"{cond:20} {model:10} {m('precision'):9.3f} {m('recall'):7.3f} {m('fpr'):6.3f}")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("windows_csv")
    ap.add_argument("--out", default="eval")
    a = ap.parse_args(argv)
    rows = load(a.windows_csv)
    kept = [r for r in rows if r["label"] != "uncertain"]
    print(f"dropped {len(rows) - len(kept)} uncertain windows of {len(rows)}")
    results = evaluate(kept)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    cols = ["train_condition", "fold", "model", "precision", "recall", "fpr"]
    with open(out / "results.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(results)
    print_means(results)
    print(f"leakage probe balanced accuracy (should be near 0.5): {leakage_probe(kept):.3f}")


if __name__ == "__main__":
    main()
