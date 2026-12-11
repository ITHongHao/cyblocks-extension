import csv
import tempfile
import unittest
from pathlib import Path

from backend.export.windows import FEATURES, META
from backend.metrics.overlap import overlap_by_workload

HEADER = list(META) + list(FEATURES)


def _row(workload, label, **feats):
    row = {k: "" for k in HEADER}
    row.update(run_id="r", scenario="s", attacker="fixed", workload=workload, host="h", window=0, label=label)
    for k in FEATURES:
        row[k] = feats.get(k, 0)
    return row


def _write(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=HEADER)
        w.writeheader()
        for r in rows:
            w.writerow(r)


class OverlapTest(unittest.TestCase):
    def test_full_overlap_is_1_no_overlap_is_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "windows.csv"
            rows = (
                [_row("limited", "benign", n_process_exec=i) for i in range(5)] +      # benign range 0..4
                [_row("limited", "attack", n_process_exec=2)] +                       # inside range -> overlap 1
                [_row("realistic", "benign", n_process_exec=0)] +
                [_row("realistic", "attack", n_process_exec=99)]                      # outside -> overlap 0
            )
            _write(path, rows)
            out = overlap_by_workload(path)
            self.assertEqual(out["limited"]["per_feature"]["n_process_exec"], 1.0)
            self.assertEqual(out["realistic"]["per_feature"]["n_process_exec"], 0.0)
            self.assertIsNotNone(out["limited"]["mean_overlap"])

    def test_missing_class_gives_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "windows.csv"
            _write(path, [_row("limited", "benign", n_process_exec=1)])     # no attack rows
            out = overlap_by_workload(path)
            self.assertIsNone(out["limited"]["mean_overlap"])


if __name__ == "__main__":
    unittest.main()
