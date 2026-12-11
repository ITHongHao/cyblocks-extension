import csv
import random
import tempfile
import unittest
from pathlib import Path

try:
    import sklearn  # noqa: F401
    HAVE_SKLEARN = True
except ImportError:
    HAVE_SKLEARN = False


@unittest.skipUnless(HAVE_SKLEARN, "scikit-learn not installed")
class EvalRunTest(unittest.TestCase):
    def test_results_csv(self):
        from backend.eval.run import main
        from backend.export.windows import FEATURES, META
        rnd = random.Random(0)
        rows = []
        for scen in ("s1", "s2", "s3"):
            for att in ("fixed", "adaptive"):
                for wl in ("limited", "realistic"):
                    for i in range(12):
                        attack = i % 3 == 0
                        row = dict(zip(META, ("r", scen, att, wl, f"h{i % 2}", i, "attack" if attack else "benign")))
                        row.update({k: rnd.randint(0, 3) + (8 if attack else 0) for k in FEATURES})
                        rows.append(row)
        rows.append({**rows[0], "label": "uncertain"})
        d = Path(tempfile.mkdtemp())
        with open(d / "windows.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(META) + list(FEATURES))
            w.writeheader()
            w.writerows(rows)
        main([str(d / "windows.csv"), "--out", str(d / "eval")])
        with open(d / "eval" / "results.csv") as f:
            r = csv.DictReader(f)
            self.assertEqual(r.fieldnames, ["train_condition", "fold", "model", "precision", "recall", "fpr"])
            out = list(r)
        self.assertEqual(len(out), 3 * 4 * 2)
        self.assertEqual({x["model"] for x in out}, {"rf", "threshold"})
        self.assertEqual({x["train_condition"] for x in out},
                         {"fixed_limited", "fixed_realistic", "adaptive_limited", "adaptive_realistic"})


if __name__ == "__main__":
    unittest.main()
