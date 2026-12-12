# scripts/robustness_checks.py: covers both campaign folders, and intervals resample whole runs.
import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

import numpy as np

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "robustness_checks.py"
spec = importlib.util.spec_from_file_location("robustness_checks", SCRIPT)
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)

COND_A, COND_B = ("adaptive", "limited"), ("fixed", "limited")


class QualityTest(unittest.TestCase):
    def test_counts_runs_from_the_original_and_the_extra_campaign(self):
        with tempfile.TemporaryDirectory() as tmp:
            runs = Path(tmp)
            for scenario, project in checks.SCENARIOS.items():
                for folder, day in (("campaigns", "01"), ("campaigns-extra", "02")):
                    run_id = f"202601{day}T000000Z-aaaaaa"
                    d = runs / folder / scenario
                    d.mkdir(parents=True)
                    (d / "campaign_manifest.json").write_text(json.dumps({"c": run_id}))
                    run = runs / project / "experiments" / run_id
                    run.mkdir(parents=True)
                    (run / "quality.json").write_text(
                        json.dumps({"checks": [{"id": "A1", "status": "pass", "value": None}]}))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                checks.quality(runs)
            self.assertIn("over 6 campaign runs", out.getvalue())
            self.assertIn("A1: {'pass': 6}", out.getvalue())


class BootstrapTest(unittest.TestCase):
    def run_of(self, y, a, b):
        return np.array(y, bool), {COND_A: np.array(a, bool), COND_B: np.array(b, bool)}

    def test_interval_collapses_when_every_run_agrees(self):
        # A is perfect, B alarms on everything: each resample of runs gives FPR 0 and 1.
        fold = [self.run_of([1, 0], [1, 0], [1, 1]) for _ in range(4)]
        samples = checks.bootstrap([fold], n=50)
        self.assertEqual(set(samples[COND_A][:, 0]), {0.0})
        self.assertEqual(set(samples[COND_B][:, 0]), {1.0})
        self.assertEqual(set(samples[COND_A][:, 1]), {1.0})
        self.assertEqual(set(samples[COND_B][:, 1]), {0.5})

    def test_whole_runs_are_resampled(self):
        # One run is all false alarms, one none; windows move together, so FPR is 0, 0.5 or 1.
        fold = [self.run_of([0] * 10, [1] * 10, [0] * 10), self.run_of([0] * 10, [0] * 10, [0] * 10)]
        samples = checks.bootstrap([fold], n=200)
        self.assertEqual(set(samples[COND_A][:, 0]), {0.0, 0.5, 1.0})


if __name__ == "__main__":
    unittest.main()
