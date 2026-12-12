# scripts/model_benchmark.py: runs adaptive-attacker cells under another model, kept out of the dataset.
import importlib.util
import os
import unittest
from pathlib import Path
from unittest import mock

from backend import common

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "model_benchmark.py"
spec = importlib.util.spec_from_file_location("model_benchmark", SCRIPT)
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


class PlanTest(unittest.TestCase):
    def test_thirty_adaptive_cells_reusing_the_original_seeds(self):
        cells = bench.plan()
        self.assertEqual(len(cells), 30)
        for scenario, cell in cells:
            self.assertEqual(cell["attacker"], "adaptive")
            self.assertLess(cell["rep"], 5)
            self.assertEqual(cell["seed"], bench.driver.c._seed(scenario, "adaptive", cell["workload"], cell["rep"]))


class IsolationTest(unittest.TestCase):
    def test_runs_go_under_the_model_folder_not_the_dataset_folders(self):
        base = bench.base_dir("vendor/Some-Model:7b")
        self.assertEqual(base, common.REPO_ROOT / "runs" / "model-bench" / "vendor-Some-Model-7b")
        with mock.patch("backend.experiment.orchestrator.start_experiment") as start:
            bench.BenchDeps(base).start_experiment({"env": 1}, attacker="a", reset_env=True)
        self.assertEqual(start.call_args.kwargs["deps"].runs_base, base)

    def test_the_dataset_export_does_not_reach_into_model_bench(self):
        self.assertNotIn("model-bench", (common.REPO_ROOT / "scripts" / "reproduce_results.sh").read_text())


class StopTest(unittest.TestCase):
    def test_a_weak_model_is_data_but_a_silent_endpoint_stops_the_model(self):
        self.assertFalse(bench.endpoint_dead([("attacker", "llm")]))
        self.assertFalse(bench.endpoint_dead([("benign", "llm")]))
        self.assertTrue(bench.endpoint_dead([("benign", "script"), ("canary", "script")]))

    def test_main_sets_the_model_and_gives_up_after_three_silent_runs(self):
        seen = []
        with mock.patch.object(bench, "run_one", side_effect=lambda *a: seen.append(os.environ["LLM_MODEL"]) or True), \
                mock.patch.dict(os.environ), mock.patch("builtins.print"):
            bench.main(["m1", "m2"])
        self.assertEqual(seen, ["m1"] * 3 + ["m2"] * 3)


if __name__ == "__main__":
    unittest.main()
