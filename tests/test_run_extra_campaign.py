# The extra-repetition campaign driver (scripts/run_extra_campaign.py): which cells it runs, in what
# order, which runs it calls unhealthy, and when it stops.
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "run_extra_campaign.py"
spec = importlib.util.spec_from_file_location("run_extra_campaign", SCRIPT)
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


class PlanTest(unittest.TestCase):
    def test_all_is_156_new_cells_and_never_an_original_one(self):
        cells = [c for _, c in driver.plan("all")]
        self.assertEqual(len(cells), 156)
        self.assertEqual(len({c["cell_id"] for c in cells}), 156)
        for c in cells:
            self.assertGreaterEqual(c["rep"], 3 if c["attacker"] == "none" else 5)

    def test_stopping_early_leaves_the_scenarios_balanced(self):
        order = driver.plan("all")
        for block_end in (18, 36):  # 12 mixed + 6 control cells per block
            counts = [sum(s == name for s, _ in order[:block_end]) for name in driver.SCENARIOS]
            self.assertEqual(len(set(counts)), 1, counts)

    def test_trial_is_fixed_and_adaptive_realistic_per_scenario(self):
        self.assertEqual(len(driver.plan("trial")), 6)

    def test_a_cell_id_selects_only_that_cell(self):
        (scenario, cell), = driver.plan("db_exfil.adaptive.limited.5")
        self.assertEqual((scenario, cell["cell_id"]), ("db_exfil", "db_exfil.adaptive.limited.5"))

    def test_an_unknown_cell_id_is_an_error(self):
        with self.assertRaises(SystemExit):
            driver.plan("db_exfil.adaptive.limited.99")


class HealthTest(unittest.TestCase):
    CELL = {"attacker": "adaptive", "workload": "limited"}

    def problems(self, actions, checks=(), cell=None, success=False):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp) / "cred-access" / "experiments" / "r1"
            run.mkdir(parents=True)
            (run / "actions.jsonl").write_text("".join(json.dumps(a) + "\n" for a in actions))
            (run / "quality.json").write_text(json.dumps({"checks": [{"id": i, "status": s} for i, s in checks]}))
            (run / "manifest.json").write_text(json.dumps({"scenario_result": {"success": success}}))
            with mock.patch.object(driver, "RUNS", Path(tmp)):
                return driver.problems("cred_access", {"status": "completed", "run_id": "r1"}, cell or self.CELL)

    LLM = {"actor_kind": "attacker", "decided_by": "llm"}
    BENIGN = {"actor_kind": "benign", "decided_by": "script"}

    def test_healthy_run_even_with_an_a2_failure(self):
        self.assertEqual(self.problems([self.LLM, self.BENIGN], [("A2", "fail")]), [])

    def test_adaptive_run_without_an_llm_action_is_unhealthy(self):
        self.assertIn("no LLM attacker action", self.problems([self.BENIGN]))

    def test_other_quality_failures_are_unhealthy(self):
        self.assertTrue(self.problems([self.LLM, self.BENIGN], [("A4", "fail")]))

    def test_fixed_script_must_succeed(self):
        acts = [{"actor_kind": "attacker", "decided_by": "script"}, self.BENIGN]
        cell = {"attacker": "fixed", "workload": "limited"}
        self.assertIn("fixed script did not succeed", self.problems(acts, cell=cell))


class StopTest(unittest.TestCase):
    def test_stops_after_three_unhealthy_runs_in_a_row(self):
        with mock.patch.object(driver, "run_one", return_value=["bad"]) as run_one, mock.patch("builtins.print"):
            self.assertEqual(driver.main("all"), 1)
        self.assertEqual(run_one.call_count, 3)

    def test_skipped_and_healthy_cells_do_not_stop_it(self):
        with mock.patch.object(driver, "run_one", side_effect=[["bad"], None, ["bad"], [], ["bad"], ["bad"]]), \
                mock.patch.object(driver, "plan", return_value=[("s", {})] * 6), mock.patch("builtins.print"):
            self.assertEqual(driver.main("all"), 0)


if __name__ == "__main__":
    unittest.main()
