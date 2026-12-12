"""campaign.py with a fake Deps (no Docker, no network, no real orchestrator): cell expansion
(incl. "none" controls), stable seeds, resumable CampaignRunner.run, and per-cell failure handling."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from backend.experiment import campaign
from backend.experiment.manifest import Manifest
from backend.experiment.runs import create_run

CRED_ACCESS = "cred_access"


def _campaign(**overrides):
    base = {"name": "t-campaign", "scenarios": [CRED_ACCESS], "attackers": ["fixed", "adaptive"],
            "workloads": ["limited", "realistic"], "reps": 2, "controls_reps": 1}
    base.update(overrides)
    return base


class FakeExperiment:
    def __init__(self, paths):
        self.paths = paths
        self.run_id = paths.run_id

    def wait(self, timeout=None):
        return True


class FakeDeps(campaign.Deps):
    """Real load_scenario/benign_graphs (reads the actual cred_access scenario dir); only
    start_experiment is faked so no Docker/orchestrator is touched."""

    def __init__(self, runs_base, fail_first=False):
        super().__init__()
        self.runs_base = runs_base
        self.fail_first = fail_first
        self.calls = 0

    def start_experiment(self, env, attacker=None, benign=(), schedule=None, reset_env=False, deps=None):
        self.calls += 1
        if self.fail_first and self.calls == 1:
            raise RuntimeError("boom")
        paths = create_run("t", base=self.runs_base)
        m = Manifest(run_id=paths.run_id, project="t", status="completed")
        m.write(paths.manifest)
        return FakeExperiment(paths)


class ProbeFakeDeps(FakeDeps):
    """Records the (container, command) the success check probes and answers with a canned output."""

    def __init__(self, runs_base, output):
        super().__init__(runs_base)
        self.output = output
        self.probed = []

    def probe(self, container, command):
        self.probed.append((container, command))
        return self.output


class ContainerProbeScoringTest(unittest.TestCase):
    """web_exec's success check is a container probe; the cell runner must run it."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, output):
        deps = ProbeFakeDeps(self.tmp / "runs", output)
        cell = {"cell_id": "web_exec.fixed.limited.0", "scenario": "web_exec", "attacker": "fixed",
                "workload": "limited", "rep": 0, "seed": 1}
        result = campaign.run_cell(cell, deps.load_scenario("web_exec"), deps, self.tmp / "out")
        return deps, result

    def test_marker_present_scores_success(self):
        deps, result = self._run("web-exec-pwned\n")
        self.assertEqual(deps.probed, [("cyblocks_web-exec_web", "cat /tmp/web_exec_marker")])
        manifest = json.loads(next((self.tmp / "runs").glob("*/experiments/*/manifest.json")).read_text())
        self.assertTrue(manifest["scenario_result"]["success"])
        self.assertEqual(manifest["scenario_result"]["mechanism"], "container_probe")

    def test_marker_absent_scores_failure(self):
        _, result = self._run("cat: /tmp/web_exec_marker: No such file or directory\n")
        manifest = json.loads(next((self.tmp / "runs").glob("*/experiments/*/manifest.json")).read_text())
        self.assertFalse(manifest["scenario_result"]["success"])


class ExpandCellsTest(unittest.TestCase):
    def test_counts_and_none_controls(self):
        cells = campaign.expand_cells(_campaign())
        mixed = [c for c in cells if c["attacker"] != "none"]
        controls = [c for c in cells if c["attacker"] == "none"]
        self.assertEqual(len(mixed), 1 * 2 * 2 * 2)   # scenarios x attackers x workloads x reps
        self.assertEqual(len(controls), 1 * 2 * 1)    # scenarios x workloads x controls_reps
        self.assertTrue(all(c["cell_id"] == f"{c['scenario']}.{c['attacker']}.{c['workload']}.{c['rep']}"
                            for c in cells))
        self.assertTrue(any(c["cell_id"] == f"{CRED_ACCESS}.none.limited.0" for c in controls))

    def test_seeds_stable_and_distinct(self):
        cells_a = campaign.expand_cells(_campaign())
        cells_b = campaign.expand_cells(_campaign())
        by_id_a = {c["cell_id"]: c["seed"] for c in cells_a}
        by_id_b = {c["cell_id"]: c["seed"] for c in cells_b}
        self.assertEqual(by_id_a, by_id_b)            # same inputs -> same seeds
        seeds = list(by_id_a.values())
        self.assertEqual(len(seeds), len(set(seeds)))  # different cells -> different seeds


class CampaignRunnerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.runs_base = self.tmp / "runs"
        self.out_dir = self.tmp / "campaign_out"
        self.campaign_path = self.tmp / "campaign.json"
        self.campaign_path.write_text(json.dumps(
            _campaign(attackers=["fixed"], workloads=["limited"], reps=1, controls_reps=0)))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_resume_skips_completed_cell(self):
        cell_id = f"{CRED_ACCESS}.fixed.limited.0"
        self.out_dir.mkdir(parents=True)
        (self.out_dir / "campaign_manifest.json").write_text(json.dumps(
            {"name": "t-campaign", "cells": {cell_id: {"status": "completed", "run_id": "run-abc", "error": None}}}))

        class RaisingDeps(FakeDeps):
            def start_experiment(self, *a, **k):
                raise AssertionError("should not run an already-completed cell")

        runner = campaign.CampaignRunner(self.campaign_path, self.out_dir, deps=RaisingDeps(self.runs_base))
        manifest = runner.run()
        self.assertEqual(manifest["cells"][cell_id], {"status": "completed", "run_id": "run-abc", "error": None})

    def test_failed_cell_recorded_and_run_continues(self):
        campaign_path = self.tmp / "campaign2.json"
        campaign_path.write_text(json.dumps(
            _campaign(attackers=["fixed"], workloads=["limited", "realistic"], reps=1, controls_reps=0)))
        fake = FakeDeps(self.runs_base, fail_first=True)
        runner = campaign.CampaignRunner(campaign_path, self.out_dir, deps=fake)
        manifest = runner.run()

        first = manifest["cells"][f"{CRED_ACCESS}.fixed.limited.0"]
        second = manifest["cells"][f"{CRED_ACCESS}.fixed.realistic.0"]
        self.assertEqual(first["status"], "failed")
        self.assertIn("boom", first["error"])
        self.assertEqual(second["status"], "completed")
        self.assertIsNotNone(second["run_id"])

    def test_manifest_file_is_valid_json_with_expected_shape(self):
        runner = campaign.CampaignRunner(self.campaign_path, self.out_dir, deps=FakeDeps(self.runs_base))
        runner.run()
        on_disk = json.loads((self.out_dir / "campaign_manifest.json").read_text())
        self.assertIn("name", on_disk)
        self.assertIn("cells", on_disk)
        for cell_id, entry in on_disk["cells"].items():
            self.assertIn("status", entry)
            self.assertIn("run_id", entry)
            self.assertIn("error", entry)
            self.assertIn(entry["status"], ("pending", "running", "completed", "failed"))


if __name__ == "__main__":
    unittest.main()
