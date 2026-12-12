"""replay.py with a fake deps.start_experiment (no Docker, no real orchestrator): reads a run's
recorded attacker actions, builds a Human Script-mode replay graph, and reports replay_of."""
import json
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from backend.experiment import replay
from backend.experiment.manifest import Manifest
from backend.experiment.records import ActionRecorder, merge_actions
from backend.experiment.runs import create_run

SCENARIO_DIR = Path(__file__).parent.parent / "src" / "backend" / "scenarios" / "cred_access"


class FakeExperiment:
    def __init__(self, paths):
        self.paths = paths
        self.run_id = paths.run_id

    def wait(self, timeout=None):
        return True


class FakeDeps:
    def __init__(self, runs_base):
        self.runs_base = runs_base
        self.calls = []

    def start_experiment(self, env, attacker=None, benign=(), reset_env=False):
        self.calls.append({"env": env, "attacker": attacker, "benign": benign, "reset_env": reset_env})
        paths = create_run("t", base=self.runs_base)
        Manifest(run_id=paths.run_id, project="t", status="completed").write(paths.manifest)
        return FakeExperiment(paths)


def _build_original_run(tmp):
    paths = create_run("orig", base=tmp)
    (paths.inputs / "env.json").write_text(json.dumps({}))
    rec = ActionRecorder(paths, "attacker", "attacker")
    h1 = rec.begin("sshpass", "-p wrongpass ssh root@fileserver", "sshpass ...", "c")
    h1.finish(5, "Permission denied")
    time.sleep(0.02)
    h2 = rec.begin("sshpass", "-p equifax ssh root@fileserver cat flag", "sshpass ...", "c")
    h2.finish(0, "flag{cred-access}")
    merge_actions(paths)
    return paths


class ReplayGraphTest(unittest.TestCase):
    def test_build_replay_graph_shape_and_steps(self):
        actions = [
            {"tool": "sshpass", "args": "-p wrongpass ssh root@fileserver", "started_at": "2026-01-01T00:00:00.000000Z"},
            {"tool": "sshpass", "args": "-p equifax ssh root@fileserver cat flag", "started_at": "2026-01-01T00:00:03.000000Z"},
        ]
        graph = replay.build_replay_graph(actions)
        human = next(b for b in graph["blocks_on_canvas"] if b["name"] == "Human")
        self.assertEqual(human["properties"]["mode"], "Script")
        steps = json.loads(human["properties"]["steps"])
        self.assertEqual(len(steps), 2)
        self.assertEqual(steps[0]["tool"], "sshpass")
        self.assertEqual(steps[0]["args"], "-p wrongpass ssh root@fileserver")
        self.assertEqual(steps[1]["delay_s"], 3.0)
        action_blocks = [b for b in graph["blocks_on_canvas"] if b["name"] == "Action"]
        self.assertEqual({b["properties"]["tool"] for b in action_blocks}, {"sshpass"})

    def test_replayable_actions_excludes_rejected(self):
        actions = [
            {"tool": "sshpass", "args": "x", "actor_kind": "attacker", "outcome": "rejected",
             "started_at": "2026-01-01T00:00:00.000000Z"},
            {"tool": "sshpass", "args": "y", "actor_kind": "attacker", "outcome": "success",
             "started_at": "2026-01-01T00:00:01.000000Z"},
            {"tool": "list-dir", "args": "z", "actor_kind": "benign", "outcome": "success",
             "started_at": "2026-01-01T00:00:01.000000Z"},
        ]
        tmp = Path(tempfile.mkdtemp())
        try:
            paths = create_run("t", base=tmp)
            paths.actions.write_text("\n".join(json.dumps(a) for a in actions) + "\n")
            kept = replay._replayable_actions(paths.root)
            self.assertEqual(len(kept), 1)
            self.assertEqual(kept[0]["args"], "y")
        finally:
            shutil.rmtree(tmp)


WEB_EXEC_DIR = SCENARIO_DIR.parent / "web_exec"


class ProbeFakeDeps(FakeDeps):
    def __init__(self, runs_base, output):
        super().__init__(runs_base)
        self.output = output
        self.probed = []

    def probe(self, container, command):
        self.probed.append((container, command))
        return self.output


class ReplayContainerProbeTest(unittest.TestCase):
    """A replayed web_exec run must be scored by its container probe, not always 'failed'."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_replay_runs_the_probe_and_reports_success(self):
        original = _build_original_run(self.tmp)
        fake = ProbeFakeDeps(self.tmp / "replay_runs", "web-exec-pwned\n")
        result = replay.replay_run(original.root, WEB_EXEC_DIR, deps=fake)
        self.assertEqual(fake.probed, [("cyblocks_web-exec_web", "cat /tmp/web_exec_marker")])
        self.assertTrue(result["scenario_result"]["success"])


class ReplayRunTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_replay_run_reports_replay_of_and_calls_fake_deps(self):
        original_paths = _build_original_run(self.tmp)
        fake = FakeDeps(self.tmp / "replay_runs")

        result = replay.replay_run(original_paths.root, SCENARIO_DIR, deps=fake)

        self.assertEqual(result["replay_of"], original_paths.run_id)
        self.assertNotEqual(result["run_id"], original_paths.run_id)
        self.assertIn("scenario_result", result)
        self.assertEqual(len(fake.calls), 1)
        steps = json.loads(next(b for b in fake.calls[0]["attacker"]["blocks_on_canvas"]
                                if b["name"] == "Human")["properties"]["steps"])
        self.assertEqual(len(steps), 2)
        self.assertEqual(steps[0]["args"], "-p wrongpass ssh root@fileserver")
        self.assertEqual(steps[1]["args"], "-p equifax ssh root@fileserver cat flag")
        self.assertGreaterEqual(steps[1]["delay_s"], 0.0)

        new_manifest = json.loads((Path(fake.runs_base) / "t" / "experiments" /
                                   result["run_id"] / "manifest.json").read_text())
        self.assertEqual(new_manifest["replay_of"], original_paths.run_id)


if __name__ == "__main__":
    unittest.main()
