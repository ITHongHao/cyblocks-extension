"""Run ids, run directories, manifest, run context, action records."""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from backend.experiment import context, manifest, records, runs


class RunsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_run_id_format_and_uniqueness(self):
        ids = {runs.new_run_id() for _ in range(200)}
        self.assertEqual(len(ids), 200)
        for rid in ids:
            self.assertRegex(rid, r"^\d{8}T\d{6}Z-[0-9a-f]{6}$")

    def test_layout_created(self):
        paths = runs.create_run("env-1", self.base)
        self.assertEqual(paths.root.parent, self.base / "env-1" / "experiments")
        for d in ("inputs", "compiled", "actors", "actions", "telemetry"):
            self.assertTrue((paths.root / d).is_dir(), d)
        self.assertEqual(paths.script("benign-alice").name, "benign-alice.py")
        self.assertEqual(paths.graph("attacker").name, "attacker.graph.json")

    def test_existing_run_dir_raises(self):
        paths = runs.create_run("env-1", self.base)
        with self.assertRaises(FileExistsError):
            runs.create_run("env-1", self.base, run_id=paths.run_id)

    def test_actor_id_cannot_escape(self):
        paths = runs.create_run("env-1", self.base)
        for bad in ("../x", "a/b", "", ".hidden"):
            with self.assertRaises(ValueError):
                paths.script(bad)

    def test_manifest_atomic_roundtrip(self):
        paths = runs.create_run("env-1", self.base)
        m = manifest.new_manifest(paths, "env-1")
        m.actors.append({"actor_id": "attacker", "kind": "attacker"})
        m.set_state("DEPLOYING")
        m.write(paths.manifest)
        self.assertFalse(paths.manifest.with_name("manifest.json.tmp").exists())
        loaded = manifest.Manifest.load(paths.manifest)
        self.assertEqual(loaded.to_dict(), m.to_dict())
        raw = json.loads(paths.manifest.read_text())
        self.assertEqual(raw["schema"], "cyblocks.manifest.v1")
        self.assertEqual(next(iter(raw)), "schema")
        self.assertEqual([s["state"] for s in raw["state_history"]], ["CREATED", "DEPLOYING"])

    def test_mark_abandoned_only_old_running(self):
        old = runs.create_run("env-1", self.base, run_id="20200101T000000Z-aaaaaa")
        m = manifest.new_manifest(old, "env-1")
        m.started_at = "2020-01-01T00:00:00.000000Z"
        m.schedule = {"max_duration_s": 60}
        m.write(old.manifest)
        fresh = runs.create_run("env-1", self.base)
        manifest.new_manifest(fresh, "env-1").write(fresh.manifest)
        done = runs.create_run("env-1", self.base, run_id="20200101T000001Z-bbbbbb")
        d = manifest.new_manifest(done, "env-1")
        d.status, d.started_at = "completed", "2020-01-01T00:00:01.000000Z"
        d.write(done.manifest)
        self.assertEqual(manifest.mark_abandoned(self.base), [old.run_id])
        self.assertEqual(manifest.Manifest.load(old.manifest).status, "abandoned")
        self.assertEqual(manifest.Manifest.load(fresh.manifest).status, "running")
        self.assertEqual(manifest.Manifest.load(done.manifest).status, "completed")


class ContextTest(unittest.TestCase):
    def test_absent(self):
        self.assertIsNone(context.current({}))
        self.assertIsNone(context.current({"CYBLOCKS_RUN_DIR": "/x"}))

    def test_present(self):
        env = context.actor_env(Path("/runs/p/experiments/r1"), "benign-alice", "benign", "p", base={})
        ctx = context.current(env)
        self.assertEqual((ctx.run_id, ctx.actor_id, ctx.actor_kind, ctx.project),
                         ("r1", "benign-alice", "benign", "p"))

    def test_timestamps(self):
        ts = context.utc_now_iso()
        self.assertRegex(ts, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$")
        self.assertEqual(context.iso_from_ns(context.ns_from_iso(ts)), ts)

    def test_step_cap(self):
        self.assertEqual(context.step_cap({}), 80)
        self.assertEqual(context.step_cap({"CYBLOCKS_STEP_CAP": "500"}), 500)
        self.assertEqual(context.step_cap({"CYBLOCKS_STEP_CAP": "junk"}), 80)


class RecordsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.paths = runs.create_run("env-1", Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def test_sequence_ids_and_fields(self):
        rec = records.ActionRecorder(self.paths, "attacker", "attacker")
        h1 = rec.begin("curl", "-s http://x", "curl -s http://x", "c1", None, "llm")
        r1 = h1.finish(0, "hello")
        r2 = rec.begin("curl", "x", "curl x", "c1", "alice", "script").finish(7, b"\xff\xfebad", False)
        self.assertEqual(r1["action_id"], f"{self.paths.run_id}-attacker-00001")
        self.assertEqual((r1["seq"], r2["seq"]), (1, 2))
        self.assertEqual((r1["outcome"], r2["outcome"]), ("success", "failure"))
        self.assertEqual(r1["schema"], "cyblocks.action.v1")
        self.assertIsNone(r1["root_pid_host"])
        self.assertEqual(len(r1["output_sha256"]), 64)
        self.assertEqual(r2["user"], "alice")
        self.assertLessEqual(r1["started_at"], r1["ended_at"])

    def test_timeout_and_excerpt(self):
        rec = records.ActionRecorder(self.paths, "a", "benign")
        r = rec.begin("t", "", "t", "c").finish(None, "x" * 10000, True)
        self.assertEqual(r["outcome"], "failure")
        self.assertTrue(r["timed_out"])
        self.assertEqual(len(r["output_excerpt"]), 2048)

    def test_rejected(self):
        rec = records.ActionRecorder(self.paths, "a", "benign")
        r = rec.record_rejected("browse", "evil.example", "target outside the environment", "llm")
        self.assertEqual((r["outcome"], r["command"], r["container"]), ("rejected", None, None))
        self.assertIn("outside", r["rejection_reason"])

    def test_resumes_sequence(self):
        records.ActionRecorder(self.paths, "a", "benign").begin("t", "", "t", "c").finish(0, "")
        r = records.ActionRecorder(self.paths, "a", "benign").begin("t", "", "t", "c").finish(0, "")
        self.assertEqual(r["seq"], 2)

    def test_merge_ordering_idempotent_keeps_pids(self):
        a = records.ActionRecorder(self.paths, "a", "benign")
        b = records.ActionRecorder(self.paths, "b", "attacker")
        a.begin("t", "1", "t 1", "c").finish(0, "")
        time.sleep(0.002)
        b.begin("t", "2", "t 2", "c").finish(0, "")
        time.sleep(0.002)
        a.begin("t", "3", "t 3", "c").finish(0, "")
        merged = records.merge_actions(self.paths)
        self.assertEqual([r["args"] for r in merged], ["1", "2", "3"])
        merged[0]["root_pid_host"] = 4242
        records.write_jsonl(self.paths.actions, merged)
        again = records.merge_actions(self.paths)
        self.assertEqual(again[0]["root_pid_host"], 4242)
        self.assertEqual(len(records.read_jsonl(self.paths.actions)), 3)

    def test_killed_writer_leaves_valid_jsonl(self):
        script = (
            "import sys, time\n"
            "from pathlib import Path\n"
            "from backend.experiment import records, runs\n"
            "rec = records.ActionRecorder(runs.RunPaths(Path(sys.argv[1])), 'k', 'benign')\n"
            "i = 0\n"
            "while True:\n"
            "    rec.begin('t', str(i), 't', 'c').finish(0, 'x' * 500); i += 1\n"
            "    if i == 5: print('ready', flush=True)\n")
        proc = subprocess.Popen([sys.executable, "-c", script, str(self.paths.root)], stdout=subprocess.PIPE, text=True)
        self.assertEqual(proc.stdout.readline().strip(), "ready")
        time.sleep(0.05)
        proc.send_signal(signal.SIGKILL)
        proc.wait()
        proc.stdout.close()
        raw = self.paths.actor_actions("k").read_text().splitlines()
        good = records.read_jsonl(self.paths.actor_actions("k"))
        self.assertGreaterEqual(len(good), 5)
        self.assertGreaterEqual(len(good), len(raw) - 1)       # at most the in-flight line is torn
        self.assertEqual([r["seq"] for r in good], list(range(1, len(good) + 1)))

class ActorEnvTest(unittest.TestCase):
    def test_actors_do_not_inherit_the_api_session_token(self):
        env = context.actor_env(Path("/tmp/r"), "a", "attacker", "p",
                                base={"CYBLOCKS_API_TOKEN": "secret", "HOME": "/h"})
        self.assertNotIn("CYBLOCKS_API_TOKEN", env)
        self.assertEqual(env["HOME"], "/h")


if __name__ == "__main__":
    unittest.main()
