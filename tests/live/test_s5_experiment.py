"""Live experiment check: experiments through the headless CLI on the office demo.
  1. mixed run: alice (golden, limited) + carol (generated, limited) + the scripted attacker (two anonymous-FTP
     fetches) -> every run-dir artifact, merged actions from 3 actors + canary, A1-A6 pass;
  2. benign-only run (alice) -> completed, A1-A6 pass or N/A;
  3. SIGINT mid-run -> status stopped, no actor process, collector container or telemetry volume left.
  4. (LLM_LIVE=1) LLM run: the mixed run with benign_llm_bob added, capped at 40 calls.
Run:
    DOCKER_LIVE=1 uv run python -m unittest tests.live.test_s5_experiment -v
    DOCKER_LIVE=1 LLM_LIVE=1 uv run python -m unittest tests.live.test_s5_experiment -v     # + LLM run
"""
import copy
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from backend import api, common
from backend.benign import generator
from backend.experiment import records
from backend.experiment.manifest import Manifest
from backend.experiment.runs import RunPaths
from backend.telemetry import collector_container
from tests.live.test_s3_benign import llm_metrics
from tests.live.util import LLM_LIVE, docker, remap_cidrs, requires_docker
from tests.support import FIXTURES, load_fixture, scripted_graph

PROJECT = "office-demo"
ENV_FILE = FIXTURES / "envs" / "benign_demo.json"
ALICE = FIXTURES / "graphs" / "benign_scripted_alice.json"
BOB = FIXTURES / "graphs" / "benign_llm_bob.json"
ATTACKER_STEPS = [{"tool": "curl", "args": "-s ftp://172.30.0.13/", "delay_s": 5},
                  {"tool": "curl", "args": "-s ftp://172.30.0.13/secret.txt", "delay_s": 5}]
SCHEDULE = ["--warmup", "15", "--cooldown", "8", "--max-duration", "180"]
FAST_ENV = {"CYBLOCKS_DELAY_SCALE": "0.02"}
COLLECTOR_ROLES = ("pcap", "falco", "clock", "telcopy")


def cli(*args, timeout=1800, **env_overrides):
    env = dict(os.environ, **env_overrides)
    out = subprocess.run([sys.executable, "-m", "backend.experiment.run", "--env", str(ENV_FILE), *args],
                         capture_output=True, text=True, timeout=timeout, env=env, cwd=common.REPO_ROOT)
    last = out.stdout.strip().splitlines()[-1] if out.stdout.strip() else ""
    return out, RunPaths(Path(last)) if last.startswith("/") else None


def quality(paths):
    return json.loads(paths.quality_json.read_text())


def leftovers(run_dir=None):
    names = docker("ps", "-a", "--format", "{{.Names}}").stdout.split()
    collectors = [n for n in names if n in {collector_container(PROJECT, r) for r in COLLECTOR_ROLES}]
    volumes = [v for v in docker("volume", "ls", "--format", "{{.Name}}").stdout.split()
               if v.startswith(f"cyblocks_{PROJECT}_tel_")]
    procs = []
    if run_dir:
        ps = subprocess.run(["ps", "-axo", "pid=,command="], capture_output=True, text=True).stdout
        procs = [line for line in ps.splitlines() if f"{run_dir}/compiled/" in line]
    return {"collectors": collectors, "volumes": volumes, "actor_processes": procs}


@requires_docker
class ExperimentLiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = load_fixture("envs/benign_demo.json")
        if remap_cidrs(copy.deepcopy(cls.env)):
            raise unittest.SkipTest("172.30.0.0/24 is taken on this machine; the goldens use its addresses")
        cls.tmp = tempfile.TemporaryDirectory()
        tmp = Path(cls.tmp.name)
        carol = generator.generate(cls.env, "limited", 42, users=["carol"], steps=10)["graphs"][0]["attack"]
        cls.carol, cls.attacker = tmp / "carol.json", tmp / "attacker.json"
        cls.carol.write_text(json.dumps(carol))
        cls.attacker.write_text(json.dumps(scripted_graph(ATTACKER_STEPS, ["curl"], name="scripted-attacker")))

    @classmethod
    def tearDownClass(cls):
        try:
            try:
                api.do_quit_attacker(cls.env)
            finally:
                api.do_quit(cls.env)
        finally:
            cls.tmp.cleanup()

    def report(self, name, out, paths):
        q = quality(paths) if paths and paths.quality_json.exists() else {}
        print(f"\n[s5:{name}] rc={out.returncode} run={paths and paths.root} quality={q.get('status')} "
              + json.dumps({c['id']: [c['status'], c['value']] for c in q.get("checks", [])}), file=sys.stderr)

    def assert_quality_passes(self, paths):
        q = quality(paths)
        failing = [c for c in q["checks"] if c["status"] == "fail"]
        self.assertFalse(failing, json.dumps(failing, indent=1))
        return {c["id"]: c for c in q["checks"]}

    def test_1_mixed_run(self):
        out, paths = cli("--attacker", str(self.attacker), "--benign", str(ALICE), "--benign", str(self.carol),
                         *SCHEDULE, **FAST_ENV)
        self.report("mixed", out, paths)
        self.assertEqual(out.returncode, 0, out.stdout[-3000:] + out.stderr[-3000:])
        m = Manifest.load(paths.manifest)
        self.assertEqual((m.status, m.state), ("completed", "COMPLETED"))
        self.assertEqual([h["state"] for h in m.state_history],
                         ["CREATED", "DEPLOYING", "STARTING_TELEMETRY", "BENIGN_WARMUP", "ATTACK", "COOLDOWN",
                          "STOPPING", "POSTPROCESSING", "COMPLETED"])
        # every run-dir artifact (labels.jsonl is not produced yet)
        for f in (paths.manifest, paths.env_json, paths.actions, paths.docker_events, paths.events,
                  paths.quality_json, paths.quality_md):
            self.assertTrue(f.exists() and f.stat().st_size, f)
        for actor in ("benign-alice", "benign-carol", "attacker"):
            for f in (paths.graph(actor), paths.script(actor), paths.actor_log(actor)):
                self.assertTrue(f.exists() and f.stat().st_size, f)
        self.assertTrue(list(paths.net.glob("*.pcap")))
        self.assertTrue(list(paths.kernel.glob("raw.*")), list(paths.kernel.iterdir()))
        actions = records.read_jsonl(paths.actions)
        self.assertEqual({a["actor_id"] for a in actions}, {"benign-alice", "benign-carol", "attacker", "canary"})
        stolen = [a for a in actions if a["actor_id"] == "attacker" and a["args"].endswith("secret.txt")]
        self.assertEqual(len(stolen), 1)
        self.assertIn("flag{office-ftp}", stolen[0]["output_excerpt"])
        self.assertEqual(stolen[0]["container"], f"cyblocks_{PROJECT}_attacker")
        checks = self.assert_quality_passes(paths)
        self.assertEqual(checks["A6"]["status"], "pass", checks["A6"])
        self.assertEqual(checks["A6"]["value"], {"canaries": 4, "found": 4})
        self.assertEqual(leftovers(paths.root), {"collectors": [], "volumes": [], "actor_processes": []})

    def test_2_benign_only_run(self):
        out, paths = cli("--benign", str(ALICE), *SCHEDULE, **FAST_ENV)
        self.report("benign-only", out, paths)
        self.assertEqual(out.returncode, 0, out.stdout[-3000:] + out.stderr[-3000:])
        m = Manifest.load(paths.manifest)
        self.assertNotIn("ATTACK", [h["state"] for h in m.state_history])
        self.assertEqual(m.actor("benign-alice")["exit_code"], 0)
        self.assertEqual({a["actor_id"] for a in records.read_jsonl(paths.actions)}, {"benign-alice", "canary"})
        self.assert_quality_passes(paths)
        self.assertEqual(leftovers(paths.root), {"collectors": [], "volumes": [], "actor_processes": []})

    def test_3_stop_mid_run(self):
        proc = subprocess.Popen([sys.executable, "-m", "backend.experiment.run", "--env", str(ENV_FILE),
                                 "--attacker", str(self.attacker), "--benign", str(ALICE), "--benign", str(self.carol),
                                 "--warmup", "120", "--cooldown", "30"], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, cwd=common.REPO_ROOT, env=dict(os.environ))
        seen = []
        try:
            for line in proc.stdout:
                seen.append(line.rstrip())
                if line.startswith("[experiment] BENIGN_WARMUP"):
                    break
            time.sleep(8)                                    # actors are mid-script now
            proc.send_signal(signal.SIGINT)
            rest, err = proc.communicate(timeout=600)
        finally:
            if proc.poll() is None:
                proc.kill()
        seen += rest.splitlines()
        paths = RunPaths(Path(seen[-1]))
        print(f"\n[s5:stop] rc={proc.returncode} states={[l for l in seen if l.startswith('[experiment] ')]}",
              file=sys.stderr)
        self.assertEqual(proc.returncode, 1, err[-3000:])
        m = Manifest.load(paths.manifest)
        self.assertEqual((m.status, m.state), ("stopped", "STOPPED"))
        for actor in ("benign-alice", "benign-carol"):
            self.assertIsNotNone(m.actor(actor)["exit_code"], actor)
        self.assertEqual(m.actor("attacker")["started_at"], "")       # stopped before the attack
        self.assertEqual(leftovers(paths.root), {"collectors": [], "volumes": [], "actor_processes": []})

    @unittest.skipUnless(LLM_LIVE, "set LLM_LIVE=1 to run the LLM persona (real API calls)")
    def test_4_llm_mixed_run(self):
        out, paths = cli("--attacker", str(self.attacker), "--benign", str(ALICE), "--benign", str(self.carol),
                         "--benign", str(BOB), "--warmup", "180", "--cooldown", "30", "--max-duration", "180",
                         timeout=3600, CYBLOCKS_STEP_CAP="40", CYBLOCKS_IDLE_MAX="5", **FAST_ENV)
        self.report("llm-run-2", out, paths)
        self.assertIsNotNone(paths, out.stderr[-3000:])
        metrics = llm_metrics(paths, "benign-bob")
        print(f"[llm-run-2] returncode={out.returncode} {json.dumps(metrics)}", file=sys.stderr)
        self.assertEqual(out.returncode, 0, out.stderr[-3000:])
        self.assertGreater(metrics["calls"], 0)


if __name__ == "__main__":
    unittest.main()
