"""Live benign-actor check: deploy the office demo through the run_benign CLI and run the scripted alice golden on
workstation-1; optionally (LLM_LIVE=1) run the bob LLM golden once in the same deployment. Run:
    DOCKER_LIVE=1 uv run python -m unittest tests.live.test_s3_benign -v
    DOCKER_LIVE=1 LLM_LIVE=1 uv run python -m unittest tests.live.test_s3_benign -v     # + LLM run
"""
import copy
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

from backend import api, common
from backend.experiment import context, records
from backend.experiment.manifest import Manifest
from backend.experiment.runs import RunPaths
from tests.live.util import LLM_LIVE, remap_cidrs, requires_docker
from tests.support import FIXTURES, load_fixture

ENV_FILE = FIXTURES / "envs" / "benign_demo.json"
ALICE = FIXTURES / "graphs" / "benign_scripted_alice.json"
BOB = FIXTURES / "graphs" / "benign_llm_bob.json"
WORKSTATION = "cyblocks_office-demo_workstation-1"
DECISION = re.compile(r"^(\S+) \[(RUN|AGENT|FOUND)\]")


def run_benign(*args, timeout=3600, **env_overrides):
    env = dict(os.environ, **env_overrides)
    out = subprocess.run([sys.executable, "-m", "backend.experiment.run_benign", "--env", str(ENV_FILE), *args],
                         capture_output=True, text=True, timeout=timeout, env=env, cwd=common.REPO_ROOT)
    run_dir = out.stdout.strip().splitlines()[-1] if out.stdout.strip() else ""
    return out, RunPaths(Path(run_dir)) if run_dir else None


@requires_docker
class OfficeDemoBenignTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = load_fixture("envs/benign_demo.json")
        if remap_cidrs(copy.deepcopy(cls.env)):
            raise unittest.SkipTest("172.30.0.0/24 is taken on this machine; the goldens use its addresses")
        try:
            cls.out, cls.paths = run_benign("--graph", str(ALICE), CYBLOCKS_DELAY_SCALE="0.02")
        except BaseException:
            api.do_quit(cls.env)
            raise

    @classmethod
    def tearDownClass(cls):
        api.do_quit(cls.env)

    def alice_records(self):
        self.assertEqual(self.out.returncode, 0, self.out.stdout[-3000:] + self.out.stderr[-3000:])
        return records.read_jsonl(self.paths.actor_actions("benign-alice"))

    def test_alice_runs_as_alice_on_her_workstation(self):
        recs = self.alice_records()
        steps = json.loads(next(b for b in json.loads(ALICE.read_text())["blocks_on_canvas"]
                                if b["name"] == "Human")["properties"]["steps"])
        self.assertEqual(len(recs), len(steps), self.out.stderr[-3000:])
        for rec, step in zip(recs, steps):
            self.assertNotEqual(rec["outcome"], "rejected", rec)
            self.assertEqual((rec["container"], rec["user"]), (WORKSTATION, "alice"), rec)
            self.assertEqual((rec["tool"], rec["args"], rec["decided_by"]), (step["tool"], step["args"], "script"))
            self.assertEqual(rec["actor_kind"], "benign")
        self.assertEqual(Manifest.load(self.paths.manifest).status, "completed")
        self.assertEqual(len(records.read_jsonl(self.paths.actions)), len(recs))

    def test_home_listing_shows_alice_owned_files(self):
        rec = next(r for r in self.alice_records() if r["tool"] == "list-dir" and r["args"] == "/home/alice")
        self.assertEqual(rec["outcome"], "success", rec)
        notes = [l.split() for l in rec["output_excerpt"].splitlines() if l.endswith(" notes.txt")]
        self.assertTrue(notes, rec["output_excerpt"])
        self.assertEqual(notes[0][2:4], ["alice", "alice"], rec["output_excerpt"])

    def test_network_actions_reach_their_servers(self):
        seen = set()
        for rec in self.alice_records():
            if rec["tool"] not in ("ssh-command", "db-query", "browse"):
                continue
            seen.add(rec["tool"])
            self.assertEqual((rec["exit_code"], rec["outcome"]), (0, "success"), rec)
            self.assertNotRegex(rec["output_excerpt"], r"(?i)denied|refused|could not|ERROR \d+", rec)
            if rec["tool"] == "browse":
                self.assertTrue(rec["output_excerpt"].startswith("200 "), rec)
        self.assertEqual(seen, {"ssh-command", "db-query", "browse"})

    @unittest.skipUnless(LLM_LIVE, "set LLM_LIVE=1 to run the LLM persona (real API calls)")
    def test_llm_bob_run(self):
        out, paths = run_benign("--graph", str(BOB), "--no-deploy", timeout=3600,
                                CYBLOCKS_STEP_CAP="40", CYBLOCKS_IDLE_MAX="5")
        self.assertIsNotNone(paths, out.stderr[-3000:])
        metrics = llm_metrics(paths, "benign-bob")
        print(f"\n[llm-run] returncode={out.returncode} {json.dumps(metrics)}", file=sys.stderr)
        self.assertEqual(out.returncode, 0, out.stderr[-3000:])
        self.assertGreater(metrics["calls"], 0)
        for rec in records.read_jsonl(paths.actor_actions("benign-bob")):
            if rec["outcome"] != "rejected":
                self.assertEqual((rec["container"], rec["user"]), (WORKSTATION, "bob"), rec)


def llm_metrics(paths, actor):
    """calls, calls/min and mean model latency from the actor log and its action records. Latency = wall time
    of the actor minus command run time and idle sleeps, divided by the number of model calls."""
    manifest = Manifest.load(paths.manifest)
    started = context.parse_iso(manifest.actor(actor)["started_at"])
    decisions, idle_s = [], 0.0
    for line in paths.actor_log(actor).read_text().splitlines():
        m = DECISION.match(line)
        if m:
            decisions.append(context.parse_iso(m.group(1)))
            idle = re.search(r"\[AGENT\] idle ([\d.]+)s", line)
            idle_s += float(idle.group(1)) if idle else 0.0
    recs = records.read_jsonl(paths.actor_actions(actor))
    exec_s = sum((context.parse_iso(r["ended_at"]) - context.parse_iso(r["started_at"])).total_seconds()
                 for r in recs if r["outcome"] != "rejected" and r.get("ended_at"))
    calls = len(decisions)
    wall = (decisions[-1] - started).total_seconds() if decisions else 0.0
    scale = float(os.environ.get("CYBLOCKS_DELAY_SCALE", "1") or 1)
    return {"calls": calls, "wall_s": round(wall, 1),
            "calls_per_min": round(calls / wall * 60, 2) if wall else 0.0,
            "mean_latency_s": round(max(0.0, wall - exec_s - idle_s * scale) / calls, 2) if calls else None,
            "actions": len(recs), "rejected": sum(r["outcome"] == "rejected" for r in recs),
            "rejected_share": round(sum(r["outcome"] == "rejected" for r in recs) / len(recs), 2) if recs else 0.0}


if __name__ == "__main__":
    unittest.main()
