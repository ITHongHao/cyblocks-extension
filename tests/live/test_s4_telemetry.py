"""Live telemetry check: on the office demo, start telemetry, run the scripted alice golden
as a benign actor on workstation-1, stop telemetry (normalize + attribute), write the quality report, and check
the captures, the root-PID join, the network evidence and quality A1-A5. Run:
    DOCKER_LIVE=1 uv run python -m unittest tests.live.test_s4_telemetry -v
"""
import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from backend.attack.mapper import run_mapper
from backend.experiment import actors, context, records, runs, targets
from backend.experiment.context import ns_from_iso
from backend.experiment.manifest import Manifest, new_manifest
from backend.quality import report
from backend.telemetry import collector_container, images
from backend.telemetry.manager import TelemetryManager
from backend.telemetry.normalize import _ip_of
from tests.live.util import deploy, docker, remap_cidrs, requires_docker, teardown
from tests.support import FIXTURES, load_fixture

PROJECT = "office-demo"
ACTOR = "benign-alice"
WORKSTATION = "cyblocks_office-demo_workstation-1"
FILESERVER = "cyblocks_office-demo_fileserver"
ALICE = FIXTURES / "graphs" / "benign_scripted_alice.json"
DELAY_SCALE = "0.02"                       # the golden's ~500 s of think time -> ~10 s


@requires_docker
class TelemetryAcceptanceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if remap_cidrs(copy.deepcopy(load_fixture("envs/benign_demo.json"))):
            raise unittest.SkipTest("172.30.0.0/24 is taken on this machine; the alice golden uses its addresses")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.env = deploy("envs/benign_demo.json")
        try:
            graph = json.loads(ALICE.read_text())
            keep = os.environ.get("CYBLOCKS_KEEP_RUN")          # a directory: keep the run dir there to inspect
            cls.paths = runs.create_run(PROJECT, base=Path(keep or cls.tmp.name))
            manifest = new_manifest(cls.paths, PROJECT)
            manifest.actors.append(actors.actor_entry(ACTOR, graph, "benign"))
            cls.manager = TelemetryManager(cls.paths, PROJECT, targets.load_dsl(PROJECT), manifest)
            cls.manager.start()
            script = run_mapper(cls.paths.script(ACTOR), graph)
            env = context.actor_env(cls.paths.root, ACTOR, "benign", PROJECT)
            env["CYBLOCKS_DELAY_SCALE"] = DELAY_SCALE
            cls.exit_code = actors.run_actor(script, env, cls.paths.actor_log(ACTOR))
            records.merge_actions(cls.paths)
            cls.manager.stop()
            cls.report = report.write_report(cls.paths)
            cls.manifest = Manifest.load(cls.paths.manifest)
            cls.actions = records.read_jsonl(cls.paths.actions)
            cls.events = records.read_jsonl(cls.paths.events)
            print(f"\n[s4-telemetry] run={cls.paths.root}\n[s4-telemetry] attribution={cls.manifest.attribution} "
                  f"collectors={json.dumps(cls.manifest.collectors)}\n" + report.render_md(cls.report), file=sys.stderr)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        try:
            if hasattr(cls, "manager"):
                cls.manager.stop()
        finally:
            try:
                teardown(cls.env)
            finally:
                cls.tmp.cleanup()

    def check(self, cid):
        return next(c for c in self.report["checks"] if c["id"] == cid)

    def pids(self, rec):
        path = self.paths.actions_dir / f"{rec['action_id']}.pids"
        return {int(p) for p in path.read_text().split()} if path.exists() else set()

    def test_actor_ran_every_step(self):
        self.assertEqual(self.exit_code, 0, self.paths.actor_log(ACTOR).read_text()[-3000:])
        steps = json.loads(next(b for b in json.loads(ALICE.read_text())["blocks_on_canvas"]
                                if b["name"] == "Human")["properties"]["steps"])
        self.assertEqual(len(self.actions), len(steps))
        self.assertFalse([a for a in self.actions if a["outcome"] == "rejected"])

    def test_pcap_opens_with_tcpdump(self):
        pcaps = sorted(self.paths.net.glob("*.pcap"))
        self.assertTrue(pcaps, list(self.paths.telemetry.rglob("*")))
        for pcap in pcaps:
            out = docker("run", "--rm", "--net=none", "-v", f"{self.paths.net.resolve()}:/pcap:ro", images()["helper"],
                         "tcpdump", "-nr", f"/pcap/{pcap.name}", "-c", "5", check=False)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertTrue(out.stdout.strip(), f"{pcap.name} has no packets")

    def test_docker_events_not_empty(self):
        self.assertTrue(self.paths.docker_events.read_text().strip())
        self.assertTrue([e for e in self.events if e["source"] == "docker"])

    def test_root_pid_join_resolves_95_percent(self):
        executed = [a for a in self.actions if a["outcome"] != "rejected"]
        resolved = [a for a in executed if a.get("root_pid_host") is not None]
        unresolved = [{k: a.get(k) for k in ("action_id", "command", "started_at")}
                      for a in executed if a.get("root_pid_host") is None]
        self.assertGreaterEqual(len(resolved) / len(executed), 0.95, unresolved)
        for a in resolved:
            self.assertEqual(a["container"], WORKSTATION)

    def test_net_connect_for_a_network_action(self):
        net_actions = [a for a in self.actions if a["tool"] in ("browse", "download", "ssh-command", "db-query")]
        connects = [e for e in self.events if e["type"] == "net_connect" and e["container"] == WORKSTATION]
        hits = [a["action_id"] for a in net_actions for e in connects if e["pid_host"] in self.pids(a)]
        self.assertTrue(hits, f"{len(connects)} connects, none from a network action's pids")

    def test_ssh_shows_server_side_accept_with_the_client_ip(self):
        ws_ip = next(c["ip"] for c in self.manifest.containers if c["name"] == WORKSTATION)
        ssh = next(a for a in self.actions if a["tool"] == "ssh-command")
        lo, hi = ns_from_iso(ssh["started_at"]) - 10**9, ns_from_iso(ssh["ended_at"]) + 2 * 10**9
        accepts = [e for e in self.events if e["type"] == "net_accept" and e["container"] == FILESERVER
                   and lo <= ns_from_iso(e["ts"]) <= hi]
        self.assertTrue([e for e in accepts if _ip_of(e["net"]["src"]) == ws_ip
                         and (e["net"]["dst"] or "").endswith(":22")], accepts)

    def test_quality_a1_to_a5_pass(self):
        statuses = {c["id"]: c["status"] for c in self.report["checks"]}
        failing = [c for c in self.report["checks"] if c["id"] != "A6" and c["status"] != "pass"]
        self.assertFalse(failing, json.dumps(failing, indent=1))
        self.assertEqual(statuses["A6"], "na")          # no canaries in this run
        self.assertTrue(self.paths.quality_json.exists() and self.paths.quality_md.exists())

    def test_nothing_left_running(self):
        left = docker("ps", "-a", "--format", "{{.Names}}").stdout.split()
        for role in ("pcap", "falco", "clock", "telcopy"):
            self.assertNotIn(collector_container(PROJECT, role), left)
        vols = docker("volume", "ls", "--format", "{{.Name}}").stdout.split()
        self.assertFalse([v for v in vols if v.startswith(f"cyblocks_{PROJECT}_tel_")], vols)


if __name__ == "__main__":
    unittest.main()
