"""Live telemetry capture check: deploy the office demo, run the telemetry manager around a few `docker exec`
commands, and check every collector's output. Run:
    DOCKER_LIVE=1 uv run python -m unittest tests.live.test_s4_capture -v
"""
import json
import tempfile
import time
import unittest
from pathlib import Path

from backend.experiment import runs, targets
from backend.experiment.manifest import Manifest, new_manifest
from backend.telemetry import collector_container
from backend.telemetry.manager import TelemetryManager
from tests.live.util import deploy, docker, requires_docker, teardown

PROJECT = "office-demo"
WORKSTATION = "cyblocks_office-demo_workstation-1"


@requires_docker
class CaptureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.env = deploy("envs/benign_demo.json")
        try:
            cls.paths = runs.create_run(PROJECT, base=Path(cls.tmp.name))
            cls.marker = f"s4-marker-{cls.paths.run_id}"
            manifest = new_manifest(cls.paths, PROJECT)
            cls.manager = TelemetryManager(cls.paths, PROJECT, targets.load_dsl(PROJECT), manifest)
            cls.manager.start()
            cls.started = json.loads(json.dumps(manifest.collectors))
            intranet = next(c["ip"] for c in manifest.containers if c["host_name"] == "intranet")
            for i in range(3):
                docker("exec", WORKSTATION, "sh", "-c",
                       f"echo {cls.marker}-{i}; curl -sS -o /dev/null -w '%{{http_code}}\\n' http://{intranet}/")
            time.sleep(3)
            cls.manager.stop()
            cls.manifest = Manifest.load(cls.paths.manifest)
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

    def test_collectors_all_ok(self):
        self.assertEqual([c["status"] for c in self.started], ["ok"] * 3, self.started)
        statuses = {c["name"]: c for c in self.manifest.collectors}
        self.assertEqual(set(statuses), {"pcap", "docker_events", "kernel"})
        for c in statuses.values():
            self.assertEqual(c["status"], "ok", c)
        self.assertEqual(statuses["kernel"]["tool"], "falco")
        print(f"\n[s4] collectors={json.dumps(self.manifest.collectors)}\n[s4] clock={self.manifest.clock}")

    def test_manifest_inventory(self):
        names = {c["name"]: c for c in self.manifest.containers}
        self.assertIn(WORKSTATION, names)
        self.assertEqual(len(names[WORKSTATION]["id"]), 64)
        self.assertEqual(names[WORKSTATION]["role"], "host")
        net = next(n for n in self.manifest.networks if n["name"] == "cyblocks_office-demo_office")
        self.assertTrue(net["bridge"], net)
        self.assertTrue(self.manifest.platform.get("kernel"), self.manifest.platform)
        for key in ("offset_start_ns", "offset_end_ns", "min_rtt_ns"):
            self.assertIn(key, self.manifest.clock)

    def test_pcap_for_office_network_is_not_empty(self):
        pcap = self.paths.net / "cyblocks_office-demo_office.pcap"
        self.assertTrue(pcap.exists(), list(self.paths.telemetry.rglob("*")))
        self.assertGreater(pcap.stat().st_size, 24)          # more than the pcap file header

    def test_docker_events_has_the_execs(self):
        lines = [json.loads(l) for l in self.paths.docker_events.read_text().splitlines() if l.strip()]
        self.assertTrue(lines)
        self.assertTrue(any(str(e.get("Action", "")).startswith("exec_start") for e in lines), lines[:5])

    def test_kernel_raw_contains_the_exec(self):
        raw = self.paths.kernel / "raw.jsonl"
        self.assertTrue(raw.exists(), list(self.paths.telemetry.rglob("*")))
        hits = [l for l in raw.read_text(errors="replace").splitlines() if self.marker in l]
        self.assertTrue(hits)
        self.assertIn("cyblocks_process_exec", hits[0])

    def test_nothing_left_running(self):
        left = docker("ps", "-a", "--format", "{{.Names}}").stdout.split()
        for role in ("pcap", "falco", "clock", "telcopy"):
            self.assertNotIn(collector_container(PROJECT, role), left)
        vols = docker("volume", "ls", "--format", "{{.Name}}").stdout.split()
        self.assertFalse([v for v in vols if v.startswith(f"cyblocks_{PROJECT}_tel_")], vols)


if __name__ == "__main__":
    unittest.main()
