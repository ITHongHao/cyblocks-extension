"""Telemetry capture side: collectors and the telemetry manager, with fake docker runners (no Docker)."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from backend.compiler.dsl import to_dsl
from backend.experiment import runs
from backend.experiment.manifest import Manifest
from backend import telemetry
from backend.telemetry import clock, docker_events, manager, pcap
from backend.telemetry.kernel import falco
from tests.support import load_fixture


def done(stdout="", returncode=0, stderr=""):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


class FakeRunner:
    """Answers docker argv lists by the first matching prefix; records every call."""
    def __init__(self, responses=None, default=None):
        self.responses = list(responses or [])
        self.default = default or done()
        self.calls = []

    def __call__(self, args):
        self.calls.append(list(args))
        for prefix, result in self.responses:
            if list(args[:len(prefix)]) == list(prefix):
                return result(args) if callable(result) else result
        return self.default

    def called(self, *prefix):
        return [c for c in self.calls if c[:len(prefix)] == list(prefix)]


class BridgeNameTest(unittest.TestCase):
    def test_explicit_bridge_option_wins(self):
        net = {"Id": "abcdef0123456789ffff", "Options": {"com.docker.network.bridge.name": "cy0"}}
        self.assertEqual(pcap.bridge_name(net), "cy0")

    def test_default_is_br_plus_twelve_id_chars(self):
        self.assertEqual(pcap.bridge_name({"Id": "abcdef0123456789ffff", "Options": {}}), "br-abcdef012345")
        self.assertEqual(pcap.bridge_name({"Id": "abcdef0123456789ffff", "Options": None}), "br-abcdef012345")

    def test_script_runs_one_tcpdump_per_bridge(self):
        script = pcap.tcpdump_script({"cyblocks_p_a": "br-111111111111", "cyblocks_p_b": "br-222222222222"})
        self.assertIn("tcpdump -i br-111111111111 -U -s 0 -w /out/net/cyblocks_p_a.pcap 2>/out/net/cyblocks_p_a.stderr &",
                      script)
        self.assertIn("tcpdump -i br-222222222222 -U -s 0 -w /out/net/cyblocks_p_b.pcap", script)
        self.assertIn("trap", script)
        self.assertIn("wait", script)


class DropCountTest(unittest.TestCase):
    def test_tcpdump_stats(self):
        text = ("tcpdump: listening on br-1, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n"
                "42 packets captured\n45 packets received by filter\n3 packets dropped by kernel\n")
        self.assertEqual(pcap.parse_tcpdump_stats(text),
                         {"packets_captured": 42, "packets_received": 45, "packets_dropped": 3})

    def test_missing_stats(self):
        self.assertEqual(pcap.parse_tcpdump_stats("tcpdump: br-x: No such device exists\n"),
                         {"packets_captured": None, "packets_received": None, "packets_dropped": None})

    def test_split_container_log_by_network(self):
        log = "== cyblocks_p_a\n5 packets captured\n0 packets dropped by kernel\n== cyblocks_p_b\noops\n"
        self.assertEqual(pcap.split_stderr_dump(log), {"cyblocks_p_a": "5 packets captured\n0 packets dropped by kernel\n",
                                                       "cyblocks_p_b": "oops\n"})

    def test_falco_shutdown_counters(self):
        text = ("SIGINT received, exiting...\nSyscall event drop monitoring:\n"
                "   - event drop detected: 7 occurrences\n   - num times actions taken: 2\nEvents detected: 120\n")
        self.assertEqual(falco.parse_counters(text), {"events_detected": 120, "drop_occurrences": 7})
        self.assertEqual(falco.parse_counters("killed"), {"events_detected": None, "drop_occurrences": None})


def boom(message):
    def raiser(args):
        raise RuntimeError(message)
    return raiser


RUNNING = ["inspect", "-f", "{{.State.Running}}"]
NETS = [{"name": "cyblocks_p_a", "bridge": "br-111111111111"}, {"name": "cyblocks_p_b", "bridge": "br-222222222222"}]


class PcapCollectorTest(unittest.TestCase):
    def collector(self, runner, networks=NETS):
        return pcap.PcapCollector("p", "cyblocks_p_tel_r", networks, runner=runner, sleep=lambda s: None)

    def test_start_runs_one_host_network_container_with_capture_caps(self):
        runner = FakeRunner([(RUNNING, done("true\n"))])
        col = self.collector(runner)
        col.start()
        self.assertEqual(col.status()["status"], "ok", col.status())
        run = runner.called("run", "-d")[0]
        self.assertEqual(run[:13], ["run", "-d", "--name", "cyblocks_p__tel_pcap", "--net=host", "--cap-add", "NET_ADMIN",
                                    "--cap-add", "NET_RAW", "-v", "cyblocks_p_tel_r:/out", "cyblocks-telemetry:1", "sh"])
        self.assertEqual(run[13], "-c")
        self.assertEqual(run[14], pcap.tcpdump_script({"cyblocks_p_a": "br-111111111111",
                                                       "cyblocks_p_b": "br-222222222222"}))
        self.assertLess(runner.calls.index(["rm", "-f", "cyblocks_p__tel_pcap"]), runner.calls.index(run))

    def test_early_exit_at_start_is_unavailable(self):
        runner = FakeRunner([(RUNNING, done("false\n")), (["logs"], done("", stderr="tcpdump: br-111111111111: No such device"))])
        col = self.collector(runner)
        col.start()
        st = col.status()
        self.assertEqual(st["status"], "unavailable")
        self.assertIn("No such device", st["reason"])
        self.assertEqual(runner.calls[-1], ["rm", "-f", "cyblocks_p__tel_pcap"])
        col.stop()                                          # never started: only a cleanup rm
        self.assertFalse(runner.called("stop"))

    def test_no_networks_is_unavailable(self):
        runner = FakeRunner()
        col = self.collector(runner, networks=[])
        col.start()
        self.assertEqual(col.status()["status"], "unavailable")
        self.assertFalse(runner.called("run"))

    def stopped(self, logs, running_at_stop="true"):
        runner = FakeRunner([(RUNNING, done("true\n"))])
        col = self.collector(runner)
        col.start()
        runner.responses[:0] = [(RUNNING, done(running_at_stop + "\n")),
                                (["inspect", "-f", "{{.State.ExitCode}}"], done("1\n")), (["logs"], done(logs))]
        col.stop()
        self.assertTrue(runner.called("stop", "-t", "10", "cyblocks_p__tel_pcap"))
        self.assertEqual(runner.calls[-1], ["rm", "-f", "cyblocks_p__tel_pcap"])
        return col.status()

    def test_stop_sums_drops_over_bridges(self):
        st = self.stopped("== cyblocks_p_a\n10 packets captured\n3 packets dropped by kernel\n"
                          "== cyblocks_p_b\n5 packets captured\n4 packets dropped by kernel\n")
        self.assertEqual((st["status"], st["packets_dropped"]), ("ok", 7))
        self.assertEqual(st["per_network"]["cyblocks_p_b"]["packets_captured"], 5)

    def test_missing_stats_is_degraded(self):
        st = self.stopped("== cyblocks_p_a\n10 packets captured\n0 packets dropped by kernel\n== cyblocks_p_b\n")
        self.assertEqual(st["status"], "degraded")
        self.assertIn("cyblocks_p_b", st["reason"])

    def test_container_dead_at_stop_is_degraded(self):
        st = self.stopped("== cyblocks_p_a\n1 packet captured\n== cyblocks_p_b\n1 packet captured\n",
                          running_at_stop="false")
        self.assertEqual(st["status"], "degraded")
        self.assertIn("exited early (code 1)", st["reason"])


class HelperContainersTest(unittest.TestCase):
    def test_helper_image_present_is_not_rebuilt(self):
        runner = FakeRunner()
        self.assertEqual(telemetry.ensure_helper_image(runner), "cyblocks-telemetry:1")
        self.assertEqual(runner.calls, [["image", "inspect", "cyblocks-telemetry:1"]])

    def test_helper_image_missing_is_built_from_the_pinned_base(self):
        runner = FakeRunner([(["image", "inspect"], done(returncode=1))])
        telemetry.ensure_helper_image(runner)
        self.assertEqual(runner.called("build")[0], ["build", "-t", "cyblocks-telemetry:1", "--build-arg",
                                                     "BASE=alpine:3.20", str(telemetry.IMAGE_DIR)])
        self.assertTrue((telemetry.IMAGE_DIR / "Dockerfile").exists())

    def test_helper_image_build_failure_raises(self):
        runner = FakeRunner([(["image", "inspect"], done(returncode=1)), (["build"], done(returncode=1, stderr="no net"))])
        with self.assertRaisesRegex(RuntimeError, "no net"):
            telemetry.ensure_helper_image(runner)

    def test_platform_probe_image_is_the_pinned_one(self):
        from backend import platform_probe
        self.assertEqual(platform_probe.PROBE_IMAGE, telemetry.images()["probe"])
        calls = []

        def run(argv):
            calls.append(argv)
            return done("kernel=6.5\narch=aarch64\n")
        with mock.patch("backend.common.configure_docker_cli_environment"), \
                mock.patch("backend.common.docker_bin", return_value="docker"), \
                mock.patch("backend.common.docker_resolution", return_value={}):
            info = platform_probe.probe(run)
        self.assertEqual(info["kernel"], "6.5")
        probe_run = next(c for c in calls if c[1] == "run")
        self.assertIn(telemetry.images()["probe"], probe_run)

    def test_collector_names_never_match_a_host_container(self):
        from backend.compiler.helpers import host_container_name
        roles = ("pcap", "falco", "clock", "telcopy")
        hosts = [{"name": n, "ip": f"172.30.0.{i + 10}"} for i, n in enumerate(
            roles + ("tel_pcap", "_tel_falco", "Tel Clock", "__tel_telcopy", "tel-pcap"))]
        hosts.append({"name": "pcap", "ip": "172.30.0.99"})           # a duplicate name gets a hash suffix
        env = {"name": "p", "networks": [{"subnets": [{"hosts": hosts}]}]}
        host_names = {host_container_name(env, h) for h in hosts}
        collectors = {telemetry.collector_container("p", r) for r in roles}
        self.assertEqual(collectors, {f"cyblocks_p__tel_{r}" for r in roles})
        self.assertFalse(host_names & collectors, host_names)

    def test_clock_container(self):
        runner = FakeRunner()
        self.assertEqual(clock.start_clock_container("p", "img:1", runner), "cyblocks_p__tel_clock")
        self.assertEqual(runner.calls, [["rm", "-f", "cyblocks_p__tel_clock"],
                                        ["run", "-d", "--name", "cyblocks_p__tel_clock", "img:1", "sleep", "infinity"]])
        with self.assertRaisesRegex(RuntimeError, "denied"):
            clock.start_clock_container("p", "img:1", FakeRunner([(["run"], done(returncode=1, stderr="denied"))]))


class FalcoRulesTest(unittest.TestCase):
    def test_rules_list_only_the_run_containers_short_ids(self):
        rules = falco.render_rules(["b" * 64, "0123456789ab" + "c" * 52, "b" * 64])
        self.assertIn('items: ["012345678' + '9ab", "bbbbbbbbbbbb"]', rules)
        self.assertNotIn("__CY_CONTAINER_IDS__", rules)
        self.assertIn("rule: cyblocks_process_exec", rules)

    def test_no_containers_is_an_error(self):
        with self.assertRaises(ValueError):
            falco.render_rules([])

    def test_create_command_shape(self):
        argv = falco.create_args("cyblocks_p__tel_falco", "cyblocks_p_tel_r", "falco:img")
        self.assertEqual(argv[:4], ["create", "--name", "cyblocks_p__tel_falco", "--privileged"])
        joined = " ".join(argv)
        for part in ("-v /sys/kernel/tracing:/sys/kernel/tracing:ro",
                     "-v /var/run/docker.sock:/host/var/run/docker.sock", "-v /proc:/host/proc:ro",
                     "-v /etc:/host/etc:ro", "-v cyblocks_p_tel_r:/out", "falco:img falco -r /etc/cyblocks_rules.yaml",
                     "-o json_output=true", "-o json_include_output_property=false", "-o stdout_output.enabled=false",
                     "-o file_output.enabled=true", "-o file_output.keep_alive=true",
                     "-o file_output.filename=/out/kernel/raw.jsonl", "-o buffered_outputs=false"):
            self.assertIn(part, joined)

    def falco_runner(self, logs="Opening 'syscall' source with modern BPF probe.\n", running="true 0"):
        return FakeRunner([(["inspect"], done(running + "\n")), (["logs"], done("", stderr=logs))])

    def test_start_creates_copies_rules_and_waits_for_readiness(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = self.falco_runner()
            col = falco.FalcoCollector("p", work_dir=Path(tmp), runner=runner, image="falco:img",
                                       platform={"privileged": True}, sleep=lambda s: None)
            col.start("cyblocks_p_tel_r", ["a" * 64])
            self.assertEqual(col.status()["status"], "ok", col.status())
            self.assertEqual(col.status()["tool"], "falco")
            verbs = [c[0] for c in runner.calls]
            self.assertLess(verbs.index("create"), verbs.index("cp"))
            self.assertLess(verbs.index("cp"), verbs.index("start"))
            cp = runner.called("cp")[0]
            self.assertEqual(cp[2], "cyblocks_p__tel_falco:/etc/cyblocks_rules.yaml")
            self.assertIn('"aaaaaaaaaaaa"', Path(cp[1]).read_text())

    def test_privileged_refused_is_unavailable_without_trying(self):
        runner = FakeRunner()
        col = falco.FalcoCollector("p", work_dir=Path("/nonexistent"), runner=runner, image="falco:img",
                                   platform={"privileged": False}, sleep=lambda s: None)
        col.start("vol", ["a" * 64])
        st = col.status()
        self.assertEqual(st["status"], "unavailable")
        self.assertIn("privileged", st["reason"])
        self.assertFalse(runner.called("create"))

    def test_start_failure_is_unavailable_with_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = FakeRunner([(["create"], done(returncode=1, stderr="permission denied"))])
            col = falco.FalcoCollector("p", work_dir=Path(tmp), runner=runner, image="falco:img",
                                       platform={}, sleep=lambda s: None)
            col.start("vol", ["a" * 64])
            self.assertEqual(col.status()["status"], "unavailable")
            self.assertIn("permission denied", col.status()["reason"])

    def test_exit_before_ready_is_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = self.falco_runner(logs="Error: cannot load the modern probe\n", running="false 1")
            col = falco.FalcoCollector("p", work_dir=Path(tmp), runner=runner, image="falco:img",
                                       platform={}, sleep=lambda s: None)
            col.start("vol", ["a" * 64])
            self.assertEqual(col.status()["status"], "unavailable")
            self.assertIn("cannot load the modern probe", col.status()["reason"])
            self.assertTrue(runner.called("rm", "-f", "cyblocks_p__tel_falco"))

    def test_stop_records_counters_and_degrades_when_it_died_early(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = self.falco_runner(logs="Opening 'syscall' source\n- event drop detected: 0 occurrences\n"
                                            "Events detected: 9\n")
            col = falco.FalcoCollector("p", work_dir=Path(tmp), runner=runner, image="falco:img",
                                       platform={}, sleep=lambda s: None)
            col.start("vol", ["a" * 64])
            runner.responses.insert(0, (["inspect"], done("false 137\n")))
            col.stop()
            st = col.status()
            self.assertEqual((st["status"], st["events_detected"], st["drop_occurrences"]), ("degraded", 9, 0))
            self.assertIn("137", st["reason"])
            self.assertTrue(runner.called("rm", "-f", "cyblocks_p__tel_falco"))


class ClockTest(unittest.TestCase):
    def test_smallest_round_trip_wins(self):
        # (host before, docker date, host after) per sample
        samples = [(1000, 1600, 1400), (2000, 2120, 2100), (3000, 3700, 3500)]
        host_times = iter([t for s in samples for t in (s[0], s[2])])
        dates = iter([s[1] for s in samples])
        runner = lambda args: done(f"{next(dates)}\n")
        got = clock.sample_offset("c", n=3, runner=runner, now_ns=lambda: next(host_times))
        self.assertEqual(got, {"offset_ns": 70, "rtt_ns": 100})

    def test_sample_uses_docker_exec_date(self):
        runner = FakeRunner(default=done("5\n"))
        clock.sample_offset("cyblocks_p__tel_pcap", n=2, runner=runner, now_ns=lambda: 0)
        self.assertEqual(runner.calls[0], ["exec", "cyblocks_p__tel_pcap", "date", "+%s%N"])
        self.assertEqual(len(runner.calls), 2)

    def test_no_valid_sample_raises(self):
        with self.assertRaises(RuntimeError):
            clock.sample_offset("c", n=2, runner=lambda a: done("", returncode=1, stderr="no such container"),
                                now_ns=lambda: 0)

    def test_interpolation_is_linear_between_offsets(self):
        c = {"offset_start_ns": 100, "offset_end_ns": 300}
        self.assertEqual(clock.interpolate(1000, c, 1000, 2000), 900)
        self.assertEqual(clock.interpolate(1500, c, 1000, 2000), 1300)
        self.assertEqual(clock.interpolate(2300, c, 1000, 2000), 2000)
        self.assertEqual(clock.interpolate(500, c, 1000, 2000), 400)          # clamped before start
        self.assertEqual(clock.interpolate(1500, {"offset_start_ns": 100}, 1000, 2000), 1400)
        self.assertEqual(clock.interpolate(1500, c, 1000, 1000), 1400)


class DockerEventsTest(unittest.TestCase):
    def test_argv_filters_every_run_container(self):
        argv = docker_events.events_argv("/bin/docker", ["c1", "c2"])
        self.assertEqual(argv, ["/bin/docker", "events", "--format", "{{json .}}",
                                "--filter", "container=c1", "--filter", "container=c2"])

    def test_start_and_stop_count_lines(self):
        class FakeProc:
            def __init__(self, argv, stdout, stderr):
                self.argv, self.out, self.rc = argv, stdout, None
                stdout.write('{"status":"exec_start"}\n{"status":"exec_die"}\n')
                stdout.flush()
            def poll(self): return self.rc
            def terminate(self): self.rc = -15
            def wait(self, timeout=None): return self.rc
            def kill(self): self.rc = -9
            stderr = None
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "docker_events.jsonl"
            col = docker_events.DockerEventsCollector(out, ["c1"], popen=FakeProc, docker="docker",
                                                      sleep=lambda s: None)
            col.start()
            self.assertEqual(col.status()["status"], "ok")
            col.stop()
            self.assertEqual(col.status()["status"], "ok")
            self.assertEqual(col.status()["events"], 2)
            col.stop()                                               # idempotent

    def test_stderr_goes_to_a_file_and_popen_failure_closes_handles(self):
        class ExitingProc:
            def __init__(self, argv, stdout, stderr):
                stderr.write("Cannot connect to the Docker daemon\n")
                stderr.flush()
            def poll(self): return 1
            stderr = None
        def failing_popen(*a, **k):
            raise OSError("no docker binary")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "docker_events.jsonl"
            col = docker_events.DockerEventsCollector(out, ["c1"], popen=ExitingProc, docker="docker", sleep=lambda s: None)
            col.start()
            self.assertEqual(col.status()["status"], "unavailable")
            self.assertIn("Cannot connect", col.status()["reason"])
            self.assertTrue((Path(tmp) / "docker_events.stderr").exists())
            col = docker_events.DockerEventsCollector(out, ["c1"], popen=failing_popen, docker="docker")
            with self.assertRaises(OSError):
                col.start()
            self.assertIsNone(col._file)
            self.assertIsNone(col._err)

    def test_no_containers_is_unavailable(self):
        col = docker_events.DockerEventsCollector(Path("/x"), [], popen=None, docker="docker")
        col.start()
        self.assertEqual(col.status()["status"], "unavailable")


class FakeCollector:
    def __init__(self, name, fail_start=False, fail_stop=False, log=None):
        self.name, self.fail_start, self.fail_stop, self.log = name, fail_start, fail_stop, log
        self.state = {"name": name, "status": "unavailable", "reason": "not started"}

    def start(self, *args):
        self.log.append(("start", self.name))
        if self.fail_start:
            raise RuntimeError(f"{self.name} exploded")
        self.state = {"name": self.name, "status": "ok", "reason": ""}

    def stop(self):
        self.log.append(("stop", self.name))
        if self.fail_stop:
            raise RuntimeError(f"{self.name} stop exploded")

    def status(self):
        return dict(self.state)

    def alive(self):
        return self.state["status"] == "ok"


def inventory_runner(extra=()):
    containers = [
        {"Id": "a" * 64, "Name": "/cyblocks_office-demo_workstation-1", "State": {"Running": True},
         "NetworkSettings": {"Networks": {"cyblocks_office-demo_cyblocks_office-demo_office": {"IPAddress": "172.30.0.10"}}}},
        {"Id": "b" * 64, "Name": "/cyblocks_office-demo_intranet", "State": {"Running": True},
         "NetworkSettings": {"Networks": {"cyblocks_office-demo_cyblocks_office-demo_office": {"IPAddress": "172.30.0.12"}}}},
        {"Id": "c" * 64, "Name": "/cyblocks_office-demo_attacker", "State": {"Running": True},
         "NetworkSettings": {"Networks": {"cyblocks_office-demo_cyblocks_office-demo_office": {"IPAddress": "172.30.0.99"}}}},
    ]
    nets = [{"Name": "cyblocks_office-demo_cyblocks_office-demo_office", "Id": "f" * 64, "Options": {},
             "Labels": {"com.docker.compose.network": "cyblocks_office-demo_office"},
             "IPAM": {"Config": [{"Subnet": "172.30.0.0/24", "Gateway": "172.30.0.1"}]}}]
    return FakeRunner([*extra, (["inspect"], done(json.dumps(containers), returncode=1)),
                       (["network", "ls"], done("ffff\n")), (["network", "inspect"], done(json.dumps(nets)))])


class ManagerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.paths = runs.create_run("office-demo", base=Path(self.tmp.name), run_id="20261116T000000Z-abcdef")
        self.manifest = Manifest(run_id=self.paths.run_id, project="office-demo")
        self.dsl = to_dsl(load_fixture("envs/benign_demo.json"))
        self.log = []

    def tearDown(self):
        self.tmp.cleanup()

    def make(self, runner, fail=(), fail_stop=(), offsets=None):
        fakes = {n: FakeCollector(n, n in fail, n in fail_stop, self.log) for n in ("pcap", "docker_events", "kernel")}
        offsets = iter(offsets or [{"offset_ns": 10, "rtt_ns": 50}, {"offset_ns": 30, "rtt_ns": 40}])
        def sampler(container):
            self.log.append(("clock", container))
            return next(offsets)
        mgr = manager.TelemetryManager(
            self.paths, "office-demo", self.dsl, self.manifest, runner=runner,
            probe_fn=lambda: {"os": "darwin", "privileged": True}, sampler=sampler,
            factories={n: (lambda m, n=n: fakes[n]) for n in fakes})
        return mgr, fakes

    def test_start_fills_manifest_inventory(self):
        mgr, _ = self.make(inventory_runner())
        mgr.start()
        m = self.manifest
        self.assertEqual(m.platform, {"os": "darwin", "privileged": True})
        by_name = {c["name"]: c for c in m.containers}
        ws = by_name["cyblocks_office-demo_workstation-1"]
        self.assertEqual((ws["id"], ws["role"], ws["host_name"], ws["subnet"], ws["ip"]),
                         ("a" * 64, "host", "workstation-1", "office", "172.30.0.10"))
        self.assertEqual(by_name["cyblocks_office-demo_attacker"]["role"], "attacker")
        self.assertNotIn("cyblocks_office-demo_db", by_name)                 # not running/inspected
        self.assertEqual(m.networks, [{"name": "cyblocks_office-demo_office", "id": "f" * 64,
                                       "docker_name": "cyblocks_office-demo_cyblocks_office-demo_office",
                                       "bridge": "br-ffffffffffff", "cidr": "172.30.0.0/24", "subnet": "office"}])
        self.assertTrue(mgr.runner.called("network", "ls", "-q", "--filter",
                                          "label=com.docker.compose.project=cyblocks_office-demo"))
        self.assertEqual([c["name"] for c in m.collectors], ["pcap", "docker_events", "kernel"])
        self.assertTrue(all(c["status"] == "ok" for c in m.collectors))
        self.assertEqual(m.clock["offset_start_ns"], 10)
        self.assertTrue(self.paths.manifest.exists())
        self.assertTrue(mgr.runner.called("volume", "create", "cyblocks_office-demo_tel_20261116T000000Z-abcdef"))

    def test_start_order_and_failure_isolation(self):
        mgr, _ = self.make(inventory_runner(), fail=("pcap",))
        mgr.start()
        starts = [e for e in self.log if e[0] in ("start", "clock")]
        self.assertEqual([e[1] for e in starts][:1], ["pcap"])
        self.assertEqual([e[1] for e in starts if e[0] == "start"], ["pcap", "docker_events", "kernel"])
        status = {c["name"]: c for c in self.manifest.collectors}
        self.assertEqual(status["pcap"]["status"], "unavailable")
        self.assertIn("pcap exploded", status["pcap"]["reason"])
        self.assertEqual((status["docker_events"]["status"], status["kernel"]["status"]), ("ok", "ok"))
        # pcap is down, so the clock is sampled from the dedicated clock container
        self.assertEqual(next(e for e in self.log if e[0] == "clock")[1], "cyblocks_office-demo__tel_clock")
        self.assertTrue(mgr.runner.called("run", "-d", "--name", "cyblocks_office-demo__tel_clock"))

    def test_probe_and_volume_failures_do_not_stop_collectors(self):
        runner = inventory_runner(extra=[(["volume", "create"], done(returncode=1, stderr="disk full"))])
        mgr, fakes = self.make(runner)
        mgr.probe_fn = lambda: (_ for _ in ()).throw(RuntimeError("probe broke"))
        mgr.start()
        self.assertIn("probe broke", self.manifest.platform["error"])
        status = {c["name"]: c for c in self.manifest.collectors}
        self.assertEqual(status["pcap"]["status"], "unavailable")
        self.assertIn("disk full", status["pcap"]["reason"])
        self.assertEqual(status["kernel"]["status"], "unavailable")
        self.assertEqual(status["docker_events"]["status"], "ok")
        self.assertNotIn(("start", "pcap"), self.log)

    def test_stop_reverses_samples_clock_before_pcap_and_cleans_up(self):
        mgr, _ = self.make(inventory_runner())
        mgr.start()
        self.log.clear()
        mgr.stop()
        order = [e[0] + ":" + e[1] for e in self.log]
        self.assertEqual(order, ["stop:kernel", "stop:docker_events", "clock:cyblocks_office-demo__tel_pcap", "stop:pcap"])
        vol = "cyblocks_office-demo_tel_20261116T000000Z-abcdef"
        r = mgr.runner
        self.assertTrue(r.called("cp", "cyblocks_office-demo__tel_telcopy:/out/."))
        self.assertEqual(r.called("cp")[0][2], str(self.paths.telemetry))
        self.assertTrue(r.called("volume", "rm", "-f", vol))
        self.assertTrue(r.called("rm", "-f", "cyblocks_office-demo__tel_telcopy"))
        self.assertEqual(self.manifest.clock["offset_start_ns"], 10)
        self.assertEqual(self.manifest.clock["offset_end_ns"], 30)
        self.assertEqual(self.manifest.clock["min_rtt_ns"], 40)
        calls = len(r.calls)
        mgr.stop()                                                   # idempotent
        self.assertEqual(len(r.calls), calls)
        self.assertEqual(Manifest.load(self.paths.manifest).clock["offset_end_ns"], 30)

    def test_stop_after_partial_start(self):
        mgr, fakes = self.make(inventory_runner())
        mgr._create_volume()
        mgr._start_pcap()                                           # start died after pcap
        mgr.stop()
        stops = [e[1] for e in self.log if e[0] == "stop"]
        self.assertEqual(stops, ["kernel", "docker_events", "pcap"])
        self.assertTrue(mgr.runner.called("volume", "rm", "-f"))

    def test_stop_without_start_and_failing_stop_still_cleans(self):
        mgr, _ = self.make(inventory_runner(), fail_stop=("kernel",))
        mgr.start()
        mgr.stop()
        status = {c["name"]: c for c in self.manifest.collectors}
        self.assertEqual(status["kernel"]["status"], "degraded")
        self.assertIn("stop exploded", status["kernel"]["reason"])
        self.assertTrue(mgr.runner.called("volume", "rm", "-f"))

    def test_real_pcap_collector_dead_at_stop_is_degraded_in_manifest(self):
        runner = inventory_runner(extra=[(RUNNING, done("true\n"))])
        mgr, _ = self.make(runner)
        mgr.factories["pcap"] = lambda m: pcap.PcapCollector(m.project, m.volume, m.manifest.networks,
                                                             runner=m.runner, sleep=lambda s: None)
        mgr.start()
        self.assertEqual(self.manifest.collectors[0]["status"], "ok")
        runner.responses.insert(0, (RUNNING, done("false\n")))
        mgr.stop()
        st = self.manifest.collectors[0]
        self.assertEqual((st["name"], st["status"]), ("pcap", "degraded"))
        self.assertIn("exited early", st["reason"])
        self.assertTrue(runner.called("stop", "-t", "10", "cyblocks_office-demo__tel_pcap"))

    def test_manager_copies_the_collector_status(self):
        mgr, fakes = self.make(inventory_runner())
        mgr.start()
        fakes["kernel"].state = {"name": "kernel", "status": "degraded", "reason": "x", "tool": "falco", "drops": 4}
        mgr.stop()
        self.assertEqual(self.manifest.collectors[2], {"name": "kernel", "status": "degraded", "reason": "x",
                                                       "tool": "falco", "drops": 4})

    def test_clock_rm_raising_still_removes_volume_and_writes_manifest(self):
        runner = inventory_runner()
        mgr, _ = self.make(runner, fail=("pcap",))         # pcap down -> clock container in use
        mgr.start()
        self.assertEqual(mgr.clock_container, "cyblocks_office-demo__tel_clock")
        runner.responses.insert(0, (["rm", "-f", "cyblocks_office-demo__tel_clock"], boom("daemon gone")))
        mgr.stop()
        self.assertTrue(runner.called("volume", "rm", "-f"))
        self.assertTrue(runner.called("cp"))
        saved = Manifest.load(self.paths.manifest)
        self.assertEqual(saved.clock["offset_end_ns"], 30)
        self.assertIn("daemon gone", saved.telemetry["cleanup"][0])
        self.assertTrue(any("daemon gone" in e for e in mgr.errors))

    def test_failed_volume_rm_is_recorded_and_retried(self):
        vol_rm = ["volume", "rm", "-f", "cyblocks_office-demo_tel_20261116T000000Z-abcdef"]
        runner = inventory_runner(extra=[(vol_rm, done(returncode=1, stderr="volume is in use"))])
        mgr, _ = self.make(runner)
        mgr.start()
        mgr.stop()
        first = Manifest.load(self.paths.manifest).telemetry
        self.assertIn("volume is in use", first["cleanup"][0])
        self.assertIn("normalized", first)                  # normalization ran on the first stop
        self.assertTrue(any("volume is in use" in e for e in mgr.errors))
        stops = len([e for e in self.log if e[0] == "stop"])
        runner.responses.pop(0)                             # now the removal works
        mgr.stop()
        self.assertEqual(len(runner.called(*vol_rm)), 2)
        self.assertEqual(len([e for e in self.log if e[0] == "stop"]), stops)    # collectors not stopped twice
        # the retry clears only its own `cleanup` key; the normalization results survive
        self.assertEqual(Manifest.load(self.paths.manifest).telemetry,
                         {k: v for k, v in first.items() if k != "cleanup"})
        calls = len(runner.calls)
        mgr.stop()
        self.assertEqual(len(runner.calls), calls)

    def test_cleanup_retry_keeps_normalize_warnings(self):
        vol_rm = ["volume", "rm", "-f", "cyblocks_office-demo_tel_20261116T000000Z-abcdef"]
        runner = inventory_runner(extra=[(vol_rm, done(returncode=1, stderr="volume is in use"))])
        mgr, _ = self.make(runner)
        mgr.start()
        mgr.stop()
        self.manifest.telemetry["normalize_warnings"] = ["docker events: 1 line skipped"]
        runner.responses.pop(0)
        mgr.stop()
        saved = Manifest.load(self.paths.manifest).telemetry
        self.assertNotIn("cleanup", saved)
        self.assertEqual(saved["normalize_warnings"], ["docker events: 1 line skipped"])
        self.assertIn("normalized", saved)

    def test_failed_copy_keeps_the_volume(self):
        runner = inventory_runner(extra=[(["cp"], done(returncode=1, stderr="no space"))])
        mgr, _ = self.make(runner)
        mgr.start()
        mgr.stop()
        self.assertFalse(runner.called("volume", "rm"))
        cleanup = Manifest.load(self.paths.manifest).telemetry["cleanup"]
        self.assertTrue(any("no space" in c for c in cleanup), cleanup)
        self.assertTrue(any("kept" in c for c in cleanup), cleanup)
        self.assertEqual({c["name"]: c["status"] for c in self.manifest.collectors}["pcap"], "degraded")


class OrphanSweepTest(unittest.TestCase):
    def test_removes_only_collectors_of_projects_without_a_live_run(self):
        names = "cyblocks_old__tel_falco\ncyblocks_old__tel_pcap\ncyblocks_live__tel_falco\n" \
                "cyblocks_old_ws\nsomeone_else__tel_x\n"
        r = FakeRunner([(["ps"], done(names))])
        removed = telemetry.sweep_orphan_collectors({"live"}, r)
        self.assertEqual(removed, ["cyblocks_old__tel_falco", "cyblocks_old__tel_pcap"])
        self.assertEqual([c[2] for c in r.called("rm", "-f")], removed)

    def test_docker_unavailable_is_a_no_op(self):
        r = FakeRunner([(["ps"], done("", returncode=1))])
        self.assertEqual(telemetry.sweep_orphan_collectors(set(), r), [])
        self.assertFalse(r.called("rm"))


class ReservedHostNameTest(unittest.TestCase):
    def test_host_named_attacker_never_takes_the_attacker_container_name(self):
        from backend.compiler.helpers import host_container_name
        env = {"name": "p", "networks": [{"subnets": [{"hosts": [{"name": "Attacker", "ip": "10.0.0.5"}]}]}]}
        name = host_container_name(env, env["networks"][0]["subnets"][0]["hosts"][0])
        self.assertNotEqual(name, "cyblocks_p_attacker")
        self.assertRegex(name, r"^cyblocks_p_attacker-[0-9a-f]{6}$")


if __name__ == "__main__":
    unittest.main()
