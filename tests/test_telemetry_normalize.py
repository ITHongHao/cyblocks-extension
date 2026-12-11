"""Telemetry normalizer: Falco / tshark / docker-events converters and normalize_run (no Docker, no network)."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from backend.experiment import runs
from backend.experiment.context import iso_from_ns
from backend.experiment.manifest import Manifest
from backend.telemetry import normalize
from tests.support import FIXTURES

SAMPLE = FIXTURES / "telemetry" / "falco_raw_sample.jsonl"
WS_ID = "bb371d995f422afa44c5fa4a0f4d8d42dea1b1ccb1923c1757930a96e2b1e400"
ATK_ID = "a" * 64


def make_manifest(**clock):
    m = Manifest(run_id="r1", project="p")
    m.containers = [
        {"name": "cyblocks_p_ws", "id": WS_ID, "role": "host", "host_name": "ws", "subnet": "A",
         "ip": "172.20.0.10", "networks": {"cyblocks_p_a": "172.20.0.10"}},
        {"name": "cyblocks_p_attacker", "id": ATK_ID, "role": "attacker", "host_name": "attacker",
         "subnet": "A", "ip": "172.20.0.99", "networks": {"cyblocks_p_a": "172.20.0.99"}},
    ]
    m.networks = [{"name": "cyblocks_p_a", "id": "n1", "bridge": "br-n1", "cidr": "172.20.0.0/24"}]
    m.clock = dict(clock)
    return m


def identity(ns):
    return ns


def falco_line(rule, cid, ns, **fields):
    base = {"container.id": cid, "evt.rawtime": ns, "proc.pid": 100, "proc.vpid": 5, "proc.ppid": 90,
            "proc.exepath": "/bin/x", "user.uid": 0}
    base.update(fields)
    return json.dumps({"rule": rule, "time": "2026-11-16T05:31:57.206905671Z", "output_fields": base})


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


class FalcoSampleTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        raw = write(Path(tmp.name) / "kernel" / "raw.jsonl", SAMPLE.read_text())
        self.events = list(normalize.falco_events(raw, make_manifest(), identity))

    def test_every_sample_line_converts(self):
        self.assertEqual(len(self.events), 36)
        self.assertEqual({e["schema"] for e in self.events}, {"cyblocks.event.v1"})
        self.assertEqual({e["source"] for e in self.events}, {"kernel"})
        self.assertEqual({e["container"] for e in self.events}, {"cyblocks_p_ws"})

    def test_root_exec_fields(self):
        first = self.events[0]
        self.assertEqual(first["type"], "process_exec")
        self.assertEqual((first["pid_host"], first["pid_ns"], first["ppid_host"], first["uid"]), (18767, 7, 18758, 0))
        self.assertEqual(first["exe"], "/bin/busybox")
        self.assertEqual(first["pname"], "runc")
        self.assertEqual(first["argv"][:2], ["sh", "-c"])
        self.assertEqual(len(first["argv"]), 3)
        self.assertTrue(first["argv"][2].startswith("echo probe-marker-123; wget"))
        self.assertEqual(first["raw_ref"], "kernel/raw.jsonl:1")
        self.assertEqual(first["ts"], iso_from_ns(1794807117206905671))
        self.assertTrue(first["ts"].endswith("Z") and first["ts"].count(".") == 1)

    def test_plain_exec_argv_is_split(self):
        wget = self.events[1]
        self.assertEqual(wget["argv"], ["wget", "-q", "-T", "2", "-O", "/dev/null", "http://127.0.0.1:9/"])

    def test_file_events(self):
        by_ref = {e["raw_ref"]: e for e in self.events}
        self.assertEqual((by_ref["kernel/raw.jsonl:6"]["type"], by_ref["kernel/raw.jsonl:6"]["path"]),
                         ("file_write", "/tmp/probe.txt"))
        self.assertEqual((by_ref["kernel/raw.jsonl:9"]["type"], by_ref["kernel/raw.jsonl:9"]["path"]),
                         ("file_unlink", "/tmp/probe.txt"))
        self.assertEqual(by_ref["kernel/raw.jsonl:15"]["type"], "file_open")
        rename = by_ref["kernel/raw.jsonl:18"]
        self.assertEqual((rename["type"], rename["path"]), ("file_unlink", "/tmp/w.txt"))

    def test_net_events(self):
        by_ref = {e["raw_ref"]: e for e in self.events}
        connect, accept = by_ref["kernel/raw.jsonl:30"], by_ref["kernel/raw.jsonl:31"]
        self.assertEqual(connect["type"], "net_connect")
        self.assertEqual(connect["net"], {"proto": "tcp", "src": "127.0.0.1:39457", "dst": "127.0.0.1:7777"})
        self.assertEqual(accept["type"], "net_accept")
        self.assertEqual(accept["net"], {"proto": "tcp", "src": "127.0.0.1:39457", "dst": "127.0.0.1:7777"})

    def test_refused_connect_has_no_endpoints_but_is_kept(self):
        refused = next(e for e in self.events if e["raw_ref"] == "kernel/raw.jsonl:3")
        self.assertEqual(refused["type"], "net_connect")
        self.assertEqual(refused["net"], {"proto": None, "src": None, "dst": None})


class FalcoEdgeTest(unittest.TestCase):
    def convert(self, lines, manifest=None, clock=identity):
        with tempfile.TemporaryDirectory() as tmp:
            raw = write(Path(tmp) / "kernel" / "raw.jsonl", "\n".join(lines) + "\n")
            return list(normalize.falco_events(raw, manifest or make_manifest(), clock))

    def test_torn_and_garbage_lines_are_skipped_but_line_numbers_kept(self):
        good = falco_line("cyblocks_process_exit", WS_ID[:12], 1_000_000_000_000)
        out = self.convert(['{"rule": "cyblocks_proc', "not json", "", good, good[:40]])
        self.assertEqual([e["raw_ref"] for e in out], ["kernel/raw.jsonl:4"])

    def test_unknown_container_and_unknown_rule_are_dropped(self):
        out = self.convert([
            falco_line("cyblocks_process_exit", "ffffffffffff", 1_000_000_000_000),
            falco_line("some_default_rule", WS_ID[:12], 1_000_000_000_000),
            falco_line("cyblocks_process_exit", WS_ID[:12], 1_000_000_000_000)])
        self.assertEqual([e["raw_ref"] for e in out], ["kernel/raw.jsonl:3"])

    def test_clock_correction_is_applied(self):
        out = self.convert([falco_line("cyblocks_process_exit", WS_ID[:12], 1_000_000_005_000)],
                           clock=lambda ns: ns - 5_000)
        self.assertEqual(out[0]["ts"], iso_from_ns(1_000_000_000_000))

    def test_refused_connect_falls_back_to_evt_args(self):
        line = falco_line("cyblocks_net_connect", WS_ID[:12], 1_000_000_000_000, **{
            "fd.l4proto": "<NA>", "fd.sip": None, "fd.sport": None, "fd.cip": None, "fd.cport": None,
            "evt.res": "ECONNREFUSED", "evt.args": "res=-111(ECONNREFUSED) tuple=172.20.0.10:41234->172.20.0.11:80 fd=3(<4t>)"})
        net = self.convert([line])[0]["net"]
        self.assertEqual((net["src"], net["dst"]), ("172.20.0.10:41234", "172.20.0.11:80"))

    def test_attacker_container_is_named_from_the_manifest(self):
        out = self.convert([falco_line("cyblocks_process_exit", ATK_ID[:12], 1_000_000_000_000)])
        self.assertEqual(out[0]["container"], "cyblocks_p_attacker")


TAB = "\t"


def tshark_line(frame, epoch, src, dst, proto, sport="", dport="", length="60", v6=False):
    ip4 = (src, dst, "", "") if not v6 else ("", "", src, dst)
    nxt_v4, nxt_v6 = ("6" if proto == "tcp" else "17" if proto == "udp" else "1"), ""
    if v6:
        nxt_v4, nxt_v6 = "", ("6" if proto == "tcp" else "58")
    tcp = (sport, dport) if proto == "tcp" else ("", "")
    udp = (sport, dport) if proto == "udp" else ("", "")
    return TAB.join([str(frame), epoch, *ip4, nxt_v4, nxt_v6, *tcp, *udp, length])


TSHARK = "\n".join([
    tshark_line(1, "1794807117.100000000", "172.20.0.10", "172.20.0.11", "tcp", "40000", "80", "74"),
    tshark_line(2, "1794807117.100500000", "172.20.0.11", "172.20.0.10", "tcp", "80", "40000", "74"),
    tshark_line(3, "1794807117.200000000", "172.20.0.10", "172.20.0.11", "tcp", "40000", "80", "100"),
    tshark_line(4, "1794807117.300000000", "172.20.0.10", "172.20.0.11", "udp", "5353", "53", "80"),
    tshark_line(5, "1794807117.400000000", "172.20.0.10", "172.20.0.11", "icmp", length="98"),
    tshark_line(6, "1794807117.500000000", "172.20.0.10", "8.8.8.8", "tcp", "1", "2"),        # no run container? ws is src
    tshark_line(7, "1794807117.600000000", "10.9.9.9", "10.9.9.8", "tcp", "1", "2"),          # unrelated
    TAB.join(["8", "1794807117.700000000"] + [""] * 10 + ["42"]),                           # ARP: no IP
    "garbage line",
    "",
]) + "\n"


class TsharkParsingTest(unittest.TestCase):
    def test_parse_fields_is_pure_and_skips_non_ip_and_garbage(self):
        packets = normalize.parse_tshark_fields(TSHARK)
        self.assertEqual(len(packets), 7)
        p = packets[0]
        self.assertEqual((p["frame"], p["ts_ns"], p["proto"], p["src"], p["dst"], p["bytes"]),
                         (1, 1794807117100000000, "tcp", "172.20.0.10:40000", "172.20.0.11:80", 74))
        self.assertEqual(packets[3]["proto"], "udp")
        self.assertEqual((packets[4]["proto"], packets[4]["src"], packets[4]["dst"]), ("icmp", "172.20.0.10", "172.20.0.11"))

    def test_epoch_parsing_keeps_nanoseconds(self):
        self.assertEqual(normalize.epoch_to_ns("1794807117.1"), 1794807117100000000)
        self.assertEqual(normalize.epoch_to_ns("1794807117.123456789"), 1794807117123456789)
        self.assertEqual(normalize.epoch_to_ns("1794807117"), 1794807117000000000)

    def test_ipv6_endpoints_are_bracketed(self):
        text = tshark_line(1, "1.5", "fd00::1", "fd00::2", "tcp", "1000", "22", v6=True) + "\n"
        p = normalize.parse_tshark_fields(text)[0]
        self.assertEqual((p["proto"], p["src"], p["dst"]), ("tcp", "[fd00::1]:1000", "[fd00::2]:22"))

    def test_aggregate_flows_joins_both_directions(self):
        flows = normalize.aggregate_flows(normalize.parse_tshark_fields(TSHARK))
        tcp = next(f for f in flows if f["proto"] == "tcp" and f["dst"] == "172.20.0.11:80")
        self.assertEqual((tcp["src"], tcp["packets"], tcp["bytes"]), ("172.20.0.10:40000", 3, 248))
        self.assertEqual((tcp["first_ns"], tcp["last_ns"]), (1794807117100000000, 1794807117200000000))
        self.assertEqual((tcp["first_frame"], tcp["last_frame"]), (1, 3))
        self.assertEqual(len(flows), 5)          # tcp, udp, icmp, 8.8.8.8, 10.9.9.x

    def test_flow_events_use_the_clock_and_drop_foreign_flows(self):
        m = make_manifest()
        flows = normalize.aggregate_flows(normalize.parse_tshark_fields(TSHARK))
        events = normalize.flow_events(flows, "cyblocks_p_a", m, lambda ns: ns - 1_000)
        self.assertEqual(len(events), 4)          # the 10.9.9.x flow touches no run container
        first = events[0]
        self.assertEqual((first["source"], first["type"], first["container"]), ("pcap", "net_flow", None))
        self.assertEqual(first["ts"], iso_from_ns(1794807117100000000 - 1_000))
        self.assertEqual(first["net"]["proto"], "tcp")
        self.assertEqual((first["net"]["src"], first["net"]["dst"]), ("172.20.0.10:40000", "172.20.0.11:80"))
        self.assertEqual((first["net"]["packets"], first["net"]["bytes"]), (3, 248))
        self.assertEqual(first["net"]["last_ts"], iso_from_ns(1794807117200000000 - 1_000))
        self.assertEqual(first["net"]["network"], "cyblocks_p_a")
        self.assertEqual(first["net"]["src_container"], "cyblocks_p_ws")
        self.assertIsNone(first["net"]["dst_container"])
        self.assertEqual(first["raw_ref"], "net/cyblocks_p_a.pcap#frames=1-3")


class FakeRunner:
    def __init__(self, tshark_out=TSHARK, tshark_rc=0):
        self.calls, self.tshark_out, self.tshark_rc = [], tshark_out, tshark_rc

    def __call__(self, args):
        self.calls.append(list(args))
        if "tshark" in args:
            return subprocess.CompletedProcess(args, self.tshark_rc, self.tshark_out, "")
        return subprocess.CompletedProcess(args, 0, "", "")


class PcapFlowsTest(unittest.TestCase):
    def test_runs_tshark_in_the_helper_image_per_non_empty_pcap(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = runs.create_run("p", base=Path(tmp), run_id="20260101T000000Z-abcdef")
            paths.net.mkdir(parents=True)
            (paths.net / "cyblocks_p_a.pcap").write_bytes(b"x" * 200)
            (paths.net / "cyblocks_p_empty.pcap").write_bytes(b"x" * 24)       # header only
            runner = FakeRunner()
            flows = normalize.pcap_flows(paths, make_manifest(), identity, runner)
            self.assertEqual(len(flows), 4)
            tshark = [c for c in runner.calls if "tshark" in c]
            self.assertEqual(len(tshark), 1)
            argv = tshark[0]
            self.assertEqual(argv[0], "run")
            self.assertIn("--rm", argv)
            self.assertIn("cyblocks-telemetry:1", argv)
            self.assertIn("/pcap/cyblocks_p_a.pcap", argv)
            self.assertIn("fields", argv)
            self.assertTrue(any(a.startswith(str(paths.net.resolve())) and a.endswith(":/pcap:ro") for a in argv))

    def test_tshark_failure_is_reported_not_raised(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = runs.create_run("p", base=Path(tmp), run_id="20260101T000000Z-abcdef")
            paths.net.mkdir(parents=True)
            (paths.net / "cyblocks_p_a.pcap").write_bytes(b"x" * 200)
            warnings = []
            flows = normalize.pcap_flows(paths, make_manifest(), identity, FakeRunner("", 2), warnings=warnings)
            self.assertEqual(flows, [])
            self.assertEqual(len(warnings), 1)
            self.assertIn("cyblocks_p_a.pcap", warnings[0])


def docker_line(action, name, cid, ns, typ="container"):
    return json.dumps({"status": action.split(":")[0], "id": cid, "from": "alpine", "Type": typ,
                       "Action": action, "Actor": {"ID": cid, "Attributes": {"name": name, "image": "alpine"}},
                       "scope": "local", "time": ns // 1_000_000_000, "timeNano": ns})


class DockerEventsTest(unittest.TestCase):
    def test_container_events_are_converted_and_filtered(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write(Path(tmp) / "docker_events.jsonl", "\n".join([
                docker_line("start", "cyblocks_p_ws", WS_ID, 1_794_807_117_000_000_000),
                "{torn",
                docker_line("exec_start: sh -c echo hi", "cyblocks_p_ws", WS_ID, 1_794_807_118_000_000_000),
                docker_line("start", "stranger", "f" * 64, 1_794_807_119_000_000_000),
                docker_line("connect", "net", "n1", 1_794_807_119_000_000_000, typ="network"),
            ]) + "\n")
            events = list(normalize.docker_event_records(path, make_manifest(), lambda ns: ns - 1_000))
        self.assertEqual([e["type"] for e in events], ["container_event", "container_event"])
        self.assertEqual([e["raw_ref"] for e in events], ["docker_events.jsonl:1", "docker_events.jsonl:3"])
        self.assertEqual(events[0]["source"], "docker")
        self.assertEqual(events[0]["container"], "cyblocks_p_ws")
        self.assertEqual(events[0]["action"], "start")
        self.assertEqual(events[1]["action"], "exec_start: sh -c echo hi")
        self.assertEqual(events[0]["ts"], iso_from_ns(1_794_807_117_000_000_000 - 1_000))

    def test_missing_file_gives_no_events(self):
        self.assertEqual(list(normalize.docker_event_records(Path("/nonexistent/x.jsonl"), make_manifest(), identity)), [])


class NormalizeRunTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.paths = runs.create_run("p", base=Path(self.tmp.name), run_id="20260101T000000Z-abcdef")
        self.paths.net.mkdir(parents=True)
        self.paths.kernel.mkdir(parents=True)

    def read(self, path):
        return [json.loads(l) for l in path.read_text().splitlines()]

    def test_writes_sorted_events_with_ids_and_splits_attacker_kernel_events(self):
        base = 1_794_807_117_000_000_000
        write(self.paths.kernel / "raw.jsonl", "\n".join([
            falco_line("cyblocks_process_exit", WS_ID[:12], base + 3_000_000),
            falco_line("cyblocks_process_exit", ATK_ID[:12], base + 2_000_000),
            falco_line("cyblocks_process_exit", WS_ID[:12], base + 1_000_000),
            "{torn"]) + "\n")
        write(self.paths.docker_events, docker_line("start", "cyblocks_p_ws", WS_ID, base) + "\n")
        (self.paths.net / "cyblocks_p_a.pcap").write_bytes(b"x" * 200)
        manifest = make_manifest(offset_start_ns=0, offset_end_ns=0, t_start_ns=base, t_end_ns=base + 10)
        counts = normalize.normalize_run(self.paths, manifest, runner=FakeRunner())
        events = self.read(self.paths.events)
        attacker = self.read(self.paths.attacker_events)
        self.assertEqual(counts, {"events": len(events), "attacker_events": 1})
        self.assertEqual([e["ts"] for e in events], sorted(e["ts"] for e in events))
        self.assertEqual({e["source"] for e in events}, {"kernel", "pcap", "docker"})
        self.assertEqual(len(attacker), 1)
        self.assertEqual((attacker[0]["container"], attacker[0]["source"]), ("cyblocks_p_attacker", "kernel"))
        self.assertNotIn("cyblocks_p_attacker", {e["container"] for e in events if e["source"] == "kernel"})
        ids = [e["event_id"] for e in events]
        self.assertEqual(len(set(ids)), len(ids))
        self.assertTrue(all(i.startswith("20260101T000000Z-abcdef-") for i in ids))

    def test_rerun_is_deterministic_and_applies_the_manifest_clock(self):
        base = 1_794_807_117_000_000_000
        write(self.paths.kernel / "raw.jsonl", falco_line("cyblocks_process_exit", WS_ID[:12], base + 2_000_000_000) + "\n")
        manifest = make_manifest(offset_start_ns=2_000_000_000, offset_end_ns=2_000_000_000, t_start_ns=base, t_end_ns=base + 10)
        normalize.normalize_run(self.paths, manifest, runner=FakeRunner())
        first = self.paths.events.read_text()
        normalize.normalize_run(self.paths, manifest, runner=FakeRunner())
        self.assertEqual(self.paths.events.read_text(), first)
        self.assertEqual(json.loads(first.splitlines()[0])["ts"], iso_from_ns(base))

    def test_no_telemetry_at_all_writes_empty_files(self):
        counts = normalize.normalize_run(self.paths, make_manifest(), runner=FakeRunner())
        self.assertEqual(counts, {"events": 0, "attacker_events": 0})
        self.assertEqual(self.paths.events.read_text(), "")
        self.assertEqual(self.paths.attacker_events.read_text(), "")

    def test_runner_raising_on_tshark_keeps_kernel_and_docker_events(self):
        base = 1_794_807_117_000_000_000
        write(self.paths.kernel / "raw.jsonl", falco_line("cyblocks_process_exit", WS_ID[:12], base) + "\n")
        write(self.paths.docker_events, docker_line("start", "cyblocks_p_ws", WS_ID, base) + "\n")
        (self.paths.net / "cyblocks_p_a.pcap").write_bytes(b"x" * 200)

        def runner(args):
            if "tshark" in args:
                raise OSError("docker vanished")
            return subprocess.CompletedProcess(args, 0, "", "")
        manifest = make_manifest()
        counts = normalize.normalize_run(self.paths, manifest, runner=runner)
        self.assertEqual(counts["events"], 2)
        self.assertEqual({e["source"] for e in self.read(self.paths.events)}, {"kernel", "docker"})
        self.assertIn("docker vanished", manifest.telemetry["normalize_warnings"][0])

    def test_pcap_trouble_is_recorded_in_the_manifest(self):
        (self.paths.net / "cyblocks_p_a.pcap").write_bytes(b"x" * 200)
        manifest = make_manifest()
        normalize.normalize_run(self.paths, manifest, runner=FakeRunner("", 2))
        self.assertEqual(len(manifest.telemetry["normalize_warnings"]), 1)


if __name__ == "__main__":
    unittest.main()
