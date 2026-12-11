"""Quality report checks A1-A6 on synthetic run dirs: pass, fail and N/A paths (no Docker, no network)."""
import io
import itertools
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from backend.experiment import runs
from backend.experiment.context import iso_from_ns, ns_from_iso
from backend.experiment.manifest import Manifest
from backend.experiment.records import write_jsonl
from backend.quality import report

WS, SRV, DB = "cyblocks_p_ws", "cyblocks_p_srv", "cyblocks_p_db"
WS_IP, SRV_IP, DB_IP = "172.20.0.10", "172.20.0.13", "172.20.0.14"
T0 = 1_794_807_117_000_000_000            # host time of the first action
_REFS = itertools.count(1)


def iso(offset_s):
    return iso_from_ns(T0 + int(offset_s * 1e9))


def kev(offset_s, type_, pid, ppid=50, *, container=WS, uid=1001, argv=None, path=None, net=None, ref=None):
    return {"schema": "cyblocks.event.v1", "event_id": "x", "ts": iso(offset_s), "source": "kernel", "type": type_,
            "container": container, "pid_host": pid, "pid_ns": pid - 90, "ppid_host": ppid, "uid": uid,
            "exe": "/usr/bin/x", "argv": argv, "path": path, "net": net, "raw_ref": ref or f"kernel/raw.jsonl:{next(_REFS)}"}


def root_ev(offset_s, pid, command, **kw):
    """The session root exec of an action (its raw_ref is what act() stores as root_exec_ref)."""
    return kev(offset_s, "process_exec", pid, argv=["sh", "-c", command], ref=f"kernel/raw.jsonl:root{pid}", **kw)


def shifted(ts, seconds):
    return iso_from_ns(ns_from_iso(ts) + int(seconds * 1e9))


def flow(offset_s, src, dst):
    return {"schema": "cyblocks.event.v1", "event_id": "x", "ts": iso(offset_s), "source": "pcap", "type": "net_flow",
            "container": None, "pid_host": None, "pid_ns": None, "ppid_host": None, "uid": None, "exe": None,
            "argv": None, "path": None, "raw_ref": "net/a.pcap#frames=1-2",
            "net": {"proto": "tcp", "src": src, "dst": dst, "packets": 2, "bytes": 120, "network": "cyblocks_p_a"}}


def act(seq, tool, args, command, start, end, *, pid=None, ambiguous=False, activity=None, outcome="success",
        container=WS, user="alice"):
    rec = {"schema": "cyblocks.action.v1", "action_id": f"r-benign-alice-{seq:05d}", "run_id": "r",
           "actor_id": "benign-alice", "actor_kind": "benign", "seq": seq, "activity": activity or tool, "tool": tool,
           "args": args, "command": command, "container": container, "user": user, "started_at": iso(start),
           "ended_at": iso(end), "outcome": outcome, "root_pid_host": pid, "root_pid_ns": pid - 90 if pid else None}
    if pid:
        rec["root_exec_ref"] = f"kernel/raw.jsonl:root{pid}"
    elif ambiguous:
        rec.update(root_pid_ambiguous=True, root_pid_candidates=[1, 2])
    elif outcome != "rejected":
        rec["root_pid_unresolved"] = True
    return rec


def collectors(kernel="ok", falco_drops=0, pcap_drops=0):
    return [{"name": "pcap", "status": "ok", "reason": "", "packets_dropped": pcap_drops},
            {"name": "docker_events", "status": "ok", "reason": "", "events": 9},
            {"name": "kernel", "status": kernel, "reason": "" if kernel != "unavailable" else "no eBPF",
             "tool": "falco", "events_detected": 30, "drop_occurrences": falco_drops}]


def manifest_for(paths, *, kernel="ok", clock=None, **coll):
    m = Manifest(run_id=paths.run_id, project="p")
    m.containers = [
        {"name": WS, "id": "1" * 64, "role": "host", "host_name": "ws", "subnet": "A", "ip": WS_IP,
         "networks": {"cyblocks_p_a": WS_IP}},
        {"name": SRV, "id": "2" * 64, "role": "host", "host_name": "fileserver", "subnet": "A", "ip": SRV_IP,
         "networks": {"cyblocks_p_a": SRV_IP}},
        {"name": DB, "id": "3" * 64, "role": "host", "host_name": "company-db", "subnet": "A", "ip": DB_IP,
         "networks": {"cyblocks_p_a": DB_IP}},
    ]
    m.collectors = collectors(kernel, **coll)
    m.clock = clock if clock is not None else {"offset_start_ns": 24_000_000, "offset_end_ns": 23_000_000,
                                               "min_rtt_ns": 50_000_000, "t_start_ns": T0 - 10**10,
                                               "t_end_ns": T0 + 10**11}
    return m


SSH_CMD = "sshpass -p pw ssh -o StrictHostKeyChecking=no alice@172.20.0.13 'tail -n 3 /srv/share/budget.csv'"
LS_CMD = "ls -la /home/alice"


def good_run():
    """Two resolved actions (one local, one ssh) with full kernel + pcap evidence."""
    actions = [act(1, "list-dir", "/home/alice", LS_CMD, 0.0, 0.5, pid=200),
               act(2, "ssh-command", "alice@172.20.0.13 pw -- tail -n 3 /srv/share/budget.csv", SSH_CMD, 2.0, 3.0,
                   pid=300)]
    events = [
        root_ev(0.05, 200, LS_CMD),
        kev(0.06, "process_exec", 200, argv=["ls", "-la", "/home/alice"]),
        kev(0.30, "process_exit", 200),
        root_ev(2.05, 300, SSH_CMD),
        kev(2.06, "process_exec", 301, ppid=300, argv=["ssh", "alice@172.20.0.13"]),
        kev(2.10, "net_connect", 301, ppid=300, net={"proto": "tcp", "src": f"{WS_IP}:40000", "dst": f"{SRV_IP}:22"}),
        kev(2.11, "net_accept", 900, ppid=1, container=SRV, uid=0,
            net={"proto": "tcp", "src": f"{WS_IP}:40000", "dst": f"{SRV_IP}:22"}),
        flow(2.10, f"{WS_IP}:40000", f"{SRV_IP}:22"),
        kev(2.90, "process_exit", 301, ppid=300),
    ]
    pids = {"r-benign-alice-00001": [200], "r-benign-alice-00002": [300, 301]}
    return actions, events, pids


class ReportBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.paths = runs.create_run("p", base=Path(tmp.name), run_id="20260101T000000Z-abcdef")

    def make(self, actions, events, pids=None, *, attacker_events=(), **manifest_kw):
        manifest_for(self.paths, **manifest_kw).write(self.paths.manifest)
        write_jsonl(self.paths.actions, actions)
        write_jsonl(self.paths.events, events)
        write_jsonl(self.paths.attacker_events, list(attacker_events))
        for action_id, pid_list in (pids or {}).items():
            (self.paths.actions_dir / f"{action_id}.pids").write_text("".join(f"{p}\n" for p in pid_list))
        return report.build_report(self.paths)

    def check(self, rep, cid):
        return next(c for c in rep["checks"] if c["id"] == cid)


class ShapeTest(ReportBase):
    def test_every_check_has_the_contract_fields(self):
        rep = self.make(*good_run())
        self.assertEqual([c["id"] for c in rep["checks"]], ["A1", "A2", "A3", "A4", "A5", "A6"])
        for c in rep["checks"]:
            self.assertEqual(set(c), {"id", "name", "status", "value", "target", "detail"}, c)
            self.assertIn(c["status"], ("pass", "fail", "na"))
        self.assertEqual(rep["schema"], "cyblocks.quality.v1")
        self.assertEqual(rep["run_id"], self.paths.run_id)
        self.assertEqual(rep["kernel_collector"], "ok")

    def test_good_run_passes_a1_to_a5_and_a6_is_na_without_canaries(self):
        rep = self.make(*good_run())
        self.assertEqual({c["id"]: c["status"] for c in rep["checks"]},
                         {"A1": "pass", "A2": "pass", "A3": "pass", "A4": "pass", "A5": "pass", "A6": "na"},
                         json.dumps(rep["checks"], indent=1))
        self.assertEqual(rep["status"], "pass")
        self.assertEqual(rep["summary"], {"pass": 5, "fail": 0, "na": 1})

    def test_write_report_and_cli_write_both_files(self):
        actions, events, pids = good_run()
        self.make(actions, events, pids)
        out = io.StringIO()
        with redirect_stdout(out):
            code = report.main([str(self.paths.root)])
        self.assertEqual(code, 0)
        data = json.loads(self.paths.quality_json.read_text())
        self.assertEqual(len(data["checks"]), 6)
        md = self.paths.quality_md.read_text()
        self.assertIn("| A1 |", md)
        self.assertIn("pass", md)
        self.assertIn("A1", out.getvalue())

    def test_cli_exit_code_is_1_when_a_check_fails(self):
        actions, events, pids = good_run()
        actions[1]["root_pid_host"] = None
        actions[1]["root_pid_unresolved"] = True
        self.make(actions, events, {"r-benign-alice-00001": [200]})
        with redirect_stdout(io.StringIO()):
            self.assertEqual(report.main([str(self.paths.root)]), 1)


class A1Test(ReportBase):
    def test_unresolved_action_fails(self):
        actions, events, pids = good_run()
        actions.append(act(3, "read-file", "/home/alice/x", "cat /home/alice/x", 5.0, 5.2))
        c = self.check(self.make(actions, events, pids), "A1")
        self.assertEqual(c["status"], "fail")
        self.assertEqual(c["value"]["resolved"], 2)
        self.assertEqual(c["value"]["executed"], 3)
        self.assertIn("r-benign-alice-00003", c["detail"])

    def test_ambiguous_share_above_2_percent_fails_even_when_resolved_high(self):
        actions, events, pids = good_run()
        actions += [act(10 + i, "list-dir", "/tmp", "ls /tmp", 10.0 + i, 10.1 + i, pid=1000 + i) for i in range(40)]
        events += [root_ev(10.05 + i, 1000 + i, "ls /tmp") for i in range(40)]
        pids.update({f"r-benign-alice-{10 + i:05d}": [1000 + i] for i in range(40)})
        actions.append(act(99, "list-dir", "/tmp", "ls /tmp", 60.0, 60.1, ambiguous=True))
        c = self.check(self.make(actions, events, pids), "A1")
        self.assertGreaterEqual(c["value"]["resolved_share"], 0.95)
        self.assertGreater(c["value"]["ambiguous_share"], 0.02)
        self.assertEqual(c["status"], "fail")

    def test_rejected_actions_are_not_counted(self):
        actions, events, pids = good_run()
        actions.append(act(3, "browse", "evil.com", None, 4.0, 4.0, outcome="rejected", container=None))
        c = self.check(self.make(actions, events, pids), "A1")
        self.assertEqual((c["status"], c["value"]["executed"]), ("pass", 2))

    def test_na_without_kernel_collector(self):
        actions, events, pids = good_run()
        c = self.check(self.make(actions, events, pids, kernel="unavailable"), "A1")
        self.assertEqual(c["status"], "na")
        self.assertIn("no kernel collector", c["detail"])

    def test_na_without_executed_actions(self):
        self.assertEqual(self.check(self.make([], []), "A1")["status"], "na")


class A2Test(ReportBase):
    def test_missing_pcap_flow_fails(self):
        actions, events, pids = good_run()
        events = [e for e in events if e["type"] != "net_flow"]
        c = self.check(self.make(actions, events, pids), "A2")
        self.assertEqual(c["status"], "fail")
        self.assertIn("pcap", c["detail"])

    def test_net_connect_from_a_foreign_pid_does_not_count(self):
        actions, events, pids = good_run()
        pids["r-benign-alice-00002"] = [300]               # 301 (the connecting ssh) not a descendant
        c = self.check(self.make(actions, events, pids), "A2")
        self.assertEqual(c["status"], "fail")
        self.assertIn("net_connect", c["detail"])

    def test_flow_outside_the_action_window_does_not_count(self):
        actions, events, pids = good_run()
        events[-2] = flow(9.0, f"{WS_IP}:40000", f"{SRV_IP}:22")
        self.assertEqual(self.check(self.make(actions, events, pids), "A2")["status"], "fail")

    def test_destination_by_host_name_and_url(self):
        actions, events, pids = good_run()
        actions.append(act(3, "download", "http://fileserver/a.txt /home/alice/a.txt",
                           "curl -sS -o /home/alice/a.txt http://fileserver/a.txt", 5.0, 5.5, pid=400))
        events += [root_ev(5.02, 400, "curl"),
                   kev(5.05, "net_connect", 400, net={"proto": "tcp", "src": f"{WS_IP}:40001", "dst": f"{SRV_IP}:80"}),
                   flow(5.05, f"{WS_IP}:40001", f"{SRV_IP}:80")]
        pids["r-benign-alice-00003"] = [400]
        c = self.check(self.make(actions, events, pids), "A2")
        self.assertEqual((c["status"], c["value"]["network_actions"], c["value"]["covered"]), ("pass", 2, 2))

    def test_kernel_unavailable_checks_pcap_only(self):
        actions, events, pids = good_run()
        for a in actions:
            a["root_pid_host"] = None
        events = [e for e in events if e["source"] == "pcap"]
        c = self.check(self.make(actions, events, {}, kernel="unavailable"), "A2")
        self.assertEqual(c["status"], "pass")
        self.assertIn("pcap flows only", c["detail"])

    def test_na_without_network_actions(self):
        actions, events, pids = good_run()
        c = self.check(self.make(actions[:1], events, pids), "A2")
        self.assertEqual(c["status"], "na")

    def test_legacy_attack_tool_counts_as_network(self):
        actions, events, pids = good_run()
        actions.append(act(3, "curl", "-s ftp://172.20.0.13/x", "curl -s ftp://172.20.0.13/x", 5.0, 5.5))
        c = self.check(self.make(actions, events, pids), "A2")
        self.assertEqual((c["status"], c["value"]["network_actions"]), ("fail", 2))


class A3Test(ReportBase):
    def test_kernel_drops_fail(self):
        c = self.check(self.make(*good_run(), falco_drops=2), "A3")
        self.assertEqual(c["status"], "fail")
        self.assertIn("kernel", c["detail"])

    def test_tcpdump_drops_fail(self):
        c = self.check(self.make(*good_run(), pcap_drops=5), "A3")
        self.assertEqual((c["status"], c["value"]["tcpdump_dropped"]), ("fail", 5))

    def test_kernel_gap_while_an_action_runs_is_flagged(self):
        actions, events, pids = good_run()
        actions.append(act(3, "archive", "/home/alice /tmp/a.tgz", "tar czf /tmp/a.tgz /home/alice", 10.0, 18.0,
                           pid=500))
        events += [root_ev(10.02, 500, "tar"),
                   kev(17.9, "process_exit", 500)]
        pids["r-benign-alice-00003"] = [500]
        c = self.check(self.make(actions, events, pids), "A3")
        self.assertEqual(c["status"], "fail")
        self.assertEqual(len(c["value"]["kernel_gaps"]), 1)

    def test_idle_time_between_actions_is_not_a_gap(self):
        actions, events, pids = good_run()          # 18 s of idle time between the two actions
        actions[1]["started_at"], actions[1]["ended_at"] = shifted(actions[1]["started_at"], 18), shifted(actions[1]["ended_at"], 18)
        for e in events[3:]:
            e["ts"] = shifted(e["ts"], 18)
        c = self.check(self.make(actions, events, pids), "A3")
        self.assertEqual(c["value"]["kernel_gaps"], [])

    def test_kernel_unavailable_checks_tcpdump_only(self):
        c = self.check(self.make(*good_run(), kernel="unavailable", falco_drops=None), "A3")
        self.assertEqual(c["status"], "pass")
        self.assertIn("tcpdump only", c["detail"])


class A4Test(ReportBase):
    def test_large_drift_fails(self):
        clock = {"offset_start_ns": 0, "offset_end_ns": 150_000_000, "min_rtt_ns": 50_000_000,
                 "t_start_ns": T0, "t_end_ns": T0 + 10**11}
        c = self.check(self.make(*good_run(), clock=clock), "A4")
        self.assertEqual(c["status"], "fail")
        self.assertEqual(c["value"]["drift_ms"], 150.0)

    def test_drift_limit_scales_with_rtt(self):
        clock = {"offset_start_ns": 0, "offset_end_ns": 150_000_000, "min_rtt_ns": 80_000_000,
                 "t_start_ns": T0, "t_end_ns": T0 + 10**11}
        c = self.check(self.make(*good_run(), clock=clock), "A4")
        self.assertEqual((c["status"], c["value"]["drift_limit_ms"]), ("pass", 160.0))

    def test_exec_residual_above_200ms_fails(self):
        actions, events, pids = good_run()
        for e in events:
            if e["pid_host"] in (200, 300) and e["type"] == "process_exec" and e["argv"][0] == "sh":
                e["ts"] = iso_from_ns(int(T0 + (0.35 if e["pid_host"] == 200 else 2.35) * 1e9))
        c = self.check(self.make(actions, events, pids), "A4")
        self.assertEqual(c["status"], "fail")
        self.assertAlmostEqual(c["value"]["median_residual_ms"], 350.0, places=3)

    def test_no_clock_samples_fails(self):
        c = self.check(self.make(*good_run(), clock={}), "A4")
        self.assertEqual(c["status"], "fail")

    def test_resolved_actions_without_root_exec_events_fail(self):
        actions, events, pids = good_run()
        events = [e for e in events if not e["raw_ref"].startswith("kernel/raw.jsonl:root")]
        c = self.check(self.make(actions, events, pids), "A4")
        self.assertEqual((c["status"], c["value"]["residuals"]), ("fail", 0))
        self.assertIn("not measured", c["detail"])

    def test_kernel_unavailable_checks_drift_only(self):
        c = self.check(self.make(*good_run(), kernel="unavailable"), "A4")
        self.assertEqual(c["status"], "pass")
        self.assertIsNone(c["value"]["median_residual_ms"])


class A5Test(ReportBase):
    def test_exec_outside_the_window_fails(self):
        actions, events, pids = good_run()
        events.append(kev(30.0, "process_exec", 301, ppid=300, argv=["ssh"]))       # long after end + grace
        c = self.check(self.make(actions, events, pids), "A5")
        self.assertEqual(c["status"], "fail")
        self.assertEqual(c["value"]["outside_window"], 1)

    def test_child_before_parent_fails(self):
        actions, events, pids = good_run()
        events[4]["ts"] = iso(2.01)                     # pid 301 exec before its parent's (2.05)
        c = self.check(self.make(actions, events, pids), "A5")
        self.assertEqual((c["status"], c["value"]["order_violations"]), ("fail", 1))

    def test_attributed_actions_without_any_exec_event_fail(self):
        actions, events, pids = good_run()
        events = [e for e in events if e["type"] != "process_exec"]      # e.g. a truncated kernel stream
        c = self.check(self.make(actions, events, pids), "A5")
        self.assertEqual((c["status"], c["value"]["execs"], c["value"]["actions_without_execs"]), ("fail", 0, 2))
        self.assertIn("no process_exec", c["detail"])

    def test_na_without_kernel_collector_or_attributed_actions(self):
        self.assertEqual(self.check(self.make(*good_run(), kernel="unavailable"), "A5")["status"], "na")
        actions, events, _ = good_run()
        for a in actions:
            a["root_pid_host"] = None
        self.assertEqual(self.check(self.make(actions, events, {}), "A5")["status"], "na")


def canary_run(*, file_writes=1, connects=1, uid=1001, attributed=True, user="alice", session_uid=1001):
    actions, events, pids = good_run()
    fname, port = "/tmp/q7x2kd91", 41234
    actions.append(act(5, "canary-file", fname, f"touch {fname}", 10.0, 10.2, activity="canary-file",
                       pid=600 if attributed else None, user=user))
    actions.append(act(6, "canary-net", f"{SRV_IP} {port}", f"nc -z -w 1 {SRV_IP} {port}", 12.0, 12.5,
                       activity="canary-net", pid=700 if attributed else None, user=user))
    events += [root_ev(10.02, 600, f"touch {fname}", uid=session_uid)]
    events += [kev(10.05, "file_write", 600, uid=uid, path=fname) for _ in range(file_writes)]
    events += [root_ev(12.02, 700, "nc", uid=session_uid)]
    events += [kev(12.05, "net_connect", 700, uid=uid,
                   net={"proto": "tcp", "src": f"{WS_IP}:40100", "dst": f"{SRV_IP}:{port}"}) for _ in range(connects)]
    events.append(flow(12.05, f"{WS_IP}:40100", f"{SRV_IP}:{port}"))
    if attributed:
        pids.update({"r-benign-alice-00005": [600], "r-benign-alice-00006": [700]})
    return actions, events, pids


class A6Test(ReportBase):
    def test_canaries_found_once_and_attributed_pass(self):
        c = self.check(self.make(*canary_run()), "A6")
        self.assertEqual((c["status"], c["value"]["canaries"], c["value"]["found"]), ("pass", 2, 2), c)

    def test_canary_seen_twice_fails(self):
        c = self.check(self.make(*canary_run(file_writes=2)), "A6")
        self.assertEqual(c["status"], "fail")
        self.assertIn("2 matching", c["detail"])

    def test_missing_canary_fails(self):
        self.assertEqual(self.check(self.make(*canary_run(connects=0)), "A6")["status"], "fail")

    def test_wrong_user_fails(self):
        c = self.check(self.make(*canary_run(uid=0)), "A6")
        self.assertEqual(c["status"], "fail")
        self.assertIn("uid", c["detail"])

    def test_canary_recorded_as_bob_but_run_as_alice_fails(self):
        actions, events, pids = canary_run(user="bob")              # session and events: alice's uid 1001
        actions.append(act(7, "list-dir", "/home/bob", "ls /home/bob", 20.0, 20.2, pid=800, user="bob"))
        events.append(root_ev(20.05, 800, "ls /home/bob", uid=1002))
        pids["r-benign-alice-00007"] = [800]
        c = self.check(self.make(actions, events, pids), "A6")
        self.assertEqual((c["status"], c["value"]["found"]), ("fail", 0), c)
        self.assertIn("not user 'bob'", c["detail"])

    def test_uncorroborated_canary_user_with_another_users_uid_fails(self):
        c = self.check(self.make(*canary_run(user="bob")), "A6")      # bob has no other action; 1001 is alice's
        self.assertEqual(c["status"], "fail", c)
        self.assertIn("another user", c["detail"])

    def test_uncorroborated_canary_user_with_its_own_uid_passes_with_a_note(self):
        c = self.check(self.make(*canary_run(user="bob", uid=1002, session_uid=1002)), "A6")
        self.assertEqual(c["status"], "pass", c)
        self.assertIn("no other resolved action to corroborate", c["detail"])

    def test_two_users_sharing_a_uid_fail(self):
        actions, events, pids = canary_run()
        actions.append(act(7, "list-dir", "/home/bob", "ls /home/bob", 20.0, 20.2, pid=800, user="bob"))
        events.append(root_ev(20.05, 800, "ls /home/bob", uid=1001))
        pids["r-benign-alice-00007"] = [800]
        c = self.check(self.make(actions, events, pids), "A6")
        self.assertEqual(c["status"], "fail", c)
        self.assertIn("share uid 1001", c["detail"])

    def test_rejected_or_never_run_canaries_count_as_missing(self):
        actions, events, pids = canary_run()
        actions.append(act(8, "canary-net", f"{SRV_IP} 41999", None, 14.0, 14.0, activity="canary-net",
                           outcome="rejected", container=None))
        c = self.check(self.make(actions, events, pids), "A6")
        self.assertEqual((c["status"], c["value"]["canaries"], c["value"]["found"]), ("fail", 3, 2), c)
        self.assertIn("not executed", c["detail"])

    def test_unattributed_canary_fails(self):
        self.assertEqual(self.check(self.make(*canary_run(attributed=False)), "A6")["status"], "fail")

    def test_kernel_unavailable_checks_network_canary_via_pcap_only(self):
        actions, events, pids = canary_run(attributed=False)
        c = self.check(self.make(actions, events, {}, kernel="unavailable"), "A6")
        self.assertEqual((c["status"], c["value"]["canaries"]), ("pass", 1), c)
        self.assertIn("file canaries N/A", c["detail"])


if __name__ == "__main__":
    unittest.main()
