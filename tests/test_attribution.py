"""Root-PID attribution join on synthetic kernel event streams (no Docker, no network)."""
import tempfile
import unittest
from pathlib import Path

from backend.experiment import runs
from backend.experiment.context import iso_from_ns
from backend.experiment.records import read_jsonl, write_jsonl
from backend.telemetry import attribution, normalize
from tests.test_telemetry_normalize import WS_ID, falco_line, make_manifest, write

WS, ATK = "cyblocks_p_ws", "cyblocks_p_attacker"
T0 = 1_794_807_117_000_000_000             # action start, host time
CMD = "curl -s http://172.20.0.11/ | head -c 100"


def iso(offset_s):
    return iso_from_ns(T0 + int(offset_s * 1e9))


def ev(offset_s, pid, ppid, argv=None, *, container=WS, type_="process_exec", pname="runc", ref=None, path=None, pid_ns=None):
    event = {"schema": "cyblocks.event.v1", "event_id": "x", "ts": iso(offset_s), "source": "kernel", "type": type_,
             "container": container, "pid_host": pid, "pid_ns": pid_ns if pid_ns is not None else pid - 90, "ppid_host": ppid,
             "uid": 0, "exe": "/bin/busybox", "argv": argv, "path": path, "net": None,
             "raw_ref": ref or f"kernel/raw.jsonl:{pid}"}
    if type_ == "process_exec":
        event["pname"] = pname
    return event


def root(offset_s, pid, command=CMD, **kw):
    return ev(offset_s, pid, 50, ["sh", "-c", command], **kw)


def action(seq=1, command=CMD, container=WS, start=0.0, end=2.0, outcome="success", actor="benign-alice"):
    return {"schema": "cyblocks.action.v1", "action_id": f"r1-{actor}-{seq:05d}", "run_id": "r1", "actor_id": actor,
            "actor_kind": "benign", "seq": seq, "tool": "curl", "command": command, "container": container,
            "started_at": iso(start), "ended_at": iso(end), "outcome": outcome, "root_pid_ns": None, "root_pid_host": None}


class AttributionBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.paths = runs.create_run("p", base=Path(self.tmp.name), run_id="20260101T000000Z-abcdef")
        self.manifest = make_manifest()

    def run_join(self, actions, events=(), attacker_events=()):
        write_jsonl(self.paths.actor_actions("benign-alice"), actions)
        write_jsonl(self.paths.events, events)
        write_jsonl(self.paths.attacker_events, attacker_events)
        stats = attribution.attribute_run(self.paths, self.manifest)
        return stats, read_jsonl(self.paths.actions)


class SyntheticCasesTest(AttributionBase):
    def test_exact_match_resolves(self):
        stats, acts = self.run_join([action()], [root(0.2, 140, ref="kernel/raw.jsonl:7")])
        a = acts[0]
        self.assertEqual((a["root_pid_host"], a["root_pid_ns"], a["root_exec_ref"]), (140, 50, "kernel/raw.jsonl:7"))
        self.assertNotIn("root_pid_unresolved", a)
        self.assertEqual(stats, {"resolved": 1, "ambiguous": 0, "unresolved": 0})
        self.assertEqual(self.manifest.attribution, stats)

    def test_human_executor_bash_login_shell_resolves(self):
        from backend.attack.blocks import exec_util
        stats, acts = self.run_join([action()], [ev(0.2, 140, 50, ["bash", "-lc", CMD], ref="kernel/raw.jsonl:9")])
        self.assertEqual((acts[0]["root_pid_host"], acts[0]["root_exec_ref"]), (140, "kernel/raw.jsonl:9"))
        self.assertEqual(stats, {"resolved": 1, "ambiguous": 0, "unresolved": 0})
        # every shell the executors use is accepted, and nothing else is
        for shell in exec_util.EXEC_SHELLS:
            with self.subTest(shell=shell):
                _s, acts = self.run_join([action()], [ev(0.2, 140, 50, [*shell, CMD])])
                self.assertEqual(acts[0]["root_pid_host"], 140)
        for argv in (["bash", "-c", CMD], ["sh", "-lc", CMD], ["zsh", "-c", CMD], ["bash", "-lc", CMD + " x"]):
            with self.subTest(argv=argv):
                _s, acts = self.run_join([action()], [ev(0.2, 140, 50, argv)])
                self.assertIsNone(acts[0]["root_pid_host"])

    def test_window_edges_inclusive_and_near_misses_fail(self):
        for offset, expected in ((-1.0, True), (5.0, True), (-1.2, False), (5.3, False)):
            with self.subTest(offset=offset):
                stats, acts = self.run_join([action()], [root(offset, 140)])
                self.assertEqual(acts[0].get("root_pid_host") == 140, expected)
                if not expected:
                    self.assertTrue(acts[0]["root_pid_unresolved"])
                    self.assertIsNone(acts[0]["root_pid_host"])
                    self.assertEqual(stats, {"resolved": 0, "ambiguous": 0, "unresolved": 1})

    def test_wrong_container_does_not_match(self):
        stats, acts = self.run_join([action()], [root(0.2, 140, container="cyblocks_p_other")])
        self.assertTrue(acts[0]["root_pid_unresolved"])
        self.assertEqual(stats["unresolved"], 1)

    def test_concurrent_identical_commands_are_ambiguous(self):
        acts_in = [action(1, start=0.0), action(2, start=0.01)]
        events = [root(0.20, 140), root(0.21, 141)]
        stats, acts = self.run_join(acts_in, events)
        for a in acts:
            self.assertTrue(a["root_pid_ambiguous"])
            self.assertIsNone(a["root_pid_host"])
            self.assertNotIn("root_pid_unresolved", a)
            self.assertEqual(a["root_pid_candidates"], [140, 141])
        self.assertEqual(stats, {"resolved": 0, "ambiguous": 2, "unresolved": 0})

    def test_sequential_identical_commands_get_different_pids(self):
        stats, acts = self.run_join([action(1, start=0.0, end=0.15), action(2, start=0.1, end=0.5)],
                                    [root(0.20, 140), root(0.30, 141)])
        self.assertEqual([a["root_pid_host"] for a in acts], [140, 141])
        self.assertEqual(stats, {"resolved": 2, "ambiguous": 0, "unresolved": 0})

    def test_a_claimed_exec_is_not_reused_by_a_later_action(self):
        stats, acts = self.run_join([action(1, start=0.0), action(2, start=0.1)], [root(0.20, 140)])
        self.assertEqual(acts[0]["root_pid_host"], 140)
        self.assertTrue(acts[1]["root_pid_unresolved"])
        self.assertEqual(stats, {"resolved": 1, "ambiguous": 0, "unresolved": 1})

    def test_runtime_parent_names_are_exact(self):
        stats, acts = self.run_join([action()], [root(0.2, 140, pname="runcmd")])
        self.assertTrue(acts[0]["root_pid_unresolved"])

    def test_identical_commands_far_apart_resolve_to_their_own_exec(self):
        stats, acts = self.run_join([action(1, start=0.0, end=1.0), action(2, start=20.0, end=21.0)],
                                    [root(0.2, 140), root(20.2, 141)])
        self.assertEqual([a["root_pid_host"] for a in acts], [140, 141])
        self.assertEqual(stats["resolved"], 2)

    def test_closest_in_time_wins(self):
        stats, acts = self.run_join([action()], [root(0.9, 141), root(0.1, 140)])
        self.assertEqual(acts[0]["root_pid_host"], 140)

    def test_clock_skew_is_fixed_by_normalizer_clock_correction(self):
        # The Docker VM clock runs 8 s ahead: uncorrected, the exec lands outside the window.
        skew = 8_000_000_000
        write(self.paths.kernel / "raw.jsonl", falco_line(
            "cyblocks_process_exec", WS_ID[:12], T0 + 200_000_000 + skew, **{
                "proc.pid": 140, "proc.vpid": 50, "proc.ppid": 50, "proc.pname": "runc", "proc.cmdline": f"sh -c {CMD}"}) + "\n")
        write_jsonl(self.paths.actor_actions("benign-alice"), [action()])
        for offset, expected in ((skew, 140), (0, None)):
            with self.subTest(offset=offset):
                self.manifest.clock = {"offset_start_ns": offset, "offset_end_ns": offset, "t_start_ns": T0, "t_end_ns": T0 + 10}
                normalize.normalize_run(self.paths, self.manifest, runner=None)
                attribution.attribute_run(self.paths, self.manifest)
                self.assertEqual(read_jsonl(self.paths.actions)[0]["root_pid_host"], expected)


class MatchingRulesTest(AttributionBase):
    def test_parent_must_be_the_runtime_exec_session(self):
        child = root(0.2, 140, pname="bash")
        stats, acts = self.run_join([action()], [child])
        self.assertTrue(acts[0]["root_pid_unresolved"])
        for name in ("runc", "containerd-shim", "containerd-shim-runc-v2"):
            with self.subTest(pname=name):
                stats, acts = self.run_join([action()], [root(0.2, 140, pname=name)])
                self.assertEqual(acts[0]["root_pid_host"], 140)

    def test_without_pname_a_parent_outside_the_container_tree_counts(self):
        inner_parent = ev(-5, 90, 1, ["init"], pname=None)
        inside = root(0.2, 140, pname=None)
        inside["ppid_host"] = 90                      # parent is a process seen in the container: not a session root
        outside = root(0.3, 141, pname=None)           # parent 50 never seen
        stats, acts = self.run_join([action()], [inner_parent, inside, outside])
        self.assertEqual(acts[0]["root_pid_host"], 141)

    def test_argv_must_equal_sh_dash_c_command(self):
        events = [ev(0.2, 140, 50, ["sh", "-c", "something else"]), ev(0.3, 141, 50, ["curl", "-s", CMD]),
                  ev(0.4, 142, 50, ["bash", "-c", CMD])]
        stats, acts = self.run_join([action()], events)
        self.assertTrue(acts[0]["root_pid_unresolved"])

    def test_non_exec_events_are_ignored(self):
        stats, acts = self.run_join([action()], [ev(0.2, 140, 50, None, type_="process_exit")])
        self.assertTrue(acts[0]["root_pid_unresolved"])

    def test_rejected_and_container_less_actions_are_skipped_and_not_counted(self):
        rejected = action(2, outcome="rejected")
        rejected.update(container=None, command=None)
        stats, acts = self.run_join([action(1), rejected], [root(0.2, 140)])
        self.assertEqual(stats, {"resolved": 1, "ambiguous": 0, "unresolved": 0})
        self.assertNotIn("root_pid_unresolved", acts[1])
        self.assertIsNone(acts[1]["root_pid_host"])

    def test_no_kernel_events_means_everything_is_unresolved(self):
        stats, acts = self.run_join([action(1), action(2, command="ls")])
        self.assertEqual(stats, {"resolved": 0, "ambiguous": 0, "unresolved": 2})
        self.assertTrue(all(a["root_pid_unresolved"] for a in acts))

    def test_attacker_events_file_is_used_for_attacker_actions(self):
        atk = action(1, container="cyblocks_p_attacker", actor="benign-alice")
        stats, acts = self.run_join([atk], [], [root(0.2, 140, container="cyblocks_p_attacker")])
        self.assertEqual(acts[0]["root_pid_host"], 140)

    def test_rerun_is_idempotent_and_clears_stale_results(self):
        self.run_join([action()], [root(0.2, 140)])
        first = self.paths.actions.read_text()
        attribution.attribute_run(self.paths, self.manifest)
        self.assertEqual(self.paths.actions.read_text(), first)
        write_jsonl(self.paths.events, [])             # the evidence vanishes: the old pid must not survive
        stats = attribution.attribute_run(self.paths, self.manifest)
        acts = read_jsonl(self.paths.actions)
        self.assertEqual(stats["unresolved"], 1)
        self.assertIsNone(acts[0]["root_pid_host"])
        self.assertTrue(acts[0]["root_pid_unresolved"])
        self.assertFalse((self.paths.actions_dir / f"{acts[0]['action_id']}.pids").exists())


class DescendantsTest(AttributionBase):
    def test_pids_file_lists_descendants_within_the_window(self):
        events = [
            root(0.2, 140, pid_ns=7),
            ev(0.3, 141, 140, ["curl", "x"], pname="sh"),                       # child
            ev(0.4, 142, 141, None, type_="file_write", path="/tmp/a"),         # grandchild seen by a file event
            ev(0.5, 200, 1, ["sleep", "9"], pname="init"),                      # unrelated
            ev(3.5, 143, 140, ["late"], pname="sh"),                            # after end + 2 s grace
            ev(1.0, 144, 140, ["ok"], pname="sh"),                              # inside the grace
            ev(0.3, 145, 140, None, type_="file_write", container="cyblocks_p_other"),   # other container
        ]
        events[-1]["ppid_host"] = 140
        stats, acts = self.run_join([action(start=0.0, end=1.0)], events)
        pids = (self.paths.actions_dir / f"{acts[0]['action_id']}.pids").read_text()
        self.assertEqual(pids, "140\n141\n142\n144\n")

    def test_no_pids_file_for_unresolved_actions(self):
        stats, acts = self.run_join([action()], [])
        self.assertFalse((self.paths.actions_dir / f"{acts[0]['action_id']}.pids").exists())


if __name__ == "__main__":
    unittest.main()
