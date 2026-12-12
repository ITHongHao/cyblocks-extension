import json
import tempfile
import unittest
from pathlib import Path

from backend.export.windows import FEATURES, META, find_runs, windows_for_run, write_csv

H1, H2 = "c_host1", "c_host2"


def ev(i, sec, typ, container=H1, **kw):
    return {"event_id": f"e{i}", "ts": f"2026-01-01T00:00:{sec:02d}Z", "type": typ,
            "container": container, "exe": kw.get("exe"), "path": kw.get("path"), "net": kw.get("net")}


class WindowsTest(unittest.TestCase):
    def make_run(self, events, labels):
        d = Path(tempfile.mkdtemp())
        (d / "telemetry").mkdir()
        (d / "telemetry" / "events.jsonl").write_text("\n".join(json.dumps(e) for e in events))
        (d / "labels.jsonl").write_text("\n".join(
            json.dumps({"event_id": f"e{i}", "label": lab}) for i, lab in labels.items()))
        (d / "manifest.json").write_text(json.dumps(
            {"run_id": "r1", "scenario": "s1", "condition": {"attacker": "fixed", "workload": "limited"}}))
        return d

    def test_windows_labels_and_features(self):
        flow = {"proto": "tcp", "src": "1.1.1.1:1", "dst": "2.2.2.2:80", "bytes": 100, "packets": 3,
                "src_container": H2}
        events = [
            ev(1, 0, "process_exec", exe="/bin/a"),
            ev(2, 1, "process_exec", exe="/bin/b"),
            ev(3, 2, "file_write", path="/etc/x"),
            ev(4, 3, "file_write", path="/home/u/y"),
            ev(5, 12, "process_exec", exe="/bin/a"),       # window 1, host1
            ev(6, 13, "file_open"),                          # window 1, host1
            ev(7, 14, "net_connect", net={"dst": "9.9.9.9:22"}),
            ev(8, 5, "net_flow", container=None, net=flow),  # window 0, host2
        ]
        labels = {1: "benign", 2: "attack", 3: "benign", 4: "benign", 5: "uncertain",
                  6: "uncertain", 7: "benign", 8: "benign"}
        rows = windows_for_run(self.make_run(events, labels))
        by = {(r["host"], r["window"]): r for r in rows}
        self.assertEqual(set(by), {(H1, 0), (H1, 1), (H2, 0)})
        w0 = by[(H1, 0)]
        self.assertEqual(w0["label"], "attack")
        self.assertEqual(w0["n_process_exec"], 2)
        self.assertEqual(w0["distinct_exe"], 2)
        self.assertEqual(w0["writes_outside_home"], 1)
        self.assertEqual((w0["scenario"], w0["attacker"], w0["workload"]), ("s1", "fixed", "limited"))
        self.assertEqual(by[(H1, 1)]["label"], "uncertain")  # 2 of 3 uncertain -> uncertain
        self.assertEqual(by[(H1, 1)]["distinct_dst_port"], 1)
        flow_row = by[(H2, 0)]
        self.assertEqual((flow_row["n_net_flow"], flow_row["bytes"], flow_row["packets"]), (1, 100, 3))
        self.assertEqual(flow_row["distinct_dst_ip"], 1)

    def test_uncertain_majority(self):
        events = [ev(1, 0, "process_exec"), ev(2, 1, "process_exec"), ev(3, 2, "process_exec")]
        rows = windows_for_run(self.make_run(events, {1: "uncertain", 2: "uncertain", 3: "benign"}))
        self.assertEqual(rows[0]["label"], "uncertain")

    def test_features_have_no_identifiers(self):
        for name in FEATURES:
            for bad in ("host", "container", "uid", "actor", "action", "run", "time", "session"):
                self.assertNotIn(bad, name)
        self.assertFalse(set(FEATURES) & set(META))

    def test_write_csv(self):
        rows = windows_for_run(self.make_run([ev(1, 0, "process_exec")], {1: "benign"}))
        path = Path(tempfile.mkdtemp()) / "w.csv"
        write_csv(rows, path)
        self.assertEqual(path.read_text().splitlines()[0], ",".join(META + FEATURES))


class FindRunsTest(unittest.TestCase):
    def _run(self, root, project, name, manifest):
        d = root / project / "experiments" / name
        d.mkdir(parents=True)
        (d / "labels.jsonl").write_text("")
        (d / "manifest.json").write_text(json.dumps(manifest))
        return d

    def test_scanning_a_runs_root_skips_runs_without_scenario_and_condition(self):
        root = Path(tempfile.mkdtemp())
        good = self._run(root, "p", "good", {"scenario": "s", "condition": {"attacker": "fixed", "workload": "limited"}})
        self._run(root, "p", "adhoc", {"scenario": "", "condition": {}})           # hand-started run
        self._run(root, "p", "half", {"scenario": "s", "condition": {}})
        self.assertEqual(find_runs([root]), [good])

    def test_an_explicitly_named_run_is_kept(self):
        root = Path(tempfile.mkdtemp())
        adhoc = self._run(root, "p", "adhoc", {"scenario": "", "condition": {}})
        self.assertEqual(find_runs([adhoc]), [adhoc])


if __name__ == "__main__":
    unittest.main()
