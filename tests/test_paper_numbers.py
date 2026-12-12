import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("paper_numbers",
                                              Path(__file__).parent.parent / "scripts" / "paper_numbers.py")
pn = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pn)


def event(exe, kind="process_exec", path=None, dst=None, container="p-web-1"):
    return {"exe": exe, "type": kind, "path": path, "net": {"dst": dst} if dst else None, "container": container}


class ReplaySimilarityTest(unittest.TestCase):
    def test_signature_ignores_file_name_and_destination_address(self):
        a = pn.signature([event("/bin/sh", "file_write", "/tmp/a"), event("x", "net_connect", dst="10.0.0.1:22")])
        b = pn.signature([event("/bin/sh", "file_write", "/tmp/b"), event("x", "net_connect", dst="10.9.9.9:22")])
        self.assertEqual(pn.jaccard(a, b), 1.0)

    def test_network_flow_is_attributed_to_its_source_container(self):
        flow = event(None, "net_flow", dst="10.0.0.1:22", container=None)
        flow["net"]["src_container"] = "p-workstation-1"
        self.assertEqual(pn.signature([flow], ("workstation",)), set())

    def test_skipped_container_is_left_out(self):
        events = [event("/bin/sh"), event("/bin/cat", container="p-workstation-1")]
        self.assertEqual(pn.jaccard(pn.signature(events), pn.signature(events[:1])), 0.5)
        self.assertEqual(len(pn.signature(events, ("workstation",))), 1)


class SuccessTest(unittest.TestCase):
    def run_dir(self, result, events):
        root = Path(tempfile.mkdtemp())
        (root / "telemetry").mkdir()
        (root / "manifest.json").write_text(json.dumps({"scenario_result": result}))
        (root / "telemetry" / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
        return root

    def test_web_exec_falls_back_to_the_marker_write(self):
        written = self.run_dir(None, [event("/bin/sh", "file_write", pn.MARKER)])
        self.assertTrue(pn.succeeded(written, "web_exec"))
        self.assertFalse(pn.succeeded(written, "db_exfil"))
        self.assertFalse(pn.succeeded(self.run_dir(None, []), "web_exec"))


if __name__ == "__main__":
    unittest.main()
