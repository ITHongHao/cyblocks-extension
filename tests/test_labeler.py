import shutil
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from backend.experiment.records import read_jsonl
from backend.labels import audit, labeler
from tests.support import FIXTURES


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.rundir = cls.tmp / "run"
        shutil.copytree(FIXTURES / "runs" / "mixed", cls.rundir)
        cls.summary = labeler.label_run(cls.rundir)
        cls.labels = read_jsonl(cls.rundir / "labels.jsonl")
        cls.events = {e["event_id"]: e for e in read_jsonl(cls.rundir / "telemetry" / "events.jsonl")}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)


class LabelerTest(Base):
    def test_one_label_per_event(self):
        self.assertEqual({l["event_id"] for l in self.labels}, set(self.events))

    def test_benign_actor_events_never_attack(self):
        for l in self.labels:
            if l["actor_kind"] == "benign":
                self.assertEqual(l["label"], "benign")
            if l["label"] == "attack":
                self.assertEqual(l["actor_kind"], "attacker")

    def test_attack_reaches_server_side_by_network_join(self):
        attack = [l for l in self.labels if l["label"] == "attack"]
        self.assertTrue(attack)
        self.assertEqual({l["basis"] for l in attack}, {"network_join"})
        types = {self.events[l["event_id"]]["type"] for l in attack}
        self.assertIn("net_accept", types)
        self.assertIn("net_flow", types)

    def test_canary_is_benign_with_canary_basis(self):
        canary = [l for l in self.labels if l["basis"] == "canary"]
        self.assertTrue(canary)
        self.assertEqual({l["label"] for l in canary}, {"benign"})

    def test_every_action_root_gets_its_actors_label(self):
        by_id = {l["event_id"]: l for l in self.labels}
        roots = 0
        for a in read_jsonl(self.rundir / "actions.jsonl"):
            ref = a.get("root_exec_ref")
            if not ref or a["container"].endswith("attacker"):
                continue                                 # attacker-container events are not in events.jsonl
            for e in self.events.values():
                if e["raw_ref"] == ref:
                    roots += 1
                    self.assertEqual(by_id[e["event_id"]]["actor_id"], a["actor_id"])
        self.assertGreater(roots, 0)

    def test_manifest_summary(self):
        self.assertEqual(self.summary["attack"] + self.summary["benign"] + self.summary["uncertain"], len(self.labels))
        counts = Counter(l["label"] for l in self.labels)
        self.assertEqual(self.summary["attack"], counts["attack"])


class AuditTest(Base):
    def test_sample_and_score(self):
        rows = audit.sample(self.rundir, n=20, seed=3, rater2_share=0.5)
        self.assertEqual(len(rows), 20)
        self.assertGreater(len({r["label"]["label"] for r in rows}), 1)    # stratified, not all one class
        rows = read_jsonl(self.rundir / "audit.jsonl")
        for i, r in enumerate(rows):
            r["verdict"] = "ok" if i % 5 else "wrong"
            if r["verdict2"] is not None:
                r["verdict2"] = r["verdict"]
        from backend.experiment.records import write_jsonl
        write_jsonl(self.rundir / "audit.jsonl", rows)
        s = audit.score(self.rundir)
        self.assertEqual(s["rated"], 20)
        self.assertAlmostEqual(s["correct"], 0.8)
        self.assertAlmostEqual(s["kappa"], 1.0)

    def test_kappa_chance(self):
        self.assertAlmostEqual(audit.kappa(["ok", "ok", "wrong", "wrong"], ["ok", "wrong", "ok", "wrong"]), 0.0)


if __name__ == "__main__":
    unittest.main()
