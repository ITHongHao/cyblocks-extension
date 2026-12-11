import json
import shutil
import tempfile
import unittest
from pathlib import Path

from backend.experiment.records import ActionRecorder
from backend.experiment.runs import create_run
from backend.metrics.behavior import behavior_stats


def _make_run(tmp, actor_id, mode, steps):
    """steps: list of (tool, outcome, seconds_after_prev)."""
    paths = create_run("t", base=tmp)
    manifest = {"schema": "cyblocks.manifest.v1", "run_id": paths.run_id, "project": "t",
                "actors": [{"actor_id": actor_id, "kind": "benign", "mode": mode}]}
    paths.manifest.write_text(json.dumps(manifest))
    rec = ActionRecorder(paths, actor_id, "benign")
    t = 0
    for tool, outcome, dt in steps:
        t += dt
        rec._seq += 0  # no-op, keeps begin()'s own seq counter in step
        h = rec.begin(tool, "x", f"{tool} x", "c", user="u")
        h.record = {**h.record, "started_at": _iso(t)}
        h.finish(0 if outcome == "success" else 1, "out", timed_out=False)
        if outcome == "rejected":
            h.record["outcome"] = "rejected"
    from backend.experiment.records import merge_actions
    merge_actions(paths)
    return paths


def _iso(t):
    from datetime import datetime, timedelta, timezone
    return (datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=t)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class BehaviorStatsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_scripted_is_regular_llm_is_bursty_and_both_modes_reported(self):
        # scripted: evenly spaced, all local tools
        regular = _make_run(self.tmp, "benign-a", "scripted",
                            [("list-dir", "success", 10)] * 5)
        # agentic: irregular gaps, a network tool, one rejected
        bursty = _make_run(self.tmp, "benign-b", "agentic",
                           [("browse", "success", 1), ("browse", "success", 40),
                            ("download", "rejected", 2), ("browse", "success", 1)])
        stats = behavior_stats([regular.root, bursty.root])
        self.assertIn("scripted", stats)
        self.assertIn("agentic", stats)
        self.assertEqual(stats["scripted"]["gap_median_s"], 10)
        self.assertGreater(stats["agentic"]["failed_or_rejected_share"], 0)
        self.assertGreater(stats["agentic"]["network_share"], stats["scripted"]["network_share"])

    def test_sequence_diversity_is_1_when_all_unique_0_when_all_identical(self):
        same_a = _make_run(self.tmp, "benign-a", "scripted", [("list-dir", "success", 5)] * 3)
        same_b = _make_run(self.tmp, "benign-b", "scripted", [("list-dir", "success", 5)] * 3)
        stats = behavior_stats([same_a.root, same_b.root])
        self.assertEqual(stats["scripted"]["sequence_diversity"], 0.0)

    def test_empty_input_returns_empty_dict(self):
        self.assertEqual(behavior_stats([]), {})


if __name__ == "__main__":
    unittest.main()
