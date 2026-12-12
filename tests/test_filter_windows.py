# scripts/filter_windows.py: keeps only the windows of runs that a campaign manifest lists.
import csv
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from backend.export.windows import FEATURES, META, write_csv

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "filter_windows.py"
RUN_A, RUN_B, HAND = "20260101T000000Z-aaaaaa", "20260102T000000Z-bbbbbb", "20260103T000000Z-cccccc"


def load():
    spec = importlib.util.spec_from_file_location("filter_windows", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def row(run_id):
    base = {k: "x" for k in list(META) + list(FEATURES)}
    return {**base, "run_id": run_id, "label": "attack", "attacker": "fixed", "workload": "limited"}


class FilterTest(unittest.TestCase):
    def test_keeps_runs_listed_by_either_campaign_folder_and_drops_the_rest(self):
        with tempfile.TemporaryDirectory() as tmp:
            runs = Path(tmp)
            for folder, run_id in (("campaigns", RUN_A), ("campaigns-extra", RUN_B)):
                d = runs / folder / "web_exec"
                d.mkdir(parents=True)
                (d / "campaign_manifest.json").write_text(json.dumps({"cells": {"c": {"run_id": run_id}}}))
            src = runs / "windows.csv"
            write_csv([row(RUN_A), row(HAND), row(RUN_B)], src)

            load().main([str(src), str(runs / "out"), str(runs)])

            with open(runs / "out" / "windows.csv", newline="") as f:
                self.assertEqual([r["run_id"] for r in csv.DictReader(f)], [RUN_A, RUN_B])
            self.assertEqual(json.loads((runs / "out" / "dataset_card.json").read_text())["windows"], 2)


if __name__ == "__main__":
    unittest.main()
