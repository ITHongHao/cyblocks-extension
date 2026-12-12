"""Keep only the windows of runs that a campaign manifest lists, so hand-started runs that happen
to carry a scenario and condition stay out of the dataset.

Usage: uv run python scripts/filter_windows.py WINDOWS_CSV OUT_DIR [RUNS_DIR]
"""
import csv
import json
import re
import sys
from pathlib import Path

from backend.export.windows import dataset_card, write_csv

RUN_ID = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{6}")


def campaign_run_ids(runs):
    ids = set()
    for folder in ("campaigns", "campaigns-extra"):
        for manifest in (runs / folder).glob("*/campaign_manifest.json"):
            ids |= set(RUN_ID.findall(manifest.read_text()))
    return ids


def main(argv):
    source, out = Path(argv[0]), Path(argv[1])
    keep = campaign_run_ids(Path(argv[2] if len(argv) > 2 else "runs"))
    with open(source, newline="") as f:
        rows = list(csv.DictReader(f))
    kept = [r for r in rows if r["run_id"] in keep]
    out.mkdir(parents=True, exist_ok=True)
    write_csv(kept, out / "windows.csv")
    (out / "dataset_card.json").write_text(json.dumps(dataset_card(kept), indent=2))
    print(f"kept {len(kept)} of {len(rows)} windows from {len({r['run_id'] for r in kept})} campaign runs")


if __name__ == "__main__":
    main(sys.argv[1:])
