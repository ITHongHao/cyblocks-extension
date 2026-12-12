#!/usr/bin/env bash
# Regenerate the paper's dataset and detector results from the stored experiment runs.
# Read-only on runs/: everything is written to OUT (default: a fresh temp dir).
# Usage: scripts/reproduce_results.sh [OUT_DIR] [RUNS_DIR]
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-$(mktemp -d)}"
RUNS="${2:-runs}"
mkdir -p "$OUT/inputs"
# Only the three scenario projects feed the dataset (not demo/stage runs that share runs/).
for p in web-exec cred-access db-exfil; do ln -sfn "$(cd "$RUNS/$p" && pwd)" "$OUT/inputs/$p"; done
uv run python -m backend.export.windows "$OUT/inputs" --out "$OUT/windows.csv"
uv run python -m backend.eval.run "$OUT/windows.csv" --out "$OUT/eval"
echo "results in $OUT"
