#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export UV_PROJECT_ENVIRONMENT=.venv
# per-session API token: only the URL below carries it (containers can reach the API but not this fragment)
export CYBLOCKS_API_TOKEN="$(uv run python -m backend.session_token)"
uv run python -m backend.api &
api=$!
trap 'kill $api 2>/dev/null || true' EXIT
# wait for an answer that accepts OUR token: another API may already own the port
for _ in $(seq 60); do
  if ! kill -0 $api 2>/dev/null; then
    echo "The API did not start (see the message above); not starting the IDE." >&2
    exit 1
  fi
  if python3 -c 'import os, urllib.request as u; u.urlopen(u.Request("http://127.0.0.1:8000/services", headers={"Authorization": "Bearer " + os.environ["CYBLOCKS_API_TOKEN"]}), timeout=2)' 2>/dev/null; then
    ready=1
    break
  fi
  sleep 0.5
done
if [ -z "${ready:-}" ]; then
  echo "The API did not answer on port 8000 within 30 seconds; not starting the IDE." >&2
  exit 1
fi
echo "Open the IDE at: http://localhost:5173/#token=$CYBLOCKS_API_TOKEN"
npm --prefix src/frontend run dev
