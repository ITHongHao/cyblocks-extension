# Demo runbook (web-exec stage flow)

Why this flow: the agreed "Equifax 3-subnet → Incalmo → benign users" order cannot run as one demo
(Incalmo needs an LLM key; the 3-subnet env has no User blocks, so no benign users can be generated).
This flow uses the paper's `web_exec` scenario end to end with **no LLM calls**.

**Recorded run to show instead of / alongside a live run:**
`runs/stage-demo/experiments/20261211T180754Z-23c022/` — COMPLETED in 109 s, quality `pass`
(A1–A6 all pass), labels 2 attack / 60 benign / 50 uncertain. Open `quality.md`, `labels.jsonl`,
`actions.jsonl`, `telemetry/`.

## Before you start (5 min, once)
1. Docker Desktop running. `docker ps` should show no `cyblocks_*` containers.
2. Free Docker subnets: the scenario uses `172.32.0.0/24`. If a deploy ever reports a subnet overlap
   it now names the blocking network and the fix (`docker network rm …` or change the Subnet CIDR).
3. `./start.sh`, then open the **exact address it prints**: `http://localhost:5173/#token=…`
   (the API refuses requests without the session token; reloading the page keeps it, a new browser
   tab needs the address again).
4. **Imported and generated tabs are not saved:** reloading the page leaves only an empty `Env 1`.
   Import after you have opened the page, and see "If the page reloads" below.

## Live flow (≈ 4 min)
| # | Click | Expect | Seconds |
|---|---|---|---|
| 1 | File → Import… → `docs/demo/stage-demo-env.json` | Env tab "stage-demo": attacker-reachable web host + workstation | 1 |
| 2 | File → Import… → `docs/demo/stage-attacker.json` | Agent tab "stage-attacker" (scripted curl exploit, Script mode — no LLM) | 1 |
| 3 | Click the **Env tab**, Environment → Deploy Environment | alert "Deployed: stage-demo" (menu actions now target the Env tab even from an Agent tab) | 6–10 |
| 4 | Click the **stage-demo tab**, then Environment → Generate benign users… → Generate (it only works with an Environment tab active) | An Agent tab `benign-alice` (seed 42 is deterministic) | 3 |
| 5 | ▶ Run Experiment → Environment = stage-demo, Attacker = stage-attacker, tick **benign-alice** only; warm-up 60, cool-down 30, max 900 (defaults) → Start | states DEPLOYING → … → COMPLETED, per-actor tabs, `quality: pass` | ≈110 |
| 6 | Show the result panel (per-actor output, quality), or open the recorded run's `quality.md` | | |
| 7 | Attacker → Quit Attacker, then Environment → End Environment | `docker ps` empty (End Environment now also removes the attacker) | 5 |

## If the page reloads
- **The run is fine.** Its id is kept for the browser tab, so ▶ Run Experiment reattaches and keeps
  showing progress. A different browser tab or a restarted API starts clean; a run orphaned that way
  can be stopped with `POST /experiment/stop` and the token.
- **Before step 7, import `stage-demo-env.json` again** and keep that tab active. End Environment acts
  on the active tab: from the empty `Env 1` it says "Nothing was removed" and lists the
  `stage-demo` containers that are still running.

Rehearsed 2026-12-11 in the browser, with a reload during step 5: deploy and generate worked, the run
COMPLETED in 107 s with `quality: pass` (A1–A6, labels 2 attack / 60 benign / 50 uncertain), and after
re-importing the environment, step 7 took 11 s and left 0 containers and 0 networks.

## Backup flows
- **Pre-recorded:** skip 3–5 and open the recorded run directory above.
- **Quick deploy only:** Demos → Load Single-Subnet Demo → Deploy (≈ 10 s), then End Environment.
- **Show compiled artifacts:** Compile → Docker downloads `<name>-docker.json`; Compile Attack
  downloads `main.py` (it is also written to `runs/attack/main.py`; open it in an editor — it is
  dense, not projector-friendly).

## Known quirks to avoid on stage
- Incalmo / PentestGPT demos need an LLM; their LLM blocks are now blank so the `.env` default LLM
  (`LLM_*` variables) is used. Check it first: `LLM_LIVE=1 uv run python -m unittest tests.test_llm_live -v`.
- Console warnings (React Flow marker/handle) are harmless.
- Benign actor logs start with "[start] attack 'Start' begun" — cosmetic.
- The Shellshock web server answers HTTP 500 after the payload runs; success is judged by the marker
  file, not the HTTP status.
