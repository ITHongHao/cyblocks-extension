# Cyblocks

Cyblocks is a visual IDE for building agentic red-teaming cybersecurity systems. You can build two
kinds of canvases:

- **Attacker** — an agentic attackflow that compiles down to a runnable Python attack script and can be ran on a deployed environment.
- **Environment** — a vulnerable Environment network (hosts, routers, subnets, services, vulnerabilities,
  users, files) that compiles down to a real Docker Composeed continers.

This README covers installing and running the IDE itself. For a guide to build
environments and attacker systems once the IDE is open, see
[`docs/building-attacks-and-environments.md`](docs/building-attacks-and-environments.md). For generating
benign-user agents, running experiments with telemetry capture and reading the per-run quality report, see
[`docs/running-experiments.md`](docs/running-experiments.md).

## Prerequisites

- **Node.js** (LTS)
- **Python** 3.10+ and [**uv**](https://docs.astral.sh/uv/)
- **Docker Desktop** (or another Docker daemon) we only need it once you deploy/run, not to just
  browse the canvas
- Access to an **LLM** — Anthropic, OpenAI, Google, or **any OpenAI-compatible API** (a hosted or
  university gateway, OpenRouter, Together, Groq, a LiteLLM proxy, or a local Ollama / vLLM / LM Studio server) —
  only needed to run an attacker flow

## 1. Install

```
./install.sh
```

`uv sync` builds a `.venv` with the Python dependencies and an editable install of the
`backend` package (so `import backend.*` works without any `PYTHONPATH` juggling), then
`npm install` sets up the frontend.

## 2. Add your API key

Add whichever provider key(s) you have to a `.env` file at the repo root:

```
printf 'ANTHROPIC_API_KEY=sk-ant-your-key\n' >> .env
printf 'OPENAI_API_KEY=sk-your-key\n'        >> .env
printf 'GOOGLE_API_KEY=your-key\n'           >> .env
```

You don't need all three — only add the ones for the providers your `LLM` blocks are set to
use.

### Using any OpenAI-compatible API (OpenRouter, Together, a gateway, Ollama, vLLM, ...)

Almost every LLM API and local runtime speaks the OpenAI **Chat Completions** standard
(`POST <root>/chat/completions`, Bearer auth). On the `LLM` block set:

| property   | value |
|------------|-------|
| `provider` | `openai-compatible` |
| `baseUrl`  | the API root, **without** `/chat/completions` — e.g. `https://openrouter.ai/api/v1`, `http://localhost:11434/v1` (Ollama) |
| `model`    | a model ID that server serves (check its `/models` list or dashboard) |
| `apiKey`   | the **name** of the env var holding your key, e.g. `OPENROUTER_API_KEY` — never the key itself. Leave blank for local servers that need no key |

```
printf 'OPENROUTER_API_KEY=your-key\n' >> .env
```

### A default LLM for this machine

To avoid typing endpoint details into every block (or committing them in canvases), set a
default LLM in `.env` — see [`.env.example`](.env.example):

```
LLM_PROVIDER=openai-compatible
LLM_BASE_URL=https://your-gateway.example.com/v1
LLM_MODEL=your-model-id
LLM_API_KEY_ENV=MY_GATEWAY_API_KEY   # name of the var holding the key
MY_GATEWAY_API_KEY=...
```

Any `LLM` block whose `provider`, `baseUrl` **and** `model` are all blank uses it; a block that
sets any of those uses its own settings instead. To check the default LLM end to end (a real
API call, so it's opt-in): `LLM_LIVE=1 uv run python -m unittest tests.test_llm_live -v`.

Notes:
- If you leave `provider` blank but fill in `baseUrl`, the block assumes `openai-compatible`.
- `baseUrl` also overrides the root for `anthropic` / `openai` / `google` (e.g. a proxy that
  speaks that provider's native format). Blank means the provider's own API.
- A key is only sent to a provider's own host, the host of `LLM_BASE_URL`, or a local server, so an
  imported canvas can't redirect your keys. To use a key with another `baseUrl`, list its host in
  `LLM_ALLOWED_HOSTS` (comma-separated) in `.env`.
- Reasoning models that inline `<think>...</think>` (DeepSeek-R1, Qwen3, ...) are fine — the
  thinking is stripped before the reply is parsed.
- Slow local model? Raise the request timeout (seconds, default 120): `LLM_TIMEOUT=600` in `.env`.
- Errors show the server's own message (bad model name, unsupported parameter, bad key, ...).

## 3. Start everything

```
./start.sh
```

This runs the backend API and the frontend dev server together; Ctrl-C stops both. To run
them separately instead:

```
uv run python -m backend.api
```

The API requires a per-session token (containers you deploy can reach `127.0.0.1:8000` through
`host.docker.internal`, so Host/Origin checks alone cannot keep them out). `start.sh` and the API
print an address like `http://localhost:5173/#token=...`; **open the IDE with that address** (the
token sits in the URL fragment, which is never sent over the network). If you start the API by
hand, set `CYBLOCKS_API_TOKEN` to choose the token, otherwise one is generated and printed. For
`curl`, send `Authorization: Bearer <token>`.

This listens on `http://127.0.0.1:8000`. It's a plain stdlib HTTP server (no framework) that
the frontend talks to for compiling environments/attacks, deploying to Docker, and driving a
running attack. Make sure Docker Desktop is running before you try to deploy or run anything —
the IDE itself works without it, but deploy/run calls will fail.

```
cd src/frontend && npm run dev
```

Open **http://localhost:5173** in your browser. The IDE opens with an empty Environment tab —
use the **File** menu to add more Environment or Attacker tabs, and the **Demos** menu to load
a working example of each.

## Project layout

```
install.sh start.sh   uv sync + npm install / run both servers
pyproject.toml       Python dependencies; editable install of src/backend
src/
  frontend/          React + Vite + React Flow IDE (the app you actually work in)
  backend/
    api.py           HTTP API the IDE talks to
    compiler/        flat env -> nested DSL -> Docker Compose build artifact
    deploy/          Docker lifecycle: environment stack, attacker container, daemon
    library/         service + vulnerability catalogs (JSON recipes + loaders)
    attack/          Attack runtime: block classes, control/data flow engine, mapper
                     that turns the IDE's attacker-canvas JSON into a runnable main.py
    tools/           Tool registry: validated, templated commands for the benign tools
    benign/          Benign-user personas and the per-user agent-graph generator
    experiment/      Experiment runs: run directory + manifest, action records, actor jobs,
                     orchestrator, canaries, headless CLI (python -m backend.experiment.run)
    telemetry/       Collectors (pcap, docker events, kernel, clock), normalizer, action->process attribution
    quality/         Per-run quality report (checks A1-A6)
    platform_probe.py  Reports what the Docker backend supports (kernel, BTF, privileged)
docs/                Guides: modeling environments and attackers; running experiments
tests/               Backend tests (stdlib unittest): uv run python -m unittest discover -s tests
                     tests/live/ needs Docker (DOCKER_LIVE=1), some also an LLM (LLM_LIVE=1)
runs/                Generated: build artifacts, deploy logs, the compiled main.py, and
                     runs/<project>/experiments/<run_id>/ (one directory per experiment run)
```

