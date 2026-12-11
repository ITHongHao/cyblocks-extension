# Running experiments: benign users, telemetry and the quality report

This guide covers the experiment side of Cyblocks: generating benign-user agents for an
environment, running them (alone or alongside an attacker) in the local Docker lab while
network, process and container telemetry is captured, and reading the per-run quality report.
For modeling environments and attackers see
[`building-attacks-and-environments.md`](building-attacks-and-environments.md); for installing
and starting the IDE see the [README](../README.md).

Everything runs on your own machine: the lab is a set of local Docker containers on private
bridge networks, and nothing is sent anywhere except the LLM calls of agents that use an LLM.

## 1. Concepts

- **Actor.** One agent graph running as its own process: the attacker (id `attacker`) or a
  benign user (id `benign-<name>`). Every command an actor runs is recorded as an *action* with
  the container, user, command, times and exit code.
- **Benign user.** An agent that does ordinary work as one `User` of the environment, from that
  user's workstation: browse the intranet, list and edit files, download a file, ssh to a file
  server, query the database, run a small bundled script, archive a folder. Its tools are the
  nine benign tools (`browse`, `download`, `ssh-command`, `db-query`, `edit-file`, `read-file`,
  `list-dir`, `run-script`, `archive`). Each tool validates its arguments (targets must be inside
  the environment, paths stay under the user's home directory or `/tmp`, no shell
  chaining), so a benign agent cannot step outside the lab.
- **Two workload levels.**
  - `limited`: a scripted agent (a `Human` block in `Script` mode) that plays a fixed, seeded
    list of steps with log-normal pauses (median 20 s). Deterministic for a given environment,
    seed and step count. Needs no LLM.
  - `realistic`: an LLM agent with a persona (Developer, Analyst, Admin or BenignUser), a work
    agenda and the resources that user can reach. It may answer `IDLE: <seconds>` to pause and
    `DONE:` to finish. Uses the default LLM from `.env` when the block's provider, base URL and
    model are blank (see the README).
- **Experiment run.** One deployment of an environment, a set of actors, a telemetry capture and
  a quality report, written to one run directory.

## 2. Generating benign users

Requirement: the environment needs a workstation, meaning a host with the `user-tools` service,
for each user. If a user has none, the generator returns a proposal (one `workstation-<subnet>`
host per subnet) instead of graphs; accepting it adds the host and retries.

### In the IDE

1. Open the environment tab (the **Demos** menu has **Load Office (benign) Demo**, which opens
   an environment tab named "Office Demo"; the tab name is the project name, `office-demo`).
2. **Environment ▸ Generate benign users…**, choose the level and a seed. One Agent tab per user
   opens, named after the actor id (for example `benign-alice`). If a workstation is missing,
   the dialog offers **Add workstation and retry**.
3. The tabs are ordinary editable agent graphs: change the steps, the persona or the Executor
   host/user in the inspector. Regenerating overwrites the tabs of the same name.

**Export ▸ Export Canvas** saves a whole tab (nodes, edges, positions) as a lossless
`*-canvas.json`; **File ▸ Import…** reopens it exactly, and also accepts the older env and
attack exports.

### From the command line

```
uv run python -m backend.benign.generator --env tests/fixtures/envs/benign_demo.json \
    --level limited --seed 42 --user carol --steps 10 --attack > carol.json
```

Flags: `--env` (required), `--level {limited,realistic}`, `--seed`, `--steps`, `--user`
(repeatable), `--add-workstation`, `--attack` (print only the attack-shaped graph of the single
selected user; this is the file the run commands take). Without `--attack` it prints the whole
generator result as JSON.

### From the API

`POST /generate-benign` with `{env, level, seed, users?, steps?, add_workstation?}`. The response
carries the graphs (canvas and attack shapes) or a `needs_workstation` proposal. The environment
is only modified when `add_workstation` is true.

## 3. Running an experiment

Docker must be running. A run deploys the environment (and the attacker container if there is an
attacker), starts telemetry, runs the actors on a schedule, stops everything, and writes the
quality report.

Schedule (all in seconds):

| setting | default | meaning |
|---|---|---|
| warmup (`benign_warmup_s`) | 60 | benign actors run alone before the attacker starts |
| cooldown (`cooldown_s`) | 30 | benign actors keep running after the attacker finishes |
| max duration (`max_duration_s`) | 900 | cap on the attack phase (benign-only: on the wait for the benign actors) |

State sequence of a mixed run: `CREATED, DEPLOYING, STARTING_TELEMETRY, BENIGN_WARMUP, ATTACK,
COOLDOWN, STOPPING, POSTPROCESSING, COMPLETED` (or `FAILED` / `STOPPED`). A benign-only run has
no `ATTACK` state; it waits for the benign actors inside `BENIGN_WARMUP`.

By default two **canary** rounds are run on the first benign actor's workstation, one at the
midpoint of the warmup and one at the midpoint of the cooldown: a `touch /tmp/tmp.<random>` and a
`curl` to a closed port on another host of the same subnet. They exist so check A6 can prove
that known activity shows up in the telemetry. They appear in `actions.jsonl` as actor `canary`.

### In the IDE

**▶ Run Experiment** opens the run dialog: pick the environment tab, an optional attacker (an
Agent tab), any number of benign Agent tabs, and the schedule; **Start**. The dialog shows the
state, a per-actor output view (with Reviewer buttons for an attacker that asks for human input),
the run directory, and at the end the quality summary. **Stop** requests a stop. The old
single-attacker modal is still there under **Attacker ▸ Run Attack (classic)…**.

The API server must be running (`./start.sh` or `uv run python -m backend.api`).

### Headless CLI

```
uv run python -m backend.experiment.run --env tests/fixtures/envs/benign_demo.json \
    --attacker attacker.json --benign tests/fixtures/graphs/benign_scripted_alice.json \
    --benign carol.json --warmup 60 --cooldown 30 --max-duration 900
```

Flags: `--env` (flat IDE export or DSL), `--attacker` (omit for a benign-only run), `--benign`
(repeatable), `--warmup`, `--cooldown`, `--max-duration`, `--reset-env` (compose down and remove
the attacker first), `--no-canaries`. It prints `[experiment] <STATE>` lines and warnings, and the
run directory is the last line of stdout. Exit code 0 only when the run ends `COMPLETED`. Ctrl-C
(SIGINT/SIGTERM) requests a stop and the run still finishes its cleanup.

`python -m backend.experiment.run_benign --env ENV --graph GRAPH [--actor-id] [--step-cap]
[--no-deploy]` deploys the environment and runs a single benign graph without telemetry; it is the
quickest way to try one graph.

Useful environment variables for actor processes: `CYBLOCKS_STEP_CAP` (cap on block steps, useful
to bound an LLM agent), `CYBLOCKS_IDLE_MAX` (longest `IDLE` pause in seconds, default 300),
`CYBLOCKS_DELAY_SCALE` (multiplies scripted delays; 0.02 makes a script run about 50 times faster),
`CYBLOCKS_REJECT_LIMIT` (consecutive rejected commands before a benign agent stops, default 5).

### API

All bodies and responses are JSON. Only one experiment can run per API process.

| route | purpose |
|---|---|
| `POST /experiment/start` | `{env, attacker?, benign?: [{actor_id?, graph} or graph], schedule?, reset_env?, canaries?}` returns `{run_id, run_dir}` |
| `POST /experiment/status` | `{run_id, cursors?: {actor_id: n}}` returns `state`, `status`, per-actor `{lines, cursor, done, returncode}` and a `manifest_summary` |
| `POST /experiment/stop` | `{run_id}`; only requests the stop, poll status until it is not `running` |
| `POST /experiment/input` | `{run_id, actor_id, value, text}` answers an attacker's human Reviewer prompt |
| `GET /experiment/runs` | lists the runs on disk with their manifest status |
| `POST /generate-benign` | see section 2 |

`/experiment/status` only knows runs started by the current API process; `/experiment/runs` reads
the disk. When the API starts it marks runs that were left `running` by an earlier process as
`abandoned`.

## 4. The run directory

Runs are written under `runs/<project>/experiments/<run_id>/` (`runs/` is git-ignored).

```
manifest.json            schema cyblocks.manifest.v1: platform, clock offsets, containers, networks,
                         actors, schedule, collectors and their status, attribution stats, canaries,
                         warnings, state history
inputs/                  env.json and one <actor>.graph.json per actor
compiled/                one <actor>.py per actor (the script that was actually run)
actors/                  <actor>.log, timestamped output of each actor
actions.jsonl            every action of every actor, merged (per-actor files in actions/)
actions/<id>.pids        host pids of an action's process tree (written by attribution)
telemetry/net/           one <network>.pcap per Docker network
telemetry/kernel/        raw kernel-collector output and the rules it ran with
telemetry/docker_events.jsonl   container exec/start/die events
telemetry/events.jsonl   normalized events (process_exec, file_write, net_connect, net_flow, ...)
telemetry/attacker_events.jsonl events seen in the attacker container
quality.json, quality.md the quality report
```

An action record (`cyblocks.action.v1`) carries `actor_id`, `actor_kind`, `tool`, `args`, `command`,
`container`, `user`, `decided_by` (`llm`, `script`, `human`), `started_at` / `ended_at`, `exit_code`,
`output_excerpt` and `outcome` (a command the registry refused is recorded with `outcome: "rejected"`
and a `rejection_reason`, and is never run).
After a run, attribution adds `root_pid_host` / `root_pid_ns` to each action that it could match to
a process.

There is no `labels.jsonl` yet: attack/benign labelling of events is not implemented.

You can regenerate the report for an existing run with
`uv run python -m backend.quality.report <run_dir>` (exit 1 when a check fails).

## 5. The quality report

`quality.json` / `quality.md` list six checks. Overall status is `pass` only if no check fails.
A check is `N/A` when it cannot be evaluated (for example no canaries were run, or the platform has no
kernel collector).

| check | question | passes when |
|---|---|---|
| A1 Action-to-process coverage | Could each executed action be tied to the process that ran it? | at least 95% of executed actions resolve to a `process_exec`, at most 2% ambiguous |
| A2 Network coverage | Does every network action (browse, download, ssh, db-query, attack tools) show up on the wire and in the kernel? | at least 95% have a matching pcap flow and, with a kernel collector, a `net_connect` from the action's own processes |
| A3 Collector loss | Did the collectors lose data while actors were working? | no tcpdump drops, no Falco drop occurrences, and no kernel gap longer than 5 s inside an action |
| A4 Clock alignment | Are the Docker host's and your machine's clocks consistent? | offset drift under max(50 ms, 2 x minimum round trip) and the median gap between an action's start and its process exec under 200 ms |
| A5 Ordering sanity | Are the process events of an action inside the action's time window? | all execs in the window [start - 1 s, end + 2 s], no child before its parent, and at least one exec per attributed action |
| A6 Canary actions | Is known activity found exactly once, in the right container, under the right user, attributed to the canary? | every canary file write and closed-port connect is found exactly once |

An "executed" action is one that was not rejected and has a container, a command and a start
time. Process attribution matches an action to the `sh -c <command>` exec (`bash -lc <command>` for the
Human Executor) that `docker exec` produced in its container, closest in time to the action's start; if two candidates are within
50 ms the action is marked ambiguous and gets no pids.

## 6. Telemetry and platform notes

Collectors: tcpdump per Docker network (pcap), `docker events`, a kernel collector, and a clock
sampler. The collectors run as short-lived helper containers on the lab's Docker daemon and are
removed at the end of a run (the pcap/clock helper image is built on first use). Each collector is
isolated: if one cannot run, the manifest marks it unavailable or degraded with the reason and the
run continues; the quality checks that depend on it become N/A or fail visibly.

- **Verified platform: Docker Desktop for Mac** (Apple Silicon, VM kernel 6.5.11-linuxkit). The
  kernel collector is **Falco 0.45.2 with the modern eBPF driver**, run as a privileged container
  and restricted by generated rules to the containers of the current run.
- Falco prints a warning that the TOCTOU-mitigation tracepoints are missing on the linuxkit kernel.
  Events are still captured; only that hardening is absent.
- **Not tested:** Colima, native Linux and WSL2. Docker discovery follows `DOCKER_HOST`, then the
  active docker context, then the usual sockets, so these should be found, but the kernel
  collector has not been run on them. On a backend that refuses privileged containers the kernel
  collector is reported unavailable.
- Falco sees every container on the Docker daemon; the generated rules name only the run's
  containers, so unrelated containers are not captured.
- **Subnet collisions.** Environments use fixed subnets. If another Docker network already
  overlaps one, deployment fails with "Pool overlaps". Check which subnets are already taken
  (`docker network ls`, `docker network inspect`) and give the environment subnets that are free, or
  remove stale networks you no longer need (`docker network rm`). The office demo uses 172.30.0.0/24;
  if that range is taken on your machine, change the demo's subnets in the IDE. The live tests
  remap colliding subnets to a free 10.210+.0.0/24 range, except the office demo, whose graphs
  contain its addresses.
- The environment deploy waits until each host's start script has finished (a marker file), up to
  240 s per deploy; a host that never finishes is reported as a warning in the manifest and the
  run goes on.
- Router NAT only masquerades traffic leaving the environment, so servers see the real source
  address of clients on other subnets.

## 7. Security model

The lab and its agents run on your machine, so a canvas you import or a web page you visit must
not be able to reach beyond the lab:
- The API listens on 127.0.0.1 and only accepts browser requests from the IDE's own origin
  (`http://localhost:5173`, or `4173` for `vite preview`; set `CYBLOCKS_UI_PORTS` to change this).
  Requests must name `localhost` as the Host (which blocks DNS rebinding), and POST bodies must be
  `application/json`. Clients that send no Origin (curl, scripts) are accepted. Error responses
  carry only the message; the traceback is printed in the API's terminal.
- An Executor's explicit `container` must be a lab container (`cyblocks_<project>_<host>`, and
  inside an experiment one of that run's project). Telemetry collectors (`__tel_`) are refused:
  the kernel collector is privileged.
- An LLM block only sends an API key to a provider's own host, the host of `LLM_BASE_URL`, a local
  server, or a host listed in `LLM_ALLOWED_HOSTS` in `.env`. A `baseUrl` pointing anywhere else
  is refused when a key would be sent, so a shared canvas cannot collect your keys.
- A host named `attacker` gets a hashed container name, so it never collides with the attacker
  container; a router with that name is rejected.

## 8. Known limitations

Run lifecycle
- Stopping the API gracefully (closing `start.sh`, Ctrl-C, or SIGTERM) first stops a running
  experiment through the normal stop path, so its actors, collector containers and telemetry volume
  are cleaned up (it waits up to 120 s for that; a second Ctrl-C during the wait is ignored). A hard
  kill of the API (SIGKILL, a crash, a power loss) can leave the collector containers, the telemetry
  volume and the actor processes of a running experiment behind. The next API start marks such a run
  `abandoned` and removes its `cyblocks_<project>__tel_*` collector containers (unless that project
  still has a run in progress, e.g. a headless CLI run). The `cyblocks_<project>_tel_*` volume is
  kept, since it holds the run's raw telemetry; remove it with `docker volume rm` when done.
- `max_duration_s` caps only the middle phase (the attack, or the wait for benign actors), not the
  whole run.
- **Stop** during the deploy takes effect only when the deploy call returns.
- Stopping an actor does not kill the command it already started inside a container (commands have a
  300 s limit), and the record of that in-flight action is lost.
- In the IDE, if status polling gives up the run keeps going on the backend, but the dialog cannot
  re-attach to it or stop it. Use the API (`/experiment/stop`) or the CLI.
- `/experiment/status` only knows runs started by the current API process.

Agents
- An LLM agent depends on the model following the one-action-per-reply contract; some replies are
  rejected (no tool, out-of-environment target). Three empty replies in a row end the session as
  if it had said `DONE`.
- The provider call uses a fixed output-token budget (4096). A reasoning model can spend all of it
  thinking and return an empty reply; empty replies are survived (retried up to three times) but not
  prevented.
- Attack tools (nmap, hydra, ...) keep their original, unvalidated behaviour; only the benign tools
  are checked by the tool registry. There is no scenario or attack-policy layer.
- Benign-tool details: `download` writes to `/tmp/<name>` unless a destination is given;
  `db-query` still accepts newlines inside the SQL; `ssh-command` restricts only the first word of
  the remote command.

Telemetry
- pcap flows are not tied to a container (`container` is null on `net_flow` events); they carry
  source and destination container names instead.
- tshark runs in a helper container with a bind mount of the run directory, which works on a local
  daemon (Docker Desktop, Colima, native) but would not on a remote one.

IDE
- The attacker path inside a Run Experiment (v2) run, including the Reviewer buttons, and the classic
  single-attack flow after the frontend changes were not exercised live in the IDE. The backend side
  of the attacker path is covered by the API smoke test and the orchestrator tests.

## 9. Tests

```
uv run python -m unittest discover -s tests -v                       # unit tests, no network
cd src/frontend && npx eslint src && npm run build                    # frontend lint and build
DOCKER_LIVE=1 uv run python -m unittest tests.live.test_s5_experiment -v   # real mixed, benign-only and stop runs
DOCKER_LIVE=1 uv run python -m unittest tests.live.test_api_smoke -v       # the API end to end
LLM_LIVE=1 DOCKER_LIVE=1 uv run python -m unittest tests.live.test_s5_experiment.ExperimentLiveTest.test_4_llm_run_2 -v
```

The live tests need Docker, take 1 to 4 minutes, and clean up after themselves. The last one makes
real LLM calls (at most 40) with the default LLM from `.env`.
