"""
api_backend.py -- the HTTP API the frontend (IDE at http://localhost:5173) talks to.

The frontend never runs Python; it POSTs JSON here and the backend drives the
compile/deploy pipeline. Stdlib only -- no Flask needed.

API SPEC
  GET  /health
        -> 200 {"status": "ok"}

  GET  /vulnerabilities
        -> 200 [{"name","description","cve","severity"}, ...]   (the IDE vuln dropdown source)

  POST /compile        body: env JSON  (flat IDE "Export Environment"  OR  nested DSL)
        flat -> DSL -> build/ artifact (docker-compose.yaml + Dockerfiles + routes.json + dsl.json)
        -> 200 {"project": str, "build": "<path>", "dsl": {...}}

  POST /deploy         body: env JSON  (same shapes)        [requires Docker/Colima running]
        compiles (so build/ is current) then `docker compose up` + applies routes
        -> 200 {deployment state: "project","compose","log", ...}

  POST /quit           body: {"project": str}  OR  env JSON
        `docker compose ... down` for that project
        -> 200 {"project": str, "status": "down"}

  POST /end            body: {"project": str}  OR  env JSON   ("End Experiment")
        `docker compose ... down` AND stops the docker backend (Colima on macOS /
        docker service on Linux). Deploy lazily restarts it next time.
        -> 200 {"project": str, "status": "down", "backend": "stopped"}

  Experiments (one at a time per process, see backend.experiment.orchestrator):
  POST /experiment/start   {env, attacker?, benign:[{actor_id?, graph}], schedule?, reset_env?, canaries?}
        -> {"run_id", "run_dir"}
  POST /experiment/status  {run_id, cursors:{actor_id:int}}
        -> {"run_id","state","status","actors":{id:{"lines","cursor","done","returncode"}},
            "manifest_summary":{...},"run_dir"}   (per-actor lines are the /attack-status contract)
  POST /experiment/stop    {run_id}  -> {"run_id","state","status"}
  POST /experiment/input   {run_id, actor_id, value, text}  -> {"ok": true}
  GET  /experiment/runs    -> [{"run_id","project","state","status","started_at","ended_at","run_dir"}, ...]
  POST /generate-benign    {env, level?, seed?, users?, add_workstation?, steps?}
        -> the generator result {"graphs","needs_workstation","env","generator_version"}; the env is
           edited only when add_workstation is true.

  Any handler error -> 500 {"error": str, "traceback": str}.

Run:  uv run python -m backend.api     (listens on http://127.0.0.1:8000)
"""
import hmac
import json
import os
import secrets
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from backend import common
from backend.attack.mapper import run_mapper
from backend.compiler.compose import build_compose
from backend.compiler.dsl import to_dsl
from backend.compiler.routes import build_routes
from backend.compiler.write import write_artifact
from backend.deploy import attacker, boot
from backend.deploy import docker as docker_deploy
from backend.library import services, vulnerabilities

import subprocess, threading, uuid #so we can run our attack right away from start experiment 
# we will run main.py as a child process 
# need unique id from uiud for each run 



import sys, os
_MAIN_PY = common.REPO_ROOT / "runs" / "attack" / "main.py"
_jobs = {}#the memory of all our runs 
_jobs_lock = threading.Lock()#to prevent two thred from running at the same time 


HOST, PORT = "127.0.0.1", 8000


def _stream_attack(job_id: str) -> None:
    env = dict(os.environ, PYTHONUNBUFFERED="1")#rather than printing the output we copy the env and give it to the child process
    env.pop("CYBLOCKS_API_TOKEN", None)
    #we execute main.py here
    #we run the compiled runs/attack/main.py with this interpreter (the venv that has
    #backend installed) but [RUN]/[FOUND] lines arrive live instead of all at the end
    # stdin is piped so /attack-input can answer a Human(Reviewer) block's AWAITING INPUT prompt --
    # it has a timeout on its side, so an unanswered prompt still won't hang the run.
    proc = subprocess.Popen(
        [sys.executable, "-u", str(_MAIN_PY)],
        cwd=common.REPO_ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, bufsize=1, env=env,
    )
    with _jobs_lock:
        _jobs[job_id]["pid"] = proc.pid
        _jobs[job_id]["proc"] = proc
    for line in proc.stdout:                                # blocks per line until EOF
        with _jobs_lock:
            _jobs[job_id]["lines"].append(line.rstrip("\n"))
    proc.wait()
    with _jobs_lock:
        _jobs[job_id]["done"] = True
        _jobs[job_id]["returncode"] = proc.returncode


# --- pipeline wrappers (the API's actual work) -----------------------------
def do_compile(raw_env: dict) -> dict:
    # flat IDE export OR DSL -> nested DSL -> write build/ artifact. No Docker needed.
    dsl = to_dsl(raw_env)
    compose_dict, dockerfile_list = build_compose(dsl)
    routes = build_routes(dsl)
    build = write_artifact(dsl, compose_dict, dockerfile_list, routes)
    return {"project": common.project_name_from_ide_dict(dsl), "build": str(build), "dsl": dsl}

def do_compile_attack(attack: dict) -> dict:
    _MAIN_PY.parent.mkdir(parents=True, exist_ok=True)
    out = str(_MAIN_PY)
    run_mapper(out, attack)
    with open(out) as f:
        return {"project": attack.get("name", "attack"), "main_py": f.read()}

def do_deploy(raw_env: dict) -> dict:
    # Always compile first so build/ matches the request, then deploy (needs Docker).
    do_compile(raw_env)
    dsl = to_dsl(raw_env)
    return docker_deploy.deploy(dsl, docker=common.docker_bin(), project_override=None)


def do_deploy_attacker(raw_env: dict) -> dict:
    # Normalize to the canonical nested DSL first (same as do_deploy), so the attacker
    # reads the same shape the environment was deployed from.
    dsl = to_dsl(raw_env)
    return attacker.deploy_attacker(dsl, docker=common.docker_bin())

def do_quit_attacker(raw_env: dict) -> dict:
    dsl = to_dsl(raw_env)
    return attacker.quit_attacker(dsl, docker=common.docker_bin())
    
def _project_of(payload: dict) -> str:
    if "project" not in payload:
        return common.project_name_from_ide_dict(to_dsl(payload))
    project = payload["project"]
    # it becomes a path under runs/ and part of container names, so only a name we could have made
    if not isinstance(project, str) or project != common.slugify(project):
        raise ValueError(f"invalid project name {str(project)[:40]!r}: lowercase letters, digits and - only")
    return project


def _cyblocks_containers() -> list[str] | None:
    """Names of all cyblocks containers, running or not; None if Docker cannot be asked."""
    proc = common.run([common.docker_bin(), "ps", "-a", "--filter", "name=cyblocks_",
                       "--format", "{{.Names}}"], capture=True, check=False)
    return sorted(proc.stdout.split()) if proc.returncode == 0 else None


def do_quit(payload: dict) -> dict:
    # Accept {"project": "..."} or a full env; tear the project's stack down.
    project = _project_of(payload)
    compose = common.build_dir(project) / "docker-compose.yaml"
    common.configure_docker_cli_environment()
    before = _cyblocks_containers()
    # the attacker is a separate container on the project network: remove it first, otherwise it
    # survives "End Environment" and keeps the network from being removed
    attacker_name = f"cyblocks_{project}_{attacker.ATTACKER_ID}"
    common.run([common.docker_bin(), "rm", "-f", attacker_name], capture=True, check=False)
    common.run([common.docker_bin(), "compose", "-f", str(compose), "down"], capture=True, check=False)
    # say what actually went: ending a tab that was never deployed removes nothing
    remaining = _cyblocks_containers()
    removed = None
    if before is not None and remaining is not None:
        removed = [n for n in before if n.startswith(f"cyblocks_{project}_") and n not in remaining]
    return {"project": project, "status": "down", "removed": removed, "remaining": remaining}


def do_run_attack(payload: dict) -> dict:
    # main.py must already be on disk (compile-attack writes it)
    # We just launch the attack from here 
    if not _MAIN_PY.exists():
        raise FileNotFoundError("no compiled main.py -- run compile-attack first")
    job_id = uuid.uuid4().hex
    with _jobs_lock:
        _jobs[job_id] = {"lines": [], "done": False, "returncode": None, "pid": None, "proc": None}
    threading.Thread(target=_stream_attack, args=(job_id,), daemon=True).start()
    return {"job_id": job_id}

def do_attack_input(payload: dict) -> dict:
    # answers a Human(Reviewer) block's AWAITING INPUT prompt -- the frontend renders this as
    # continue/override/suggest buttons (override/suggest also carry free text from a text box)
    # and posts the clicked value here, which we write straight into the running attack's stdin
    # pipe as one JSON line so free text with spaces/punctuation survives intact. If nothing is
    # ever posted, Human._review's own timeout defaults to "continue" so the attack keeps going.
    job_id = payload["job_id"]
    value = str(payload.get("value", "")).strip()
    text = str(payload.get("text", "")).strip()
    with _jobs_lock:
        job = _jobs.get(job_id)
        if job is None:
            raise KeyError(f"unknown job {job_id}")
        proc = job.get("proc")
    if proc is None or proc.stdin is None or proc.poll() is not None:
        raise RuntimeError("attack process is not accepting input (already finished?)")
    proc.stdin.write(json.dumps({"decision": value, "text": text}) + "\n")
    proc.stdin.flush()
    return {"ok": True}

def do_attack_status(payload: dict) -> dict:
    #give back the only the lines past the cursor plus the new cursor 
    #so the frontend accumulates output instead of re-fetching the whole log each poll
    job_id = payload["job_id"]
    cursor = int(payload.get("cursor", 0))
    with _jobs_lock:
        job = _jobs.get(job_id)
        if job is None:
            raise KeyError(f"unknown job {job_id}")
        new = job["lines"][cursor:]
        return {"lines": new, "cursor": cursor + len(new),
                "done": job["done"], "returncode": job["returncode"]}





def do_end(payload: dict) -> dict:
    # "End Experiment": tear the stack down (compose down) AND stop the docker backend (Colima on
    # macOS / docker service on Linux). Deploy lazily restarts it next time. Tolerant of a missing
    # stack (e.g. nothing was deployed / backend never started) -- we still stop the backend.
    if "project" in payload:
        _project_of(payload)          # a bad name is refused, not "tolerated"
    try:
        result = do_quit(payload)
    except Exception as exc:
        result = {"status": "down", "quit_error": str(exc)}
    result["backend"] = "stopped" if boot.stop_docker_backend() else "running"
    return result


# --- experiments -----------------------------------------------------------
# orchestrator imports this module (it drives do_deploy etc.), so it is imported lazily here.
_experiment_deps = None      # tests inject the orchestrator's fake deps; None = the real side effects
_runs_base = None            # tests point the run listing at a temp dir; None = the repo's runs/


def do_experiment_start(payload: dict) -> dict:
    from backend.experiment import orchestrator
    if not payload.get("env"):
        raise ValueError("experiment/start needs an env")
    exp = orchestrator.start_experiment(
        payload["env"], attacker=payload.get("attacker") or None, benign=payload.get("benign") or [],
        schedule=payload.get("schedule"), reset_env=bool(payload.get("reset_env")),
        canaries=payload.get("canaries", True), deps=_experiment_deps)
    return {"run_id": exp.run_id, "run_dir": str(exp.paths.root)}


def _experiment(run_id):
    from backend.experiment import orchestrator
    exp = orchestrator.get(run_id)
    if exp is None:
        raise KeyError(f"unknown experiment {run_id}")
    return exp


def do_experiment_status(payload: dict) -> dict:
    exp = _experiment(payload["run_id"])
    cursors = payload.get("cursors") or {}
    actors = {actor_id: exp.lines(actor_id, int(cursors.get(actor_id, 0)))
              for actor_id, _kind, _graph in exp.actor_list}
    return {"run_id": exp.run_id, "state": exp.state, "status": exp.status, "actors": actors,
            "manifest_summary": exp.summary(), "run_dir": str(exp.paths.root)}


def do_experiment_stop(payload: dict) -> dict:
    from backend.experiment import orchestrator
    exp = orchestrator.stop(payload["run_id"])            # asks the run to stop; poll /experiment/status
    return {"run_id": exp.run_id, "state": exp.state, "status": exp.status}


def do_experiment_input(payload: dict) -> dict:
    # same job as /attack-input, for one actor of the experiment
    exp = _experiment(payload["run_id"])
    exp.send_input(payload["actor_id"], {"decision": str(payload.get("value", "")).strip(),
                                         "text": str(payload.get("text", "")).strip()})
    return {"ok": True}


def do_experiment_runs() -> list:
    from backend.experiment.manifest import Manifest
    from backend.experiment.runs import list_runs
    out = []
    for paths in list_runs(_runs_base):
        try:
            m = Manifest.load(paths.manifest)
        except Exception:
            continue
        out.append({"run_id": m.run_id, "project": m.project, "state": m.state, "status": m.status,
                    "started_at": m.started_at, "ended_at": m.ended_at, "run_dir": str(paths.root)})
    return out


def do_generate_benign(payload: dict) -> dict:
    # headless: never edits the env unless add_workstation is true
    from backend.benign import generator
    if not payload.get("env"):
        raise ValueError("generate-benign needs an env")
    return generator.generate(payload["env"], payload.get("level", "limited"), int(payload.get("seed", 42)),
                              users=payload.get("users"), add_workstation=bool(payload.get("add_workstation")),
                              steps=int(payload.get("steps", 20)))


POST_ROUTES = {"/compile": do_compile, "/deploy": do_deploy, "/quit": do_quit, "/end": do_end, "/compile-attack": do_compile_attack,"/deploy-attacker": do_deploy_attacker, "/quit-attacker": do_quit_attacker, "/run-attack": do_run_attack, "/attack-status": do_attack_status, "/attack-input": do_attack_input,
               "/experiment/start": do_experiment_start, "/experiment/status": do_experiment_status,
               "/experiment/stop": do_experiment_stop, "/experiment/input": do_experiment_input,
               "/generate-benign": do_generate_benign}

# --- HTTP plumbing ---------------------------------------------------------
# This API deploys containers and runs commands, so only the local IDE may drive it. A browser tab
# on any other site can still reach 127.0.0.1, so three checks keep it out:
#  - Origin: a browser sends it on every POST; only the IDE's own origin (this machine, the Vite dev
#    or preview port) is accepted, not just any local page. Non-browser clients (curl, the CLI,
#    tests) send none and are allowed. CYBLOCKS_UI_PORTS (comma-separated) overrides the ports.
#  - Host: must name this machine. A DNS-rebinding page arrives with its own hostname here.
#  - POST bodies must be application/json, which no cross-site "simple" request can send without a
#    preflight, and the preflight only succeeds for an allowed Origin.
_LOCAL_HOSTNAMES = {"localhost", "127.0.0.1", "[::1]"}
UI_PORTS = ("5173", "4173")          # Vite dev (strictPort in vite.config.js) and `vite preview`


def _split_hostport(hostport: str) -> tuple[str, str]:
    hostport = (hostport or "").strip().lower()
    if hostport.startswith("["):                                     # [::1]:5173
        host, _, rest = hostport.partition("]")
        return host + "]", rest[1:] if rest.startswith(":") else ""
    if hostport.count(":") == 1:
        host, _, port = hostport.partition(":")
        return host, port
    return hostport, ""


def _hostname(hostport: str) -> str:
    return _split_hostport(hostport)[0]


def _ui_ports() -> set:
    override = [p.strip() for p in os.environ.get("CYBLOCKS_UI_PORTS", "").split(",") if p.strip()]
    return set(override or UI_PORTS)


def origin_allowed(origin) -> bool:
    if origin is None:
        return True
    scheme, sep, rest = origin.partition("://")
    if not sep or scheme not in ("http", "https") or "/" in rest:
        return False
    host, port = _split_hostport(rest)
    return host in _LOCAL_HOSTNAMES and port in _ui_ports()


def host_allowed(host) -> bool:
    return _hostname(host or "") in _LOCAL_HOSTNAMES


# Per-session secret. A container reaches this API as 127.0.0.1 and can send any Host/Origin header,
# so those checks cannot tell it from the IDE; this token can, because only the browser learns it
# (main() prints a URL with the token in the fragment, which is never sent over the network).
# None = no check (library/test use); main() always sets it.
API_TOKEN = None
MAX_BODY_BYTES = 64 * 1024 * 1024    # canvases are small; this only stops absurd uploads
READ_TIMEOUT_S = 60                 # a client that stalls mid-request must not hold a thread forever


def token_ok(header) -> bool:
    if API_TOKEN is None:
        return True
    scheme, _, supplied = (header or "").partition(" ")
    return scheme.lower() == "bearer" and hmac.compare_digest(supplied.strip().encode(), API_TOKEN.encode())


class Handler(BaseHTTPRequestHandler):
    timeout = READ_TIMEOUT_S     # socket timeout for reading the request

    def _cors(self) -> None:
        origin = self.headers.get("Origin")
        if origin and origin_allowed(origin):                        # echo only a local origin
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")

    def _refuse_untokened(self) -> bool:
        if token_ok(self.headers.get("Authorization")):
            return False
        self._send(401, {"error": "unauthorized: open the IDE with the URL that start.sh / the API printed "
                                  "(it carries the session token)"})
        return True

    def _refuse_foreign(self, require_json=False) -> bool:
        # True (and a 403 sent) when the request does not come from this machine's IDE.
        if not host_allowed(self.headers.get("Host")):
            self._send(403, {"error": "forbidden: Host must be localhost"})
            return True
        if not origin_allowed(self.headers.get("Origin")):
            self._send(403, {"error": "forbidden: cross-origin request"})
            return True
        if require_json:
            ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                self._send(415, {"error": "POST body must be Content-Type: application/json"})
                return True
        return False

    def _send(self, code: int, obj) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:                                    # CORS preflight
        if self._refuse_foreign():
            return
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self) -> None:
        if self._refuse_foreign():
            return
        if self.path == "/health":
            self._send(200, {"status": "ok"})
        elif self._refuse_untokened():
            return
        elif self.path == "/vulnerabilities":
            self._send(200, vulnerabilities.list_vulnerabilities())
        elif self.path == "/experiment/runs":
            self._send(200, do_experiment_runs())
        elif self.path == "/services":
            self._send(200, services.list_services())
        else:
            self._send(404, {"error": f"unknown endpoint {self.path}"})

    def do_POST(self) -> None:
        if self._refuse_foreign(require_json=True) or self._refuse_untokened():
            return
        handler = POST_ROUTES.get(self.path)
        if handler is None:
            self._send(404, {"error": f"unknown endpoint {self.path}"})
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = -1
        if length < 0:
            self._send(400, {"error": "bad Content-Length"})
            return
        if length > MAX_BODY_BYTES:
            self._send(413, {"error": f"request body over {MAX_BODY_BYTES} bytes"})
            return
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, RecursionError) as exc:
            self._send(400, {"error": f"body is not valid JSON: {exc}"})
            return
        if not isinstance(payload, dict):
            self._send(400, {"error": "body must be a JSON object"})
            return
        try:
            self._send(200, handler(payload))
        except common.Busy as exc:
            self._send(409, {"error": str(exc)})
        except ValueError as exc:                        # a value the request should not have carried
            self._send(400, {"error": str(exc)})
        except KeyError as exc:
            key = str(exc.args[0]) if exc.args else ""
            if key.isidentifier():                       # payload["job_id"] on a body without one
                self._send(400, {"error": f"missing field {key!r}"})
            else:                                        # e.g. "unknown experiment <id>"
                self._send(500, {"error": str(exc)})
        except Exception as exc:
            # the traceback goes to the API's own terminal; the client only gets the message
            print(f"cyblocks api: {self.path} failed\n{traceback.format_exc()}", file=sys.stderr, flush=True)
            self._send(500, {"error": str(exc)})


SHUTDOWN_TIMEOUT_S = 120     # how long a graceful API stop waits for a live experiment to clean up


def _sigterm_to_interrupt(signum, frame) -> None:
    # start.sh stops the API with SIGTERM: take the same clean-shutdown path as Ctrl-C
    raise KeyboardInterrupt


def stop_live_experiment(timeout=SHUTDOWN_TIMEOUT_S):
    """Stop the experiment this process is running, if any, through the orchestrator's normal stop path
    (actors, collectors and the telemetry volume are cleaned up by the run thread) and wait for it, bounded.
    Returns the experiment that was stopped, or None."""
    from backend.experiment import orchestrator
    exp = orchestrator.current()
    if exp is None or exp.done:
        return None
    print(f"cyblocks api: stopping experiment {exp.run_id} before exit", flush=True)
    orchestrator.stop(exp.run_id, wait=True, timeout=timeout)
    if not exp.done:
        print(f"cyblocks api: experiment {exp.run_id} did not finish cleaning up within {timeout}s",
              file=sys.stderr, flush=True)
    return exp


def main(argv=None) -> None:
    import argparse
    import signal
    from backend.experiment.manifest import mark_abandoned
    ap = argparse.ArgumentParser(prog="backend.api")
    ap.add_argument("--port", type=int, default=PORT)
    port = ap.parse_args(argv).port
    common.load_cyblocks_env()
    global API_TOKEN
    API_TOKEN = os.environ.get("CYBLOCKS_API_TOKEN", "").strip() or secrets.token_urlsafe(24)
    try:
        # bind first: if another API already owns the port, its live runs are not ours to mark abandoned
        server = ThreadingHTTPServer((HOST, port), Handler)
    except OSError as exc:
        print(f"cyblocks api: cannot listen on {HOST}:{port} ({exc.strerror or exc}); "
              f"is another API already running? Use --port to pick another.", file=sys.stderr, flush=True)
        raise SystemExit(1)
    mark_abandoned()          # runs left "running" by a previous API process
    sweep_leftover_collectors()
    signal.signal(signal.SIGTERM, _sigterm_to_interrupt)
    print(f"cyblocks api listening on http://{HOST}:{port}", flush=True)
    print(f"open the IDE at http://localhost:5173/#token={API_TOKEN}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        # a second Ctrl-C / SIGTERM while the live run cleans up must not cut the cleanup short
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, _still_cleaning_up)
        stop_live_experiment()


def _still_cleaning_up(signum, frame) -> None:
    print("cyblocks api: still cleaning up the experiment, please wait", file=sys.stderr, flush=True)


def sweep_leftover_collectors(runner=None) -> list:
    # Collectors of a process that was hard-killed keep running (the kernel collector is privileged).
    # Remove them at startup unless their project still has a run in progress (e.g. a headless CLI run).
    from backend import telemetry
    from backend.experiment.manifest import Manifest
    from backend.experiment.runs import list_runs
    live = set()
    for paths in list_runs():
        try:
            m = Manifest.load(paths.manifest)
        except Exception:
            continue
        if m.status == "running":
            live.add(m.project)
    try:
        removed = telemetry.sweep_orphan_collectors(live, runner)
    except Exception as exc:                 # Docker not running: nothing to sweep, never block startup
        print(f"cyblocks api: could not check for leftover collectors ({exc})", file=sys.stderr, flush=True)
        return []
    if removed:
        print(f"cyblocks api: removed leftover telemetry collectors {removed}", flush=True)
    return removed


if __name__ == "__main__":
    main()
