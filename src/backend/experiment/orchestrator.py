# Experiment orchestrator: one experiment run as a state machine in its own thread,
#   CREATED -> DEPLOYING -> STARTING_TELEMETRY -> BENIGN_WARMUP -> ATTACK -> COOLDOWN -> STOPPING
#           -> POSTPROCESSING -> COMPLETED | FAILED | STOPPED
# every transition written to manifest.json (`state` + `state_history`; `status` at the end). A benign-only run
# has no ATTACK: after the warmup it stays in BENIGN_WARMUP until the benign actors exit or max_duration_s.
# max_duration_s caps that middle phase (the attack, or the benign wait), counted from the end of the warmup.
# At the cap an attacker still running is terminated; benign actors keep running through the cooldown and are
# stopped in STOPPING like in any run. Either way the run goes on to the cooldown.
# All side effects go through `deps` (Deps below; tests pass fakes). One experiment at a time per process:
# start_experiment / get / stop.
import random
import threading
import time

from backend import api, common
from backend.attack.mapper import run_mapper
from backend.compiler.dsl import to_dsl

from . import canary, context, records, runs, targets
from .actors import actor_entry, default_actor_id
from .jobs import Job
from .manifest import new_manifest

STATES = ("CREATED", "DEPLOYING", "STARTING_TELEMETRY", "BENIGN_WARMUP", "ATTACK", "COOLDOWN", "STOPPING",
          "POSTPROCESSING", "COMPLETED", "FAILED", "STOPPED")
FINAL = {"COMPLETED": "completed", "FAILED": "failed", "STOPPED": "stopped"}
DEFAULT_SCHEDULE = {"benign_warmup_s": 60.0, "cooldown_s": 30.0, "max_duration_s": 900.0}
ATTACKER_ID = targets.ATTACKER_ID
GRACE_S = 10


class Deps:
    """The real side effects. A test fake provides the same attributes."""
    poll_s = 0.5

    def __init__(self, runs_base=None):
        self.runs_base = runs_base
        self.rng = random.SystemRandom()
        self.clock = time.monotonic

    def create_run(self, project):
        return runs.create_run(project, self.runs_base)

    def reset_env(self, raw_env):
        try:
            api.do_quit_attacker(raw_env)
        finally:
            api.do_quit(raw_env)

    def deploy_env(self, raw_env) -> dict:
        return api.do_deploy(raw_env) or {}

    def deploy_attacker(self, raw_env) -> dict:
        return api.do_deploy_attacker(raw_env)

    def load_dsl(self, project) -> dict:
        return targets.load_dsl(project)

    def compile(self, script_path, graph):
        return run_mapper(script_path, graph)

    def telemetry(self, paths, project, dsl, manifest):
        from backend.telemetry.manager import TelemetryManager
        return TelemetryManager(paths, project, dsl, manifest)

    def job(self, actor_id, script, env, log_path):
        return Job(actor_id, script, env, log_path)

    def exec(self, container, command, user, workdir):
        from backend.attack.blocks import exec_util
        return exec_util.run_in_container(container, command, user, workdir)

    def quality(self, paths) -> dict:
        from backend.quality import report
        return report.write_report(paths)

    def wait(self, event, timeout):
        return event.wait(timeout)


class StopRequested(Exception):
    pass


def _schedule(schedule) -> dict:
    out = dict(DEFAULT_SCHEDULE)
    for key, value in (schedule or {}).items():
        if key in DEFAULT_SCHEDULE and value is not None:
            value = float(value)
            if value < 0:
                raise ValueError(f"schedule {key} must be >= 0")
            out[key] = value
    return out


def _actor_list(attacker, benign) -> list[tuple[str, str, dict]]:
    """[(actor_id, kind, graph)]; benign items are graphs or {"actor_id"?, "graph"}."""
    actors = []
    for item in benign or []:
        if "graph" in item and "blocks_on_canvas" not in item:
            graph, actor_id = item["graph"], item.get("actor_id")
        else:
            graph, actor_id = item, None
        actors.append((runs.safe_actor_id(actor_id or default_actor_id(graph)), "benign", graph))
    if attacker:
        actors.append((ATTACKER_ID, "attacker", attacker))
    ids = [a[0] for a in actors]
    if not actors:
        raise ValueError("an experiment needs at least one actor")
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise ValueError(f"duplicate actor ids {dupes}")
    reserved = [a[0] for a in actors if a[0] == canary.ACTOR_ID or (a[0] == ATTACKER_ID and a[1] != "attacker")]
    if reserved:
        raise ValueError(f"actor id(s) {reserved} are reserved")
    return actors


class Experiment:
    def __init__(self, env, attacker=None, benign=(), schedule=None, reset_env=False, canaries=True, deps=None,
                 on_event=None):
        self.deps = deps or Deps()
        self.raw_env = env
        self.dsl = to_dsl(env)
        self.project = common.project_name_from_ide_dict(self.dsl)
        self.schedule = _schedule(schedule)
        self.reset_env, self.canaries_enabled, self.on_event = bool(reset_env), bool(canaries), on_event
        self.actor_list = _actor_list(attacker, benign)
        self.has_attacker = bool(attacker)

        self.paths = self.deps.create_run(self.project)
        self.run_id = self.paths.run_id
        common.write_json(self.paths.env_json, self.dsl)
        for actor_id, _kind, graph in self.actor_list:
            common.write_json(self.paths.graph(actor_id), graph)
        m = self.manifest = new_manifest(self.paths, self.project)
        m.schedule = dict(self.schedule)
        if self.has_attacker:
            m.schedule["attack_start_offset_s"] = self.schedule["benign_warmup_s"]
        m.actors = [actor_entry(a, g, k) for a, k, g in self.actor_list]
        m.canaries = {"enabled": self.canaries_enabled}
        m.write(self.paths.manifest)

        self.jobs: dict[str, Job] = {}
        self.telemetry = None
        self._canaries = None
        self._stop = threading.Event()
        self._done = threading.Event()
        self._thread = None
        self._stopped_jobs = self._postprocessed = False

    # ---------------------------------------------------------------- public
    @property
    def state(self) -> str:
        return self.manifest.state

    @property
    def status(self) -> str:
        return self.manifest.status

    @property
    def done(self) -> bool:
        return self._done.is_set()

    def start(self) -> "Experiment":
        self._thread = threading.Thread(target=self._run, name=f"experiment-{self.run_id}", daemon=True)
        self._thread.start()
        return self

    def wait(self, timeout=None) -> bool:
        return self._done.wait(timeout)

    def stop(self, wait=False, timeout=None) -> None:
        """Ask the run to stop (any state). The run thread terminates the actors and telemetry and ends STOPPED;
        a run that already ended is left as it is."""
        if not self.done:
            self._stop.set()
        if wait:
            self.wait(timeout)

    def job(self, actor_id) -> Job:
        if actor_id not in {a for a, _k, _g in self.actor_list}:
            raise KeyError(f"unknown actor {actor_id}")
        return self.jobs.get(actor_id)

    def lines(self, actor_id, cursor=0) -> dict:
        job = self.job(actor_id)
        if job is None:                       # not started yet
            return {"lines": [], "cursor": int(cursor), "done": False, "returncode": None}
        return job.lines(cursor)

    def send_input(self, actor_id, obj) -> None:
        job = self.job(actor_id)
        if job is None:
            raise RuntimeError(f"actor {actor_id} has not started")
        job.send_input(obj)

    def summary(self) -> dict:
        m = self.manifest
        keys = ("actor_id", "kind", "mode", "origin", "started_at", "ended_at", "exit_code")
        out = {"run_id": self.run_id, "project": self.project, "run_dir": str(self.paths.root), "state": m.state,
               "status": m.status, "error": m.error, "warnings": list(m.warnings), "started_at": m.started_at,
               "ended_at": m.ended_at, "schedule": dict(m.schedule),
               "actors": [{k: a.get(k) for k in keys} for a in list(m.actors)],
               "collectors": [dict(c) for c in list(m.collectors)], "quality": None}
        if self.paths.quality_json.exists():
            try:
                q = common.load_json(self.paths.quality_json)
                out["quality"] = {"status": q.get("status"), "summary": q.get("summary"),
                                  "checks": {c["id"]: c["status"] for c in q.get("checks", [])}}
            except Exception:
                pass
        return out

    # ---------------------------------------------------------------- run thread
    def _run(self) -> None:
        final = "COMPLETED"
        try:
            self._check_stop()
            for actor_id, _kind, graph in self.actor_list:
                self.deps.compile(self.paths.script(actor_id), graph)
            self._set("DEPLOYING")
            if self.reset_env:
                self.deps.reset_env(self.raw_env)
            state = self.deps.deploy_env(self.raw_env) or {}
            for warning in state.get("warnings", []):          # hosts that did not start: warn, keep going
                self._warn(f"deploy: {warning}")
            self._check_stop()                                 # a stop during the env deploy skips the attacker
            if self.has_attacker:                              # before telemetry: it inventories running containers
                self.deps.deploy_attacker(self.raw_env)
            self._check_stop()

            self._set("STARTING_TELEMETRY")
            dsl = self.deps.load_dsl(self.project)
            self.telemetry = self.deps.telemetry(self.paths, self.project, dsl, self.manifest)
            self.telemetry.start()
            self._isolated("canary planning", lambda: self._plan_canaries(dsl))
            self._check_stop()

            self._set("BENIGN_WARMUP")
            benign = [a for a in self.actor_list if a[1] == "benign"]
            for actor_id, kind, _g in benign:
                self._start_job(actor_id, kind)
            self._phase(self.schedule["benign_warmup_s"])
            max_s = self.schedule["max_duration_s"]
            if self.has_attacker:
                self._set("ATTACK")
                attacker = self._start_job(ATTACKER_ID, "attacker")
                if not self._wait(max_s, until=lambda: attacker.done):
                    self._warn(f"attacker still running after max_duration_s={max_s:g}; terminated")
                    attacker.terminate(GRACE_S)
                    self._sync_actors()
            elif benign:
                running = [self.jobs[a] for a, _k, _g in benign]
                if not self._wait(max_s, until=lambda: all(j.done for j in running)):
                    self._warn(f"benign actors still running after max_duration_s={max_s:g}; "
                               f"continuing to cooldown (they are stopped in STOPPING)")
            self._set("COOLDOWN")
            self._phase(self.schedule["cooldown_s"])
            self._set("STOPPING")
            self._stop_jobs()
            self._set("POSTPROCESSING")
            self._postprocess()
            if self._stop.is_set():
                final = "STOPPED"
        except StopRequested:
            final = "STOPPED"
        except Exception as exc:
            final = "FAILED"
            self.manifest.error = f"{type(exc).__name__}: {exc}"
        try:
            if final != "COMPLETED":
                self._cleanup()
        finally:
            self._finish(final)

    def _cleanup(self) -> None:
        # failure or stop: whatever state we were in, leave no actor, collector or volume behind
        if self.state not in ("STOPPING", "POSTPROCESSING"):
            self._set("STOPPING")
        self._isolated("stop actors", self._stop_jobs)
        if self.state != "POSTPROCESSING":
            self._set("POSTPROCESSING")
        self._isolated("postprocess", self._postprocess)

    def _finish(self, final) -> None:
        m = self.manifest
        m.status = FINAL[final]
        m.ended_at = context.utc_now_iso()
        self._set(final)
        self._done.set()

    # ---------------------------------------------------------------- steps
    def _set(self, state) -> None:
        self.manifest.set_state(state)
        self.manifest.write(self.paths.manifest)
        self._emit("state", state)

    def _emit(self, kind, value) -> None:
        if self.on_event:
            try:
                self.on_event(kind, value)
            except Exception:
                pass

    def _warn(self, text) -> None:
        self.manifest.warnings.append(text)
        self.manifest.write(self.paths.manifest)
        self._emit("warning", text)

    def _isolated(self, step, fn) -> None:
        try:
            fn()
        except Exception as exc:
            self._warn(f"{step} failed: {type(exc).__name__}: {exc}")

    def _check_stop(self) -> None:
        if self._stop.is_set():
            raise StopRequested()

    def _wait(self, seconds, until=None) -> bool:
        """Wait up to `seconds` (or until `until()` holds -> True); raises StopRequested on stop."""
        deadline = self.deps.clock() + seconds
        while True:
            self._check_stop()
            self._sync_actors()
            if until is not None and until():
                return True
            remaining = deadline - self.deps.clock()
            if remaining <= 0:
                return until is None
            self.deps.wait(self._stop, min(self.deps.poll_s, remaining))

    def _phase(self, seconds) -> None:
        # warmup / cooldown: canaries at the middle of the phase
        self._wait(seconds / 2)
        if self._canaries is not None:
            self._isolated("canaries", self._canaries.run_round)
        self._wait(seconds / 2)

    def _plan_canaries(self, dsl) -> None:
        if not self.canaries_enabled:
            return
        target = canary.plan(dsl, self.project, [g for _a, k, g in self.actor_list if k == "benign"])
        if target is None:
            self._warn("canaries skipped: no benign actor runs as a user on a workstation host")
            return
        self.manifest.canaries = {"enabled": True, "actor_id": canary.ACTOR_ID, "host": target["host"],
                                  "container": target["container"], "user": target["user"]}
        self.manifest.write(self.paths.manifest)
        self._canaries = canary.Canaries(self.paths, target, self.deps.exec, getattr(self.deps, "rng", None))

    def _start_job(self, actor_id, kind):
        self._check_stop()
        env = context.actor_env(self.paths.root, actor_id, kind, self.project)
        job = self.deps.job(actor_id, self.paths.script(actor_id), env, self.paths.actor_log(actor_id))
        self.jobs[actor_id] = job
        job.start()
        self.manifest.actor(actor_id)["started_at"] = job.started_at or context.utc_now_iso()
        self.manifest.write(self.paths.manifest)
        return job

    def _sync_actors(self) -> None:
        changed = False
        for actor_id, job in list(self.jobs.items()):
            entry = self.manifest.actor(actor_id)
            if job.done and entry["exit_code"] is None:
                entry["exit_code"], entry["ended_at"] = job.returncode, job.ended_at or context.utc_now_iso()
                entry["terminated"] = bool(job.terminated)
                changed = True
                if not job.terminated and job.returncode != 0:
                    self.manifest.warnings.append(f"actor {actor_id} exited with {job.returncode}")
                    self._emit("warning", self.manifest.warnings[-1])
        if changed:
            self.manifest.write(self.paths.manifest)

    def _stop_jobs(self) -> None:
        if self._stopped_jobs:
            return
        self._stopped_jobs = True
        threads = [threading.Thread(target=job.terminate, args=(GRACE_S,)) for job in self.jobs.values()]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self._sync_actors()

    def _label(self) -> None:
        from backend.labels import labeler
        self.manifest.labels = labeler.label_run(self.paths.root)

    def _postprocess(self) -> None:
        if self._postprocessed:
            return
        self._postprocessed = True
        self._isolated("merge actions", lambda: records.merge_actions(self.paths))   # before attribution reads it
        if self.telemetry is None:
            return
        self._isolated("telemetry stop", self.telemetry.stop)       # copy out, normalize, attribute, clean up
        if getattr(self.telemetry, "pending_cleanup", None):
            self._isolated("telemetry stop (retry)", self.telemetry.stop)
            if self.telemetry.pending_cleanup:
                self._warn(f"telemetry cleanup incomplete: {self.telemetry.pending_cleanup}")
        self._isolated("labels", self._label)
        self.manifest.write(self.paths.manifest)
        self._isolated("quality report", lambda: self.deps.quality(self.paths))


# ---------------------------------------------------------------- registry: one experiment per process
_lock = threading.Lock()
_experiments: dict[str, Experiment] = {}
_current: Experiment | None = None


class ExperimentRunning(common.Busy):
    """Only one experiment at a time."""


def start_experiment(env, attacker=None, benign=(), schedule=None, reset_env=False, canaries=True, deps=None,
                     on_event=None) -> Experiment:
    global _current
    with _lock:
        if _current is not None and not _current.done:
            raise ExperimentRunning(f"experiment {_current.run_id} is still running (state {_current.state}); stop it first")
        exp = Experiment(env, attacker=attacker, benign=benign, schedule=schedule, reset_env=reset_env,
                         canaries=canaries, deps=deps, on_event=on_event)
        _experiments[exp.run_id] = exp
        _current = exp
        exp.start()
    return exp


def get(run_id) -> Experiment | None:
    with _lock:
        return _experiments.get(run_id)


def current() -> Experiment | None:
    with _lock:
        return _current


def stop(run_id, wait=False, timeout=None) -> Experiment:
    exp = get(run_id)
    if exp is None:
        raise KeyError(f"unknown experiment {run_id}")
    exp.stop(wait=wait, timeout=timeout)
    return exp


def _reset_registry() -> None:
    """Tests only: forget every experiment of this process."""
    global _current
    with _lock:
        _experiments.clear()
        _current = None
