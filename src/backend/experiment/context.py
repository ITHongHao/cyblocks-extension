# Run context: how an actor process (a compiled agent script) learns which experiment run it
# belongs to. The orchestrator sets these env vars on each actor subprocess; when they are
# absent (plain /run-attack, running main.py by hand) current() is None and nothing is recorded.
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

ENV_RUN_DIR = "CYBLOCKS_RUN_DIR"
ENV_ACTOR_ID = "CYBLOCKS_ACTOR_ID"
ENV_ACTOR_KIND = "CYBLOCKS_ACTOR_KIND"
ENV_PROJECT = "CYBLOCKS_PROJECT"
ENV_STEP_CAP = "CYBLOCKS_STEP_CAP"
DEFAULT_STEP_CAP = 80


def utc_now_iso() -> str:
    # The one timestamp format used everywhere: UTC ISO-8601 with microseconds and a Z suffix.
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_iso(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def iso_from_ns(ns: int) -> str:
    seconds, rem = divmod(int(ns), 1_000_000_000)
    base = datetime.fromtimestamp(seconds, timezone.utc)
    return base.strftime("%Y-%m-%dT%H:%M:%S") + f".{rem // 1000:06d}Z"


def ns_from_iso(ts: str) -> int:
    dt = parse_iso(ts)
    return int(dt.replace(microsecond=0).timestamp()) * 1_000_000_000 + dt.microsecond * 1000


@dataclass(frozen=True)
class RunContext:
    run_dir: Path
    actor_id: str
    actor_kind: str
    project: str

    @property
    def run_id(self) -> str:
        return self.run_dir.name


def current(environ=None) -> RunContext | None:
    environ = os.environ if environ is None else environ
    run_dir, actor_id = environ.get(ENV_RUN_DIR), environ.get(ENV_ACTOR_ID)
    if not run_dir or not actor_id:
        return None
    return RunContext(Path(run_dir), actor_id, environ.get(ENV_ACTOR_KIND, "attacker"),
                      environ.get(ENV_PROJECT, ""))


def actor_env(run_dir: Path, actor_id: str, actor_kind: str, project: str, base=None) -> dict:
    env = dict(os.environ if base is None else base)
    env.pop("CYBLOCKS_API_TOKEN", None)      # an actor script has no business calling the API
    env.update({ENV_RUN_DIR: str(run_dir), ENV_ACTOR_ID: actor_id,
                ENV_ACTOR_KIND: actor_kind, ENV_PROJECT: project, "PYTHONUNBUFFERED": "1"})
    return env


def step_cap(environ=None) -> int:
    environ = os.environ if environ is None else environ
    try:
        return max(1, int(environ.get(ENV_STEP_CAP, DEFAULT_STEP_CAP)))
    except (TypeError, ValueError):
        return DEFAULT_STEP_CAP
