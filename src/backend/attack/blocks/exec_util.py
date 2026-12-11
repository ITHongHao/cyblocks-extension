# Shared "run one command in a container" path for every executing block (Executor, Human
# Executor mode). It resolves the target container, runs `docker exec`, and -- when the process
# runs inside an experiment (run context env vars set) -- writes an action record.
import os
import subprocess

from backend import common
from backend.experiment import context as run_context
from backend.experiment import targets
from backend.experiment.records import ActionRecorder

EXEC_TIMEOUT = 300   # seconds: never hang a run on one command
# The shells commands run under inside the container: `sh -c <command>` by default, `bash -lc <command>` for
# the Human Executor (attack tools need the login PATH). Attribution matches exactly these argv prefixes.
SH = ("sh", "-c")
BASH_LOGIN = ("bash", "-lc")
EXEC_SHELLS = (SH, BASH_LOGIN)

_recorder = None
_recorder_key = None


def recorder():
    # One ActionRecorder per actor process, or None outside an experiment run.
    global _recorder, _recorder_key
    ctx = run_context.current()
    if ctx is None:
        return None
    key = (str(ctx.run_dir), ctx.actor_id)
    if _recorder is None or _recorder_key != key:
        _recorder, _recorder_key = ActionRecorder.from_context(ctx), key
    return _recorder


def exec_argv(container, command, user=None, workdir=None, shell=SH):
    argv = [common.docker_bin(), "exec"]
    if user:
        argv += ["-u", user]
    if workdir:
        argv += ["-w", workdir]
    return argv + [container, *shell, command]


def run_in_container(container, command, user=None, workdir=None, timeout=EXEC_TIMEOUT,
                     shell=SH, runner=None):
    # -> (exit_code, output, timed_out). output is stdout+stderr joined.
    if not os.environ.get("DOCKER_HOST"):
        common.configure_docker_cli_environment()   # by-hand runs: same daemon the API would use
    argv = exec_argv(container, command, user, workdir, shell)
    try:
        proc = (runner or subprocess.run)(argv, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        partial = (exc.stdout or b"") + (exc.stderr or b"")
        text = partial.decode("utf-8", "replace") if isinstance(partial, bytes) else str(partial)
        return None, text, True
    out = (proc.stdout or b"") + (proc.stderr or b"")
    if isinstance(out, bytes):
        out = out.decode("utf-8", errors="replace")
    return proc.returncode, out, False


def _single_running_attacker():
    # Legacy by-hand use (no project known): accept the attacker container only when exactly one
    # is running, instead of silently taking "the first".
    try:
        if not os.environ.get("DOCKER_HOST"):
            common.configure_docker_cli_environment()
        r = subprocess.run([common.docker_bin(), "ps", "--filter", "name=attacker", "--format", "{{.Names}}"],
                           capture_output=True, text=True, timeout=10)
    except Exception:
        return None
    names = [n for n in r.stdout.split() if n.startswith("cyblocks_") and n.endswith("_attacker")]
    if len(names) > 1:
        raise targets.TargetError(f"several attacker containers are running ({names}); set the "
                                  f"block's project or container property")
    return names[0] if names else None


COLLECTOR_INFIX = "__tel_"   # telemetry collectors (backend.telemetry.collector_container)


def _checked_container(name):
    # A canvas-supplied container name must be a CyBlocks lab container (cyblocks_<project>_<host>),
    # and inside an experiment one of that run's project. Never a docker option, another container on
    # this machine, or a telemetry collector -- the Falco collector is privileged and holds the Docker
    # socket, so exec-ing into it would be root on the Docker host.
    name = str(name).strip()
    if not name or name.startswith("-") or any(c.isspace() for c in name):
        raise targets.TargetError(f"invalid container name {name!r}")
    if COLLECTOR_INFIX in name:
        raise targets.TargetError(f"{name!r} is a telemetry collector, not a lab container")
    ctx = run_context.current()
    prefix = f"cyblocks_{ctx.project}_" if ctx and ctx.project else "cyblocks_"
    if not name.startswith(prefix) or len(name) == len(prefix):
        raise targets.TargetError(f"container {name!r} is not a lab container (expected {prefix}<host>)")
    return name


def resolve_target(properties):
    # -> (container, user, workdir). An explicit `container` wins; otherwise project + host name.
    props = properties or {}
    user = (props.get("user") or "").strip() or None
    if user and (user.startswith("-") or "/" in user or any(c.isspace() for c in user)):
        raise targets.TargetError(f"invalid user {user!r}")
    workdir = f"/home/{user}" if user else None
    if props.get("container"):
        return _checked_container(props["container"]), user, workdir
    ctx = run_context.current()
    project = (props.get("project") or "").strip() or (ctx.project if ctx else "") \
        or os.environ.get(run_context.ENV_PROJECT, "")
    host = (props.get("host") or "").strip() or None
    if not project and not host:
        container = _single_running_attacker()
        if not container:
            raise targets.TargetError("attacker container not found")
        return container, user, workdir
    return targets.resolve(project, host, check_running=False), user, workdir


def execute(properties, command, meta=None, shell=SH, timeout=EXEC_TIMEOUT):
    # Run `command` for a block and return the text the transcript/PTT should see.
    meta = meta or {}
    tool = meta.get("tool") or (command.split() or [""])[0]
    args = meta.get("args") if meta.get("args") is not None else command[len(tool):].strip()
    decided_by = meta.get("decided_by") or "llm"
    rec = recorder()
    try:
        container, user, workdir = resolve_target(properties)
    except Exception as exc:
        if rec:
            rec.record_rejected(tool, args, f"no target container: {exc}", decided_by)
        return f"(executor error: {exc})"
    handle = rec.begin(tool, args, command, container, user, decided_by) if rec else None
    try:
        exit_code, output, timed_out = run_in_container(container, command, user, workdir, timeout, shell)
    except Exception as exc:
        if handle:
            handle.finish(None, f"executor error: {exc}", False)
        return f"(executor error: {exc})"
    if handle:
        handle.finish(exit_code, output, timed_out)
    if timed_out:
        return f"(command timed out after {timeout}s)"
    return output.strip() or "(no output)"


def record_rejected(tool, args, reason, decided_by):
    rec = recorder()
    if rec:
        rec.record_rejected(tool, args, reason, decided_by)
