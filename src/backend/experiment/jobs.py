# One running actor (a compiled agent script) of an experiment -- api._stream_attack generalised to
# several jobs per run. The actor runs as `python -u <script>` in its own process group (so terminate()
# also reaches the `docker exec` children it spawned); a reader thread timestamps every output line into
# actors/<actor>.log and keeps the raw line in an in-memory ring the UI polls with lines(cursor).
import collections
import json
import os
import signal
import subprocess
import sys
import threading

from backend import common
from .context import utc_now_iso

RING_SIZE = 5000


class Job:
    def __init__(self, actor_id, script_path, env, log_path, *, cwd=None, ring_size=RING_SIZE):
        self.actor_id, self.script_path, self.env, self.log_path = actor_id, script_path, env, log_path
        self.cwd = cwd or common.REPO_ROOT
        self.proc = None
        self.started_at = self.ended_at = ""
        self.returncode = None
        self.terminated = False
        self.error = ""                       # reader-thread failure (e.g. the log file could not be written)
        self._ring = collections.deque(maxlen=ring_size)
        self._total = 0                       # lines ever read; the ring holds the last len(_ring) of them
        self._lock = threading.Lock()
        self._kill_lock = threading.Lock()
        self._done = threading.Event()
        self._reader = None

    # ---------------------------------------------------------------- lifecycle
    def start(self) -> "Job":
        self.proc = subprocess.Popen([sys.executable, "-u", str(self.script_path)], cwd=self.cwd,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     text=True, errors="replace", bufsize=1, env=self.env,
                                     start_new_session=True)
        self.started_at = utc_now_iso()
        self._reader = threading.Thread(target=self._read, name=f"job-{self.actor_id}", daemon=True)
        self._reader.start()
        return self

    def _read(self) -> None:
        # always ends with _done set, whatever happens to the log file or the pipe
        try:
            with open(self.log_path, "a", encoding="utf-8") as log:
                for line in self.proc.stdout:                    # blocks per line until EOF
                    line = line.rstrip("\n")
                    log.write(f"{utc_now_iso()} {line}\n")
                    log.flush()
                    self._keep(line)
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            self._drain()                       # keep reading so the actor never blocks on a full pipe
        finally:
            try:
                code = self.proc.wait()
            except Exception:
                code = self.proc.returncode
            with self._lock:
                self.returncode, self.ended_at = code, utc_now_iso()
            for pipe in (self.proc.stdin, self.proc.stdout):
                try:
                    if pipe:
                        pipe.close()
                except (OSError, ValueError):
                    pass
            self._done.set()

    def _keep(self, line) -> None:
        with self._lock:
            self._ring.append(line)
            self._total += 1

    def _drain(self) -> None:
        try:
            for line in self.proc.stdout:
                self._keep(line.rstrip("\n"))
        except Exception:
            pass

    @property
    def done(self) -> bool:
        return self._done.is_set()

    def wait(self, timeout=None) -> bool:
        """True once the actor has exited and all its output was read."""
        if self.proc is None:
            return True
        return self._done.wait(timeout)

    def terminate(self, grace=10) -> None:
        """SIGTERM to the actor's process group, then SIGKILL after `grace` seconds. Idempotent."""
        if self.proc is None:
            return
        with self._kill_lock:
            if self.done:               # finished on its own: its group id may since have been reused
                return
            self.terminated = True
            self._signal(signal.SIGTERM)
            if not self._done.wait(grace):
                self._signal(signal.SIGKILL)
                self._done.wait(30)
            self._signal_group_leftovers()

    def _signal(self, sig) -> None:
        try:
            os.killpg(self.proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            try:
                self.proc.send_signal(sig)
            except (ProcessLookupError, OSError):
                pass

    def _signal_group_leftovers(self) -> None:
        # children of the actor (docker exec clients) that outlived it still carry its group id; called only
        # right after we stopped a live actor, so the group id cannot have been reused yet
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass

    # ---------------------------------------------------------------- I/O
    def lines(self, cursor=0) -> dict:
        """Lines after `cursor` (an absolute line count); lines that fell out of the ring are skipped."""
        with self._lock:
            first = self._total - len(self._ring)
            start = min(max(int(cursor), first), self._total)
            new = list(self._ring)[start - first:]
            return {"lines": new, "cursor": self._total, "done": self.done, "returncode": self.returncode}

    def send_input(self, obj) -> None:
        """Write one line to the actor's stdin: a str as is, anything else as JSON (Human Reviewer answers)."""
        proc = self.proc
        if proc is None or proc.stdin is None or proc.poll() is not None or self.done:
            raise RuntimeError(f"actor {self.actor_id} is not accepting input (not running)")
        text = obj if isinstance(obj, str) else json.dumps(obj)
        try:
            proc.stdin.write(text.rstrip("\n") + "\n")
            proc.stdin.flush()
        except (BrokenPipeError, ValueError, OSError) as exc:
            raise RuntimeError(f"actor {self.actor_id} is not accepting input: {exc}") from exc

    def status(self) -> dict:
        with self._lock:
            return {"actor_id": self.actor_id, "pid": self.proc.pid if self.proc else None,
                    "running": self.proc is not None and not self.done, "returncode": self.returncode,
                    "terminated": self.terminated, "started_at": self.started_at, "ended_at": self.ended_at,
                    "lines": self._total, "error": self.error}
