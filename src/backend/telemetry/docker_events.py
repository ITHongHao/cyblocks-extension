# Container lifecycle: a `docker events` subprocess of this process, filtered to the run's own
# containers, streaming JSON lines into RunPaths.docker_events.
import subprocess
import time
from pathlib import Path

from backend import common

from . import Collector


def events_argv(docker: str, containers: list) -> list:
    argv = [docker, "events", "--format", "{{json .}}"]
    for name in containers:
        argv += ["--filter", f"container={name}"]
    return argv


class DockerEventsCollector(Collector):
    name = "docker_events"

    def __init__(self, out_path: Path, containers: list, popen=subprocess.Popen, docker=None, sleep=time.sleep):
        super().__init__(runner=lambda args: None)        # no docker runner calls: it is a stream
        self.out_path, self.containers, self.popen, self.sleep = Path(out_path), containers, popen, sleep
        self.docker = docker
        self.err_path = self.out_path.with_suffix(".stderr")     # telemetry/docker_events.stderr
        self.proc, self._file, self._err = None, None, None

    def start(self) -> None:
        if not self.containers:
            self._mark("unavailable", "no run containers to watch")
            return
        if self.docker is None:
            common.configure_docker_cli_environment()
            self.docker = common.docker_bin()
        self.out_path.parent.mkdir(parents=True, exist_ok=True)
        self._file, self._err = open(self.out_path, "a"), open(self.err_path, "a")
        try:
            self.proc = self.popen(events_argv(self.docker, self.containers), stdout=self._file, stderr=self._err)
        except Exception:
            self._close()
            raise
        self.sleep(0.5)
        if self.proc.poll() is not None:
            self._mark("unavailable", f"docker events exited at start: {self._stderr()}")
            self._close()
            return
        self._mark("ok")

    def _stderr(self) -> str:
        try:
            self._err.flush()
            return self.err_path.read_text(errors="replace").strip()[-500:]
        except Exception:
            return ""

    def _close(self) -> None:
        for handle in (self._file, self._err):
            if handle:
                handle.close()
        self.proc, self._file, self._err = None, None, None

    def stop(self) -> None:
        if self.proc is None:
            return
        if self.proc.poll() is not None:
            self._degrade(f"docker events exited early (code {self.proc.poll()}): {self._stderr()}")
        else:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self._close()
        try:
            self._status["events"] = sum(1 for line in self.out_path.read_text().splitlines() if line.strip())
        except OSError:
            self._status["events"] = 0
