# Clock alignment: actor timestamps come from this machine's clock, kernel/pcap timestamps from
# the Docker host (a VM on macOS), and the two drift. The offset is sampled with `docker exec` into
# a long-lived helper container (never `docker run`: startup jitter would swamp it).
import time

from . import collector_container, failure


def sample_offset(container: str, n: int = 9, *, runner, now_ns=time.time_ns) -> dict:
    """offset = docker time - midpoint of the host times around the exec; smallest round trip wins."""
    best, last_error = None, ""
    for _ in range(n):
        before = now_ns()
        out = runner(["exec", container, "date", "+%s%N"])
        after = now_ns()
        try:
            docker_ns = int(out.stdout.strip())
        except (ValueError, AttributeError):
            last_error = failure(out) or f"unparsable date output {out.stdout!r}"
            continue
        if out.returncode != 0:
            last_error = failure(out)
            continue
        rtt = after - before
        if best is None or rtt < best["rtt_ns"]:
            best = {"offset_ns": docker_ns - (before + after) // 2, "rtt_ns": rtt}
    if best is None:
        raise RuntimeError(f"clock sampling via {container} failed: {last_error}")
    return best


def interpolate(ts_ns: int, clock: dict, t_start_ns: int, t_end_ns: int) -> int:
    """Docker-host time -> host time, with the offset linear between the start and end samples."""
    start = clock["offset_start_ns"]
    end = clock.get("offset_end_ns")
    end = start if end is None else end
    if t_end_ns <= t_start_ns:
        offset = start
    else:
        frac = min(1.0, max(0.0, (ts_ns - t_start_ns) / (t_end_ns - t_start_ns)))
        offset = start + frac * (end - start)
    return ts_ns - round(offset)


def start_clock_container(project: str, image: str, runner) -> str:
    """A `sleep infinity` helper, used when the pcap container is not running."""
    name = collector_container(project, "clock")
    runner(["rm", "-f", name])
    out = runner(["run", "-d", "--name", name, image, "sleep", "infinity"])
    if out.returncode != 0:
        raise RuntimeError(f"clock container failed: {failure(out)}")
    return name
