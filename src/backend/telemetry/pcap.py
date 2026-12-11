# Packet capture: one helper container on the Docker host's network namespace runs one tcpdump per
# lab bridge, writing /out/net/<network>.pcap into the run's telemetry volume.
import re
import shlex
import time

from . import Collector, collector_container, ensure_helper_image, failure

_STATS = {"packets_captured": r"(\d+) packets? captured", "packets_received": r"(\d+) packets? received by filter",
          "packets_dropped": r"(\d+) packets? dropped by kernel"}


def bridge_name(network: dict) -> str:
    """Host interface of a `docker network inspect` object."""
    explicit = (network.get("Options") or {}).get("com.docker.network.bridge.name")
    return explicit or "br-" + network["Id"][:12]


def tcpdump_script(bridges: dict) -> str:
    """{network name: bridge} -> sh script; on SIGTERM it stops every tcpdump (which flushes and
    prints its stats) and dumps each stderr file to the container log, headed `== <network>`."""
    lines, names = ["mkdir -p /out/net", "P="], []
    for network, bridge in bridges.items():
        base = f"/out/net/{network}"
        lines.append(f"tcpdump -i {shlex.quote(bridge)} -U -s 0 -w {shlex.quote(base + '.pcap')} "
                     f"2>{shlex.quote(base + '.stderr')} &")
        lines.append('P="$P $!"')
        names.append(network)
    lines += ["trap 'kill -TERM $P 2>/dev/null' TERM INT", "wait", "wait"]
    for network in names:
        lines.append(f"echo {shlex.quote('== ' + network)}; cat {shlex.quote(f'/out/net/{network}.stderr')}")
    return "\n".join(lines) + "\n"


def split_stderr_dump(log: str) -> dict:
    out, current = {}, None
    for line in log.splitlines(keepends=True):
        if line.startswith("== "):
            current = line[3:].strip()
            out[current] = ""
        elif current is not None:
            out[current] += line
    return out


def parse_tcpdump_stats(text: str) -> dict:
    stats = {}
    for key, pattern in _STATS.items():
        m = re.search(pattern, text)
        stats[key] = int(m.group(1)) if m else None
    return stats


class PcapCollector(Collector):
    name = "pcap"

    def __init__(self, project: str, volume: str, networks: list, runner=None, sleep=time.sleep):
        super().__init__(runner)
        self.container = collector_container(project, "pcap")
        self.volume, self.networks, self.sleep = volume, networks, sleep
        self.started = False

    def start(self) -> None:
        bridges = {n["name"]: n["bridge"] for n in self.networks if n.get("bridge")}
        if not bridges:
            self._mark("unavailable", "no lab networks to capture")
            return
        image = ensure_helper_image(self.runner)
        self.runner(["rm", "-f", self.container])
        out = self.runner(["run", "-d", "--name", self.container, "--net=host", "--cap-add", "NET_ADMIN",
                           "--cap-add", "NET_RAW", "-v", f"{self.volume}:/out", image,
                           "sh", "-c", tcpdump_script(bridges)])
        if out.returncode != 0:
            self._mark("unavailable", f"docker run failed: {failure(out)}")
            return
        self.started = True
        self.sleep(1.0)
        if not self.alive():
            reason = failure(self.runner(["logs", self.container])) or "exited at start"
            self.runner(["rm", "-f", self.container])
            self.started = False
            self._mark("unavailable", f"tcpdump exited at start: {reason}")
            return
        self._mark("ok", bridges=bridges)

    def alive(self) -> bool:
        out = self.runner(["inspect", "-f", "{{.State.Running}}", self.container])
        return out.returncode == 0 and out.stdout.strip() == "true"

    def stop(self) -> None:
        if not self.started:
            self.runner(["rm", "-f", self.container])
            return
        self.started = False
        if not self.alive():
            code = self.runner(["inspect", "-f", "{{.State.ExitCode}}", self.container]).stdout.strip()
            self._degrade(f"capture container exited early (code {code or '?'})")
        self.runner(["stop", "-t", "10", self.container])
        logs = self.runner(["logs", self.container])
        per_net = split_stderr_dump((logs.stdout or "") + (logs.stderr or ""))
        self.runner(["rm", "-f", self.container])
        stats = {n: parse_tcpdump_stats(per_net.get(n, "")) for n in self._status.get("bridges", {})}
        dropped = sum(s["packets_dropped"] or 0 for s in stats.values())
        self._status.update(per_network=stats, packets_dropped=dropped)
        missing = [n for n, s in stats.items() if s["packets_captured"] is None]
        if missing:
            self._degrade(f"no tcpdump statistics for {', '.join(missing)} (capture died?)")
