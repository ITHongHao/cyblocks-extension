# Telemetry manager: starts every collector for one run, isolated from each
# other (one failing is marked `unavailable` and the rest continue), fills the manifest's platform,
# containers, networks, clock and collectors, and at stop copies the telemetry volume into the run dir.
import json
import sys
import time

from backend import common, platform_probe
from backend.compiler.helpers import host_container_name
from backend.experiment import targets

from . import attribution, clock, collector_container, docker_runner, ensure_helper_image, failure, images, normalize
from . import volume_name
from .docker_events import DockerEventsCollector
from .kernel.falco import FalcoCollector
from .pcap import PcapCollector, bridge_name

COLLECTORS = ("pcap", "docker_events", "kernel")
CLOCK_WARN_NS = 1_000_000_000


def _default_factories():
    return {
        "pcap": lambda m: PcapCollector(m.project, m.volume, m.manifest.networks, runner=m.runner),
        "docker_events": lambda m: DockerEventsCollector(m.paths.docker_events,
                                                         [c["name"] for c in m.manifest.containers]),
        "kernel": lambda m: FalcoCollector(m.project, work_dir=m.paths.kernel, platform=m.manifest.platform,
                                           runner=m.runner),
    }


class TelemetryManager:
    def __init__(self, run_paths, project: str, dsl: dict, manifest, runner=None, *, probe_fn=None,
                 sampler=None, factories=None):
        self.paths, self.project, self.dsl, self.manifest = run_paths, project, dsl, manifest
        self.runner = runner or docker_runner()
        self.probe_fn = probe_fn or platform_probe.probe
        self.sampler = sampler or (lambda container: clock.sample_offset(container, runner=self.runner))
        self.factories = {**_default_factories(), **(factories or {})}
        self.volume = volume_name(project, run_paths.run_id)
        self.volume_error = "telemetry volume not created"
        self.collectors, self.overrides, self.errors = {}, {}, []
        self.clock_container = None
        self.stopped, self.postprocessed, self.pending_cleanup = False, False, []

    # ---------------------------------------------------------------- helpers
    def _collector(self, name):
        if name not in self.collectors:
            self.collectors[name] = self.factories[name](self)
        return self.collectors[name]

    def _status(self, name) -> dict:
        col = self.collectors.get(name)
        st = col.status() if col else {"name": name, "status": "unavailable", "reason": "not started"}
        if name == "kernel":
            st.setdefault("tool", getattr(col, "tool", "falco"))
        return {**st, **self.overrides.get(name, {}), "name": name}

    def _record_collectors(self) -> None:
        self.manifest.collectors = [self._status(n) for n in COLLECTORS]

    def _isolated(self, step: str, fn, collector: str | None = None) -> None:
        try:
            fn()
        except Exception as exc:
            msg = f"{step} failed: {exc}"
            self.errors.append(msg)
            if collector and not self.stopped:
                self.overrides[collector] = {"status": "unavailable", "reason": msg}
            elif collector and self._status(collector)["status"] == "ok":
                self.overrides[collector] = {"status": "degraded", "reason": msg}

    def _write_manifest(self) -> None:
        self._record_collectors()
        self.manifest.write(self.paths.manifest)

    # ---------------------------------------------------------------- start
    def start(self) -> None:
        self._isolated("probe", self._probe)
        self._isolated("inventory", self._inventory)
        self._isolated("volume", self._create_volume)
        self._isolated("pcap", self._start_pcap, "pcap")
        self._isolated("clock", lambda: self._sample_clock("start"))
        self._isolated("docker_events", lambda: self._collector("docker_events").start(), "docker_events")
        self._isolated("kernel", self._start_kernel, "kernel")
        self._write_manifest()

    def _probe(self) -> None:
        try:
            self.manifest.platform = self.probe_fn()
        except Exception as exc:
            self.manifest.platform = {"error": f"platform probe failed: {exc}"}
            raise

    def _inventory(self) -> None:
        dsl = self.dsl
        net_subnet = {common.network_name_from_ide_dict(dsl, s["name"]): s["name"]
                      for net in dsl.get("networks", []) for s in net.get("subnets", []) if s.get("cidr")}
        # Compose prefixes network names with its project, so find them by compose label and keep the
        # CyBlocks name (the compose key) as "name" and Docker's own as "docker_name".
        ids = self.runner(["network", "ls", "-q", "--filter",
                           f"label=com.docker.compose.project=cyblocks_{self.project}"]).stdout.split()
        networks, key_of = [], {}
        for info in self._inspect(["network", "inspect", *ids]) if ids else []:
            key = (info.get("Labels") or {}).get("com.docker.compose.network") or info.get("Name", "")
            if key not in net_subnet:
                continue
            key_of[info.get("Name", "")] = key
            ipam = ((info.get("IPAM") or {}).get("Config") or [{}])[0]
            networks.append({"name": key, "docker_name": info.get("Name", ""), "id": info.get("Id", ""),
                             "bridge": bridge_name(info), "cidr": ipam.get("Subnet", ""), "subnet": net_subnet[key]})
        self.manifest.networks = sorted(networks, key=lambda n: n["name"])

        expected = {host_container_name(dsl, h): ("host", h["name"]) for _s, h in targets.hosts(dsl)}
        for router in dsl.get("routers", []):
            expected[common.container_name_from_ide_dict(dsl, router["name"])] = ("router", router["name"])
        expected[targets.attacker_container(self.project)] = ("attacker", targets.ATTACKER_ID)
        containers = []
        for info in self._inspect(["inspect", *expected]):
            name = info.get("Name", "").lstrip("/")
            role, host_name = expected.get(name, (None, None))
            running = (info.get("State") or {}).get("Running", False)
            if role is None or (role == "attacker" and not running):
                continue
            attached = {key_of[n]: v.get("IPAddress", "") for n, v in
                        ((info.get("NetworkSettings") or {}).get("Networks") or {}).items() if n in key_of}
            first = next(iter(attached), "")
            containers.append({"name": name, "id": info.get("Id", ""), "role": role, "host_name": host_name,
                               "subnet": net_subnet.get(first, ""), "ip": attached.get(first, ""),
                               "networks": attached})
        self.manifest.containers = containers

    def _inspect(self, args) -> list:
        out = self.runner(args)           # non-zero when some name is missing; the found ones still print
        try:
            return json.loads(out.stdout or "[]")
        except json.JSONDecodeError:
            raise RuntimeError(f"docker {' '.join(args[:2])} failed: {failure(out)}")

    def _create_volume(self) -> None:
        out = self.runner(["volume", "create", self.volume])
        if out.returncode != 0:
            self.volume_error = f"telemetry volume {self.volume}: {failure(out)}"
            raise RuntimeError(self.volume_error)
        out = self.runner(["run", "--rm", "-v", f"{self.volume}:/out", images()["helper_base"],
                           "mkdir", "-p", "/out/net", "/out/kernel"])
        if out.returncode != 0:
            self.volume_error = f"telemetry volume {self.volume} init: {failure(out)}"
            raise RuntimeError(self.volume_error)
        self.volume_error = ""

    def _need_volume(self) -> None:
        if self.volume_error:
            raise RuntimeError(self.volume_error)

    def _start_pcap(self) -> None:
        self._need_volume()
        self._collector("pcap").start()

    def _start_kernel(self) -> None:
        self._need_volume()
        ids = [c["id"] for c in self.manifest.containers if c.get("id")]
        self._collector("kernel").start(self.volume, ids)

    def _clock_source(self) -> str:
        pcap = self.collectors.get("pcap")
        if pcap is not None and pcap.status().get("status") == "ok" and getattr(pcap, "alive", lambda: False)():
            return collector_container(self.project, "pcap")
        if self.clock_container is None:
            self.clock_container = clock.start_clock_container(self.project, ensure_helper_image(self.runner),
                                                                self.runner)
        return self.clock_container

    def _sample_clock(self, phase: str) -> None:
        sample = self.sampler(self._clock_source())
        c = self.manifest.clock
        c[f"offset_{phase}_ns"] = sample["offset_ns"]
        c[f"t_{phase}_ns"] = time.time_ns()
        c["min_rtt_ns"] = min(sample["rtt_ns"], c.get("min_rtt_ns", sample["rtt_ns"]))
        if abs(sample["offset_ns"]) > CLOCK_WARN_NS:
            c["warning"] = f"Docker host clock is {sample['offset_ns'] / 1e9:.3f} s off at {phase}"

    # ---------------------------------------------------------------- stop
    def stop(self) -> None:
        """Stop collectors once; then clean up. Idempotent: a later call only retries cleanup that failed."""
        if self.stopped and not self.pending_cleanup:
            return
        if not self.stopped:
            self.stopped = True
            self._isolated("kernel stop", lambda: self._collector("kernel").stop(), "kernel")
            self._isolated("docker_events stop", lambda: self._collector("docker_events").stop(), "docker_events")
            if "offset_start_ns" in self.manifest.clock:
                self._isolated("clock", lambda: self._sample_clock("end"))
            self._isolated("pcap stop", lambda: self._collector("pcap").stop(), "pcap")
            self.pending_cleanup = ["clock container", "copy", "volume"]
        warnings = []
        for step in list(self.pending_cleanup):          # each step isolated: later ones still run
            try:
                self._cleanup(step)
                self.pending_cleanup.remove(step)
            except Exception as exc:
                msg = f"cleanup {step}: {exc}"
                warnings.append(msg)
                self.errors.append(msg)
        # only the `cleanup` key is the manager's; a retry keeps what normalization wrote (normalized, warnings)
        if warnings:
            self.manifest.telemetry["cleanup"] = warnings
        else:
            self.manifest.telemetry.pop("cleanup", None)
        if "copy" not in self.pending_cleanup and not self.postprocessed:
            self.postprocessed = True
            self._isolated("write manifest", self._write_manifest)
            self._postprocess()
        self._isolated("write manifest", self._write_manifest)

    def _cleanup(self, step: str) -> None:
        if step == "clock container":
            if self.clock_container:
                out = self.runner(["rm", "-f", self.clock_container])
                if out.returncode != 0:
                    raise RuntimeError(f"docker rm {self.clock_container} failed: {failure(out)}")
        elif step == "copy":
            self._copy_out()
        elif step == "volume":
            if "copy" in self.pending_cleanup:       # never delete output that was not copied out
                raise RuntimeError(f"{self.volume} kept because the copy into the run dir failed")
            out = self.runner(["volume", "rm", "-f", self.volume])
            if out.returncode != 0:
                raise RuntimeError(f"docker volume rm {self.volume} failed: {failure(out)}")

    def _copy_out(self) -> None:
        if self.volume_error:
            return
        helper = collector_container(self.project, "telcopy")
        self.runner(["rm", "-f", helper])
        try:
            out = self.runner(["create", "--name", helper, "-v", f"{self.volume}:/out", images()["helper_base"], "true"])
            if out.returncode == 0:
                self.paths.telemetry.mkdir(parents=True, exist_ok=True)
                out = self.runner(["cp", f"{helper}:/out/.", str(self.paths.telemetry)])
            if out.returncode != 0:
                msg = f"copying {self.volume} into the run dir failed: {failure(out)}"
                for name in ("pcap", "kernel"):
                    if self._status(name)["status"] == "ok":
                        self.overrides[name] = {"status": "degraded", "reason": msg}
                raise RuntimeError(msg)
            for name in ("pcap", "kernel"):               # a retry succeeded: drop the copy failure
                if self.overrides.get(name, {}).get("reason", "").startswith("copying "):
                    del self.overrides[name]
        finally:
            try:
                self.runner(["rm", "-f", helper])
            except Exception as exc:
                self.errors.append(f"cleanup {helper}: {exc}")

    def _postprocess(self) -> None:
        steps = (("normalize_run", lambda: normalize.normalize_run(self.paths, self.manifest, runner=self.runner)),
                 ("attribute_run", lambda: attribution.attribute_run(self.paths, self.manifest)))
        for fn, step in steps:
            try:
                step()
            except Exception as exc:
                self.errors.append(f"{fn} failed: {exc}")
                print(f"warning: telemetry {fn} failed: {exc}", file=sys.stderr)
