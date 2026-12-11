# Kernel collector interface. One implementation per tool; the one in use is
# Falco (kernel/falco.py). Output goes to /out/kernel/raw.jsonl in the run's telemetry volume.
from .. import Collector

RAW_PATH = "/out/kernel/raw.jsonl"


class KernelCollector(Collector):
    name = "kernel"
    tool = ""

    def __init__(self, runner=None):
        super().__init__(runner)
        self._status["tool"] = self.tool

    def start(self, out_volume: str, container_ids: list) -> None:
        raise NotImplementedError

    def stop(self) -> None:
        raise NotImplementedError
