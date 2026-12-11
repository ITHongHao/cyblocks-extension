from pathlib import Path
from typing import Any
from backend import common

SERVICE_DATA_PATH = Path(__file__).with_name("services.json")

LIBRARY: list[dict[str, Any]] = []

# Catalog entry fields: name (= the package installed when there is no recipe), protocol, port,
# version, description, and optionally:
#   lines        Dockerfile lines that install/configure the service (replaces the default install)
#   start        shell commands that launch it when a bare-OS host boots
#   benign_tools the benign Action tools that may legitimately use this service
#   db_init      true -> the compiler generates /opt/cyblocks/db-init.sql for the host

def load_library(path: Path = SERVICE_DATA_PATH) -> None:
    global LIBRARY
    data = common.load_json(path)
    LIBRARY = list(data.get("services", []))


def list_services() -> list[dict[str, Any]]:
    keys = ("name", "protocol", "port", "version", "description", "benign_tools")
    return [{k: s[k] for k in keys if k in s} for s in LIBRARY]


def get_service(name: str) -> dict[str, Any] | None:
    return next((s for s in LIBRARY if s.get("name") == name), None)


def recipe_lines(name: str) -> list[str]:
    entry = get_service(name)
    return list(entry.get("lines", [])) if entry else []


def start_cmds(name: str) -> list[str]:
    entry = get_service(name)
    return list(entry.get("start", [])) if entry else []


def benign_tools(name: str) -> list[str]:
    entry = get_service(name)
    return list(entry.get("benign_tools", [])) if entry else []


def needs_db_init(name: str) -> bool:
    entry = get_service(name)
    return bool(entry and entry.get("db_init"))


load_library()
