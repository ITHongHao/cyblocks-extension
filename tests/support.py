"""Shared helpers for the backend tests (no Docker, no network)."""
import json
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"


def load_fixture(rel: str) -> dict:
    return json.loads((FIXTURES / rel).read_text())


def scripted_graph(steps, tools, *, name="scripted", host="", user="", seed=1, jitter_s=0, repeat=1):
    """A minimal Script-mode agent graph in the attack-JSON contract:
    Start -> Human(Script, seated in a Choice wired to one Action per tool) -> Executor -> Human;
    Human done -> Stop; DataFile format text."""
    blocks = [
        {"id": "start", "name": "Start", "properties": {}},
        {"id": "choice", "name": "Choice", "properties": {"name": "tools"}},
        {"id": "human", "name": "Human", "properties": {
            "name": name, "mode": "Script", "steps": json.dumps(steps), "seed": seed,
            "jitter_s": jitter_s, "repeat": repeat}},
        {"id": "datafile", "name": "DataFile", "properties": {"name": "transcript", "format": "text"}},
        {"id": "executor", "name": "Executor", "properties": {"container": "", "host": host, "user": user}},
        {"id": "stop", "name": "Stop", "properties": {}},
    ]
    data = [{"from": "choice", "to": "human", "access": "write"},
            {"from": "human", "to": "datafile", "access": "write"},
            {"from": "datafile", "to": "executor", "access": "read"},
            {"from": "executor", "to": "datafile", "access": "write"}]
    for tool in tools:
        blocks.append({"id": f"action-{tool}", "name": "Action", "properties": {"tool": tool}})
        data.append({"from": f"action-{tool}", "to": "choice", "access": "write"})
    control = [{"from": "start", "to": "human", "label": "next"},
               {"from": "human", "to": "executor", "label": "next"},
               {"from": "human", "to": "stop", "label": "done"},
               {"from": "executor", "to": "human", "label": "next"}]
    return {"name": name, "start": "start", "blocks_on_canvas": blocks,
            "control_connections": control, "data_connections": data}
