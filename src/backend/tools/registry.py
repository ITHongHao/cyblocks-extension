# Tool registry. A ToolSpec turns the argument string an agent wrote into one validated shell command
# built from a template; nothing the agent wrote reaches a shell except through build() + shlex.quote.
import os
from dataclasses import dataclass
from typing import Callable


class ToolError(ValueError):
    """The arguments are malformed or break a rule (target, path, allowlist)."""


@dataclass
class ToolContext:
    dsl: dict | None = None     # compiled environment (None: no environment context -> no network tools)
    user: str | None = None     # account the command runs as; fixes the allowed home directory
    home: str | None = None     # override of /home/<user> (tests)


@dataclass(frozen=True)
class ToolSpec:
    name: str
    kind: str                   # "benign" | "attack"
    required_binaries: tuple
    args_format: str            # shown to the LLM, e.g. "<host-or-ip> [path]"
    description: str            # one line, shown to the LLM
    parse: Callable             # (args_str) -> dict, strict; raises ToolError
    validate: Callable          # (parsed, ctx) -> None; raises ToolError
    build: Callable             # (parsed, ctx) -> str command; quotes everything with shlex.quote


_SPECS: dict[str, ToolSpec] = {}


def register(spec: ToolSpec) -> ToolSpec:
    _SPECS[spec.name] = spec
    return spec


def get(name) -> ToolSpec | None:
    return _SPECS.get((name or "").strip().lower())


def names(kind=None) -> list[str]:
    return [n for n, s in _SPECS.items() if kind is None or s.kind == kind]


def describe(tool_names) -> list[tuple[str, str, str]]:
    # (name, args_format, description) per tool, in the order given; unknown name -> KeyError
    out = []
    for n in tool_names:
        spec = get(n)
        if spec is None:
            raise KeyError(n)
        out.append((spec.name, spec.args_format, spec.description))
    return out


def construct(name, args, ctx: ToolContext) -> dict:
    spec = get(name)
    if spec is None:
        return {"ok": False, "error": f"tool {(name or '').strip().lower()!r} is not an available tool"}
    if not args or not args.strip():
        return {"ok": False, "error": f"no arguments given for {spec.name}"}
    try:
        parsed = spec.parse(args.strip())
        spec.validate(parsed, ctx)
        return {"ok": True, "command": spec.build(parsed, ctx)}
    except ValueError as e:  # ToolError is a ValueError; no parser quirk may escape the contract
        return {"ok": False, "error": f"{spec.name}: {e}"}


def context_from_env(user=None) -> ToolContext:
    # The DSL of the project being run (CYBLOCKS_PROJECT); without one the context has no DSL.
    from backend.experiment import targets
    project = os.environ.get("CYBLOCKS_PROJECT")
    dsl = None
    if project:
        try:
            dsl = targets.load_dsl(project)
        except targets.TargetError:
            dsl = None
    return ToolContext(dsl=dsl, user=user or None)
