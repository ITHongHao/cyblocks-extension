import json
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RUNS_DIR = REPO_ROOT / "runs"

def load_json(path: Path) -> dict:
    return json.loads(path.read_text())

def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")

def slugify(value: str) -> str:
    value = value.lower()
    value = re.sub(r'[^a-z0-9]+', '-', value)
    value = value.strip('-')
    return value or "unnamed"

def project_name_from_ide_dict(IDE_dict: dict) -> str:
    return slugify(IDE_dict.get("name", "unnamed"))

def network_name_from_ide_dict(IDE_dict: dict, network_id: str) -> str:
    return f"cyblocks_{project_name_from_ide_dict(IDE_dict)}_{slugify(network_id)}"

def container_name_from_ide_dict(IDE_dict: dict, container_id: str) -> str:
    return f"cyblocks_{project_name_from_ide_dict(IDE_dict)}_{slugify(container_id)}"

def service_name_from_ide_dict(IDE_dict: dict, service_id: str) -> str:
    return f"cyblocks_{project_name_from_ide_dict(IDE_dict)}_{slugify(service_id)}"

class Busy(RuntimeError):
    """The request is fine but something else is using what it needs (HTTP 409)."""


def env_file_settings(path: Path | None = None) -> dict:
    """The non-empty CYBLOCKS_* lines of `.env`. Only those names: provider keys stay in the file until
    an LLM block loads them."""
    from dotenv import dotenv_values
    path = path or REPO_ROOT / ".env"
    if not path.is_file():
        return {}
    return {k: v for k, v in dotenv_values(path).items() if k.startswith("CYBLOCKS_") and v}


def load_cyblocks_env(path: Path | None = None) -> None:
    """Call at the start of every program that deploys. A variable already set in the shell wins."""
    for name, value in env_file_settings(path).items():
        os.environ.setdefault(name, value)


def docker_bin() -> str:
    # Prefer the standalone Docker Engine CLI over Docker Desktop's client. On Apple-Silicon macOS
    # the Homebrew (engine) client is /opt/homebrew/bin/docker while Desktop's is
    # /usr/local/bin/docker; on Linux the distro client is /usr/bin/docker. Falls back to PATH.
    # (The daemon is chosen by configure_docker_cli_environment; this only picks the client.)
    for candidate in ("/opt/homebrew/bin/docker", "/usr/bin/docker"):
        if Path(candidate).exists():
            return candidate
    return shutil.which("docker") or "docker"

def _link_cli_plugins(docker_config: Path) -> None:
    # Docker discovers user CLI plugins (compose, buildx) in $DOCKER_CONFIG/cli-plugins. Because we
    # point DOCKER_CONFIG at an isolated dir, the host's plugins are no longer found and
    # `docker compose -f ...` breaks with "unknown shorthand flag: 'f'" (compose seen as unknown ->
    # -f parsed as a docker flag). Symlink the plugins we need into the isolated dir.
    #
    # Prefer the Homebrew / system (Docker Engine CLI) plugins over ~/.docker, which on macOS points
    # at Docker Desktop -- we run on Colima, so we deliberately avoid Desktop.
    plugins_dir = docker_config / "cli-plugins"
    plugins_dir.mkdir(parents=True, exist_ok=True)
    search = [
        Path("/opt/homebrew/lib/docker/cli-plugins"),   # Homebrew (Apple Silicon) -- engine CLI
        Path("/usr/local/lib/docker/cli-plugins"),      # Homebrew (Intel) / Linux
        Path("/usr/local/libexec/docker/cli-plugins"),
        Path("/usr/lib/docker/cli-plugins"),            # Linux distro packages
        Path("/usr/libexec/docker/cli-plugins"),
        Path.home() / ".docker" / "cli-plugins",        # last resort (Docker Desktop on macOS)
    ]
    for name in ("docker-compose", "docker-buildx"):
        dest = plugins_dir / name
        if dest.exists() or dest.is_symlink():
            continue
        src = next((d / name for d in search if (d / name).exists()), None)
        if src is not None:
            try:
                dest.symlink_to(src.resolve())
            except OSError:
                pass

# --- Docker daemon discovery (backend-agnostic) -------------------------------------------
# Order: an explicit DOCKER_HOST, then the user's active docker context (Docker Desktop, Colima,
# Rancher, OrbStack, ...), then a socket search (Colima on macOS, rootless/rootful on Linux).
# The context lives in the user's real ~/.docker, so it must be read BEFORE DOCKER_CONFIG is
# pointed at our isolated dir; we then pin DOCKER_HOST so the isolated config can't lose it.

def _context_endpoint() -> tuple[str, str]:
    # (endpoint, context name) of the user's current docker context, or ("", "") if unknown.
    try:
        result = subprocess.run(
            [docker_bin(), "context", "inspect", "--format", "{{.Name}}|{{.Endpoints.docker.Host}}"],
            capture_output=True, text=True, timeout=15,
        )
    except Exception:
        return "", ""
    if result.returncode != 0:
        return "", ""
    name, _, endpoint = result.stdout.strip().splitlines()[0].partition("|") if result.stdout.strip() else ("", "", "")
    return endpoint.strip(), name.strip()


def socket_candidates(system: str, environ: dict, home: Path) -> list[Path]:
    if system == "darwin":
        profile = environ.get("COLIMA_PROFILE", "default")
        return [
            home / ".colima" / profile / "docker.sock",
            home / ".colima" / "default" / "docker.sock",
            home / ".colima" / "docker.sock",
            home / ".docker" / "run" / "docker.sock",
            Path("/var/run/docker.sock"),
        ]
    if system == "linux":
        candidates = []
        runtime_dir = environ.get("XDG_RUNTIME_DIR")
        # rootful is the default (also what WSL uses); rootless only when there is no rootful socket
        candidates.append(Path("/var/run/docker.sock"))
        if runtime_dir:
            candidates.append(Path(runtime_dir) / "docker.sock")
        return candidates
    return []


def resolve_docker_host(environ: dict | None = None, *, system: str | None = None, home: Path | None = None,
                        context_endpoint=None, exists=None) -> dict:
    # Pure resolution (injectable for tests). Returns {"host", "source", "context"}; host is ""
    # when nothing was found.
    environ = os.environ if environ is None else environ
    system = (system or platform.system()).lower()
    home = home or Path.home()
    exists = exists or (lambda p: Path(p).exists())
    if environ.get("DOCKER_HOST"):
        return {"host": environ["DOCKER_HOST"], "source": "env", "context": environ.get("DOCKER_CONTEXT", "")}
    endpoint, name = (context_endpoint or _context_endpoint)()
    if endpoint:
        return {"host": endpoint, "source": "context", "context": name}
    if system not in ("linux", "darwin"):
        raise RuntimeError("System is not supported. Please use Mac or Linux.")
    for sock in socket_candidates(system, environ, home):
        if exists(sock):
            return {"host": f"unix://{sock}", "source": "socket", "context": ""}
    return {"host": "", "source": "none", "context": ""}


def docker_backend_name(host: str, context: str = "") -> str:
    text = f"{host} {context}".lower()
    if "colima" in text:
        return "colima"
    if "desktop" in text or "/.docker/run/" in text:
        return "docker-desktop"
    if "orbstack" in text or "rancher" in text or "podman" in text:
        return "other"
    if host.startswith("unix:///var/run/docker.sock") or host.startswith("unix:///run/"):
        return "docker-desktop" if platform.system().lower() == "darwin" else "native"
    return "other"


_docker_resolution: dict = {}

def docker_resolution() -> dict:
    # What configure_docker_cli_environment() last resolved (for manifest.platform).
    return dict(_docker_resolution)


def configure_docker_cli_environment() -> None:
    global _docker_resolution
    if not _docker_resolution or os.environ.get("DOCKER_HOST") != _docker_resolution.get("host"):
        resolved = resolve_docker_host()
        if not resolved["host"]:
            raise RuntimeError("No Docker socket found. Start Docker (Docker Desktop, Colima, ...) "
                               "or set the DOCKER_HOST environment variable.")
        os.environ["DOCKER_HOST"] = resolved["host"]
        # a context name can't be resolved from the isolated DOCKER_CONFIG, and DOCKER_CONTEXT
        # would take precedence over DOCKER_HOST -- we already turned it into an endpoint above.
        os.environ.pop("DOCKER_CONTEXT", None)
        _docker_resolution = resolved

    os.environ.setdefault("DOCKER_CONFIG", str(DEFAULT_RUNS_DIR / "docker-config"))
    docker_config = Path(os.environ["DOCKER_CONFIG"])
    docker_config.mkdir(parents=True, exist_ok=True)
    config_path = docker_config / "config.json"
    if not config_path.exists():
        config_path.write_text('{ "auths": {} }\n')
    # Keep compose/buildx discoverable under the isolated DOCKER_CONFIG (see _link_cli_plugins).
    _link_cli_plugins(docker_config)

def run(cmd, *, log_path = None, capture = False, check = True):
    if log_path is not None:
        with open(log_path, "a") as f:
            f.write(f"Running command: {cmd}\n\n")
    result = subprocess.run(cmd, capture_output=True, text=True)
    if log_path is not None:
        with open(log_path, "a") as f:
            if result.stdout: f.write(result.stdout)
            if result.stderr: f.write(result.stderr)
            
    if check and result.returncode != 0:
        raise RuntimeError(f"Command failed: {cmd}\nstdout: {result.stdout}\nstderr: {result.stderr}")
    return result

def ensure_docker_ready(docker: str | None = None, log_path: Path | None = None) -> str:
    # 1. point the CLI at the right daemon socket (sets DOCKER_HOST / DOCKER_CONFIG).
    configure_docker_cli_environment()
    # 2. resolve the docker binary if the caller didn't pass one.
    docker = docker or docker_bin()
    # 3. prove the daemon actually answers -- `docker info` fails (check=True) if not.
    run([docker, "info"], log_path=log_path, capture=True)
    return docker

def run_dir(project: str, base: Path | None = None) -> Path:
    return (base or DEFAULT_RUNS_DIR) / project

def build_dir(project: str, base: Path | None = None) -> Path:
    return run_dir(project, base) / "build"

def dockerfiles_dir(project: str, base: Path | None = None) -> Path:
    return build_dir(project, base) / "dockerfiles"


