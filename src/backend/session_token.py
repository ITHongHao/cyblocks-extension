"""Print the API session token start.sh should use: CYBLOCKS_API_TOKEN from the shell or `.env`, else a
new random one."""
import os
import secrets
from pathlib import Path

from backend import common


def resolve(env_path: Path | None = None) -> str:
    preset = os.environ.get("CYBLOCKS_API_TOKEN", "").strip()
    return preset or common.env_file_settings(env_path).get("CYBLOCKS_API_TOKEN", "").strip() \
        or secrets.token_urlsafe(24)


if __name__ == "__main__":
    print(resolve())
