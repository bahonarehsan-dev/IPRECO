# -*- coding: utf-8 -*-
"""
Load and save API keys in a .env file under ~/.ipreco/.

Used by --insert-shodan and --insert-censys to persist keys; loaded at startup
so lookups can use them without passing on the command line.
"""

from __future__ import annotations

import os
from pathlib import Path

# Environment variable names stored in .env
SHODAN_KEY_NAME = "SHODAN_API_KEY"
CENSYS_ID_NAME = "CENSYS_API_ID"
CENSYS_SECRET_NAME = "CENSYS_API_SECRET"
CENSYS_TOKEN_NAME = "CENSYS_API_TOKEN"
CENSYS_ORG_ID_NAME = "CENSYS_ORGANIZATION_ID"


def get_env_dir() -> Path:
    """Return the config directory for IPRECO (~/.ipreco)."""
    return Path.home() / ".ipreco"


def get_env_path() -> Path:
    """Return the path to the .env file (~/.ipreco/.env)."""
    return get_env_dir() / ".env"


def _ensure_env_dir() -> None:
    """Create ~/.ipreco if it does not exist (mode 0o700)."""
    get_env_dir().mkdir(parents=True, mode=0o700, exist_ok=True)


def read_env_file() -> dict[str, str]:
    """Read the .env file and return a dict of key=value. No interpolation."""
    path = get_env_path()
    result: dict[str, str] = {}
    if not path.exists():
        return result
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                key, _, value = line.partition("=")
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                result[key] = value
    return result


def write_env_file(data: dict[str, str]) -> None:
    """Write key=value pairs to the .env file; create directory if needed. Chmod 0o600."""
    _ensure_env_dir()
    path = get_env_path()
    lines = [f"{k}={v}" for k, v in sorted(data.items())]
    with open(path, "w", encoding="utf-8") as f:
        f.write("# IPRECO API keys (do not commit)\n")
        f.write("\n".join(lines))
        if lines:
            f.write("\n")
    try:
        path.chmod(0o600)
    except OSError:
        pass


def _ask_replace(key_name: str) -> bool:
    """Ask user if they want to replace existing key. Return True to replace."""
    try:
        answer = input(f"{key_name} already set. Replace? [y/N]: ").strip().lower()
        return answer in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        return False


def insert_shodan_key() -> int:
    """
    Prompt for Shodan API key and save to .env.
    If key exists, ask to replace. Return 0 on success, 1 on cancel/error.
    """
    env = read_env_file()
    existing = env.get(SHODAN_KEY_NAME, "").strip()
    if existing:
        if not _ask_replace(SHODAN_KEY_NAME):
            print("Skipped.")
            return 0
    try:
        key = input("Shodan API key: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.")
        return 1
    if not key:
        print("Empty key not saved.")
        return 1
    env[SHODAN_KEY_NAME] = key
    write_env_file(env)
    print("Shodan API key saved to", get_env_path())
    return 0


def insert_censys_keys() -> int:
    """
    Prompt for Censys API token (Personal Access Token) and save to .env.
    Censys uses a single token; legacy ID/secret are removed if present.
    Return 0 on success, 1 on cancel/error.
    """
    env = read_env_file()
    existing_token = env.get(CENSYS_TOKEN_NAME, "").strip()
    existing_id = env.get(CENSYS_ID_NAME, "").strip()
    existing_secret = env.get(CENSYS_SECRET_NAME, "").strip()

    if existing_token or existing_id or existing_secret:
        if not _ask_replace("Censys API credentials"):
            print("Skipped.")
            return 0

    try:
        token = input("Censys API token (Personal Access Token): ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.")
        return 1
    if not token:
        print("Empty token not saved.")
        return 1
    # Store only token; remove legacy id/secret so token is used
    env[CENSYS_TOKEN_NAME] = token
    env.pop(CENSYS_ID_NAME, None)
    env.pop(CENSYS_SECRET_NAME, None)
    write_env_file(env)
    print("Censys API token saved to", get_env_path())
    return 0


def load_env_into_os() -> None:
    """Load ~/.ipreco/.env into os.environ so lookup code can use keys without CLI args."""
    path = get_env_path()
    if not path.exists():
        return
    try:
        from dotenv import load_dotenv
        load_dotenv(path, override=False)
    except ImportError:
        # Fallback: manual read and set (no python-dotenv dependency for loading)
        data = read_env_file()
        for k, v in data.items():
            if k not in os.environ:
                os.environ[k] = v
