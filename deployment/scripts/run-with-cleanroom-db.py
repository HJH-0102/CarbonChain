"""Run a host-side deployment command with the clean-room database URL."""
from __future__ import annotations

import argparse
import os
import subprocess
from pathlib import Path
from urllib.parse import quote


def read_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        key, separator, value = stripped.partition("=")
        if not separator or not key or key != key.strip():
            raise ValueError(f"invalid env line in {path}: {line!r}")
        values[key] = value
    return values


def build_host_database_url(env_file: Path) -> str:
    env_file = env_file.resolve()
    values = read_env(env_file)
    required = ("POSTGRES_USER", "POSTGRES_DB", "POSTGRES_HOST_PORT", "POSTGRES_PASSWORD_FILE")
    missing = [key for key in required if not values.get(key)]
    if missing:
        raise ValueError("clean-room env is missing: " + ", ".join(missing))
    password_file = Path(values["POSTGRES_PASSWORD_FILE"])
    if not password_file.is_absolute():
        password_file = env_file.parent / password_file
    password = password_file.resolve().read_text(encoding="ascii").strip()
    if not password:
        raise ValueError(f"clean-room PostgreSQL password file is empty: {password_file.resolve()}")
    try:
        port = int(values["POSTGRES_HOST_PORT"])
    except ValueError as exc:
        raise ValueError("POSTGRES_HOST_PORT must be an integer") from exc
    if not 1 <= port <= 65535:
        raise ValueError("POSTGRES_HOST_PORT is outside the valid range")
    user = quote(values["POSTGRES_USER"], safe="")
    encoded_password = quote(password, safe="")
    database = quote(values["POSTGRES_DB"], safe="")
    return f"postgresql+psycopg://{user}:{encoded_password}@127.0.0.1:{port}/{database}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a host deployment command against clean-room PostgreSQL")
    parser.add_argument("--env-file", type=Path, required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = list(args.command)
    if command[:1] == ["--"]:
        command.pop(0)
    if not command:
        parser.error("a command is required after --")
    child_env = os.environ.copy()
    child_env["CARBONCHAIN_DATABASE_URL"] = build_host_database_url(args.env_file)
    return subprocess.run(command, env=child_env, check=False).returncode


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as exc:
        raise SystemExit(str(exc))
