"""Shared Besu validator key ownership and container access helpers."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

DEFAULT_BESU_IMAGE = "hyperledger/besu:26.9.0"


def besu_application_identity(image: str = DEFAULT_BESU_IMAGE) -> tuple[int, int]:
    """Return the UID/GID used by Besu Java after besu-entry.sh drops privileges."""
    result = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "sh", image,
         "-c", "test -n \"$BESU_USER_NAME\"; printf '%s\\n%s\\n' \"$(id -u \"$BESU_USER_NAME\")\" \"$(id -g \"$BESU_USER_NAME\")\""],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"could not determine Besu application identity: {result.stderr.strip()}")
    lines = result.stdout.splitlines()
    if len(lines) != 2 or not all(line.isdigit() for line in lines):
        raise RuntimeError("Besu application identity output was not numeric")
    return int(lines[0]), int(lines[1])


def secure_besu_key_directory(directory: Path, image: str = DEFAULT_BESU_IMAGE) -> tuple[int, int]:
    uid, gid = besu_application_identity(image)
    directory.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chown(directory, uid, gid)
        os.chmod(directory, 0o700)
        key = directory / "key"
        os.chown(key, uid, gid)
        os.chmod(key, 0o600)
    return uid, gid


def secure_besu_data_directory(directory: Path, image: str = DEFAULT_BESU_IMAGE) -> tuple[int, int]:
    uid, gid = besu_application_identity(image)
    directory.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chown(directory, uid, gid)
        os.chmod(directory, 0o700)
    return uid, gid


def assert_private_directory(directory: Path, uid: int, gid: int, label: str) -> None:
    """Reject a POSIX directory that the effective Besu user cannot own privately."""
    if directory.drive != "":
        return
    stat = directory.stat()
    if stat.st_uid != uid or stat.st_gid != gid:
        raise ValueError(f"{label} ownership mismatch")
    if stat.st_mode & 0o777 != 0o700:
        raise ValueError(f"{label} mode is not 0700")


def probe_besu_data_write(directory: Path, image: str, uid: int, gid: int) -> None:
    """Probe /data as the effective application identity without leaving a file."""
    result = subprocess.run(
        ["docker", "run", "--rm", "--user", f"{uid}:{gid}", "--entrypoint", "sh",
         "-v", f"{directory.resolve()}:/data", image,
         "-c", "set -eu; file=/data/.carbonchain-preflight-$$; : > \"$file\"; rm -f \"$file\""],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"Besu application data write probe failed: {result.stderr.strip()}")
