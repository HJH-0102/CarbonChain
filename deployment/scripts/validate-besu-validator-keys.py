"""Fail-closed validation of provisioned Besu validator key mounts."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

from eth_account import Account

from besu_key_access import (DEFAULT_BESU_IMAGE, besu_application_identity,
                             assert_private_directory, probe_besu_data_write)

VALIDATORS = (
    "validator-regulator", "validator-manufacturer",
    "validator-operator", "validator-recycler",
)
KEY_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def exported_address(directory: Path, image: str) -> str:
    result = subprocess.run(
        ["docker", "run", "--rm",
         "-v", f"{directory.resolve()}:/node:ro", image,
         "public-key", "export-address", "--node-private-key-file=/node/key"],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"Besu key access failed for {directory.name}: {result.stderr.strip()}")
    clean_output = re.sub(r"\x1b\[[0-9;]*m", "", result.stdout)
    matches = re.findall(r"(?m)^0x[0-9a-fA-F]{40}\s*$", clean_output)
    if not matches:
        raise RuntimeError(f"Besu returned no address for {directory.name}")
    return matches[-1].strip().lower()


def validate(root: Path, public_dir: Path, image: str) -> dict[str, object]:
    validators = json.loads((public_dir / "validators.json").read_text(encoding="utf-8"))
    uid, gid = besu_application_identity(image)
    results = []
    for name in VALIDATORS:
        key = root / "besu" / name / "key"
        if not key.is_file():
            raise ValueError(f"missing validator key: {name}")
        value = key.read_text(encoding="ascii").strip()
        if not KEY_RE.fullmatch(value):
            raise ValueError(f"invalid validator key format: {name}")
        stat = key.stat()
        directory = key.parent
        directory_stat = directory.stat()
        if key.drive == "":
            assert_private_directory(directory, uid, gid, f"validator secret directory {name}")
            if stat.st_mode & 0o777 != 0o600:
                raise ValueError(f"validator key mode is not 0600: {name}")
        expected = validators.get(name, "").lower()
        if Account.from_key(value).address.lower() != expected:
            raise ValueError(f"validator address mismatch: {name}")
        ownership = "not-applicable-windows"
        if key.drive == "":
            if stat.st_uid != uid or stat.st_gid != gid:
                raise ValueError(f"validator key ownership mismatch: {name}")
            ownership = f"{uid}:{gid}"
        if exported_address(directory, image) != expected:
            raise ValueError(f"Besu exported address mismatch: {name}")
        data_directory = root / "besu" / "data" / name
        if not data_directory.is_dir():
            raise ValueError(f"missing Besu data directory: {name}")
        data_stat = data_directory.stat()
        if data_directory.drive == "":
            assert_private_directory(data_directory, uid, gid, f"Besu data directory {name}")
        probe_besu_data_write(data_directory, image, uid, gid)
        results.append({"name": name, "format": "PASS", "ownership": ownership,
                        "mode": format(stat.st_mode & 0o777, "04o"),
                        "directoryMode": format(directory_stat.st_mode & 0o777, "04o") if directory.drive == "" else "not-applicable-windows",
                        "besuRead": "PASS", "addressMatch": "PASS",
                        "dataOwnership": f"{uid}:{gid}" if data_directory.drive == "" else "not-applicable-windows",
                        "dataMode": format(data_stat.st_mode & 0o777, "04o") if data_directory.drive == "" else "not-applicable-windows",
                        "dataWrite": "PASS"})
    return {"status": "PASS", "image": image, "applicationUid": uid,
            "applicationGid": gid, "defaultEntrypoint": True, "validators": results}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(".runtime"))
    parser.add_argument("--public-dir", type=Path, default=Path(".runtime/besu-public"))
    parser.add_argument("--image", default=DEFAULT_BESU_IMAGE)
    args = parser.parse_args()
    print(json.dumps(validate(args.root.resolve(), args.public_dir.resolve(), args.image), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        raise SystemExit(str(exc))
