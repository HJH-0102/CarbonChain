"""Atomically apply generated public deployment values to a clean-room env file."""
from __future__ import annotations

import argparse
import os
import tempfile
from pathlib import Path


PUBLIC_KEYS = {
    "CARBONCHAIN_CHAIN_V4_TARGET_CONTRACT_ADDRESS",
    "CARBONCHAIN_EVIDENCE_SIGNING_VERIFYING_CONTRACT",
    "CARBONCHAIN_CHAIN_V4_RUNTIME_KECCAK",
    "CARBONCHAIN_ZK_BINDING_CHAIN_ID",
    "CARBONCHAIN_ZK_BINDING_VERIFIER",
    "CARBONCHAIN_ZK_BINDING_POLICY_DIGEST",
    "CARBONCHAIN_ZK_RUNTIME_KECCAK",
}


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


def apply_overlay(target: Path, overlays: list[Path], policy_file: Path) -> None:
    merged = read_env(target)
    generated: dict[str, str] = {}
    for overlay in overlays:
        generated.update(read_env(overlay))
    missing = sorted(PUBLIC_KEYS - generated.keys())
    if missing:
        raise ValueError("generated public env is incomplete: " + ", ".join(missing))
    merged.update({key: generated[key] for key in PUBLIC_KEYS})
    merged["CARBONCHAIN_ZK_POLICY_FILE"] = policy_file.resolve().as_posix()
    content = "\n".join(f"{key}={value}" for key, value in merged.items()) + "\n"
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=target.name + ".", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
        if os.name != "nt":
            os.chmod(target, 0o600)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--env-file", type=Path, required=True)
    parser.add_argument("--deployment-env", type=Path, required=True)
    parser.add_argument("--policy-env", type=Path, required=True)
    parser.add_argument("--policy-file", type=Path, required=True)
    args = parser.parse_args()
    if not args.policy_file.is_file():
        raise SystemExit(f"finalized policy file is missing: {args.policy_file}")
    apply_overlay(args.env_file, [args.deployment_env, args.policy_env], args.policy_file)
    print('{"status":"ok","publicRuntimeEnvApplied":true}')


if __name__ == "__main__":
    main()
