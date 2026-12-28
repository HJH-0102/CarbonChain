"""Fail-closed validation for the public runtime configuration before startup."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from backend.keccak_identity import canonical_keccak

ZERO_ADDRESS = "0x" + "0" * 40
EXPECTED_POLICY_KEYS = {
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


def policy_digest(policy: dict) -> str:
    payload = {key: value for key, value in policy.items() if key != "policyDigest"}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def validate(env_file: Path, policy_file: Path, setup_manifest_file: Path) -> dict[str, object]:
    env = read_env(env_file)
    missing = sorted(EXPECTED_POLICY_KEYS - env.keys())
    if missing:
        raise ValueError("runtime env is incomplete: " + ", ".join(missing))
    for key in ("CARBONCHAIN_CHAIN_V4_TARGET_CONTRACT_ADDRESS",
                "CARBONCHAIN_EVIDENCE_SIGNING_VERIFYING_CONTRACT",
                "CARBONCHAIN_ZK_BINDING_VERIFIER"):
        if env[key].lower() == ZERO_ADDRESS:
            raise ValueError(f"{key} is still the zero address")
    if (env["CARBONCHAIN_CHAIN_V4_TARGET_CONTRACT_ADDRESS"].lower()
            != env["CARBONCHAIN_EVIDENCE_SIGNING_VERIFYING_CONTRACT"].lower()):
        raise ValueError("V4 target and evidence verifying contract differ")
    if "replace-after" in env["CARBONCHAIN_ZK_BINDING_POLICY_DIGEST"].lower():
        raise ValueError("ZK policy digest is still a placeholder")
    if not policy_file.is_file():
        raise ValueError(f"finalized policy file is missing: {policy_file}")
    policy = json.loads(policy_file.read_text(encoding="utf-8"))
    manifest = json.loads(setup_manifest_file.read_text(encoding="utf-8"))
    try:
        expected_runtime = canonical_keccak(manifest.get("verifierRuntimeKeccak", ""))
        configured_runtime = canonical_keccak(env["CARBONCHAIN_ZK_RUNTIME_KECCAK"])
        policy_runtime = canonical_keccak(policy.get("verifierRuntimeKeccak", ""))
        v4_runtime = canonical_keccak(env["CARBONCHAIN_CHAIN_V4_RUNTIME_KECCAK"])
    except (TypeError, ValueError) as exc:
        raise ValueError("runtime Keccak identity is not canonical bytes32 hex") from exc
    if configured_runtime != expected_runtime:
        raise ValueError("configured ZK runtime identity differs from setup manifest")
    if policy.get("verifierContract", "").lower() != env["CARBONCHAIN_ZK_BINDING_VERIFIER"].lower():
        raise ValueError("policy verifier does not match configured verifier")
    if int(policy.get("chainId", 0)) != int(env["CARBONCHAIN_ZK_BINDING_CHAIN_ID"]):
        raise ValueError("policy chainId does not match configured chainId")
    if policy.get("policyDigest") != env["CARBONCHAIN_ZK_BINDING_POLICY_DIGEST"]:
        raise ValueError("policy digest does not match configured digest")
    if "replace-after" in str(policy.get("policyDigest", "")).lower():
        raise ValueError("policy digest is still a placeholder")
    if policy_runtime != expected_runtime:
        raise ValueError("policy runtime identity differs from setup manifest")
    if policy.get("policyDigest") != policy_digest(policy):
        raise ValueError("policy digest is not canonical")
    return {"status": "ok", "runtimeConfig": "VALID", "policyDigest": policy["policyDigest"]}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--env-file", type=Path, required=True)
    parser.add_argument("--policy-file", type=Path, required=True)
    parser.add_argument("--setup-manifest", type=Path,
                        default=Path("zk/artifacts/CarbonChainZKProductSetupV2.json"))
    args = parser.parse_args()
    print(json.dumps(validate(args.env_file, args.policy_file, args.setup_manifest), separators=(",", ":")))


if __name__ == "__main__":
    main()
