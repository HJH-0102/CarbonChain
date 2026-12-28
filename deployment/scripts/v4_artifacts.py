"""Validation and identity checks for packaged V4 deployment artifacts."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from backend.keccak_identity import canonical_keccak
from web3 import Web3

EXPECTED = {
    "contract": "CarbonPassportRegistryV4",
    "solidity": "0.8.30",
    "openzeppelin": "5.4.0",
    "evmVersion": "paris",
    "optimizer": {"enabled": True, "runs": 200},
}
FILES = {
    "abi": "CarbonPassportRegistryV4.abi.json",
    "creation": "CarbonPassportRegistryV4.creation.bin",
    "runtime": "CarbonPassportRegistryV4.runtime.bin",
    "referenceAbi": "AttestationSetV1Reference.abi.json",
    "referenceBytecode": "AttestationSetV1Reference.bin",
    "manifest": "artifact-manifest.json",
}


class V4ArtifactError(ValueError):
    """Raised when a packaged V4 artifact is missing or does not match its binding."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_bytecode(path: Path) -> bytes:
    try:
        text = path.read_text(encoding="ascii").strip()
        if not text or len(text) % 2 or any(char not in "0123456789abcdefABCDEF" for char in text):
            raise ValueError
        return bytes.fromhex(text)
    except (OSError, ValueError) as exc:
        raise V4ArtifactError(f"invalid bytecode artifact: {path.name}") from exc


def validate_v4_artifacts(root: Path, source: Path | None = None) -> dict[str, object]:
    root = Path(root)
    paths = {key: root / name for key, name in FILES.items()}
    missing = sorted(path.name for path in paths.values() if not path.is_file())
    if missing:
        raise V4ArtifactError("missing V4 artifact(s): " + ", ".join(missing))
    try:
        manifest = json.loads(paths["manifest"].read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise V4ArtifactError("artifact-manifest.json is not valid JSON") from exc
    for key, expected in EXPECTED.items():
        if manifest.get(key) != expected:
            raise V4ArtifactError(f"V4 manifest field mismatch: {key}")

    source = source or root.parents[2] / "contracts/CarbonPassportRegistryV4.sol"
    if not source.is_file():
        raise V4ArtifactError("CarbonPassportRegistryV4.sol is missing")
    if manifest.get("source_sha256") != _sha256(source.read_bytes()):
        raise V4ArtifactError("V4 source SHA256 does not match artifact manifest")

    abi_bytes = paths["abi"].read_bytes()
    creation = _read_bytecode(paths["creation"])
    runtime = _read_bytecode(paths["runtime"])
    checks = {
        "abi_sha256": _sha256(abi_bytes),
        "creation_bytecode_sha256": _sha256(creation),
        "runtime_bytecode_sha256": _sha256(runtime),
        "creationBytecodeKeccak256": canonical_keccak(Web3.keccak(creation)),
        "runtimeBytecodeKeccak256": canonical_keccak(Web3.keccak(runtime)),
    }
    aliases = {
        "creation_bytecode_sha256": "creationBytecodeSha256",
        "runtime_bytecode_sha256": "runtimeBytecodeSha256",
    }
    for key, actual in checks.items():
        expected = manifest.get(key, manifest.get(aliases[key])) if key in aliases else manifest.get(key)
        if key.endswith("Keccak256"):
            try:
                expected = canonical_keccak(expected)
            except (TypeError, ValueError) as exc:
                raise V4ArtifactError(f"invalid canonical Keccak in manifest: {key}") from exc
        if expected != actual:
            raise V4ArtifactError(f"V4 artifact identity mismatch: {key}")
    return {
        "status": "PASS",
        "contract": EXPECTED["contract"],
        "sourceSha256": manifest["source_sha256"],
        "artifactManifestSha256": _sha256(paths["manifest"].read_bytes()),
        "abiSha256": checks["abi_sha256"],
        "creationBytecodeSha256": checks["creation_bytecode_sha256"],
        "runtimeBytecodeSha256": checks["runtime_bytecode_sha256"],
        "creationBytecodeKeccak256": checks["creationBytecodeKeccak256"],
        "runtimeBytecodeKeccak256": checks["runtimeBytecodeKeccak256"],
    }
