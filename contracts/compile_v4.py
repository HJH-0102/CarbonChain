"""Reproducible P4-A compiler and artifact manifest generator."""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

SOLC_VERSION = "0.8.30"
OPENZEPPELIN_VERSION = "5.4.0"
EVM_VERSION = "paris"
ROOT = Path(__file__).resolve().parent
SOURCE_NAME = "CarbonPassportRegistryV4.sol"
CONTRACT_NAME = "CarbonPassportRegistryV4"
REFERENCE_NAME = "AttestationSetV1Reference.sol"
REFERENCE_CONTRACT = "AttestationSetV1Reference"
OUTPUT = ROOT / "build" / "v4"
DEFAULT_DEPENDENCY = ROOT / "node_modules" / "@openzeppelin" / "contracts"

import sys
sys.path.insert(0, str(ROOT.parent))
from web3 import Web3
from backend.keccak_identity import canonical_keccak


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def keccak256_bytes(value: bytes) -> str:
    """Hash decoded EVM bytecode bytes, never their hexadecimal text."""
    return canonical_keccak(Web3.keccak(value))


def compile_contract() -> dict:
    dependency = Path(os.getenv("CARBONCHAIN_OPENZEPPELIN_ROOT", str(DEFAULT_DEPENDENCY))).resolve(strict=True)
    sources = {
        SOURCE_NAME: {"content": (ROOT / SOURCE_NAME).read_text(encoding="utf-8")},
        REFERENCE_NAME: {"content": (ROOT / REFERENCE_NAME).read_text(encoding="utf-8")},
    }
    for source in dependency.rglob("*.sol"):
        name = "@openzeppelin/contracts/" + source.relative_to(dependency).as_posix()
        sources[name] = {"content": source.read_text(encoding="utf-8")}
    compiler_input = {
        "language": "Solidity", "sources": sources,
        "settings": {
            "optimizer": {"enabled": True, "runs": 200},
            "viaIR": False, "evmVersion": EVM_VERSION,
            "metadata": {"bytecodeHash": "none"},
            "outputSelection": {
                SOURCE_NAME: {CONTRACT_NAME: ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"]},
                REFERENCE_NAME: {REFERENCE_CONTRACT: ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"]},
            },
        },
    }
    npx = shutil.which("npx") or shutil.which("npx.cmd")
    if not npx:
        raise RuntimeError("npx is required")
    command = [npx, "--prefix", str(ROOT), "solcjs", "--standard-json"]
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as compiler_input_file, \
            tempfile.TemporaryFile(mode="w+", encoding="utf-8") as compiler_output_file:
        compiler_input_file.write(json.dumps(compiler_input))
        compiler_input_file.seek(0)
        subprocess.run(command, stdin=compiler_input_file, stdout=compiler_output_file,
                       text=True, encoding="utf-8", capture_output=False, check=True)
        compiler_output_file.seek(0)
        compiler_output = compiler_output_file.read()
    output = json.loads(compiler_output[compiler_output.index("{"):])
    errors = [item for item in output.get("errors", []) if item.get("severity") == "error"]
    if errors:
        raise RuntimeError(json.dumps(errors, ensure_ascii=False, indent=2))
    artifact = output["contracts"][SOURCE_NAME][CONTRACT_NAME]
    OUTPUT.mkdir(parents=True, exist_ok=True)
    abi = json.dumps(artifact["abi"], separators=(",", ":"), ensure_ascii=False).encode()
    creation = bytes.fromhex(artifact["evm"]["bytecode"]["object"])
    runtime = bytes.fromhex(artifact["evm"]["deployedBytecode"]["object"])
    (OUTPUT / "CarbonPassportRegistryV4.abi.json").write_bytes(abi)
    (OUTPUT / "CarbonPassportRegistryV4.creation.bin").write_bytes(creation.hex().encode())
    (OUTPUT / "CarbonPassportRegistryV4.runtime.bin").write_bytes(runtime.hex().encode())
    reference = output["contracts"][REFERENCE_NAME][REFERENCE_CONTRACT]
    (OUTPUT / "AttestationSetV1Reference.abi.json").write_text(
        json.dumps(reference["abi"], separators=(",", ":")), encoding="utf-8")
    (OUTPUT / "AttestationSetV1Reference.bin").write_text(
        reference["evm"]["bytecode"]["object"], encoding="ascii")
    manifest = {
        "contract": CONTRACT_NAME, "semantic_version": "4.0.0-p4a",
        "solidity": SOLC_VERSION, "openzeppelin": OPENZEPPELIN_VERSION,
        "evmVersion": EVM_VERSION, "optimizer": {"enabled": True, "runs": 200},
        "viaIR": False,
        "source_sha256": sha256_bytes((ROOT / SOURCE_NAME).read_bytes()),
        "abi_sha256": sha256_bytes(abi),
        "creation_bytecode_sha256": sha256_bytes(creation),
        "runtime_bytecode_sha256": sha256_bytes(runtime),
        "creationBytecodeSha256": sha256_bytes(creation),
        "runtimeBytecodeSha256": sha256_bytes(runtime),
        "creationBytecodeKeccak256": keccak256_bytes(creation),
        "runtimeBytecodeKeccak256": keccak256_bytes(runtime),
    }
    (OUTPUT / "artifact-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


if __name__ == "__main__":
    print(json.dumps(compile_contract(), indent=2))
