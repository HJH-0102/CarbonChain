import json
import subprocess
import sys
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
POLICY_TARGET = "/runtime/zk/CarbonChainZKProductPolicyV2.json"


def _compose_config():
    return yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))


def _policy_mount(service):
    return next(
        volume for volume in _compose_config()["services"][service]["volumes"]
        if isinstance(volume, dict) and volume.get("target") == POLICY_TARGET
    )


def test_policy_mount_is_fail_closed_for_api_and_all_signers():
    for service in ("api", "signer-regulator", "signer-supplier", "signer-manufacturer",
                    "signer-logistics", "signer-operator", "signer-second-life", "signer-recycler"):
        mount = _policy_mount(service)
        assert mount["type"] == "bind"
        assert mount["read_only"] is True
        assert mount["bind"]["create_host_path"] is False


def test_finalizer_rejects_policy_directory_without_replacing_it(tmp_path):
    output = tmp_path / "CarbonChainZKProductPolicyV2.json"
    output.mkdir()
    identities = tmp_path / "deployment-identities.json"
    identities.write_text(json.dumps({
        "chainId": 20261012,
        "zkVerifier": {
            "address": "0x1111111111111111111111111111111111111111",
            "runtimeKeccak": "0x711c5e871efb2975b56fb9b5543c439a0dca8601f882dd23c3604e2d46e40df9",
        },
    }), encoding="utf-8")
    env_output = tmp_path / "zk-policy.env"
    result = subprocess.run([
        sys.executable,
        str(ROOT / "deployment/scripts/finalize-zk-product-policy.py"),
        "--verifier", "0x1111111111111111111111111111111111111111",
        "--chain-id", "20261012",
        "--deployment-identities", str(identities),
        "--output", str(output),
        "--env-output", str(env_output),
    ], cwd=ROOT, capture_output=True, text=True, check=False)
    assert result.returncode != 0
    assert "not a regular file" in result.stderr + result.stdout
    assert output.is_dir()
    assert not env_output.exists()
