import subprocess
import sys
from pathlib import Path

import yaml

from restricted_signer import RestrictedSigner


ROOT = Path(__file__).resolve().parents[1]


def test_finalizer_does_not_override_restricted_signer_policy_path():
    source = (ROOT / "deployment/scripts/finalize-zk-product-policy.py").read_text(encoding="utf-8")
    assert "CARBONCHAIN_SIGNING_POLICY" not in source


def test_provisioned_organization_policies_load_with_restricted_signer(tmp_path):
    runtime = tmp_path / ".runtime"
    public_dir = runtime / "besu-public"
    env_file = tmp_path / ".env.cleanroom"
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "deployment/scripts/provision-cleanroom.py"),
            "--root", str(runtime),
            "--public-dir", str(public_dir),
            "--env-output", str(env_file),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "password" not in result.stdout.lower()

    policies = {}
    for organization in (
        "ORG-REGULATOR", "ORG-SUPPLIER", "ORG-MANUFACTURER", "ORG-LOGISTICS",
        "ORG-OPERATOR", "ORG-SECOND-LIFE", "ORG-RECYCLER",
    ):
        policy_path = runtime / "signer-secrets" / organization / "policy.json"
        signer = RestrictedSigner.from_file(policy_path)
        registry = signer.public_registry()
        assert registry
        assert all(item["organization_id"] == organization for item in registry)
        policies[organization] = {
            operation
            for item in registry
            for operation in item["allowed_operations"]
        }

    assert {"evidence.assert", "handover.offer", "handover.accept", "zk.compliance.bind"} <= policies["ORG-MANUFACTURER"]
    assert {"certificate.issue", "certificate.status"} <= policies["ORG-REGULATOR"]


def test_signer_compose_policy_is_private_and_zk_policy_is_separate():
    compose = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
    for service, config in compose["services"].items():
        if not service.startswith("signer-"):
            continue
        assert config["environment"]["CARBONCHAIN_SIGNING_POLICY"] == "/run/secrets/policy.json"
        assert any(":/run/secrets:ro" in volume for volume in config["volumes"])
        policy_mounts = [volume for volume in config["volumes"]
                         if isinstance(volume, dict) and volume.get("target") == "/runtime/zk/CarbonChainZKProductPolicyV2.json"]
        assert len(policy_mounts) == 1
        assert policy_mounts[0]["type"] == "bind"
        assert policy_mounts[0]["read_only"] is True
        assert policy_mounts[0]["bind"]["create_host_path"] is False
        assert config["environment"]["CARBONCHAIN_SIGNING_POLICY"] != "/runtime/zk/CarbonChainZKProductPolicyV2.json"
