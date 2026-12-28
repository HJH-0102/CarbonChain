import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def _load(name):
    path = ROOT / "deployment/scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_public_runtime_overlay_and_fail_closed_validation(tmp_path):
    apply = _load("apply-public-runtime-config")
    validate = _load("validate-runtime-config")
    nl = "\n"
    env = tmp_path / ".env.cleanroom"
    env.write_text("POSTGRES_PASSWORD_FILE=secret\n", encoding="utf-8")
    deployment = tmp_path / "deployment-public.env"
    deployment.write_text(nl.join([
        "CARBONCHAIN_CHAIN_V4_TARGET_CONTRACT_ADDRESS=0x2222222222222222222222222222222222222222",
        "CARBONCHAIN_EVIDENCE_SIGNING_VERIFYING_CONTRACT=0x2222222222222222222222222222222222222222",
        "CARBONCHAIN_CHAIN_V4_RUNTIME_KECCAK=0x" + "22" * 32,
    ]) + nl, encoding="utf-8")
    policy = tmp_path / "CarbonChainZKProductPolicyV2.json"
    policy.write_text(json.dumps({
        "chainId": 20261012,
        "verifierContract": "0x1111111111111111111111111111111111111111",
        "verifierRuntimeKeccak": "0x711c5e871efb2975b56fb9b5543c439a0dca8601f882dd23c3604e2d46e40df9",
        "policyDigest": "sha256:placeholder",
    }), encoding="utf-8")
    digest = "sha256:" + __import__("hashlib").sha256(
        json.dumps({k: v for k, v in json.loads(policy.read_text()).items() if k != "policyDigest"},
                   sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    data = json.loads(policy.read_text())
    data["policyDigest"] = digest
    policy.write_text(json.dumps(data), encoding="utf-8")
    policy_env = tmp_path / "zk-policy.env"
    policy_env.write_text(nl.join([
        "CARBONCHAIN_ZK_BINDING_CHAIN_ID=20261012",
        "CARBONCHAIN_ZK_BINDING_VERIFIER=0x1111111111111111111111111111111111111111",
        f"CARBONCHAIN_ZK_BINDING_POLICY_DIGEST={digest}",
        "CARBONCHAIN_ZK_RUNTIME_KECCAK=0x711c5e871efb2975b56fb9b5543c439a0dca8601f882dd23c3604e2d46e40df9",
    ]) + nl, encoding="utf-8")
    apply.apply_overlay(env, [deployment, policy_env], policy)
    assert validate.validate(env, policy, ROOT / "zk/artifacts/CarbonChainZKProductSetupV2.json")["runtimeConfig"] == "VALID"
    env.write_text(env.read_text(encoding="utf-8").replace("0x2222222222222222222222222222222222222222", "0x" + "0" * 40), encoding="utf-8")
    try:
        validate.validate(env, policy, ROOT / "zk/artifacts/CarbonChainZKProductSetupV2.json")
    except ValueError as exc:
        assert "zero address" in str(exc)
    else:
        raise AssertionError("zero address was accepted")
