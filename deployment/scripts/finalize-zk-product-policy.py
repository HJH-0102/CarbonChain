"""Bind setup-v2 public identity to a fresh verifier deployment."""
import argparse, hashlib, json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from backend.keccak_identity import canonical_keccak

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--verifier', required=True)
    p.add_argument('--chain-id', required=True, type=int)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--runtime-keccak')
    p.add_argument('--deployment-identities', type=Path)
    p.add_argument('--setup-manifest', type=Path,
                   default=Path('zk/artifacts/CarbonChainZKProductSetupV2.json'))
    p.add_argument('--env-output', type=Path, required=True)
    args = p.parse_args()
    address = args.verifier.lower()
    if not (address.startswith('0x') and len(address) == 42): raise SystemExit('invalid verifier address')
    manifest = json.loads(args.setup_manifest.read_text(encoding='utf-8'))
    try:
        expected_runtime = canonical_keccak(manifest.get('verifierRuntimeKeccak', ''))
    except (TypeError, ValueError) as exc:
        raise SystemExit('setup manifest has no valid verifier runtime identity') from exc
    observed_runtime = canonical_keccak(args.runtime_keccak) if args.runtime_keccak else None
    if args.deployment_identities:
        deployment = json.loads(args.deployment_identities.read_text(encoding='utf-8'))
        verifier = deployment.get('zkVerifier', {})
        deployed_address = str(verifier.get('address', '')).lower()
        if deployed_address and deployed_address != address:
            raise SystemExit('verifier address does not match deployment identities')
        try:
            observed_runtime = canonical_keccak(verifier.get('runtimeKeccak', ''))
        except (TypeError, ValueError) as exc:
            raise SystemExit('deployment identities have no valid verifier runtime identity') from exc
        if int(deployment.get('chainId', args.chain_id)) != args.chain_id:
            raise SystemExit('deployment chain id does not match policy chain id')
    if observed_runtime != expected_runtime:
        raise SystemExit('verifier runtime identity mismatch')
    policy = json.loads(Path('zk/artifacts/CarbonChainZKProductPolicyTemplateV2.json').read_text())
    policy.update({'chainId': args.chain_id, 'verifierContract': address, 'verifierRuntimeKeccak': expected_runtime})
    policy['policyDigest'] = 'sha256:' + hashlib.sha256(json.dumps({k:v for k,v in policy.items() if k != 'policyDigest'}, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if args.output.exists() and not args.output.is_file():
        raise SystemExit('policy output path exists but is not a regular file')
    args.output.write_text(json.dumps(policy, indent=2) + '\n')
    args.env_output.parent.mkdir(parents=True, exist_ok=True)
    args.env_output.write_text(
        "CARBONCHAIN_ZK_POLICY_FILE=/runtime/zk/CarbonChainZKProductPolicyV2.json\n"
        f"CARBONCHAIN_ZK_BINDING_POLICY_DIGEST={policy['policyDigest']}\n"
        f"CARBONCHAIN_ZK_BINDING_CHAIN_ID={args.chain_id}\n"
        f"CARBONCHAIN_ZK_BINDING_VERIFIER={address}\n"
        f"CARBONCHAIN_ZK_RUNTIME_KECCAK={expected_runtime}\n"
    )
    print(json.dumps({'policyDigest': policy['policyDigest'], 'verifier': address, 'chainId': args.chain_id}))
if __name__ == '__main__': main()
