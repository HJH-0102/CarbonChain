# CarbonChain ZK-B Report

## Result

- ZK-B: PASS
- Classification: NONE
- Canonical server access: PASS
- Governance address: `0x7787c14F7443544ea50659498A5aC1b8d4a5e93C`
- ZK-A circuit, R1CS, zkey, VK, and ZK-B1 semantics: unchanged

## Deployment

- Signer image: `sha256:33c5ea7b4466ce4b1af326432c977086dbd1b6f7b51d4d7cdd728f6af36260ed`
- Signer regression: `30/30 PASS`
- Signer health: `7/7 PASS`
- Verifier address: `0xc6CAF55F0D40D32eA6A4CEF083222D945C363D1e`
- Deployment transaction: `0xfbea9261552b5db60086a45a50e30af7c0eebdf1cbfc67a07e8ab46e45f3d9b8`
- Deployment block: `4362`
- Receipt status: `1`
- Verifier runtime Keccak: `0xca15fd5cd99e1ed6d127a8a4143a2ca5cbd4b2ee5cb7c9a3b648537cca64daf1`
- Verifier code quorum: `4/4`

The verifier Solidity source and pinned compiler were unchanged. The deployment
artifact was rebuilt with EVM target `paris` because the Besu genesis is London
compatible and rejects Shanghai `PUSH0`; no verifier logic or VK constant changed.

## Acceptance

- Policy digest: `sha256:8edb20f5402b51087a20c80e877aba12bd7ee0cb673e0c83f817e903cd5b4a6c`
- Source leaf membership: `PASS`, index `42`, tree size `46`
- Real Groth16 proof: `PASS`
- Off-chain verification: `PASS`
- Binding organization/key: `ORG-MANUFACTURER / manufacturer-final-49dc2241`
- Binding: `PASS`
- Certificate issuer ZK binding: `FORBIDDEN` (`403`)
- Source V4 anchor quorum: `4/4`
- On-chain `verifyProof`: `true` on `4/4`
- Independent result: `VALID_COMPLIANT`

Tamper tests:

- Proof: `INVALID / ZK_PROOF_INVALID`
- Binding signature: `INVALID / ZK_BINDING_SIGNATURE_INVALID`
- Policy: `INVALID / ZK_POLICY_MISMATCH`

## Privacy And Scope

- Public artifact privacy: PASS
- Private source value in public ZK artifacts: NO
- Evidence salt in public ZK artifacts: NO
- ZK salt in public ZK artifacts: NO
- P5-E modified: NO
- V4 registry modified: NO
- Frontend modified: NO
- ZK-C: NOT STARTED

