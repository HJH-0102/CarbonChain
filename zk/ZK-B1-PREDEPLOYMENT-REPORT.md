# CarbonChain ZK-B1 Predeployment Report

## Result

ZK-B1 offline predeployment work is complete. Production deployment and
signer image rollout were not performed.

The corrected signer validates the confidential Evidence leaf, exact Merkle
membership, exact decimal scaling, and the frozen six-input Poseidon
commitment before producing a public EIP-712 binding. The frozen ZK-A circuit,
R1CS, zkey, verification key, and setup were not changed.

## Source Membership

- package: `27e4d673-457c-432c-93b8-da74ca90c55e`
- path: `/results/carbon-intensity`
- manifest digest: `sha256:ad2bea25aba4b05af6128bef6dc21ed33925f466c2c58271a81bb2dc7dfa3067`
- manifest root: `sha256:3f8de576ccb6ab22c540a07d2859e70a8fa72ba627842252801c16b576bdf45a`
- source leaf hash: `sha256:55e59226cbe82782a152069ee76bab307a62ce47f0edec4e1fdb8738df0e3aea`
- leaf index: `42`
- tree size: `46`
- RFC6962 membership: PASS

The public membership artifact contains only the path, leaf hash, position,
tree size, and audit path. The source leaf and its salt remain local.

## Proof

- frozen circuit: `cc-zk-carbon-intensity-lte-v1`
- off-chain Groth16 verification: PASS
- proof artifact SHA256: `402feae2606134e4042863d8a462a75edf9c8f82e3062fd56de94cd6cade424`
- public signals artifact SHA256: `a7af16578aeb0f9edb80a11485b7432ded4480f5759ed597691af79d9b098525`
- public signal order: commitment, manifestHi128, manifestLo128, thresholdScaled

The real source value, scaled value, witness, and fresh ZK salt are absent
from this report and public artifacts.

## Signer Changes

- corrected endpoint source: `backend/zk_signer_endpoint.py`
- endpoint: `POST /v1/sign/zk-compliance-binding`
- source-to-commitment validation: PASS
- business key: allowed
- certificate issuer: forbidden
- focused tests: `8 passed`
- existing Phase3 signer regression tests: `22 passed`
- private fields logged: NO
- private fields persisted: NO

The old Phase3 EvidenceAttestation endpoint and typed-data semantics were not
changed.

## Gates

- P5-E modified: NO
- V4 modified: NO
- production signers modified: NO
- verifier deployment: NOT PERFORMED
- final policy: NOT CREATED
- binding signature: NOT CREATED
- ZK-C: NOT STARTED

## Remaining Environment Blocker

The local execution environment has no Docker CLI, so an offline signer image
could not be built or assigned an image ID. Canonical server access and the
server-side governance/deployment-key mechanism are also unavailable. No
private key was exported or substituted.
