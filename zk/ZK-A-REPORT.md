# CarbonChain ZK-A Report

## Result

ZK-A: PASS

This is an offline competition/research trusted setup. It is not a
production decentralized MPC ceremony and the policy is not a statutory or
legal threshold.

## Frozen Configuration

- Circuit ID: `cc-zk-carbon-intensity-lte-v1`
- Policy ID: `CC-ZK-CARBON-INTENSITY-LTE-25-v1`
- Path: `/results/carbon-intensity`
- Operator: `<=`
- Unit: `kgCO2e/kWh`
- Scale: `1000000`
- Threshold scaled: `25000000`
- Proof system: Groth16 over BN254
- Node: `v22.23.2`
- npm: `10.9.8`
- Circom compiler: `2.2.3` (embedded by npm package `circom2@0.2.23`)
- snarkjs: `0.7.6`
- circomlib: `2.0.5`
- circomlibjs: `0.1.7`
- Solidity compiler: `0.8.37+commit.f401782d.Emscripten.clang`

## Circuit Conformance

- `circom --inspect`: PASS; no underconstraint warning remained after the
  range and comparison decomposition was connected into constraints.
- Constraints: `1356`
- Public signals: `4`, in the frozen order commitment, manifestHi128,
  manifestLo128, thresholdScaled
- Private witness inputs: `2`
- `DOMAIN_FIELD`: `0x03b2abc0aa70ed1368809a42f35135af2a9c6a4648835e4daa8ff5d6e652b736`
- `PATH_FIELD`: `0x1906b8acf04287f0d9912fe2e09edc08dca7cc2e4e329fc129ac68a9183b6422`
- Reference commitment implementation: `scripts/commitment_reference.js`

## Test Vectors

- Real positive: PASS
- Boundary: PASS
- Above threshold witness rejection: PASS
- Commitment tamper: verification FAIL as expected
- Threshold tamper: verification FAIL as expected
- Manifest tamper: verification FAIL as expected
- 64-bit max/max: PASS
- valueScaled 2^64: witness rejected
- thresholdScaled 2^64: witness rejected
- reversed max/max-1 boundary: witness rejected

Proof size: `804` bytes (`artifacts/proof.json`)
Proof generation: `601 ms`
Verification: `490 ms`

## Trusted Setup

The power-15 BN254 Powers of Tau artifact is the recognized Hermez/iden3
phase-2 ceremony artifact documented by `phase2ceremony/VERIFY.md`.

- Source mirror used: `https://raw.githubusercontent.com/enricobottazzi/ZK-SBT/main/powersOfTau28_hez_final_15.ptau`
- Ceremony reference: `https://github.com/iden3/phase2ceremony`
- Power: `15`
- SHA256: `sha256:3ef2ecc5b75d687048cf2d59195119b42fb07c5af639c5f283d84bfa69829e7f`
- Published Blake2b512: `982372c867d229c236091f767e703253249a9b432c1710b4f326306bfa2428a17b06240359606cfe4d580b10a5a1f63fbed499527069c18ae17060472969ae6e`
- Groth16 phase-2 contributions: two local contribution steps, with entropy
  omitted from logs and artifacts.
- Final zkey verification: PASS

## Artifact SHA256

- Circuit source: `sha256:8e5e8ba6389732e354d75cda2a76cd339221b2534680b04b509462f3a5898023`
- R1CS: `sha256:d4cd0042897b6f758029099b7a06ac78d591d28cbec01fe88774e3f2f6656a4e`
- WASM: `sha256:d64547affc5fa4cdaa3c467a7d4dcef9a1278e87b607dfa8b57b1d33743319ce`
- Final zkey: `sha256:ddd61684b3ffcc41483335e1d1a70dc821c72639bbccbf9523b997cc8a48dc`
- Verification key: `sha256:7f43ba0bd9ef849cbf9769574c323043eaf2fccc5ebe3c629054a1803267762e`
- Solidity verifier: `sha256:e3c59b0f9a7be96df4df5a25309762e768410f4a785438a8cce0c2fbc4b2eec6`
- npm lockfile: `sha256:305a7c46aabf676a2b257afe91483fbe4137ccac1f2d093a3bd17da200752e08`

Solidity verifier bytecode hashes:

- Creation: `sha256:8de85c8fc6aee4d432ac6495b525c5a2a7215317cac0d2f8be70143661196c2a`
- Runtime: `sha256:d50a567c221061fb923f08f3c5d261a8c7e21798cfbd883b4e612ad311802f1e`

## Privacy and Scope Gates

- Private value in public artifacts: NO
- Private salt in public artifacts: NO
- Public output order/reference comparison: PASS
- Valid real and boundary witnesses pass `snarkjs wtns check`: PASS
- Witness and private inputs remain under `fixtures-private/` and are not
  part of the upload set.
- Production modified: NO
- V4 modified: NO
- ZK contract deployed: NO
