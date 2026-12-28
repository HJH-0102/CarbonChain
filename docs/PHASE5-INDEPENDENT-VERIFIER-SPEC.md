# CarbonChain Phase 5 P5-A Independent Verifier Specification

P5-A defines non-production verification artifacts only. It does not add an
API, database table, signer, relayer behavior, chain configuration, or CLI.
Phase 4 remains accepted and frozen.

## Frozen Dependencies

The verifier reuses Evidence Manifest v1, RFC8785/JCS (`rfc8785==0.1.4`),
`cc-merkle-rfc6962-v1`, EvidenceAssertion v1 EIP-712, Phase 3 key validity and
purpose/role policy, and AttestationSet Commitment v1. No alternative leaf,
tree, signature, or commitment algorithm is introduced.

## Trust Profile

`VerifierTrustProfileV1` is a public, non-secret registry snapshot. It binds
the production EIP-712 domain, chain identity, V4 contract/runtime identity,
validator addresses, organization identifiers, historical public signing-key
records, and accepted schema/profile digests.

Its digest is:

`SHA256(UTF8("CarbonChain:VerifierTrustProfile:v1") || 0x00 || JCS(profileWithoutDigest))`.

The profile contains no private key, password, JWT, RPC credential, or other
secret. The canonical schema is
`schemas/verifier-trust-profile-v1.schema.json`.

The official conformance profile is externally pinned: the profile's
self-digest is an integrity check, not the source of trust. Its chain values
are the frozen CarbonChain V4 production constants, while the organizations,
their `organizationType`, and historical signing-key records are the trusted
Phase 3 policy context. Deterministic conformance fixtures may use public test
organizations and public test keys; they never contain private material.
The authoritative organization classification currently supports
`manufacturer`, `supplier`, `logistics`, `operator`, `second_life`,
`recycler`, and `regulator`. A conformance fixture need not contain every
production organization type.

## Verification Bundle

`VerificationBundleV1` carries the immutable package identity, manifest and
manifest digest, current trust-profile digest, closure attestations, derived
attestation-set digest, and either complete evidence or a selective disclosure.

`FULL` includes every canonical evidence leaf and its salt. `SELECTIVE`
includes disclosed canonical leaf data, its salt, leaf index, tree size, and
the RFC6962 audit path. The path is checked against the manifest Merkle root
using the existing `backend.evidence.verification` implementation.

Bundle content digest is:

`SHA256(UTF8("CarbonChain:VerificationBundle:v1") || 0x00 || JCS(bundleWithoutContentDigest))`.

Closure assertions carry the exact EIP-712 assertion message, signature,
public key/address, key validity interval, purpose, and role. Policy is
derived from those signed fields and the trusted profile; free-form bundle
metadata is never policy authority when the trusted profile has the
authoritative registry record. In particular, `certificate.issue` requires a
trusted `organizationType` of `regulator` and a trusted key role of
`certificate_issuer`; regulator status is never inferred from a code naming
convention or a bundle field. Missing or contradictory signed policy context
is reported as `POLICY_CONTEXT_UNBOUND`.

## Result Model

`VerificationResultV1` has `VALID`, `INVALID`, and `INDETERMINATE` overall
states. It separately reports `bundle`, `manifest`, `evidenceIntegrity`,
`attestations`, `phase3Policy`, `attestationSet`, `chainIdentity`, and
`anchor` checks. Failure codes are carried as stable strings, including
malformed bundle, digest, proof, signature, key validity, policy, attestation
set, chain, and anchor failures defined by the P5-A design.

## Official Vectors

`protocol/test-vectors/evidence-v1.json` remains a historical Phase 1
protocol-primitive vector. The P5-A official bundle vector has its own
deterministic Phase2-compatible conformance manifest and evidence fixture,
including the frozen Carbon schema and profile digests. It contains the V4
production domain, public trust profile, public test key, signed
EvidenceAssertion, expected profile/bundle digests, and mutation inputs for
manifest, value, salt, signature, key, time, purpose, closure, trust-profile,
domain, and attestation-set negative cases. The production TrustProfile does
not accept the obsolete Phase 1 Carbon schema digest merely for test
compatibility.

The focused test module validates schema shape, repeatability, full and
selective bundles, proof mutations, EIP-712/key/purpose policy, historical
validity, AttestationSet ordering/mutations, and compatibility with the
existing Phase 1/3/4 vectors.
