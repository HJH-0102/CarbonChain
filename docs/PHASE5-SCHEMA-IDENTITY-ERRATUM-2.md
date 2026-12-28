# Phase5 Schema Identity Erratum #2

APPLIED. Classification: PHASE5 ACCEPTANCE DEFECT. Phase2 schema files, digests, profiles, generators, migrations, canonicalization, Evidence Protocol, V4, ZK and deployment topology are unchanged.

The existing Phase5 `ACCEPTED_SCHEMAS` registry now binds Carbon, Lifecycle and Certificate to version 2 only. The stale lifecycle/certificate version-1 tuples were the export defect. The independent P5-E harness now checks the full manifest tuple against its externally pinned profile and checks the profile identities against the Phase2 public schemas. No v1 fallback exists. Historical vectors/bundles remain unchanged; a separate corrected conformance vector was generated.

| Schema | Version | Digest |
|---|---|---|
| cc-carbon-evidence | 2 | sha256:4c37700045a7e03fb6f14a5cb158b763f4e6d6cbf68dcff53f924c87a9f22aef |
| cc-lifecycle-evidence | 2 | sha256:1bbce4ac0c5349bed58ebfe08c76b373d4c5eaeb9e806369939c82b5c7c4e917 |
| cc-certificate-evidence | 2 | sha256:887f89a19997d9d4ac8b249d3986f68dcf97424b509f34f70e9d3af2e366da69 |

Historical production profile digest: `sha256:e03cab69cf1a977703363ed0dbabe484c598167f7213f91cca42d3a86e91c7f7`.

Corrected production profile digest: `sha256:5127a1e1244d7cff0c88c1b5a478de8d67f54a17286a97a67999c2ce9d7c431e`.

Profile and bundle formats remain v1. Profile hashing uses the unchanged `CarbonChain:VerifierTrustProfile:v1` domain and canonical bytes. New FULL contentDigest: `sha256:48893d52a1649ad8bf5e296d6a9f2fa3c728542d33d002ad75dc9419c4c1a34a`. New SELECTIVE contentDigest: `sha256:9df7648fa6f9599c6f87be65fcdf2cf61243b31822653fd47c9baa2da89f80c9`.

The corrected exporter was executed in memory inside the canonical API container using a PostgreSQL READ ONLY transaction followed by rollback; no API image, mounted source, or DB record was replaced for this re-export. It asserted equality with the historical P5-E manifest, items, signatures and AttestationSet. Historical files were not rewritten. New FULL/SELECTIVE artifacts are kept outside the source package in `.runtime/phase5-erratum2/` and the owner-only server archive `/opt/carbonchain-archive/phase5-schema-erratum2/`; FULL disclosure contains Evidence salts and must not be uploaded as source material.

Validation: 72 targeted tests PASS, including Phase2, Phase3, Phase5, certificate, ZK binding and release isolation/layout. Real Carbon/Lifecycle/Certificate builders each produced PREPARED v2 samples in disposable SQLite databases; fresh local test keys signed them through the normal attestation/finalization service and created closure intents. FULL and SELECTIVE exports passed independent offline cryptographic validation (no live anchor is claimed for offline samples). Version 1, wrong digest and unknown id are rejected for each family at both export and independent verification boundaries.

Corrected P5-E FULL/SELECTIVE and online verification PASS, V4 identity/anchor 4/4. The acceptance harness required the existing Web3 PoA extra-data middleware to read QBFT headers; this only corrects RPC decoding. Existing ZK remains VALID_COMPLIANT; verifier code and verifyProof 4/4. Dataset preflight confirms all three v2 identities, protected batteries 1, ordinary candidates 842, protected graph 57 objects. Production business data remains unchanged.

Clean tracked-source export: compose config PASS; API image and bundled frontend production build PASS; API import PASS with the documented frontend directory environment setting. The clean export regression suite passed 65 tests with one module skip because private historical P5-E FULL disclosure is deliberately excluded from the source package; the separate worktree ZK regression and live existing-proof preflight passed. Dead executable/config reference scan found zero matches in canonical backend/frontend/deployment entry paths.

Gitleaks 8.30.1 was installed with its official release checksum verified. Candidate scan had two reviewed non-secret matches: `docs/final-organization-signing-registry-report.md:11` (public key identifier) and `tests/test_zk_binding_erratum.py:133` (ephemeral test-key expression and dummy policy digest). Neither is a credential; no real secret was found. ZK public artifact JSON has no private key, salt, witness or private-input fields. No local .env/key/witness file is tracked. Reports redact scanner matches rather than publishing values.

Release commit identity is recorded in the final response and `.runtime/phase5-erratum2-release-validation.json`. Dataset rebuild can now resume, subject to the scoped deletion and pinned-fixture safety checkpoints.
