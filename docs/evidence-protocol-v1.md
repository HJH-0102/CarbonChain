# CarbonChain Evidence Protocol v1

## 1. Protocol Scope

Evidence Protocol v1 defines deterministic semantic normalization, RFC 8785 JSON Canonicalization Scheme (JCS), evidence schema validation, salted evidence leaves, RFC 6962-style Merkle trees, manifests, manifest digests, selective disclosure proofs, and reference verification.

It is a pure protocol core. It does not modify the current CarbonChain database, API, signer, certificate workflow, Besu network, or `CarbonPassportRegistryV3`.

## 2. Terminology

- **Evidence Item**: a JSON Pointer path, typed business value, unit where applicable, provenance, and a 32-byte salt.
- **Evidence Leaf**: the protocol object committed by `SHA-256(0x00 || JCS(leaf))`.
- **Manifest**: the package-level description of subject, operation, schema, canonicalization scheme, Merkle root and evidence series.
- **Disclosure**: a manifest plus selected evidence items and audit paths.

## 3. Semantic Normalization

Semantic normalization is separate from JCS. It converts equivalent protocol representations to one value before serialization:

- all protocol strings use Unicode NFC and UTF-8;
- no implicit trim, case conversion, or whitespace collapse;
- decimal and integer business values are strings;
- decimal output is a finite base-10 string without redundant trailing zeroes;
- integer output has no exponent, plus sign, or leading zero;
- booleans are exactly `"true"` or `"false"`;
- timestamps are timezone-aware and become `YYYY-MM-DDTHH:MM:SS.sssZ`;
- timestamps containing precision finer than milliseconds are rejected, not truncated or rounded;
- SHA-256 text is `sha256:` plus 64 lowercase hexadecimal characters;
- Evidence Paths use non-root RFC 6901 JSON Pointer syntax;
- unsupported units are rejected rather than guessed.

Floats, NaN, Infinity, naive timestamps, invalid escapes, unsupported units, invalid digests and ambiguous values fail closed.

## 4. Canonicalization

The scheme name is `cc-evidence-c14n-v1`. The fixed pipeline is:

```text
semantic normalization -> RFC 8785 JCS -> UTF-8 bytes
```

Python uses the pinned `rfc8785==0.1.4` implementation. The independent TypeScript implementation uses the pinned `canonicalize==5.1.0` implementation. The canonical UTF-8 bytes are part of the official vectors, not only their hashes.

## 5. Evidence Schema

Schema definitions contain `id`, `version`, `allow_unknown_paths`, and path definitions with `path`, `required`, `value_type`, `canonical_unit`, and `nullable`. Phase 1 includes fixtures for:

- `cc-carbon-evidence / 1`;
- `cc-lifecycle-evidence / 1`;
- `cc-certificate-evidence / 1`.

Unknown paths are rejected by default. Duplicate paths, missing required paths, wrong value types, invalid paths, null violations and unit mismatches are rejected. Schema digest is:

Path definitions are semantically set-like. Before schema JCS and schema digest, each path is NFC-normalized and the definitions are sorted by normalized path UTF-8 byte order. Therefore input array order does not affect the normalized schema or schema digest. Production EvidenceItem v1 requires a `provenance` object; missing provenance is rejected.

```text
SHA-256(UTF8("CarbonChain:EvidenceSchema:v1") || 0x00 || JCS(normalized_schema_definition))
```

## 6. Evidence Leaf

The leaf protocol object is:

```json
{
  "protocol": "cc-evidence-leaf",
  "version": "1",
  "path": "/activity/electricity/manufacturing",
  "item": {
    "value_type": "decimal",
    "value": "2200",
    "unit": "kWh",
    "provenance": { "source_type": "manual", "source_id": "MES-001", "producer_organization_id": "ORG-MANUFACTURER", "captured_at": "2026-10-11T03:20:00.000Z" }
  },
  "salt": "<base64url-without-padding>"
}
```

The leaf hash is `SHA-256(0x00 || UTF8(JCS(normalized_leaf)))`. A salt is exactly 32 cryptographically secure random bytes in production and may be fixed only in deterministic test vectors.

## 7. Salt

Salt is Base64URL without padding in protocol JSON. Salt reuse is not accepted as a production practice; the pure Phase 1 API validates size and encoding, while a future business integration must enforce uniqueness in its storage boundary.

## 8. Merkle Tree

The scheme is `cc-merkle-rfc6962-v1`. Evidence items are sorted by NFC path UTF-8 bytes. Leaves use the leaf hash above. Internal nodes use:

```text
SHA-256(0x01 || left_hash || right_hash)
```

For more than one leaf, the split is the largest power of two strictly less than the tree size. The tree does not duplicate the last leaf, sort hashes, or use commutative child ordering. Empty trees are unsupported.

## 9. Manifest

Manifest v1 contains exactly the frozen fields: protocol, version, package, subject, operation, evidence series/version, schema, canonicalization, Merkle descriptor, and `prepared_at`. It contains no signer, signature, disclosure policy, transaction hash, block number, receipt, or chain status.

`package_id` identifies one immutable concrete EvidencePackage version. `series_id` identifies the stable evidence series. Version 1 requires `previous_manifest_digest: null`; a later evidence version requires a new `package_id`, the same `series_id`, and a previous manifest digest. Phase 1 validates this relation but does not perform database series lookup.

## 10. Manifest Digest

Manifest digest is:

```text
SHA-256(UTF8("CarbonChain:EvidenceManifest:v1") || 0x00 || UTF8(JCS(normalized_manifest)))
```

The result is represented as `sha256:<64 lowercase hex>`.

## 11. Disclosure

The disclosure primitive returns the manifest and selected paths, including each item, salt, leaf index, tree size, and audit path. No RBAC or disclosure policy is implemented in Phase 1.

## 12. Verification

The Python reference verifier checks manifest validity and digest, reconstructs each disclosed leaf, validates its Merkle inclusion proof, checks the tree size, and compares the reconstructed root to the manifest root. It does not verify EIP-712 signatures or blockchain state.

## 13. Versioning

Protocol names and domain-separation strings are versioned. A protocol change must create a new version or scheme name; it must not silently alter the meaning of v1 vectors.

## 14. Security Boundaries

The protocol fails closed for ambiguous numeric input, invalid timestamps, unknown schema paths, duplicate paths, malformed digests, invalid salts, unordered tree semantics, and invalid proofs. It uses a domain byte for schema and manifest digests and explicit leaf/node prefixes for Merkle hashing.

## 15. What this protocol does NOT prove

Merkle commitment plus a later signature cannot prove that a real-world source measurement is true. The protocol proves commitment integrity, disclosure inclusion, and manifest integrity. Source authenticity and organization signatures are separate later layers.

This document does not claim absolute trust, impossibility of forgery, full decentralization, proof of real-world truth, zero trust, or complete privacy.

## 16. Test Vector Process

The official vectors are generated by the Python reference implementation in `protocol/generate_vectors.py`, then consumed by an independent TypeScript implementation under `frontend-v2/src/verification/reference/evidence.ts`. Vectors include human-readable input, normalized/canonical JSON, canonical UTF-8 hex, schema digest, leaf hashes, Merkle roots, proofs and manifest digest. Official Merkle sizes are 1, 2, 3, 4, 5, 7, 8 and 9. The frozen file is `protocol/test-vectors/evidence-v1.json`.
