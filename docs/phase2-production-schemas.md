# Phase 2 Production Evidence Schemas

## Status

Production Carbon/Lifecycle/Certificate schemas are now versioned as v2 and use `allow_unknown_paths=true` for dynamic concrete paths. Dynamic path and collection semantics are constrained by the separate EvidenceProfile layer documented in `docs/phase2-evidence-profiles.md`.

Artifacts:

- `protocol/schemas/cc-carbon-evidence-v2.json`
- `protocol/schemas/cc-lifecycle-evidence-v2.json`
- `protocol/schemas/cc-certificate-evidence-v2.json`

The frozen v1 conformance fixtures are not redefined.

## DESIGN CONFLICT: Dynamic Evidence Path Schema Expressiveness

**Frozen requirement**: Phase 1 schema validation rejects unknown paths and treats schema paths as a normalized, sorted set of exact RFC6901 paths. No wildcard, template, regex, or parameterized path semantics were added to that validator.

**Current implementation**: Carbon inputs contain dynamic `materials` keys, transport modes/legs, and optional nested activity structures in `backend/carbon_calculator.py`. Lifecycle records and certificate claims also contain variable business fields. Existing `SupplyChainRecord.private_data` is not a frozen Evidence Schema.

**Resolution**: Production schema v2 enumerates fixed core paths and permits unknown concrete paths. EvidenceProfile validates dynamic namespaces and member semantics before preparation. Wildcards/templates remain profile rules only and never appear in EvidenceItem paths.

**Impact**: A package is authoritative only after both generic schema validation and the selected active EvidenceProfile validation succeed.

**Previous options**:

1. Use a fixed, explicitly enumerated field catalog and represent each collection as a separate, independently identified EvidencePackage/Series.
2. Define a new versioned schema-path template extension in a later protocol phase.
3. Freeze a bounded production profile whose maximum collection cardinality and identifiers are explicitly part of the schema.

**Resolved recommendation**: Use the separate EvidenceProfile layer; do not alter the frozen protocol validator.

No wildcard semantics were added in Phase 2.
