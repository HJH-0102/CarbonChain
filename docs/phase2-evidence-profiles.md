# Phase 2 Business Evidence Profiles

## 1. Boundary

`EvidenceSchema` remains the frozen protocol-level generic validator. It validates RFC6901 paths, value types, units, required fixed paths, canonicalization inputs and nullability.

`EvidenceProfile` is a separate versioned business-domain layer. It validates domain namespaces, stable identifiers, collection member completeness, profile metadata and cross-field semantics before generic package preparation. Profile templates are validation rules only; they are never stored as EvidenceItem paths.

## 2. Profile commitment

Each production package commits the selected profile as ordinary EvidenceItems:

- `/profile/id`
- `/profile/version`
- `/profile/digest`

Profile digest:

`SHA256(UTF8("CarbonChain:EvidenceProfile:v1") || 0x00 || JCS(normalized_profile_definition))`

This does not change Evidence Leaf, Merkle, Manifest or Schema Digest rules.

## 3. Production artifacts

| Domain | Schema | Schema digest | Profile | Profile digest |
|---|---|---|---|---|
| Carbon | `cc-carbon-evidence/2` | `sha256:4c37700045a7e03fb6f14a5cb158b763f4e6d6cbf68dcff53f924c87a9f22aef` | `cc-carbon-profile/1` | `sha256:fdca985c516d1693215821668156aa3364c17ae8fd912453245960374454954d` |
| Lifecycle | `cc-lifecycle-evidence/2` | `sha256:1bbce4ac0c5349bed58ebfe08c76b373d4c5eaeb9e806369939c82b5c7c4e917` | `cc-lifecycle-profile/1` | `sha256:ef93e1d2d989055e7a95a9cdaf86de6a194c1388b48fdd14f1aa106008247ba6` |
| Certificate | `cc-certificate-evidence/2` | `sha256:887f89a19997d9d4ac8b249d3986f68dcf97424b509f34f70e9d3af2e366da69` | `cc-certificate-profile/1` | `sha256:6a0579e67759edff2a51e4866f7a96cba13462ea48ac49b3b29b064fdf4b4975` |

## 4. Dynamic paths

Dynamic identifiers are concrete RFC6901 segments. `~` is encoded as `~0`, `/` as `~1`; NFC-normalized duplicate identifiers are rejected. Array position is never used as semantic order when a stable identifier exists. Transport order is committed through `/sequence`.

## 5. Domain validators

Implemented in `backend/evidence/profiles.py`:

- `CarbonEvidenceProfileValidator`
- `LifecycleEvidenceProfileValidator`
- `CertificateEvidenceProfileValidator`

The Carbon validator checks material and transport collection member completeness and canonical units. Lifecycle checks timestamp and responsibility profile rules. Certificate checks digest fields and projection metadata. All fail closed.

Production `EvidencePackage` rows for schema version 2 must bind an ACTIVE
`EvidenceProfile`. Preparation verifies the three committed profile leaves,
profile/schema compatibility, declared dynamic collection types and units,
and member completeness before generic EvidenceSchema validation. A missing,
inactive, cross-domain, forged, or partial profile fails closed and rolls back.

### Final domain rules

- Carbon requires `/calculation/rule-set-digest` as a lowercase
  `sha256:<64 hex>` digest. Every factor-consuming material commits
  `/activity/materials/<material_id>/factor/id`; the referenced factor snapshot
  must contain `value`, `unit`, and `version` under `/factors/<factor_id>/`.
  Inline material factor snapshots are rejected.
- Lifecycle responsibility-transfer packages use the `responsibility.transfer`
  stage code. They require both `/responsibility/from-organization-id` and
  `/responsibility/to-organization-id`, require distinct organizations, and
  require `/responsibility/organization-id` to equal the from organization.
  Phase 2 does not change owner state.
- Certificate packages require exactly one of `/certificate/issued-at` and
  `/certificate/planned-issued-at`; both and neither are rejected. Both use
  the frozen timestamp normalization rules.
- Certificate projected claims are committed as EvidenceItems at
  `/claims/carbon-intensity`, `/claims/methodology-id`,
  `/claims/methodology-version`, and `/claims/conformity-status`. The
  projection service compares them with the referenced Carbon Evidence and
  fails closed on mismatch.

Carbon dynamic namespaces are materials, transport legs, and factor snapshots;
material members require `mass`, `factor/value`, and `factor/unit`, while
transport members require `distance`, `mode`, and `sequence`. Identifiers are
concrete RFC6901 segments with NFC normalization and `~`/`/` escaping. Lifecycle
and certificate dynamic namespaces are constrained by their profile definitions.

## 6. Adapters

`backend/evidence/adapters.py` provides `CarbonEvidenceBuilder`, `LifecycleEvidenceBuilder`, and `CertificateEvidenceProjectionService`. They only create PREPARED packages. They do not sign, create outbox entries, change responsibility owner, submit transactions, or activate on-chain certificates.
