"""Read-only Phase 5 VerificationBundle and production TrustProfile export."""
from __future__ import annotations

import copy
import hashlib
from datetime import timezone
from typing import Any, Iterable

from sqlalchemy.orm import Session
from eth_utils import keccak
from config import (
    CHAIN_EXPECTED_ID,
    CHAIN_V4_GENESIS_HASH,
    CHAIN_V4_RUNTIME_KECCAK,
    CHAIN_V4_TARGET_CONTRACT_ADDRESS,
    CHAIN_V4_TARGET_CHAIN_ID,
    CHAIN_V4_VALIDATOR_ADDRESSES,
    ZK_BINDING_VERIFIER,
    ZK_BINDING_POLICY_DIGEST,
    ZK_BINDING_CHAIN_ID,
    ZK_RUNTIME_KECCAK,
)

from models import (
    ChainAnchorIntent,
    ChainAnchorIntentAttestation,
    EvidenceAttestation,
    EvidenceItem,
    EvidencePackage,
    EvidenceProfile,
    EvidenceSchema,
    Organization,
    OrganizationSigningKey,
)
from phase4.attestation_set import attestation_leaf, attestation_set_digest, package_id_hash
from signing.evidence_typed_data import (
    EvidenceDomain,
    assertion_from_json,
    assertion_from_manifest,
    assertion_to_json,
    recover_evidence_assertion,
    text_hash,
    typed_data_digest,
    validate_public_key,
)

from .canonicalization import canonical_bytes
from .manifest import manifest_digest
from .merkle import encode_salt, generate_inclusion_proof, leaf_hash, merkle_root
from .normalization import normalize_protocol_value, validate_evidence_path


PROFILE_DOMAIN = "CarbonChain:VerifierTrustProfile:v1"
BUNDLE_DOMAIN = "CarbonChain:VerificationBundle:v1"
CONFORMANCE_PROFILE_DIGEST = "sha256:ab176331326c2cf0053338b52401d248d5174339712372fff5f88e5bbbeba320"

CHAIN_ID = CHAIN_V4_TARGET_CHAIN_ID or CHAIN_EXPECTED_ID
CONTRACT_ADDRESS = CHAIN_V4_TARGET_CONTRACT_ADDRESS or "0x83421baDcCBb17C20c9A115151C3dda7D153B03d"
GENESIS_HASH = CHAIN_V4_GENESIS_HASH or "0x5efe9f3a0fd57075cad149b800dc7e86ea8915d8cb5ea7b78e1e31cfe3b49bc8"
RUNTIME_KECCAK = CHAIN_V4_RUNTIME_KECCAK or "0x2fa8f64a7dd639886d621d841b92abcd43ee477e19c5e1d5c7e9d99245137788"
VALIDATORS = CHAIN_V4_VALIDATOR_ADDRESSES or (
    "0x476c778ba9a343a21186653b3018fb4d0203c2ad",
    "0xa876b85ba7f38bff12a824b4c8578c124aec63fd",
    "0xb046a34eb5a961be28faa149f8e5dcd41d97e97b",
    "0xf22a5ff69076538aa15cdb39ee4e6f438c8603e3",
)
ORGANIZATION_TYPES = frozenset({
    "manufacturer", "supplier", "logistics", "operator", "second_life",
    "recycler", "regulator",
})

ACCEPTED_SCHEMAS = (
    ("cc-carbon-evidence", "2", "sha256:4c37700045a7e03fb6f14a5cb158b763f4e6d6cbf68dcff53f924c87a9f22aef"),
    ("cc-lifecycle-evidence", "2", "sha256:1bbce4ac0c5349bed58ebfe08c76b373d4c5eaeb9e806369939c82b5c7c4e917"),
    ("cc-certificate-evidence", "2", "sha256:887f89a19997d9d4ac8b249d3986f68dcf97424b509f34f70e9d3af2e366da69"),
)
ACCEPTED_PROFILES = (
    ("cc-carbon-profile", "1", "sha256:fdca985c516d1693215821668156aa3364c17ae8fd912453245960374454954d"),
    ("cc-lifecycle-profile", "1", "sha256:ef93e1d2d989055e7a95a9cdaf86de6a194c1388b48fdd14f1aa106008247ba6"),
    ("cc-certificate-profile", "1", "sha256:6a0579e67759edff2a51e4866f7a96cba13462ea48ac49b3b29b064fdf4b4975"),
)


class VerificationExportError(RuntimeError):
    """Persisted state cannot be exported without violating the frozen protocol."""


def _digest(domain: str, value: dict[str, Any]) -> str:
    payload = domain.encode("utf-8") + b"\x00" + canonical_bytes(value)
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _instant(value) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _protocol_item(row: EvidenceItem) -> dict[str, Any]:
    if row.salt is None or row.leaf_index is None or row.leaf_hash is None:
        raise VerificationExportError("immutable evidence item is incomplete")
    item: dict[str, Any] = {
        "value_type": row.value_type,
        "value": None if row.value_is_null else row.value_text,
    }
    if row.unit is not None:
        item["unit"] = row.unit
    item["provenance"] = copy.deepcopy(row.provenance_json)
    return {
        "protocol": "cc-evidence-leaf",
        "version": "1",
        "path": validate_evidence_path(row.path),
        "item": normalize_protocol_value(item),
        "salt": encode_salt(bytes(row.salt)),
    }


def production_trust_profile(db: Session) -> dict[str, Any]:
    """Build a deterministic public snapshot from the Phase 3 registry."""
    organizations = []
    organization_by_id = {}
    for organization in db.query(Organization).order_by(Organization.code).all():
        if organization.organization_type not in ORGANIZATION_TYPES:
            raise VerificationExportError(
                f"unsupported organization type for {organization.code}: {organization.organization_type}"
            )
        organizations.append({
            "organizationCode": organization.code,
            "organizationIdHash": "0x" + text_hash(organization.code).hex(),
            "organizationType": organization.organization_type,
        })
        organization_by_id[organization.id] = organization

    keys = []
    for key in db.query(OrganizationSigningKey).order_by(
        OrganizationSigningKey.organization_id, OrganizationSigningKey.key_id
    ).all():
        organization = organization_by_id.get(key.organization_id)
        if organization is None:
            raise VerificationExportError(f"signing key {key.key_id} has no trusted organization")
        if key.ethereum_address is None or key.public_key is None:
            raise VerificationExportError(f"signing key {key.key_id} lacks public verification material")
        address = bytes(key.ethereum_address)
        public_key = bytes(key.public_key)
        validate_public_key(public_key, address)
        if key.status not in {"PENDING", "ACTIVE", "RETIRED", "REVOKED"}:
            raise VerificationExportError(f"signing key {key.key_id} has unsupported status")
        if key.key_role not in {"business", "certificate_issuer"}:
            raise VerificationExportError(f"signing key {key.key_id} has unsupported role")
        keys.append({
            "keyId": key.key_id,
            "organizationCode": organization.code,
            "role": key.key_role,
            "address": "0x" + address.hex(),
            "publicKey": "0x" + public_key.hex(),
            "status": key.status,
            "validFrom": _instant(key.valid_from),
            "validUntil": _instant(key.valid_until),
            "activatedAt": _instant(key.activated_at),
            "revokedAt": _instant(key.revoked_at),
            "revocationEffectiveAt": _instant(key.revocation_effective_at),
        })

    profile: dict[str, Any] = {
        "protocol": PROFILE_DOMAIN,
        "eip712Domain": {
            "name": "CarbonChain Evidence Protocol",
            "version": "1",
            "chainId": CHAIN_ID,
            "verifyingContract": CONTRACT_ADDRESS,
        },
        "chain": {
            "chainId": CHAIN_ID,
            "genesisHash": GENESIS_HASH,
            "contractAddress": CONTRACT_ADDRESS,
            "runtimeKeccak": RUNTIME_KECCAK,
            "validators": list(VALIDATORS),
        },
        "organizations": organizations,
        "signingKeys": keys,
        "acceptedSchemas": [
            {"schemaId": schema_id, "schemaVersion": version, "digest": digest}
            for schema_id, version, digest in ACCEPTED_SCHEMAS
        ],
        "acceptedProfiles": [
            {"profileId": profile_id, "profileVersion": version, "digest": digest}
            for profile_id, version, digest in ACCEPTED_PROFILES
        ],
    }
    if ZK_BINDING_VERIFIER and ZK_BINDING_POLICY_DIGEST and ZK_RUNTIME_KECCAK:
        profile["verificationPolicy"] = {
            "verifierAddress": ZK_BINDING_VERIFIER,
            "verifierRuntimeKeccak": ZK_RUNTIME_KECCAK,
            "policyDigest": ZK_BINDING_POLICY_DIGEST,
            "chainId": ZK_BINDING_CHAIN_ID or CHAIN_ID,
            "thresholdScaled": 25000000,
            "scale": 1000000,
            "chainQuorum": 3,
            "zkQuorum": 4,
        }
    profile["trustProfileDigest"] = _digest(PROFILE_DOMAIN, profile)
    return profile


def _closure_attestations(
    db: Session, package: EvidencePackage, intent: ChainAnchorIntent
) -> tuple[list[dict[str, Any]], list[tuple[bytes, bytes]]]:
    snapshots = db.query(ChainAnchorIntentAttestation).filter_by(intent_id=intent.id).all()
    if len(snapshots) != int(intent.attestation_count) or not snapshots:
        raise VerificationExportError("immutable closure snapshot is incomplete")

    exported = []
    commitment_members = []
    for snapshot in snapshots:
        attestation = db.get(EvidenceAttestation, snapshot.attestation_id)
        if attestation is None or attestation.package_id != package.package_id:
            raise VerificationExportError("closure snapshot references an invalid attestation")
        organization = db.get(Organization, attestation.organization_id)
        key = db.get(OrganizationSigningKey, attestation.signing_key_id)
        if organization is None or key is None or key.organization_id != organization.id:
            raise VerificationExportError("attestation registry provenance is incomplete")
        if key.ethereum_address is None or key.public_key is None:
            raise VerificationExportError("attestation key lacks public verification material")

        assertion = copy.deepcopy(attestation.assertion_json)
        parsed_assertion = assertion_from_json(assertion)
        domain = EvidenceDomain(CHAIN_ID, CONTRACT_ADDRESS)
        if attestation.eip712_domain_json != domain.as_dict():
            raise VerificationExportError("attestation is outside the frozen production EIP712 domain")
        expected = assertion_from_manifest(
            manifest=package.manifest_json,
            manifest_digest=package.manifest_digest,
            organization_code=organization.code,
            key_id=key.key_id,
            purpose=attestation.purpose,
            signed_at=int(attestation.signed_at.replace(tzinfo=attestation.signed_at.tzinfo or timezone.utc).timestamp()),
            deadline=int(attestation.deadline.replace(tzinfo=attestation.deadline.tzinfo or timezone.utc).timestamp()),
            nonce=bytes(attestation.nonce),
        )
        if assertion_to_json(expected) != assertion or typed_data_digest(domain, parsed_assertion) != bytes(attestation.typed_data_digest):
            raise VerificationExportError("persisted attestation assertion digest is inconsistent")
        recovered = recover_evidence_assertion(domain, parsed_assertion, bytes(attestation.signature))
        if bytes.fromhex(recovered[2:]) != bytes(attestation.recovered_address):
            raise VerificationExportError("persisted attestation signature is inconsistent")
        validate_public_key(bytes(key.public_key), bytes(key.ethereum_address))
        if bytes(key.ethereum_address) != bytes(attestation.recovered_address):
            raise VerificationExportError("attestation signer does not match registry key")
        if bytes(snapshot.assertion_digest) != bytes(attestation.typed_data_digest):
            raise VerificationExportError("closure snapshot assertion digest is inconsistent")
        if (bytes(snapshot.signature_hash) != keccak(bytes(attestation.signature))
                or bytes(snapshot.attestation_leaf) != attestation_leaf(
                    bytes(attestation.typed_data_digest), bytes(attestation.signature)
                )):
            raise VerificationExportError("closure snapshot attestation leaf is inconsistent")

        exported.append({
            "organizationCode": organization.code,
            "keyId": key.key_id,
            "role": key.key_role,
            "purpose": attestation.purpose,
            "address": "0x" + bytes(attestation.recovered_address).hex(),
            "publicKey": "0x" + bytes(key.public_key).hex(),
            "status": key.status,
            "validFrom": _instant(key.valid_from),
            "validUntil": _instant(key.valid_until),
            "signedAt": int(parsed_assertion["signedAt"]),
            "deadline": int(parsed_assertion["deadline"]),
            "nonce": "0x" + bytes(attestation.nonce).hex(),
            "assertion": assertion,
            "assertionDigest": "0x" + bytes(attestation.typed_data_digest).hex(),
            "signature": "0x" + bytes(attestation.signature).hex(),
        })
        commitment_members.append((bytes(attestation.typed_data_digest), bytes(attestation.signature)))

    exported.sort(key=lambda value: (value["assertionDigest"], value["signature"]))
    return exported, commitment_members


def export_verification_bundle(
    db: Session, package_id: str, *, mode: str = "FULL", paths: Iterable[str] | None = None
) -> dict[str, Any]:
    """Export one finalized immutable package without mutating persistence."""
    package = db.get(EvidencePackage, package_id)
    if package is None:
        raise VerificationExportError("EvidencePackage does not exist")
    if package.status not in {"FINALIZED", "SUPERSEDED"}:
        raise VerificationExportError(f"EvidencePackage cannot be exported from {package.status}")
    if not package.manifest_json or package.manifest_digest is None or package.merkle_root is None:
        raise VerificationExportError("EvidencePackage immutable manifest is incomplete")

    manifest = copy.deepcopy(package.manifest_json)
    digest = manifest_digest(manifest)
    if digest != "sha256:" + bytes(package.manifest_digest).hex():
        raise VerificationExportError("persisted manifest digest mismatch")
    if manifest["package_id"] != package.package_id or manifest["evidence"]["version"] != package.evidence_version:
        raise VerificationExportError("persisted manifest package identity mismatch")
    schema = db.get(EvidenceSchema, package.evidence_schema_fk)
    accepted_schemas = {(item[0], item[1], item[2]) for item in ACCEPTED_SCHEMAS}
    manifest_schema = manifest.get("schema", {})
    if (schema is None or (
        manifest_schema.get("id"), manifest_schema.get("version"),
        manifest_schema.get("digest"),
    ) not in accepted_schemas or manifest_schema.get("digest") != "sha256:" + bytes(schema.schema_digest).hex()):
        raise VerificationExportError("EvidencePackage schema is not accepted by the production TrustProfile")
    profile = db.get(EvidenceProfile, package.evidence_profile_fk) if package.evidence_profile_fk else None
    accepted_profiles = {(item[0], item[1], item[2]) for item in ACCEPTED_PROFILES}
    if (profile is None or (
        profile.profile_id, profile.profile_version, "sha256:" + bytes(profile.profile_digest).hex(),
    ) not in accepted_profiles):
        raise VerificationExportError("EvidencePackage profile is not accepted by the production TrustProfile")

    rows = db.query(EvidenceItem).filter_by(package_id=package.package_id).all()
    if not rows:
        raise VerificationExportError("EvidencePackage has no immutable evidence items")
    by_path = {row.path: row for row in rows}
    if len(by_path) != len(rows):
        raise VerificationExportError("EvidencePackage contains duplicate evidence paths")
    items = [_protocol_item(row) for row in rows]
    items.sort(key=lambda value: value["path"].encode("utf-8"))
    for index, item in enumerate(items):
        row = by_path[item["path"]]
        if row.leaf_index != index or bytes(row.leaf_hash) != leaf_hash(item["path"], item["item"], item["salt"]):
            raise VerificationExportError("persisted evidence leaf is inconsistent")
    root = merkle_root(items)
    if root != bytes(package.merkle_root) or manifest["merkle"] != {
        "scheme": "cc-merkle-rfc6962-v1", "hash_algorithm": "sha-256",
        "root": "sha256:" + root.hex(), "leaf_count": len(items),
    }:
        raise VerificationExportError("persisted Merkle commitment mismatch")

    intent = db.query(ChainAnchorIntent).filter_by(package_id=package.package_id).one_or_none()
    if intent is None:
        raise VerificationExportError("EvidencePackage has no immutable Phase4 closure snapshot")
    if (bytes(intent.package_id_hash) != package_id_hash(package.package_id)
            or bytes(intent.manifest_digest) != bytes(package.manifest_digest)
            or int(intent.evidence_version) != package.evidence_version):
        raise VerificationExportError("Phase4 intent does not match immutable package")
    attestations, commitment_members = _closure_attestations(db, package, intent)
    calculated_set = attestation_set_digest(
        package_id_hash(package.package_id), bytes(package.manifest_digest),
        package.evidence_version, commitment_members,
    )
    if calculated_set != bytes(intent.attestation_set_digest):
        raise VerificationExportError("persisted AttestationSet commitment mismatch")

    profile = production_trust_profile(db)
    bundle: dict[str, Any] = {
        "protocol": BUNDLE_DOMAIN,
        "bundleVersion": "1",
        "bundleMode": mode,
        "trustProfileDigest": profile["trustProfileDigest"],
        "packageId": package.package_id,
        "packageIdHash": "0x" + package_id_hash(package.package_id).hex(),
        "evidenceVersion": package.evidence_version,
        "manifest": manifest,
        "manifestDigest": digest,
        "attestations": attestations,
        "attestationCount": len(attestations),
        "attestationSetDigest": "0x" + calculated_set.hex(),
    }
    if mode == "FULL":
        if paths:
            raise VerificationExportError("FULL export does not accept selective paths")
        bundle["evidenceItems"] = items
    elif mode == "SELECTIVE":
        requested = sorted(set(paths or ()), key=lambda value: value.encode("utf-8"))
        if not requested:
            raise VerificationExportError("SELECTIVE export requires at least one evidence path")
        missing = [path for path in requested if path not in by_path]
        if missing:
            raise VerificationExportError(f"evidence path does not exist: {missing[0]}")
        bundle["disclosures"] = [{
            "path": path,
            "item": items[by_path[path].leaf_index]["item"],
            "salt": items[by_path[path].leaf_index]["salt"],
            "leafIndex": by_path[path].leaf_index,
            "treeSize": len(items),
            "auditPath": generate_inclusion_proof(items, by_path[path].leaf_index),
        } for path in requested]
    else:
        raise VerificationExportError("bundle mode must be FULL or SELECTIVE")
    bundle["contentDigest"] = _digest(BUNDLE_DOMAIN, bundle)
    return bundle


__all__ = [
    "CONFORMANCE_PROFILE_DIGEST",
    "VerificationExportError",
    "export_verification_bundle",
    "production_trust_profile",
]
