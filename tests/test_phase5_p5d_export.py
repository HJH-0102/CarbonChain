"""Focused P5-D-lite persisted VerificationBundle export acceptance."""
from __future__ import annotations

import copy
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from eth_account import Account
from jsonschema import Draft202012Validator
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from backend.evidence.canonicalization import canonical_bytes
from backend.evidence.manifest import manifest_digest
from backend.evidence.merkle import encode_salt, leaf_hash, merkle_root
from backend.evidence.verification import verify_disclosure_integrity
from backend.evidence.verification_bundle import (
    ACCEPTED_PROFILES,
    ACCEPTED_SCHEMAS,
    CHAIN_ID,
    CONFORMANCE_PROFILE_DIGEST,
    CONTRACT_ADDRESS,
    GENESIS_HASH,
    ORGANIZATION_TYPES,
    RUNTIME_KECCAK,
    VALIDATORS,
    VerificationExportError,
    export_verification_bundle,
    production_trust_profile,
)
from backend.signing.evidence_typed_data import (
    EvidenceDomain,
    assertion_from_json,
    assertion_from_manifest,
    assertion_to_json,
    sign_evidence_assertion,
    typed_data_digest,
)
from models import (
    Base,
    ChainAnchorIntent,
    ChainAnchorIntentAttestation,
    EvidenceAttestation,
    EvidenceAttestationRequirement,
    EvidenceItem,
    EvidencePackage,
    EvidenceProfile,
    EvidenceSchema,
    EvidenceSeries,
    Organization,
    OrganizationSigningKey,
)
from phase4.attestation_set import attestation_leaf, attestation_set_digest, package_id_hash


ROOT = Path(__file__).resolve().parents[1]
UTC = timezone.utc
ORG_TYPES = (
    "manufacturer", "supplier", "logistics", "operator", "second_life",
    "recycler", "regulator",
)


@pytest.fixture()
def db(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'p5d.db'}")

    @event.listens_for(engine, "connect")
    def _foreign_keys(connection, _record):
        connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _schema(name: str) -> dict:
    return json.loads((ROOT / "schemas" / name).read_text())


def _digest(domain: str, value: dict) -> str:
    return "sha256:" + hashlib.sha256(
        domain.encode() + b"\x00" + canonical_bytes(value)
    ).hexdigest()


def _persist_finalized_fixture(db) -> tuple[str, str, str]:
    organizations = []
    for index, organization_type in enumerate(ORG_TYPES):
        organization = Organization(
            id=str(uuid.uuid4()), code=f"ORG-{organization_type.upper().replace('_', '-')}",
            name=f"P5-D {organization_type}", organization_type=organization_type,
            status="ACTIVE",
        )
        organizations.append(organization)
        db.add(organization)
    db.flush()

    account = Account.from_key(bytes.fromhex("11" * 32))
    key = OrganizationSigningKey(
        id=str(uuid.uuid4()), organization_id=organizations[0].id,
        key_id="p5d-manufacturer-key-001",
        ethereum_address=bytes.fromhex(account.address[2:]),
        public_key=b"\x04" + account._key_obj.public_key.to_bytes(),
        fingerprint="p5d-" + uuid.uuid4().hex,
        key_role="business", algorithm="secp256k1", curve="secp256k1",
        status="RETIRED", valid_from=datetime(2026, 1, 1, tzinfo=UTC),
        valid_until=datetime(2027, 1, 1, tzinfo=UTC),
        activated_at=datetime(2026, 1, 1, tzinfo=UTC),
        retired_at=datetime(2026, 11, 1, tzinfo=UTC),
    )
    db.add(key)

    series = EvidenceSeries(
        series_id=str(uuid.uuid4()), subject_type="battery", subject_id="BAT-P5D-001",
        operation_id="OP-P5D-001", operation_type="carbon.calculation",
    )
    schema = EvidenceSchema(
        id=str(uuid.uuid4()), schema_id="cc-carbon-evidence", schema_version="2",
        definition_json={}, schema_digest=bytes.fromhex(ACCEPTED_SCHEMAS[0][2][7:]),
        status="ACTIVE",
    )
    profile = EvidenceProfile(
        id=str(uuid.uuid4()), profile_id="cc-carbon-profile", profile_version="1",
        schema_id=schema.schema_id, schema_version=schema.schema_version,
        definition_json={}, profile_digest=bytes.fromhex(ACCEPTED_PROFILES[0][2][7:]),
        status="ACTIVE",
    )
    db.add_all([series, schema, profile])
    db.flush()

    package_id = str(uuid.uuid4())
    salts = (bytes.fromhex("22" * 32), bytes.fromhex("33" * 32))
    item_values = (
        ("/activity/electricity", "decimal", "125.50", "kWh"),
        ("/profile/digest", "string", ACCEPTED_PROFILES[0][2], None),
    )
    rows = []
    leaves = []
    provenance = {
        "source_type": "manual", "source_id": "P5D-FIXTURE",
        "producer_organization_id": organizations[0].code,
        "captured_at": "2026-10-13T00:00:00Z",
    }
    for index, ((path, value_type, value, unit), salt) in enumerate(zip(item_values, salts)):
        item = {"value_type": value_type, "value": value, "provenance": provenance}
        if unit is not None:
            item["unit"] = unit
        leaves.append({
            "protocol": "cc-evidence-leaf", "version": "1", "path": path,
            "item": item, "salt": encode_salt(salt),
        })
        rows.append(EvidenceItem(
            id=str(uuid.uuid4()), package_id=package_id, path=path,
            value_type=value_type, value_text=value, value_is_null=False, unit=unit,
            provenance_json=copy.deepcopy(provenance), salt=salt,
            leaf_hash=leaf_hash(path, item, salt), leaf_index=index,
        ))
    root = merkle_root(leaves)
    manifest = {
        "protocol": "cc-evidence-manifest", "version": "1", "package_id": package_id,
        "subject": {"type": series.subject_type, "id": series.subject_id},
        "operation": {"id": series.operation_id, "type": series.operation_type},
        "evidence": {"series_id": series.series_id, "version": 1,
                     "previous_manifest_digest": None},
        "schema": {"id": schema.schema_id, "version": schema.schema_version,
                   "digest": ACCEPTED_SCHEMAS[0][2]},
        "canonicalization": {"scheme": "cc-evidence-c14n-v1"},
        "merkle": {"scheme": "cc-merkle-rfc6962-v1", "hash_algorithm": "sha-256",
                   "root": "sha256:" + root.hex(), "leaf_count": len(leaves)},
        "prepared_at": "2026-10-13T00:00:00.000Z",
    }
    manifest_hash = bytes.fromhex(manifest_digest(manifest)[7:])
    package = EvidencePackage(
        package_id=package_id, series_id=series.series_id, evidence_version=1,
        evidence_schema_fk=schema.id, evidence_profile_fk=profile.id,
        origin_organization_id=organizations[0].id,
        canonicalization_scheme="cc-evidence-c14n-v1",
        merkle_scheme="cc-merkle-rfc6962-v1", leaf_count=len(leaves),
        merkle_root=root, manifest_json=manifest, manifest_digest=manifest_hash,
        status="FINALIZED", prepared_at=datetime(2026, 10, 13, tzinfo=UTC),
        finalized_at=datetime(2026, 10, 13, tzinfo=UTC),
    )
    db.add(package)
    db.flush()
    db.add_all(rows)
    db.flush()

    requirement = EvidenceAttestationRequirement(
        id=str(uuid.uuid4()), package_id=package_id, organization_id=organizations[0].id,
        purpose="evidence.assert", key_role="business",
    )
    signed_at = datetime(2026, 10, 13, 0, 1, tzinfo=UTC)
    deadline = signed_at + timedelta(minutes=5)
    nonce = bytes.fromhex("44" * 32)
    domain = EvidenceDomain(CHAIN_ID, CONTRACT_ADDRESS)
    assertion = assertion_from_manifest(
        manifest=manifest, manifest_digest=manifest_hash,
        organization_code=organizations[0].code, key_id=key.key_id,
        purpose=requirement.purpose, signed_at=int(signed_at.timestamp()),
        deadline=int(deadline.timestamp()), nonce=nonce,
    )
    signature = bytes.fromhex(sign_evidence_assertion(account.key, domain, assertion)[2:])
    assertion_digest = typed_data_digest(domain, assertion)
    attestation = EvidenceAttestation(
        attestation_id=str(uuid.uuid4()), package_id=package_id,
        requirement_id=requirement.id, manifest_digest=manifest_hash,
        organization_id=organizations[0].id, signing_key_id=key.id,
        purpose=requirement.purpose, signing_scheme="eip712-secp256k1-v1",
        eip712_domain_json=domain.as_dict(), assertion_json=assertion_to_json(assertion),
        typed_data_digest=assertion_digest, nonce=nonce, signed_at=signed_at,
        deadline=deadline, signature=signature,
        recovered_address=bytes.fromhex(account.address[2:]), verified_at=signed_at,
        status="VALID",
    )
    db.add(requirement)
    db.flush()
    db.add(attestation)
    db.flush()
    set_digest = attestation_set_digest(
        package_id_hash(package_id), manifest_hash, 1, [(assertion_digest, signature)]
    )
    intent = ChainAnchorIntent(
        id=str(uuid.uuid4()), package_id=package_id,
        package_id_hash=package_id_hash(package_id), manifest_digest=manifest_hash,
        attestation_set_digest=set_digest, attestation_count=1, evidence_version=1,
        domain_chain_id=CHAIN_ID,
        domain_verifying_contract=bytes.fromhex(CONTRACT_ADDRESS[2:]),
        eligibility_status="READY",
    )
    db.add(intent)
    db.flush()
    db.add(ChainAnchorIntentAttestation(
        id=str(uuid.uuid4()), intent_id=intent.id, requirement_id=requirement.id,
        attestation_id=attestation.attestation_id, assertion_digest=assertion_digest,
        signature_hash=__import__("eth_utils").keccak(signature),
        attestation_leaf=attestation_leaf(assertion_digest, signature),
    ))
    db.commit()
    return package_id, rows[0].path, rows[1].path


def test_production_profile_is_public_deterministic_and_schema_valid(db):
    _persist_finalized_fixture(db)
    first = production_trust_profile(db)
    second = production_trust_profile(db)
    Draft202012Validator(_schema("verifier-trust-profile-v1.schema.json")).validate(first)
    assert canonical_bytes(first) == canonical_bytes(second)
    without_digest = {key: value for key, value in first.items() if key != "trustProfileDigest"}
    assert first["trustProfileDigest"] == _digest(
        "CarbonChain:VerifierTrustProfile:v1", without_digest
    )
    assert first["trustProfileDigest"] != CONFORMANCE_PROFILE_DIGEST
    assert {row["organizationType"] for row in first["organizations"]} == ORGANIZATION_TYPES
    assert first["chain"] == {
        "chainId": CHAIN_ID, "genesisHash": GENESIS_HASH,
        "contractAddress": CONTRACT_ADDRESS, "runtimeKeccak": RUNTIME_KECCAK,
        "validators": list(VALIDATORS),
    }
    assert [(row["schemaId"], row["digest"]) for row in first["acceptedSchemas"]] == [
        (row[0], row[2]) for row in ACCEPTED_SCHEMAS
    ]
    assert [(row["profileId"], row["digest"]) for row in first["acceptedProfiles"]] == [
        (row[0], row[2]) for row in ACCEPTED_PROFILES
    ]
    serialized = json.dumps(first).lower()
    for forbidden in ("privatekey", "private_key", "password", "jwt", "rpcurl", "rpc_url", "secret"):
        assert forbidden not in serialized
    assert first["signingKeys"][0]["status"] == "RETIRED"


def test_trust_profile_binds_explicit_local_runtime_identity(db, monkeypatch):
    import evidence.verification_bundle as exporter

    _persist_finalized_fixture(db)
    monkeypatch.setattr(exporter, "CHAIN_ID", 20261012)
    monkeypatch.setattr(exporter, "CONTRACT_ADDRESS", "0x" + "12" * 20)
    monkeypatch.setattr(exporter, "GENESIS_HASH", "0x" + "34" * 32)
    monkeypatch.setattr(exporter, "RUNTIME_KECCAK", "0x" + "56" * 32)
    monkeypatch.setattr(exporter, "VALIDATORS", tuple("0x" + f"{n:040x}" for n in range(1, 5)))
    monkeypatch.setattr(exporter, "ZK_BINDING_VERIFIER", "0x" + "78" * 20)
    monkeypatch.setattr(exporter, "ZK_BINDING_POLICY_DIGEST", "sha256:" + "9a" * 32)
    monkeypatch.setattr(exporter, "ZK_BINDING_CHAIN_ID", 20261012)
    monkeypatch.setattr(exporter, "ZK_RUNTIME_KECCAK", "0x" + "bc" * 32)

    profile = exporter.production_trust_profile(db)
    Draft202012Validator(_schema("verifier-trust-profile-v1.schema.json")).validate(profile)
    assert profile["chain"]["contractAddress"] == "0x" + "12" * 20
    assert profile["chain"]["genesisHash"] == "0x" + "34" * 32
    assert profile["eip712Domain"]["verifyingContract"] == "0x" + "12" * 20
    assert profile["verificationPolicy"] == {
        "verifierAddress": "0x" + "78" * 20,
        "verifierRuntimeKeccak": "0x" + "bc" * 32,
        "policyDigest": "sha256:" + "9a" * 32,
        "chainId": 20261012,
        "thresholdScaled": 25000000,
        "scale": 1000000,
        "chainQuorum": 3,
        "zkQuorum": 4,
    }


def test_phase5_registry_exactly_matches_phase2_files():
    from backend.evidence.schema import schema_digest
    for schema_id, version, digest in ACCEPTED_SCHEMAS:
        definition = json.loads((ROOT / "protocol/schemas" / f"{schema_id}-v2.json").read_text())
        assert (definition["id"], definition["version"], schema_digest(definition)) == (schema_id, version, digest)
        assert version == "2"


def test_full_bundle_from_finalized_persistence_is_exact_and_read_only(db):
    package_id, _, _ = _persist_finalized_fixture(db)
    table_counts = {
        table.name: db.query(mapper.class_).count()
        for mapper in Base.registry.mappers
        for table in [mapper.local_table]
    }
    full = export_verification_bundle(db, package_id)
    repeated = export_verification_bundle(db, package_id)
    Draft202012Validator(_schema("verification-bundle-v1.schema.json")).validate(full)
    assert full == repeated
    assert full["bundleMode"] == "FULL"
    assert full["manifestDigest"] == manifest_digest(full["manifest"])
    assert full["packageIdHash"] == "0x" + package_id_hash(package_id).hex()
    assert full["manifest"]["merkle"]["root"] == "sha256:" + merkle_root(full["evidenceItems"]).hex()
    assert full["attestationCount"] == len(full["attestations"]) == 1
    attestation = full["attestations"][0]
    assert attestation["assertionDigest"] == "0x" + typed_data_digest(
        EvidenceDomain(CHAIN_ID, CONTRACT_ADDRESS),
        assertion_from_json(attestation["assertion"]),
    ).hex()
    expected_set = attestation_set_digest(
        package_id_hash(package_id), bytes.fromhex(full["manifestDigest"][7:]),
        full["evidenceVersion"], [(bytes.fromhex(attestation["assertionDigest"][2:]),
                                   bytes.fromhex(attestation["signature"][2:]))],
    )
    assert full["attestationSetDigest"] == "0x" + expected_set.hex()
    without_digest = {key: value for key, value in full.items() if key != "contentDigest"}
    assert full["contentDigest"] == _digest("CarbonChain:VerificationBundle:v1", without_digest)
    assert full["trustProfileDigest"] == production_trust_profile(db)["trustProfileDigest"]
    assert full["trustProfileDigest"] != CONFORMANCE_PROFILE_DIGEST
    assert table_counts == {
        table.name: db.query(mapper.class_).count()
        for mapper in Base.registry.mappers
        for table in [mapper.local_table]
    }


def test_selective_bundle_exports_only_requested_paths_with_valid_proofs(db):
    package_id, first_path, second_path = _persist_finalized_fixture(db)
    selective = export_verification_bundle(
        db, package_id, mode="SELECTIVE", paths=[second_path, first_path, second_path]
    )
    repeated = export_verification_bundle(
        db, package_id, mode="SELECTIVE", paths=[first_path, second_path]
    )
    Draft202012Validator(_schema("verification-bundle-v1.schema.json")).validate(selective)
    assert selective == repeated
    assert "evidenceItems" not in selective
    assert [row["path"] for row in selective["disclosures"]] == sorted(
        [first_path, second_path], key=lambda value: value.encode()
    )
    assert verify_disclosure_integrity({
        "manifest": selective["manifest"],
        "disclosures": [{
            "path": row["path"], "item": row["item"], "salt": row["salt"],
            "leaf_index": row["leafIndex"], "tree_size": row["treeSize"],
            "audit_path": row["auditPath"],
        } for row in selective["disclosures"]],
    }, selective["manifestDigest"])
    without_digest = {key: value for key, value in selective.items() if key != "contentDigest"}
    assert selective["contentDigest"] == _digest("CarbonChain:VerificationBundle:v1", without_digest)


def test_export_rejects_missing_path_non_finalized_and_integrity_mismatch(db):
    package_id, _, _ = _persist_finalized_fixture(db)
    with pytest.raises(VerificationExportError, match="does not exist"):
        export_verification_bundle(db, package_id, mode="SELECTIVE", paths=["/missing"])
    package = db.get(EvidencePackage, package_id)
    package.status = "PREPARED"
    db.flush()
    with pytest.raises(VerificationExportError, match="cannot be exported"):
        export_verification_bundle(db, package_id)
    package.status = "SUPERSEDED"
    db.flush()
    assert export_verification_bundle(db, package_id)["packageId"] == package_id
    package.status = "FINALIZED"
    intent = db.query(ChainAnchorIntent).filter_by(package_id=package_id).one()
    intent.attestation_set_digest = bytes.fromhex("ff" * 32)
    db.flush()
    with pytest.raises(VerificationExportError, match="AttestationSet"):
        export_verification_bundle(db, package_id)


def test_export_rejects_untrusted_phase2_context_and_corrupt_closure_snapshot(db):
    package_id, _, _ = _persist_finalized_fixture(db)
    package = db.get(EvidencePackage, package_id)
    original_manifest = copy.deepcopy(package.manifest_json)
    package.manifest_json = {
        **original_manifest,
        "schema": {**original_manifest["schema"], "digest": "sha256:" + "00" * 32},
    }
    package.manifest_digest = bytes.fromhex(manifest_digest(package.manifest_json)[7:])
    db.flush()
    with pytest.raises(VerificationExportError, match="schema is not accepted"):
        export_verification_bundle(db, package_id)

    db.rollback()
    snapshot = db.query(ChainAnchorIntentAttestation).join(ChainAnchorIntent).filter(
        ChainAnchorIntent.package_id == package_id
    ).one()
    snapshot.attestation_leaf = bytes.fromhex("00" * 32)
    db.flush()
    with pytest.raises(VerificationExportError, match="attestation leaf"):
        export_verification_bundle(db, package_id)


def test_carbon_schema_wrong_digest_is_rejected(db):
    package_id, _, _ = _persist_finalized_fixture(db)
    package = db.get(EvidencePackage, package_id)
    package.manifest_json = {
        **package.manifest_json,
        "schema": {**package.manifest_json["schema"], "digest": "sha256:" + "00" * 32},
    }
    package.manifest_digest = bytes.fromhex(manifest_digest(package.manifest_json)[7:])
    db.flush()
    with pytest.raises(VerificationExportError, match="schema is not accepted"):
        export_verification_bundle(db, package_id)


def test_carbon_schema_unsupported_version_is_rejected(db):
    package_id, _, _ = _persist_finalized_fixture(db)
    package = db.get(EvidencePackage, package_id)
    package.manifest_json = {
        **package.manifest_json,
        "schema": {**package.manifest_json["schema"], "version": "1"},
    }
    package.manifest_digest = bytes.fromhex(manifest_digest(package.manifest_json)[7:])
    db.flush()
    with pytest.raises(VerificationExportError, match="schema is not accepted"):
        export_verification_bundle(db, package_id)


def test_minimal_read_only_routes_are_registered():
    from backend.main import app

    paths = {route.path for route in app.routes}
    assert "/api/evidence/verification/trust-profile" in paths
    assert "/api/evidence/{package_id}/verification-bundle" in paths


@pytest.mark.parametrize("family", ["carbon", "lifecycle", "certificate"])
def test_real_v2_builder_export_and_independent_verification(db, family):
    from types import SimpleNamespace
    import secrets
    from models import User, OrganizationSigningKeyPurpose
    from backend.evidence.adapters import (
        CarbonEvidenceBuilder, LifecycleEvidenceBuilder, CertificateEvidenceProjectionService,
    )
    from backend.evidence.attestation_service import (
        materialize_requirements, accept_attestation, EvidenceSigningSnapshot,
    )
    from backend.evidence import chain_intent_service
    from tests.acceptance.p5e_real_e2e import _verify_profile, _verify_bundle

    _persist_finalized_fixture(db)
    # The older export-only fixture uses empty definitions; builders need the
    # actual frozen Phase2 validation definitions in this disposable database.
    db.query(EvidenceSchema).one().definition_json = json.loads((ROOT / "protocol/schemas/cc-carbon-evidence-v2.json").read_text())
    db.query(EvidenceProfile).one().definition_json = json.loads((ROOT / "protocol/profiles/cc-carbon-profile-v1.json").read_text())
    db.flush()
    manufacturer = db.query(Organization).filter_by(code="ORG-MANUFACTURER").one()
    regulator = db.query(Organization).filter_by(code="ORG-REGULATOR").one()
    users = []
    for org in (manufacturer, regulator):
        user = User(username="sample-" + org.code, password_hash="unused", role="regulator" if org == regulator else "enterprise",
                    approved=True, organization_id=org.id)
        db.add(user)
        users.append(user)
    db.flush()
    calculation = dict(methodology_version="CCF-2026.1", methodology_basis="mass-and-energy",
                       methodology_boundary="cradle-to-gate", factor_catalog_version="EF-PUBLIC-2026.1",
                       rule_conformity={"is_conforming": True},
                       factor_snapshot=[{"material": "lithium_carbonate", "factor": "9", "unit": "kgCO2e/kg"}],
                       C1_raw_material="1", C2_material_prep="2", C3_cell_manufacturing="3", C4_pack_assembly="4",
                       C5_distribution="5", C6_use_phase="6", C7_end_of_life="7", C_cradle_to_gate="15",
                       C_cradle_to_grave="21", carbon_per_kWh="0.15")
    carbon = CarbonEvidenceBuilder().build(db, user=users[0], battery_id="BAT-SAMPLE-V2",
                                          specification={"materials": {"lithium_carbonate": "10"}}, calculation=calculation)
    package = carbon
    if family == "lifecycle":
        package = LifecycleEvidenceBuilder().build(
            db, user=users[0], battery_id="BAT-SAMPLE-V2", stage="transport",
            previous_state="MANUFACTURED", next_state="IN_TRANSIT", occurred_at="2026-10-11T03:20:00Z",
            operation_id="sample-lifecycle-v2")
    elif family == "certificate":
        certificate = SimpleNamespace(id=1, battery_id="BAT-SAMPLE-V2", certificate_serial="SAMPLE-CERT-V2", status="approved")
        package = CertificateEvidenceProjectionService().build(
            db, user=users[1], certificate=certificate, carbon_package=carbon,
            projected_claims=dict(carbon_intensity="0.15", methodology_id="ISO-14067",
                                  methodology_version="CCF-2026.1", conformity_status="CONFORMING", grade="A"),
            pdf_sha256="sha256:" + "1" * 64, template_digest="sha256:" + "2" * 64,
            operation_id="sample-certificate-v2")
    expected = next(identity for identity in ACCEPTED_SCHEMAS if identity[0] == "cc-" + family + "-evidence")
    identity = package.manifest_json["schema"]
    assert (identity["id"], identity["version"], identity["digest"]) == expected
    requirements = materialize_requirements(db, package.package_id)
    now = datetime.now(UTC)
    domain = EvidenceDomain(CHAIN_ID, CONTRACT_ADDRESS)
    # Disposable local identities only; production signer keys are never used.
    for requirement in requirements:
        account = Account.create()
        key = OrganizationSigningKey(
            id=str(uuid.uuid4()), organization_id=requirement.organization_id, key_id="sample-" + uuid.uuid4().hex,
            ethereum_address=bytes.fromhex(account.address[2:]), public_key=b"\x04" + account._key_obj.public_key.to_bytes(),
            fingerprint=uuid.uuid4().hex, key_role=requirement.key_role, algorithm="secp256k1", curve="secp256k1",
            status="ACTIVE", valid_from=now - timedelta(days=1), activated_at=now - timedelta(days=1))
        db.add(key)
        db.flush()
        db.add(OrganizationSigningKeyPurpose(signing_key_id=key.id, purpose=requirement.purpose))
        db.flush()
        organization = db.get(Organization, requirement.organization_id)
        snapshot = EvidenceSigningSnapshot(requirement.id, organization.id, key.id, requirement.purpose,
                                           package.manifest_digest, now, now + timedelta(seconds=300), secrets.token_bytes(32), domain)
        assertion = assertion_from_manifest(manifest=package.manifest_json, manifest_digest=package.manifest_digest,
                                           organization_code=organization.code, key_id=key.key_id, purpose=requirement.purpose,
                                           signed_at=int(now.timestamp()), deadline=int(snapshot.deadline.timestamp()), nonce=snapshot.nonce)
        # Isolated test target matches the frozen deployment domain.
        from unittest.mock import patch
        with patch.object(chain_intent_service, "CHAIN_V4_TARGET_CONTRACT_ADDRESS", CONTRACT_ADDRESS), patch.object(chain_intent_service, "CHAIN_V4_INTENT_CREATION_ENABLED", True):
            accept_attestation(db, package_id=package.package_id, snapshot=snapshot,
                               signature=sign_evidence_assertion(account.key, domain, assertion))
    assert package.status == "FINALIZED"
    profile = production_trust_profile(db)
    _verify_profile(profile, profile["trustProfileDigest"])
    full = export_verification_bundle(db, package.package_id)
    selective = export_verification_bundle(db, package.package_id, mode="SELECTIVE", paths=["/profile/digest"])
    _verify_bundle(full, profile, profile["trustProfileDigest"], "FULL")
    _verify_bundle(selective, profile, profile["trustProfileDigest"], "SELECTIVE")


@pytest.mark.parametrize("family_index", [0, 1, 2])
@pytest.mark.parametrize("mutation", ["v1", "wrong_digest", "unknown_id"])
def test_all_schema_identities_fail_closed(db, family_index, mutation):
    from tests.acceptance.p5e_real_e2e import _verify_bundle, InvalidBundle
    package_id, _, _ = _persist_finalized_fixture(db)
    profile = production_trust_profile(db)
    full = export_verification_bundle(db, package_id)
    schema_id, version, digest = ACCEPTED_SCHEMAS[family_index]
    identity = dict(id=schema_id, version=version, digest=digest)
    if mutation == "v1":
        identity["version"] = "1"
    elif mutation == "wrong_digest":
        identity["digest"] = "sha256:" + "00" * 32
    else:
        identity["id"] = "cc-unknown-evidence"
    package = db.get(EvidencePackage, package_id)
    package.manifest_json = {**package.manifest_json, "schema": identity}
    package.manifest_digest = bytes.fromhex(manifest_digest(package.manifest_json)[7:])
    with pytest.raises(VerificationExportError, match="schema is not accepted"):
        export_verification_bundle(db, package_id)
    full["manifest"] = package.manifest_json
    full["manifestDigest"] = manifest_digest(full["manifest"])
    full["contentDigest"] = _digest(full["protocol"], {k: v for k, v in full.items() if k != "contentDigest"})
    with pytest.raises(InvalidBundle, match="TRUST_PROFILE_MISMATCH"):
        _verify_bundle(full, profile, profile["trustProfileDigest"], "FULL")
