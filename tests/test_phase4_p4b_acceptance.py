"""Focused P4-B acceptance against PostgreSQL 16."""
from datetime import datetime, timedelta, timezone
from threading import Barrier, Thread
from unittest.mock import patch
import uuid

try:
    import pytest
except ImportError:  # pragma: no cover - used only by the minimal server runner
    from contextlib import contextmanager

    class _PytestFallback:
        @staticmethod
        @contextmanager
        def raises(expected, match=None):
            try:
                yield
            except expected as exc:
                if match and match not in str(exc):
                    raise AssertionError(f"expected {match!r} in {exc!r}")
            else:
                raise AssertionError(f"expected {expected.__name__}")

    pytest = _PytestFallback()
from eth_account import Account
from sqlalchemy.exc import IntegrityError

from database import SessionLocal
from models import (ChainAnchorIntent, ChainAnchorIntentAttestation, ChainOutbox,
                    ChainReconciliationFinding, EvidenceAttestation,
                    EvidenceAttestationRequirement, EvidencePackage, EvidenceProfile,
                    EvidenceSchema, EvidenceSeries, Organization,
                    OrganizationSigningKey, OrganizationSigningKeyPurpose)
from backend.evidence.attestation_service import EvidenceSigningSnapshot, accept_attestation
from backend.evidence.chain_intent_service import create_anchor_intent_for_finalization
from phase4.attestation_set import attestation_set_digest, package_id_hash
from signing.evidence_typed_data import EvidenceDomain, assertion_from_manifest, sign_evidence_assertion

UTC = timezone.utc
TARGET_ADDRESS = "0x0000000000000000000000000000000000000123"


def _fixture(db, count=1, domain_chain=20261012, domain_address=TARGET_ADDRESS, domains=None):
    orgs, keys, reqs = [], [], []
    for index in range(count):
        org = Organization(id=str(uuid.uuid4()), code=f"ORG-{uuid.uuid4().hex[:8].upper()}",
                           name="P4-B test", organization_type="enterprise", status="ACTIVE")
        account = Account.create()
        key = OrganizationSigningKey(
            id=str(uuid.uuid4()), organization_id=org.id, key_id=f"key-{uuid.uuid4()}",
            ethereum_address=bytes.fromhex(account.address[2:]),
            public_key=b"\x04" + account._key_obj.public_key.to_bytes(),
            fingerprint=uuid.uuid4().hex, key_role="business", status="PENDING",
            valid_from=datetime.now(UTC) - timedelta(minutes=1),
            activated_at=datetime.now(UTC) - timedelta(minutes=1),
        )
        purpose = OrganizationSigningKeyPurpose(signing_key_id=key.id, purpose="evidence.assert")
        req = EvidenceAttestationRequirement(
            id=str(uuid.uuid4()), package_id=None, organization_id=org.id,
            purpose="evidence.assert", key_role="business")
        orgs.append((org, account)); keys.append((key, purpose)); reqs.append(req)
    series = EvidenceSeries(series_id=str(uuid.uuid4()), subject_type="battery", subject_id=str(uuid.uuid4()),
                            operation_id=str(uuid.uuid4()), operation_type="p4b.test")
    fixture_tag = uuid.uuid4().hex
    schema = EvidenceSchema(id=str(uuid.uuid4()), schema_id=f"p4b-{fixture_tag}", schema_version="1",
                            definition_json={}, schema_digest=bytes.fromhex(fixture_tag * 2), status="ACTIVE")
    profile = EvidenceProfile(id=str(uuid.uuid4()), profile_id=f"p4b-{fixture_tag}", profile_version="1", schema_id=schema.schema_id,
                              schema_version="1", definition_json={}, profile_digest=bytes.fromhex(fixture_tag[::-1] * 2), status="ACTIVE")
    manifest = {"package_id": f"pkg-{uuid.uuid4()}", "subject": {"type": "battery", "id": "BAT-1"},
                "operation": {"id": "op-1", "type": "p4b.test"}, "evidence": {"version": 1}}
    package = EvidencePackage(
        package_id=str(uuid.uuid4()), series_id=series.series_id, evidence_version=1,
        evidence_schema_fk=schema.id, evidence_profile_fk=profile.id, origin_organization_id=orgs[0][0].id,
        canonicalization_scheme="rfc8785-jcs-v1", merkle_scheme="cc-merkle-rfc6962-v1",
        leaf_count=1, merkle_root=bytes.fromhex(fixture_tag * 2), manifest_json=manifest,
        manifest_digest=bytes.fromhex(fixture_tag[::-1] * 2),
        status="PREPARED", prepared_at=datetime.now(UTC))
    db.add_all([series, schema, profile, *(item[0] for item in orgs)])
    db.flush()
    db.add(package)
    db.flush()
    for req, (org, _account) in zip(reqs, orgs):
        req.package_id = package.package_id
        db.add(req)
    for key, purpose in keys:
        db.add(key)
        db.flush()
        db.add(purpose)
        db.flush()
        key.status = "ACTIVE"
    db.commit()
    snapshots, signatures = [], []
    for index, (req, (key, purpose), (org, account)) in enumerate(zip(reqs, keys, orgs)):
        signed_at = datetime.now(UTC)
        deadline = signed_at + timedelta(minutes=5)
        nonce = bytes([index + 1]) * 32
        chain_id, address = domains[index] if domains else (domain_chain, domain_address)
        domain = EvidenceDomain(chain_id, address, True)
        assertion = assertion_from_manifest(
            manifest=manifest, manifest_digest=package.manifest_digest,
            organization_code=org.code, key_id=key.key_id, purpose=req.purpose,
            signed_at=int(signed_at.timestamp()), deadline=int(deadline.timestamp()), nonce=nonce)
        signature = sign_evidence_assertion(account.key, domain, assertion)
        snapshots.append(EvidenceSigningSnapshot(
            requirement_id=req.id, organization_id=org.id, signing_key_id=key.id,
            purpose=req.purpose, manifest_digest=package.manifest_digest,
            signed_at=signed_at, deadline=deadline, nonce=nonce, domain=domain))
        signatures.append(signature)
    return package.package_id, reqs, snapshots, signatures


def _accept(package_id, snapshot, signature, failpoint=None):
    db = SessionLocal()
    try:
        with patch("backend.evidence.attestation_service.materialize_requirements", return_value=
                   db.query(EvidenceAttestationRequirement).filter_by(package_id=package_id).all()):
            row = accept_attestation(db, package_id=package_id, snapshot=snapshot,
                                     signature=signature, p4b_failpoint=failpoint)
        db.commit()
        return row.attestation_id
    finally:
        db.close()


def test_single_finalization_snapshot_digest_and_outbox():
    import backend.evidence.chain_intent_service as service
    service.CHAIN_V4_INTENT_CREATION_ENABLED = True
    service.CHAIN_V4_TARGET_CHAIN_ID = 20261012
    service.CHAIN_V4_TARGET_CONTRACT_ADDRESS = TARGET_ADDRESS
    db = SessionLocal(); package_id, reqs, snapshots, signatures = _fixture(db)
    db.close()
    _accept(package_id, snapshots[0], signatures[0])
    db = SessionLocal(); package = db.get(EvidencePackage, package_id)
    intent = db.query(ChainAnchorIntent).filter_by(package_id=package_id).one()
    member = db.query(ChainAnchorIntentAttestation).filter_by(intent_id=intent.id).one()
    assert package.status == "FINALIZED"
    assert intent.eligibility_status == "READY"
    assert member.attestation_id
    attestation = db.get(EvidenceAttestation, member.attestation_id)
    assert intent.attestation_set_digest == attestation_set_digest(
        package_id_hash(package.package_id), package.manifest_digest,
        package.evidence_version, [(attestation.typed_data_digest, attestation.signature)],
    )
    assert db.query(ChainOutbox).filter_by(intent_id=intent.id, status="PENDING").count() == 1
    create_anchor_intent_for_finalization(db, package)
    assert db.query(ChainAnchorIntent).filter_by(package_id=package_id).count() == 1
    assert db.query(ChainAnchorIntentAttestation).filter_by(intent_id=intent.id).count() == 1
    assert db.query(ChainOutbox).filter_by(intent_id=intent.id).count() == 1
    db.close()


def test_transfer_boundary_domain_blocking_and_feature_disabled():
    for domains, expected, finding in [
        ([(20261012, TARGET_ADDRESS), (20261012, "0x0000000000000000000000000000000000000042")], "DOMAIN_INCONSISTENT", "CHAIN_DOMAIN_INCONSISTENT"),
        ([(1, TARGET_ADDRESS), (1, TARGET_ADDRESS)], "TARGET_MISMATCH", "CHAIN_DOMAIN_MISMATCH"),
    ]:
        db = SessionLocal(); package_id, reqs, snapshots, signatures = _fixture(db, 2, domains=domains);
        db.close()
        _accept(package_id, snapshots[0], signatures[0])
        db = SessionLocal()
        assert db.get(EvidencePackage, package_id).status == "PREPARED"
        assert db.query(ChainAnchorIntent).filter_by(package_id=package_id).count() == 0
        assert (db.query(ChainOutbox).join(ChainAnchorIntent)
                .filter(ChainAnchorIntent.package_id == package_id).count()) == 0
        db.close()
        _accept(package_id, snapshots[1], signatures[1])
        db = SessionLocal(); intent = db.query(ChainAnchorIntent).filter_by(package_id=package_id).one();
        assert intent.eligibility_status == expected
        assert db.query(ChainAnchorIntentAttestation).filter_by(intent_id=intent.id).count() == 2
        assert db.query(ChainOutbox).filter_by(intent_id=intent.id).count() == 0
        assert db.query(ChainReconciliationFinding).filter_by(intent_id=intent.id, finding_code=finding).count() == 1
        db.close()


def test_feature_disabled_and_rollback_leave_no_p4b_rows():
    import backend.evidence.chain_intent_service as service
    service.CHAIN_V4_TARGET_CHAIN_ID = 20261012
    service.CHAIN_V4_TARGET_CONTRACT_ADDRESS = TARGET_ADDRESS
    service.CHAIN_V4_INTENT_CREATION_ENABLED = False
    db = SessionLocal(); package_id, reqs, snapshots, signatures = _fixture(db); db.close()
    _accept(package_id, snapshots[0], signatures[0])
    db = SessionLocal(); assert db.query(ChainAnchorIntent).filter_by(package_id=package_id).count() == 0; db.close()
    service.CHAIN_V4_INTENT_CREATION_ENABLED = True
    db = SessionLocal(); assert db.query(ChainAnchorIntent).filter_by(package_id=package_id).count() == 0; db.close()
    db = SessionLocal(); package_id, reqs, snapshots, signatures = _fixture(db); db.close()
    with pytest.raises(Exception, match="failpoint"):
        _accept(package_id, snapshots[0], signatures[0], "after_closure")
    db = SessionLocal(); assert db.get(EvidencePackage, package_id).status == "PREPARED"; assert db.query(ChainAnchorIntent).filter_by(package_id=package_id).count() == 0; assert db.query(EvidenceAttestation).filter_by(package_id=package_id).count() == 0; db.close()


def test_concurrent_snapshot_is_unique_and_immutable():
    import backend.evidence.chain_intent_service as service
    service.CHAIN_V4_INTENT_CREATION_ENABLED = False
    service.CHAIN_V4_TARGET_CHAIN_ID = 20261012
    service.CHAIN_V4_TARGET_CONTRACT_ADDRESS = TARGET_ADDRESS
    db = SessionLocal(); package_id, reqs, snapshots, signatures = _fixture(db); db.close()
    _accept(package_id, snapshots[0], signatures[0])
    service.CHAIN_V4_INTENT_CREATION_ENABLED = True
    barrier = Barrier(2); errors = []
    def worker():
        session = SessionLocal()
        try:
            barrier.wait(); locked = session.query(EvidencePackage).filter_by(package_id=package_id).with_for_update().one(); create_anchor_intent_for_finalization(session, locked); session.commit()
        except Exception as exc:
            session.rollback(); errors.append(exc)
        finally: session.close()
    threads = [Thread(target=worker) for _ in range(2)]
    [thread.start() for thread in threads]; [thread.join() for thread in threads]
    db = SessionLocal(); intent = db.query(ChainAnchorIntent).filter_by(package_id=package_id).one(); assert db.query(ChainOutbox).filter_by(intent_id=intent.id).count() == 1
    intent_id = intent.id; db.close()
    db = SessionLocal()
    if db.bind.dialect.name == "postgresql":
        with pytest.raises(Exception, match="immutable"):
            db.query(ChainAnchorIntent).filter_by(id=intent_id).update({"manifest_digest": b"x" * 32})
        db.rollback()
    db.close()
