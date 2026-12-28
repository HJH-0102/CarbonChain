"""Organization-isolated signing and two-party responsibility transfer tests."""
from pathlib import Path
import sys

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND))

from business_signing import (prepare_certificate_status, prepare_operation,
                              prepare_responsibility_transfer)  # noqa: E402
from models import Base, Organization, OrganizationSigningKey  # noqa: E402
from signing_helpers import (ORGANIZATION_KEYS, patch_signing_service,
                             register_signing_keys)  # noqa: E402


def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'organization-signing.db'}")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def confirmed_passport(db):
    creation = prepare_operation(
        db=db, operator_id=1, passport_id="PASSPORT-001",
        role="battery_manufacturer", event_type="passport.create",
        next_state="MANUFACTURED", evidence={"source": "MES-001"},
        operation_id="passport.create:PASSPORT-001",
    )
    creation.status = "confirmed"
    db.add(creation)
    db.commit()
    return creation


def test_responsibility_transfer_contains_two_distinct_organization_signatures(tmp_path, monkeypatch):
    patch_signing_service(monkeypatch)
    db = session(tmp_path)
    try:
        db.add(Organization(id="manufacturer-org", code="ORG-MANUFACTURER", name="Manufacturer", organization_type="manufacturer", status="ACTIVE"))
        db.add(Organization(id="logistics-org", code="ORG-LOGISTICS", name="Logistics", organization_type="logistics", status="ACTIVE"))
        db.add(Organization(id="regulator-org", code="ORG-REGULATOR", name="Regulator", organization_type="regulator", status="ACTIVE"))
        db.commit()
        register_signing_keys(db)
        confirmed_passport(db)
        outgoing, incoming = prepare_responsibility_transfer(
            db=db, operator_id=1, passport_id="PASSPORT-001",
            from_role="battery_manufacturer", to_role="logistics_provider",
            next_state="IN_LOGISTICS", evidence={"handover": "TMS-001"},
        )
        assert outgoing.organization_id == "ORG-MANUFACTURER"
        assert incoming.organization_id == "ORG-LOGISTICS"
        assert outgoing.recovered_address.lower() == ORGANIZATION_KEYS["ORG-MANUFACTURER"]["business"][1].address.lower()
        assert incoming.recovered_address.lower() == ORGANIZATION_KEYS["ORG-LOGISTICS"]["business"][1].address.lower()
        assert outgoing.recovered_address.lower() != incoming.recovered_address.lower()
        assert outgoing.signature != incoming.signature
        assert outgoing.payload_json["operation_id"] == incoming.payload_json["operation_id"]
        assert outgoing.payload_json["counterparty_organization_id"] == incoming.organization_id
        assert incoming.payload_json["counterparty_organization_id"] == outgoing.organization_id
    finally:
        db.close()


def test_certificate_revocation_is_regulator_signed(tmp_path, monkeypatch):
    patch_signing_service(monkeypatch)
    db = session(tmp_path)
    try:
        db.add(Organization(id="manufacturer-org", code="ORG-MANUFACTURER", name="Manufacturer", organization_type="manufacturer", status="ACTIVE"))
        db.add(Organization(id="regulator-org", code="ORG-REGULATOR", name="Regulator", organization_type="regulator", status="ACTIVE"))
        db.commit()
        register_signing_keys(db)
        confirmed_passport(db)
        operation, reason_digest = prepare_certificate_status(
            db=db, operator_id=1, passport_id="PASSPORT-001",
            certificate_version_id="CERT-001:r1", status="revoked",
            reason="regulatory decision",
        )
        assert operation.organization_id == "ORG-REGULATOR"
        assert operation.payload_json["event_type"] == "certificate.revoke"
        assert operation.recovered_address.lower() == ORGANIZATION_KEYS["ORG-REGULATOR"]["business"][1].address.lower()
        assert operation.payload_json["evidence_digest"] == reason_digest
    finally:
        db.close()


def test_business_signing_resolves_canonical_organization_uuid_and_active_status(tmp_path, monkeypatch):
    patch_signing_service(monkeypatch)
    db = session(tmp_path)
    try:
        canonical_id = "6f54b651-019b-4ae2-a36b-9876e3436ee8"
        db.add(Organization(id=canonical_id, code="ORG-MANUFACTURER", name="Manufacturer", organization_type="manufacturer", status="ACTIVE"))
        db.commit()
        register_signing_keys(db)
        key = db.query(OrganizationSigningKey).filter_by(
            organization_id=canonical_id, purpose="business").one()

        operation = confirmed_passport(db)

        assert operation.organization_id == "ORG-MANUFACTURER"
        assert operation.signer_key_id == key.key_id
    finally:
        db.close()
