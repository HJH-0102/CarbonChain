"""Real secp256k1 fixtures for isolated API tests."""
import hashlib
import uuid
from datetime import datetime, timezone

from eth_account import Account
from sqlalchemy import text

import business_signing
import certificate_signing
from models import Organization, OrganizationSigningKey, OrganizationSigningKeyPurpose
from signing.signer_router import SignerRouter, make_local_route_test_only
from signing_protocol import (certificate_typed_data, operation_typed_data,
                              sign_typed_data)


ORGANIZATION_KEYS = {
    "ORG-REGULATOR": {
        "business": ("regulator-business-test", Account.create()),
        "certificate_issuer": ("regulator-certificate-test", Account.create()),
    },
    "ORG-MANUFACTURER": {"business": ("manufacturer-business-test", Account.create())},
    "ORG-SUPPLIER": {"business": ("supplier-business-test", Account.create())},
    "ORG-LOGISTICS": {"business": ("logistics-business-test", Account.create())},
    "ORG-OPERATOR": {"business": ("operator-business-test", Account.create())},
    "ORG-SECOND-LIFE": {"business": ("second-life-business-test", Account.create())},
    "ORG-RECYCLER": {"business": ("recycler-business-test", Account.create())},
}


def register_signing_keys(db) -> None:
    for organization_code, purposes in ORGANIZATION_KEYS.items():
        organization = db.query(Organization).filter_by(code=organization_code).one_or_none()
        if organization is None:
            organization = Organization(
                id=str(uuid.uuid4()), code=organization_code,
                name=organization_code.removeprefix("ORG-").replace("-", " ").title(),
                organization_type="regulator" if organization_code == "ORG-REGULATOR" else "enterprise",
                status="ACTIVE",
            )
            db.add(organization)
            db.flush()
        organization_id = organization.id
        test_key_ids = {key_id for key_id, _account in purposes.values()}
        if not db.query(OrganizationSigningKey).filter(
            OrganizationSigningKey.organization_id == organization_id,
            OrganizationSigningKey.key_id.in_(test_key_ids),
        ).first():
            existing_ids = [row.id for row in db.query(OrganizationSigningKey).filter_by(
                organization_id=organization_id
            ).all()]
            if existing_ids:
                if db.bind.dialect.name == "postgresql":
                    db.execute(text(
                        "TRUNCATE organization_signing_key_purposes, organization_signing_keys CASCADE"
                    ))
                else:
                    db.query(OrganizationSigningKeyPurpose).filter(
                        OrganizationSigningKeyPurpose.signing_key_id.in_(existing_ids)
                    ).delete(synchronize_session=False)
                    db.query(OrganizationSigningKey).filter(
                        OrganizationSigningKey.id.in_(existing_ids)
                    ).delete(synchronize_session=False)
                db.expunge_all()
        for purpose, (key_id, account) in purposes.items():
            existing = db.query(OrganizationSigningKey).filter_by(
                organization_id=organization_id, key_id=key_id
            ).first()
            if existing:
                continue
            now = datetime.now(timezone.utc)
            db.add(OrganizationSigningKey(
                id=str(uuid.uuid4()), organization_id=organization_id,
                key_id=key_id, address=account.address,
                ethereum_address=bytes.fromhex(account.address[2:]),
                public_key=b"\x04" + account._key_obj.public_key.to_bytes(),
                fingerprint=hashlib.sha256(account.address.lower().encode("ascii")).hexdigest(),
                key_role=purpose, purpose=purpose, status="PENDING",
                valid_from=now, activated_at=now,
            ))
            db.flush()
            db.add(OrganizationSigningKeyPurpose(
                signing_key_id=db.query(OrganizationSigningKey).filter_by(
                    organization_id=organization_id, key_id=key_id).one().id,
                purpose=("certificate.issue" if purpose == "certificate_issuer" else "evidence.assert"),
            ))
            db.flush()
            db.query(OrganizationSigningKey).filter_by(
                organization_id=organization_id, key_id=key_id
            ).one().status = "ACTIVE"
    db.commit()


def patch_signing_service(monkeypatch) -> None:
    def sign(**kwargs):
        purpose = "certificate_issuer" if kwargs["kind"] == "certificate" else "business"
        key_id, account = ORGANIZATION_KEYS[kwargs["organization_id"]][purpose]
        assert kwargs["key_id"] == key_id
        typed = (certificate_typed_data if kwargs["kind"] == "certificate" else operation_typed_data)(
            chain_id=kwargs["chain_id"], contract_address=kwargs["contract_address"],
            payload=kwargs["payload"],
        )
        return {"signature": sign_typed_data(account.key, typed), "address": account.address,
                "key_id": key_id, "protocol": "eip712-secp256k1-v1"}
    monkeypatch.setattr(business_signing, "request_signature", sign)
    monkeypatch.setattr(certificate_signing, "request_signature", sign)

    # Evidence uses the same isolated test identities through the canonical
    # SignerRouter interface; production still uses HTTP signer routes.
    routes = {
        organization_id: make_local_route_test_only(
            organization_id,
            {key_id: account.key for key_id, account in purposes.values()},
            {key_id: account.address for key_id, account in purposes.values()},
        )
        for organization_id, purposes in ORGANIZATION_KEYS.items()
    }
    import main
    monkeypatch.setattr(main, "_evidence_signer_router", lambda: SignerRouter(routes))
