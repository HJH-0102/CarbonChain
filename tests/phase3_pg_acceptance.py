"""Phase 3 direct-SQL acceptance against a real PostgreSQL database."""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

URL = os.environ["CARBONCHAIN_DATABASE_URL"]
engine = create_engine(URL)
Session = sessionmaker(bind=engine)
UTC = timezone.utc


def fail(session, statement, params, label):
    try:
        session.execute(text(statement), params)
        session.flush()
    except Exception:
        session.rollback()
        return
    raise AssertionError(f"expected PostgreSQL rejection: {label}")


def main():
    now = datetime.now(UTC).replace(microsecond=0)
    with Session() as db:
        org_id = "P3-ORG-" + uuid.uuid4().hex[:12]
        db.execute(text("""INSERT INTO organizations (id,code,name,organization_type,status)
                         VALUES (:id,:code,'P3 acceptance','manufacturer','ACTIVE')"""),
                   {"id": org_id, "code": org_id})
        db.commit()
        db.begin()
        fail(db, "UPDATE organizations SET code='changed' WHERE id=:id", {"id": org_id}, "Organization.code immutable")

        key_id = "p3-key-" + uuid.uuid4().hex[:8]
        db.execute(text("""INSERT INTO organization_signing_keys
          (id,organization_id,key_id,ethereum_address,public_key,fingerprint,key_role,status,valid_from,valid_until)
          VALUES (:id,:org,:key,:addr,:pub,:fp,'business','PENDING',:vf,:vu)"""), {
            "id": "key-" + uuid.uuid4().hex, "org": org_id, "key": key_id,
            "addr": b"a" * 20, "pub": b"\x04" + b"b" * 64,
            "fp": "fp-" + uuid.uuid4().hex, "vf": now, "vu": now + timedelta(days=2),
        })
        db.commit()
        db.begin()
        key_row = db.execute(text("SELECT id FROM organization_signing_keys WHERE key_id=:k"), {"k": key_id}).scalar_one()
        fail(db, "UPDATE organization_signing_keys SET status='ACTIVE' WHERE id=:id", {"id": key_row}, "activation requires activated_at")
        activated = now + timedelta(seconds=1)
        db.execute(text("UPDATE organization_signing_keys SET status='ACTIVE', activated_at=:at WHERE id=:id"), {"id": key_row, "at": activated})
        db.commit()
        db.begin()
        fail(db, "UPDATE organization_signing_keys SET activated_at=:at WHERE id=:id", {"id": key_row, "at": now}, "activated_at immutable")
        fail(db, "UPDATE organization_signing_keys SET valid_until=:at WHERE id=:id", {"id": key_row, "at": activated + timedelta(days=1)}, "ACTIVE valid_until mutation")
        fail(db, "UPDATE organization_signing_keys SET valid_until=NULL WHERE id=:id", {"id": key_row}, "finite valid_until NULL")
        retired = activated + timedelta(days=1)
        db.execute(text("UPDATE organization_signing_keys SET status='RETIRED', retired_at=:at, valid_until=:at WHERE id=:id"), {"id": key_row, "at": retired})
        db.commit()
        db.begin()
        fail(db, "UPDATE organization_signing_keys SET retired_at=:at WHERE id=:id", {"id": key_row, "at": retired + timedelta(seconds=1)}, "retired_at immutable")
        db.execute(text("UPDATE organization_signing_keys SET status='REVOKED', revoked_at=:at, revocation_effective_at=:at, revocation_reason='test' WHERE id=:id"), {"id": key_row, "at": retired + timedelta(seconds=1)})
        db.commit()
        db.begin()
        fail(db, "UPDATE organization_signing_keys SET revocation_reason='rewritten' WHERE id=:id", {"id": key_row}, "revocation metadata immutable")

        pending_id = "key-" + uuid.uuid4().hex
        db.execute(text("""INSERT INTO organization_signing_keys
          (id,organization_id,key_id,ethereum_address,public_key,fingerprint,key_role,status,valid_from)
          VALUES (:id,:org,:key,:addr,:pub,:fp,'business','PENDING',:vf)"""), {
            "id": pending_id, "org": org_id, "key": "p3-pending-" + uuid.uuid4().hex[:8],
            "addr": b"c" * 20, "pub": b"\x04" + b"d" * 64,
            "fp": "fp-" + uuid.uuid4().hex, "vf": now,
        })
        db.commit()
        db.begin()
        fail(db, "INSERT INTO organization_signing_key_purposes (signing_key_id,purpose) VALUES (:id,'certificate.issue')", {"id": pending_id}, "business certificate purpose")
        db.rollback()
        package_id = db.execute(text("SELECT package_id FROM evidence_packages WHERE status='PREPARED' LIMIT 1")).scalar_one()
        package_org = db.execute(text("SELECT id FROM organizations WHERE code='ORG-P209' LIMIT 1")).scalar_one()
        requirement_id = str(uuid.uuid4())
        db.execute(text("""INSERT INTO evidence_attestation_requirements
          (id,package_id,organization_id,purpose,key_role) VALUES (:id,:pkg,:org,'evidence.assert','business')"""),
                   {"id": requirement_id, "pkg": package_id, "org": package_org})
        db.commit(); db.begin()
        fail(db, "UPDATE evidence_attestation_requirements SET purpose='handover.offer' WHERE id=:id", {"id": requirement_id}, "requirement append-only")
        fail(db, "DELETE FROM evidence_attestation_requirements WHERE id=:id", {"id": requirement_id}, "requirement append-only delete")
        attestation_id = str(uuid.uuid4())
        db.execute(text("""INSERT INTO evidence_attestations
          (attestation_id,package_id,requirement_id,manifest_digest,organization_id,signing_key_id,purpose,
           eip712_domain_json,assertion_json,typed_data_digest,nonce,signed_at,deadline,signature,recovered_address,verified_at,status)
          VALUES (:id,:pkg,:req,:md,:org,:key,'evidence.assert',:domain,:assertion,:td,:nonce,:signed,:deadline,:sig,:addr,:verified,'VALID')"""), {
            "id": attestation_id, "pkg": package_id, "req": requirement_id,
            "md": b"m" * 32, "org": package_org, "key": key_row,
            "domain": '{"name":"CarbonChain Evidence Protocol","version":"1","chainId":31337,"verifyingContract":"0x0000000000000000000000000000000000000123"}',
            "assertion": '{}', "td": b"t" * 32, "nonce": b"n" * 32,
            "signed": now, "deadline": now + timedelta(minutes=5), "sig": b"s" * 65,
            "addr": b"a" * 20, "verified": now,
        })
        db.commit(); db.begin()
        fail(db, "UPDATE evidence_attestations SET purpose='handover.offer' WHERE attestation_id=:id", {"id": attestation_id}, "attestation append-only")
        fail(db, "DELETE FROM evidence_attestations WHERE attestation_id=:id", {"id": attestation_id}, "attestation append-only delete")
        incomplete = db.execute(text("SELECT package_id FROM evidence_packages WHERE status='PREPARED' AND package_id<>:p LIMIT 1"), {"p": package_id}).scalar_one_or_none()
        if incomplete:
            fail(db, "UPDATE evidence_packages SET status='FINALIZED', finalized_at=now() WHERE package_id=:p", {"p": incomplete}, "incomplete finalization")
        print("P3 PostgreSQL key lifecycle/direct SQL matrix: PASS")


if __name__ == "__main__":
    main()
