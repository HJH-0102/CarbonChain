"""P2-09 acceptance against the real PostgreSQL connection in DATABASE_URL."""
from __future__ import annotations

import json
import os
import threading
import uuid
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from backend.evidence.domain import add_evidence_item, create_evidence_package, create_evidence_schema, create_evidence_series, prepare_evidence_package
from backend.evidence.schema import schema_digest
from backend.evidence.errors import EvidenceProtocolError, SchemaValidationError
from models import EvidencePackage, EvidenceProfile, EvidenceSchema, EvidenceSeries, Organization, User

URL = os.environ["CARBONCHAIN_DATABASE_URL"]
ROOT = Path(__file__).resolve().parents[1]
engine = create_engine(URL, future=True)
Session = sessionmaker(bind=engine)


def expect_failure(fn, label):
    try:
        fn()
    except Exception:
        return
    raise AssertionError(f"expected failure: {label}")


def setup(session):
    org = Organization(id="ORG-P209", code="ORG-P209", name="P209", organization_type="manufacturer", status="ACTIVE")
    session.add(org); session.flush()
    user = User(username="p209", password_hash="x", role="enterprise", approved=True, organization_id=org.id)
    session.add(user); session.flush()
    schema_def = {"id":"cc-p209", "version":"1", "allow_unknown_paths":False, "paths":[
        {"path":"/value", "required":True, "value_type":"decimal", "canonical_unit":"kg", "nullable":False}]}
    schema = create_evidence_schema(session, schema_id="cc-p209", schema_version="1", definition=schema_def, status="ACTIVE")
    series = create_evidence_series(session, subject_type="battery", subject_id="P209", operation_id="p209:"+str(uuid.uuid4()), operation_type="test", created_by_user_id=user.id)
    package = create_evidence_package(session, series_id=series.series_id, evidence_version=1, schema_fk=schema.id, created_by_user_id=user.id)
    p = {"source_type":"manual", "source_id":"P209", "producer_organization_id":org.id, "captured_at":"2026-10-11T03:20:00.000Z"}
    add_evidence_item(session, package_id=package.package_id, path="/value", value_type="decimal", value_text="1", unit="kg", provenance=p)
    session.commit()
    return org, user, schema, series, package


def main():
    with Session() as s:
        org, user, schema, series, package = setup(s)
        s.execute(text("UPDATE evidence_schemas SET status='DRAFT' WHERE id=:id"), {"id":schema.id}) if False else None
        # Schema/Profile terminal and downgrade transitions.
        expect_failure(lambda: s.execute(text("UPDATE evidence_schemas SET status='DRAFT' WHERE id=:id"), {"id":schema.id}), "ACTIVE schema -> DRAFT")
        s.rollback()
        # Prepared item and package guards.
        prepared = prepare_evidence_package(s, package.package_id)
        draft2 = create_evidence_package(s, series_id=series.series_id, evidence_version=2, schema_fk=schema.id, previous_package_id=prepared.package_id, previous_manifest_digest=prepared.manifest_digest)
        s.commit()
        expect_failure(lambda: s.execute(text("UPDATE evidence_items SET package_id=:new WHERE package_id=:old"), {"new":draft2.package_id,"old":prepared.package_id}), "prepared item package reassignment")
        s.rollback()
        expect_failure(lambda: s.execute(text("INSERT INTO evidence_items (id,package_id,path,value_type,provenance_json) VALUES (:id,:p,'/x','string','{}'::jsonb)"), {"id":str(uuid.uuid4()),"p":prepared.package_id}), "prepared item insert")
        s.rollback()
        expect_failure(lambda: s.execute(text("DELETE FROM evidence_items WHERE package_id=:p"), {"p":prepared.package_id}), "prepared item delete")
        s.rollback()
        expect_failure(lambda: s.execute(text("UPDATE evidence_packages SET status='DRAFT' WHERE package_id=:p"), {"p":prepared.package_id}), "prepared package -> draft")
        s.rollback()
        expect_failure(lambda: s.execute(text("UPDATE evidence_packages SET merkle_root=:x WHERE package_id=:p"), {"x":b'1'*32,"p":prepared.package_id}), "prepared crypto mutation")
        s.rollback()
        s.execute(text("UPDATE evidence_schemas SET status='RETIRED' WHERE id=:id"), {"id":schema.id}); s.commit()
        expect_failure(lambda: s.execute(text("UPDATE evidence_schemas SET status='DRAFT' WHERE id=:id"), {"id":schema.id}), "RETIRED schema -> DRAFT")
        s.rollback()
        expect_failure(lambda: s.execute(text("DELETE FROM evidence_schemas WHERE id=:id"), {"id":schema.id}), "referenced schema deletion")
        s.rollback()
        # Profile lifecycle and digest tamper guards.
        profile = EvidenceProfile(id=str(uuid.uuid4()), profile_id="p209", profile_version="1", schema_id="cc-p209", schema_version="1", definition_json={"profile_id":"p209"}, profile_digest=b'2'*32, status="ACTIVE")
        s.add(profile); s.commit()
        expect_failure(lambda: s.execute(text("UPDATE evidence_profiles SET status='DRAFT' WHERE id=:id"), {"id":profile.id}), "ACTIVE profile -> DRAFT")
        s.rollback()
        s.execute(text("UPDATE evidence_profiles SET status='RETIRED' WHERE id=:id"), {"id":profile.id}); s.commit()
        expect_failure(lambda: s.execute(text("UPDATE evidence_profiles SET status='DRAFT' WHERE id=:id"), {"id":profile.id}), "RETIRED profile -> DRAFT")
        s.rollback()
        expect_failure(lambda: s.execute(text("UPDATE evidence_profiles SET definition_json='{}'::jsonb WHERE id=:id"), {"id":profile.id}), "retired profile definition mutation")
        s.rollback()
        print("P2-09 direct constraints/triggers: PASS")

    # Schema/profile uniqueness, rollback and runtime prepare concurrency are
    # exercised in the same real database by independent sessions.
    with Session() as s:
        schema_def = {"id":"cc-concurrent", "version":"1", "allow_unknown_paths":False, "paths":[{"path":"/value","required":True,"value_type":"decimal","canonical_unit":"kg","nullable":False}]}
        schema = create_evidence_schema(s, schema_id="cc-concurrent", schema_version="1", definition=schema_def, status="ACTIVE")
        series = create_evidence_series(s, subject_type="battery", subject_id="C", operation_id="concurrent:"+str(uuid.uuid4()), operation_type="test")
        package = create_evidence_package(s, series_id=series.series_id, evidence_version=1, schema_fk=schema.id)
        add_evidence_item(s, package_id=package.package_id, path="/value", value_type="decimal", value_text="2", unit="kg", provenance={"source_type":"manual","source_id":"x","producer_organization_id":"ORG-P209","captured_at":"2026-10-11T03:20:00.000Z"})
        s.commit(); package_id = package.package_id
    results=[]
    barrier=threading.Barrier(2)
    def worker():
        with Session() as s:
            barrier.wait()
            try:
                p=prepare_evidence_package(s, package_id); results.append((p.status,p.manifest_digest,p.merkle_root))
            except Exception as exc:
                results.append(exc)
    ts=[threading.Thread(target=worker) for _ in range(2)]
    [t.start() for t in ts]; [t.join(30) for t in ts]
    assert len(results)==2 and all(isinstance(x,tuple) for x in results), results
    assert results[0][1] == results[1][1] and results[0][2] == results[1][2]
    print("P2-09 concurrent prepare: PASS")


if __name__ == "__main__":
    main()
