"""Contract tests for v4.1 regulator challenge-response signing."""
import base64
from pathlib import Path
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND))

import main  # noqa: E402
from auth import hash_password  # noqa: E402
from database import get_db  # noqa: E402
from models import Base, RegulatorSecurityChallenge, User  # noqa: E402


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _csrf(client: TestClient) -> dict:
    return {"X-CSRF-Token": client.cookies.get("carbonchain_csrf")}


def test_regulator_key_signature_is_required_validated_and_single_use(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DEMO_REGULATOR_AUTH_BYPASS", False)
    engine = create_engine(f"sqlite:///{tmp_path / 'security-key.db'}", connect_args={"check_same_thread": False})
    testing_session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    with testing_session() as db:
        db.add(User(
            username="key_admin", password_hash=hash_password("test-password-123"),
            role="regulator", regulator_scope="super_admin", approved=True, mfa_enabled=False,
        ))
        db.commit()

    def override_db():
        db = testing_session()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(main.app) as client:
            assert client.post("/api/auth/login", json={
                "username": "key_admin", "password": "test-password-123",
            }).status_code == 200
            with testing_session() as db:
                admin = db.query(User).filter_by(username="key_admin").one()
                admin.mfa_enabled = True
                db.commit()

            private_key = ec.generate_private_key(ec.SECP256R1())
            public = private_key.public_key().public_numbers()
            jwk = {
                "kty": "EC", "crv": "P-256",
                "x": _b64url(public.x.to_bytes(32, "big")),
                "y": _b64url(public.y.to_bytes(32, "big")),
            }
            bound = client.post("/api/auth/security-keys", headers=_csrf(client), json={
                "key_name": "pytest simulated key", "public_key_jwk": jwk,
            })
            assert bound.status_code == 200
            fingerprint = bound.json()["data"]["fingerprint"]
            assert fingerprint.startswith("sha256:")

            issued = client.post("/api/auth/security-keys/operation-challenge", headers=_csrf(client), json={
                "operation": "regulator_account_create",
            })
            assert issued.status_code == 200
            challenge = issued.json()["data"]
            base_headers = {**_csrf(client), "X-CarbonChain-Key-Challenge": challenge["challenge_id"]}
            wrong = client.post("/api/regulator/accounts", headers={
                **base_headers, "X-CarbonChain-Key-Signature": _b64url(b"x" * 64),
            }, json={
                "operator_id": "KeyAudit01", "operator_name": "Key Auditor",
                "institution": "Test regulator office", "password": "test-password-123",
                "regulator_scope": "certificate_auditor",
            })
            assert wrong.status_code == 403

            challenge_bytes = base64.urlsafe_b64decode(challenge["challenge"] + "==")
            der_signature = private_key.sign(challenge_bytes, ec.ECDSA(hashes.SHA256()))
            r, s = decode_dss_signature(der_signature)
            raw_signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
            headers = {**base_headers, "X-CarbonChain-Key-Signature": _b64url(raw_signature)}
            accepted = client.post("/api/regulator/accounts", headers=headers, json={
                "operator_id": "KeyAudit01", "operator_name": "Key Auditor",
                "institution": "Test regulator office", "password": "test-password-123",
                "regulator_scope": "certificate_auditor",
            })
            assert accepted.status_code == 200
            replay = client.post("/api/regulator/accounts", headers=headers, json={
                "operator_id": "KeyAudit02", "operator_name": "Key Auditor Two",
                "institution": "Test regulator office", "password": "test-password-123",
                "regulator_scope": "certificate_auditor",
            })
            assert replay.status_code == 403
            with testing_session() as db:
                stored = db.get(RegulatorSecurityChallenge, challenge["challenge_id"])
                assert stored.used_at is not None
    finally:
        main.app.dependency_overrides.clear()


def test_demo_login_and_formal_regulator_identity_governance(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DEMO_REGULATOR_AUTH_BYPASS", True)
    engine = create_engine(f"sqlite:///{tmp_path / 'governance.db'}", connect_args={"check_same_thread": False})
    testing_session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    with testing_session() as db:
        db.add(User(
            username="admin", operator_id="admin", operator_name="Demo Admin",
            regulator_institution="CarbonChain Test Office", is_demo_account=True,
            password_hash=hash_password("123456"), role="regulator", regulator_scope="super_admin",
            approved=True,
        ))
        db.commit()

    def override_db():
        db = testing_session()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(main.app) as client:
            assert client.post("/api/auth/login", json={"username": "admin", "password": "123456"}).status_code == 200
            invalid_passwords = ("Abc123", "abcdefgh", "12345678")
            for password in invalid_passwords:
                response = client.post("/api/regulator/accounts", headers=_csrf(client), json={
                    "operator_id": "FormalUser01", "operator_name": "Formal Operator",
                    "institution": "Formal regulator office", "password": password,
                    "regulator_scope": "certificate_auditor",
                })
                assert response.status_code == 422

            created = client.post("/api/regulator/accounts", headers=_csrf(client), json={
                "operator_id": "FormalUser01", "operator_name": "Formal Operator",
                "institution": "Formal regulator office", "password": "Abcd1234",
                "regulator_scope": "certificate_auditor",
            })
            assert created.status_code == 200
            accounts = client.get("/api/regulator/accounts").json()["data"]
            formal = next(item for item in accounts if item["username"] == "FormalUser01")
            assert formal["operator_id"] == formal["username"]
            assert formal["operator_name"] == "Formal Operator"
            assert formal["institution"] == "Formal regulator office"
    finally:
        main.app.dependency_overrides.clear()
