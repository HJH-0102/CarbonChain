"""Load only public organization and signing-key metadata into an empty database."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from database import SessionLocal  # noqa: E402
from models import (Organization, OrganizationSigningKey,
                    OrganizationSigningKeyPurpose)  # noqa: E402

ORGANIZATION_TYPES = {
    "ORG-REGULATOR": "regulator", "ORG-SUPPLIER": "supplier",
    "ORG-MANUFACTURER": "manufacturer", "ORG-LOGISTICS": "logistics",
    "ORG-OPERATOR": "operator", "ORG-SECOND-LIFE": "second_life",
    "ORG-RECYCLER": "recycler",
}
ROLE_PURPOSES = {
    "business": ("evidence.assert", "handover.offer", "handover.accept"),
    "certificate_issuer": ("certificate.issue", "certificate.status"),
}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--registry", type=Path,
                        default=Path(".runtime/besu-public/organization-signing-registry.json"))
    args = parser.parse_args()
    registry = json.loads(args.registry.read_text(encoding="utf-8"))
    if registry.get("chainId") != 20261012:
        raise SystemExit("registry chain id mismatch")
    db = SessionLocal()
    try:
        organization_ids = {}
        for code, kind in ORGANIZATION_TYPES.items():
            organization = db.query(Organization).filter_by(code=code).one_or_none()
            if organization is None:
                organization = Organization(
                    id=str(uuid.uuid4()), code=code, name=code.removeprefix("ORG-").replace("-", " ").title(),
                    organization_type=kind, status="ACTIVE")
                db.add(organization)
                db.flush()
            organization_ids[code] = organization.id
        for item in registry["keys"]:
            organization_id = organization_ids[item["organizationId"]]
            address = item["address"]
            key = db.query(OrganizationSigningKey).filter_by(
                organization_id=organization_id, key_id=item["keyId"]).one_or_none()
            if key is not None:
                continue
            raw_address = bytes.fromhex(address.removeprefix("0x"))
            public_key = bytes.fromhex(item["publicKey"].removeprefix("0x"))
            key = OrganizationSigningKey(
                id=str(uuid.uuid4()), organization_id=organization_id,
                key_id=item["keyId"], ethereum_address=raw_address, address=address,
                public_key=public_key, fingerprint=hashlib.sha256(public_key).hexdigest(),
                key_role=item["role"], purpose=item["role"], status="PENDING",
                valid_from=datetime.now(timezone.utc))
            db.add(key)
            db.flush()
            for purpose in ROLE_PURPOSES[item["role"]]:
                db.add(OrganizationSigningKeyPurpose(signing_key_id=key.id, purpose=purpose))
            db.flush()
            key.status = "ACTIVE"
            key.activated_at = datetime.now(timezone.utc)
        db.commit()
        print(json.dumps({"status": "ok", "organizations": len(organization_ids),
                          "publicKeys": len(registry["keys"])}))
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


if __name__ == "__main__":
    if not os.getenv("CARBONCHAIN_DATABASE_URL"):
        raise SystemExit("CARBONCHAIN_DATABASE_URL is required")
    main()
