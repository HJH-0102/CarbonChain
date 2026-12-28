from datetime import datetime, timedelta, timezone

import pytest

from backend.evidence.attestation_policy import resolve_requirements


def item(path, value):
    return {"path": path, "item": {"value": value}}


def test_carbon_requires_origin_business_assertion():
    result = resolve_requirements(schema_id="cc-carbon-evidence", origin_organization_id="ORG-MANUFACTURER", evidence_items=[])
    assert [(r.organization_id, r.purpose, r.key_role) for r in result] == [("ORG-MANUFACTURER", "evidence.assert", "business")]


def test_transfer_requires_two_distinct_same_manifest_requirements():
    result = resolve_requirements(schema_id="cc-lifecycle-evidence", origin_organization_id="ORG-SUPPLIER", evidence_items=[
        item("/lifecycle/stage", "responsibility.transfer"),
        item("/responsibility/organization-id", "ORG-SUPPLIER"),
        item("/responsibility/from-organization-id", "ORG-SUPPLIER"),
        item("/responsibility/to-organization-id", "ORG-MANUFACTURER"),
    ])
    assert [(r.organization_id, r.purpose) for r in result] == [("ORG-SUPPLIER", "handover.offer"), ("ORG-MANUFACTURER", "handover.accept")]


def test_transfer_rejects_missing_party_or_origin_mismatch():
    with pytest.raises(ValueError):
        resolve_requirements(schema_id="cc-lifecycle-evidence", origin_organization_id="ORG-OTHER", evidence_items=[
            item("/lifecycle/stage", "responsibility.transfer"), item("/responsibility/organization-id", "ORG-SUPPLIER"),
            item("/responsibility/from-organization-id", "ORG-SUPPLIER")])
