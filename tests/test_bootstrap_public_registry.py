from pathlib import Path


def test_bootstrap_activates_keys_only_after_purpose_rows_are_flushed():
    source = Path("deployment/scripts/bootstrap-public-registry.py").read_text(encoding="utf-8")

    pending = source.index('status="PENDING"')
    purpose_add = source.index("db.add(OrganizationSigningKeyPurpose")
    activation = source.index('key.status = "ACTIVE"')

    assert pending < purpose_add < activation
    assert "db.flush()\n            key.status" in source
