from types import SimpleNamespace

from backend.main import _canonical_carbon_evidence_package


class _Query:
    def __init__(self, rows):
        self.rows = rows

    def join(self, *args, **kwargs):
        return self

    def filter(self, *args, **kwargs):
        return self

    def order_by(self, *args, **kwargs):
        return self

    def all(self):
        return self.rows


class _Db:
    def __init__(self, rows):
        self.rows = rows

    def query(self, *args):
        return _Query(self.rows)


def _package(schema_id, operation_type, created_at):
    return SimpleNamespace(
        package_id=f"PKG-{schema_id}-{operation_type}",
        created_at=created_at,
        manifest_json={
            "subject": {"type": "battery", "id": "BAT-RC3"},
            "schema": {
                "id": schema_id,
                "version": "2",
                "digest": "sha256:4c37700045a7e03fb6f14a5cb158b763f4e6d6cbf68dcff53f924c87a9f22aef",
            },
            "operation": {"type": operation_type},
        },
    )


def test_zkp_source_stays_on_carbon_after_later_lifecycle_and_certificate_evidence():
    carbon = _package("cc-carbon-evidence", "carbon.calculation", 1)
    lifecycle = _package("cc-lifecycle-evidence", "lifecycle.event", 2)
    certificate = _package("cc-certificate-evidence", "certificate.projection", 3)

    selected = _canonical_carbon_evidence_package(_Db([certificate, lifecycle, carbon]), "BAT-RC3")

    assert selected is carbon
