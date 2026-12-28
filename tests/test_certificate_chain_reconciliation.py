from types import SimpleNamespace

from certificate_evidence_integration import reconcile_confirmed_certificate_projection
from relayer_worker import reconcile_confirmed_business_states
from models import CertificateRequest, CertificateVersion, EvidencePackage, EvidenceSeries, SignedBusinessOperation


class _Db:
    def __init__(self, values):
        self.values = values

    def get(self, model, key):
        return self.values.get((model, key))


class _RowsDb:
    def __init__(self, rows):
        self.rows = rows
        self.commits = 0

    def query(self, *_models):
        return self

    def join(self, *_args):
        return self

    def filter(self, *_args):
        return self

    def all(self):
        return self.rows

    def commit(self):
        self.commits += 1


def test_confirmed_certificate_projection_approves_request_and_activates_version():
    package = SimpleNamespace(series_id="series-1")
    series = SimpleNamespace(
        operation_type="certificate.projection",
        operation_id="certificate.projection:cert-v1",
        subject_id="BAT-1",
    )
    request = SimpleNamespace(id=7, battery_id="BAT-1", status="pending_chain")
    version = SimpleNamespace(request_id=7, status="issued", chain_operation_id="certificate.issue:v1")
    operation = SimpleNamespace(status="signed")
    db = _Db({
        (EvidencePackage, "pkg-1"): package,
        (EvidenceSeries, "series-1"): series,
        (CertificateVersion, "cert-v1"): version,
        (CertificateRequest, 7): request,
        (SignedBusinessOperation, "certificate.issue:v1"): operation,
    })

    assert reconcile_confirmed_certificate_projection(db, package_id="pkg-1") is True
    assert request.status == "approved"
    assert version.status == "active"
    assert operation.status == "confirmed"


def test_non_certificate_projection_does_not_mutate_business_state():
    package = SimpleNamespace(series_id="series-1")
    series = SimpleNamespace(operation_type="carbon.calculation", operation_id="carbon.calculation:BAT-1")
    request = SimpleNamespace(status="pending_chain")
    db = _Db({
        (EvidencePackage, "pkg-1"): package,
        (EvidenceSeries, "series-1"): series,
    })

    assert reconcile_confirmed_certificate_projection(db, package_id="pkg-1") is False
    assert request.status == "pending_chain"


def test_confirmed_business_reconciliation_catches_up_old_worker_state(monkeypatch):
    intent = SimpleNamespace(package_id="pkg-1")
    db = _RowsDb([(SimpleNamespace(status="CONFIRMED"), intent)])
    calls = []
    monkeypatch.setattr(
        "certificate_evidence_integration.reconcile_confirmed_certificate_projection",
        lambda _db, *, package_id: calls.append(package_id) or True,
    )

    assert reconcile_confirmed_business_states(db) == 1
    assert calls == ["pkg-1"]
    assert db.commits == 1
