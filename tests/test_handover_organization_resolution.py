from types import SimpleNamespace

from evidence.handover_service import _organization_code


class _Db:
    def __init__(self, organization):
        self.organization = organization

    def get(self, _model, _organization_id):
        return self.organization


def test_handover_resolves_registry_uuid_to_protocol_organization_code():
    organization = SimpleNamespace(code="ORG-MANUFACTURER")
    user = SimpleNamespace(organization_id="99a3f953-1fad-46a7-a4f8-473b52a929cb")

    assert _organization_code(_Db(organization), user) == "ORG-MANUFACTURER"


def test_handover_keeps_code_compatible_fixture_users():
    user = SimpleNamespace(organization_id="ORG-LOGISTICS")

    assert _organization_code(_Db(None), user) == "ORG-LOGISTICS"
