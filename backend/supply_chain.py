"""Product-centric battery passport roles and disclosure policy."""

SUPPLY_CHAIN_ROLES = {
    "battery_manufacturer": {
        "label": "动力电池制造商",
        "stage": "MANUFACTURING",
        "stage_label": "电池制造",
        "stage_order": 20,
        "passport_owner": True,
    },
    "material_supplier": {
        "label": "材料供应商",
        "stage": "MATERIAL_SUPPLY",
        "stage_label": "材料供应",
        "stage_order": 10,
        "passport_owner": False,
    },
    "logistics_provider": {
        "label": "物流运输企业",
        "stage": "LOGISTICS",
        "stage_label": "物流运输",
        "stage_order": 30,
        "passport_owner": False,
    },
    "operating_enterprise": {
        "label": "运营维护企业",
        "stage": "OPERATION",
        "stage_label": "运营维护",
        "stage_order": 40,
        "passport_owner": False,
    },
    "second_life_enterprise": {
        "label": "梯次利用企业",
        "stage": "SECOND_LIFE",
        "stage_label": "梯次利用",
        "stage_order": 50,
        "passport_owner": False,
    },
    "recycler": {
        "label": "回收再生企业",
        "stage": "RECYCLING",
        "stage_label": "回收再生",
        "stage_order": 60,
        "passport_owner": False,
    },
}

DEFAULT_SUPPLY_CHAIN_ROLE = "battery_manufacturer"


def role_definition(role: str | None) -> dict:
    return SUPPLY_CHAIN_ROLES.get(role or "", SUPPLY_CHAIN_ROLES[DEFAULT_SUPPLY_CHAIN_ROLE])


def public_roles() -> list[dict]:
    return [{"value": key, **value} for key, value in SUPPLY_CHAIN_ROLES.items()]
