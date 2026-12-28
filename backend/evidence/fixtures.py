from .schema import schema_digest


def carbon_schema() -> dict:
    return {"id": "cc-carbon-evidence", "version": "1", "allow_unknown_paths": False, "paths": [
        {"path": "/activity/electricity/manufacturing", "required": True, "value_type": "decimal", "canonical_unit": "kWh", "nullable": False},
        {"path": "/results/carbon-intensity", "required": True, "value_type": "decimal", "canonical_unit": "kgCO2e/kWh", "nullable": False},
    ]}


def lifecycle_schema() -> dict:
    return {"id": "cc-lifecycle-evidence", "version": "1", "allow_unknown_paths": False, "paths": [
        {"path": "/activity/distance", "required": True, "value_type": "decimal", "canonical_unit": "km", "nullable": False},
        {"path": "/activity/stage", "required": True, "value_type": "string", "nullable": False},
    ]}


def certificate_schema() -> dict:
    return {"id": "cc-certificate-evidence", "version": "1", "allow_unknown_paths": False, "paths": [
        {"path": "/certificate/serial", "required": True, "value_type": "string", "nullable": False},
        {"path": "/certificate/grade", "required": True, "value_type": "string", "nullable": False},
    ]}


def fixture_schema_with_digest(factory) -> dict:
    schema = factory()
    return {**schema, "digest": schema_digest(schema)}
