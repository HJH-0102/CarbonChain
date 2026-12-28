from datetime import datetime

import pytest

from backend.evidence.canonicalization import canonical_bytes
from backend.evidence.disclosure import build_disclosure
from backend.evidence.errors import EvidenceProtocolError, NormalizationError, SchemaValidationError
from backend.evidence.manifest import manifest_digest
from backend.evidence.merkle import encode_salt, generate_inclusion_proof, leaf_hash, merkle_root, verify_inclusion_proof
from backend.evidence.schema import schema_digest, validate_evidence_items
from backend.evidence.fixtures import carbon_schema


def item(path, value, salt):
    return {"path": path, "item": {"value_type": "decimal", "value": value, "unit": "kWh",
            "provenance": {"source_type": "manual", "source_id": "MES-001", "producer_organization_id": "ORG-MANUFACTURER",
                           "captured_at": "2026-10-11T11:20:00.420+08:00"}}, "salt": encode_salt(salt)}


def test_normalization_and_jcs_are_distinct():
    assert canonical_bytes({"text": "e\u0301"}) == b'{"text":"\xc3\xa9"}'
    assert canonical_bytes({"value_type": "decimal", "value": "1e3"}) == b'{"value":"1000","value_type":"decimal"}'
    with pytest.raises(NormalizationError):
        canonical_bytes({"value": 1.2})


def test_timestamp_and_integer_rules():
    from backend.evidence.normalization import normalize_integer, normalize_timestamp
    assert normalize_timestamp("2026-10-11T11:25:17.420+08:00") == "2026-10-11T03:25:17.420Z"
    assert normalize_integer("-0") == "0"
    with pytest.raises(NormalizationError):
        normalize_integer("0001")
    with pytest.raises(NormalizationError):
        normalize_timestamp("2026-10-11T03:25:17")
    with pytest.raises(NormalizationError):
        normalize_timestamp("2026-10-11T03:25:17.4201Z")


def test_decimal_rejects_non_finite_and_pointer_escaping():
    from backend.evidence.normalization import normalize_decimal, validate_evidence_path
    assert normalize_decimal("2200.0") == "2200"
    assert normalize_decimal("+12.30") == "12.3"
    assert normalize_decimal("0.0001000") == "0.0001"
    with pytest.raises(NormalizationError):
        normalize_decimal("NaN")
    with pytest.raises(NormalizationError):
        normalize_decimal("Infinity")
    assert validate_evidence_path("/activity/a~1b/c~0d") == "/activity/a~1b/c~0d"
    with pytest.raises(EvidenceProtocolError):
        validate_evidence_path("carbon.manufacturing.electricity")


def test_schema_validation():
    schema = carbon_schema()
    valid = [item("/activity/electricity/manufacturing", "2200.0", bytes(range(32))),
             {"path": "/results/carbon-intensity", "item": {"value_type": "decimal", "value": "0.42", "unit": "kgCO2e/kWh", "provenance": {"source_type": "derived"}}, "salt": encode_salt(bytes(range(1, 33)))}]
    assert len(validate_evidence_items(valid, schema)) == 2
    with pytest.raises(SchemaValidationError):
        validate_evidence_items(valid[:-1], schema)
    with pytest.raises(SchemaValidationError):
        validate_evidence_items(valid + [valid[0]], schema)
    with pytest.raises(SchemaValidationError):
        validate_evidence_items([item("/activity/electricity/manufacturing", "1", bytes(range(32))),
                                 {"path": "/results/carbon-intensity", "item": {"value_type": "decimal", "value": "0.42", "unit": "kgCO2e/kWh"}, "salt": encode_salt(bytes(range(32)))}], schema)
    with pytest.raises(SchemaValidationError):
        validate_evidence_items([item("/unknown", "1", bytes(range(32))), valid[1]], schema)
    missing_provenance = {**valid[0], "item": {key: value for key, value in valid[0]["item"].items() if key != "provenance"}}
    with pytest.raises(SchemaValidationError):
        validate_evidence_items([missing_provenance, valid[1]], schema)


def test_schema_path_order_is_digest_invariant():
    first = carbon_schema()
    second = {**first, "paths": list(reversed(first["paths"]))}
    from backend.evidence.schema import validate_schema_definition
    assert validate_schema_definition(first) == validate_schema_definition(second)
    assert schema_digest(first) == schema_digest(second)


@pytest.mark.parametrize("size", [1, 2, 3, 4, 5, 7, 8, 9])
def test_merkle_sizes_and_proofs(size):
    evidence = [item(f"/a/{i}", str(i), bytes([i]) * 32) for i in range(size)]
    root = "sha256:" + merkle_root(evidence).hex()
    ordered = sorted(evidence, key=lambda x: x["path"].encode())
    for index, selected in enumerate(ordered):
        proof = generate_inclusion_proof(ordered, index)
        leaf = {"protocol": "cc-evidence-leaf", "version": "1", "path": selected["path"], "item": selected["item"], "salt": selected["salt"]}
        assert verify_inclusion_proof(leaf, index, size, proof, root)
        assert not verify_inclusion_proof({**leaf, "path": leaf["path"] + "-tampered"}, index, size, proof, root)
        assert not verify_inclusion_proof({**leaf, "item": {**leaf["item"], "value": "999"}}, index, size, proof, root)
        assert not verify_inclusion_proof({**leaf, "salt": encode_salt(bytes([255]) * 32)}, index, size, proof, root)
        if proof:
            with pytest.raises(EvidenceProtocolError):
                verify_inclusion_proof(leaf, index, size, proof[:-1], root)
            with pytest.raises(EvidenceProtocolError):
                verify_inclusion_proof(leaf, index, size, proof + [proof[-1]], root)


def test_manifest_substitution_changes_digest():
    evidence = [item("/a/1", "1", bytes([1]) * 32)]
    base = {"protocol": "cc-evidence-manifest", "version": "1", "package_id": "PKG-1",
            "subject": {"type": "battery", "id": "BAT-0001"}, "operation": {"id": "OP-1", "type": "carbon.calculation"},
            "evidence": {"series_id": "SERIES-1", "version": 1, "previous_manifest_digest": None},
            "schema": {"id": "cc-carbon-evidence", "version": "1", "digest": "sha256:" + "0" * 64},
            "canonicalization": {"scheme": "cc-evidence-c14n-v1"},
            "merkle": {"scheme": "cc-merkle-rfc6962-v1", "hash_algorithm": "sha-256", "root": "sha256:" + merkle_root(evidence).hex(), "leaf_count": 1},
            "prepared_at": "2026-10-11T03:25:17.420Z"}
    original = manifest_digest(base)
    for field, replacement in (("package_id", "PKG-2"), ("prepared_at", "2026-10-11T03:25:18.420Z")):
        changed = {**base, field: replacement}
        assert manifest_digest(changed) != original
    changed = {**base, "evidence": {**base["evidence"], "version": 2, "previous_manifest_digest": original}}
    assert manifest_digest(changed) != original


def test_manifest_and_disclosure():
    evidence = [item("/a/1", "1", bytes([1]) * 32), item("/a/2", "2", bytes([2]) * 32), item("/a/3", "3", bytes([3]) * 32)]
    manifest = {"protocol": "cc-evidence-manifest", "version": "1", "package_id": "PKG-1",
                "subject": {"type": "battery", "id": "BAT-0001"}, "operation": {"id": "OP-1", "type": "carbon.calculation"},
                "evidence": {"series_id": "SERIES-1", "version": 1, "previous_manifest_digest": None},
                "schema": {"id": "cc-carbon-evidence", "version": "1", "digest": schema_digest(carbon_schema())},
                "canonicalization": {"scheme": "cc-evidence-c14n-v1"},
                "merkle": {"scheme": "cc-merkle-rfc6962-v1", "hash_algorithm": "sha-256", "root": "sha256:" + merkle_root(evidence).hex(), "leaf_count": 3},
                "prepared_at": "2026-10-11T03:25:17.420Z"}
    disclosure = build_disclosure(manifest, ["/a/2"], evidence)
    from backend.evidence.verification import verify_disclosure_integrity
    assert verify_disclosure_integrity(disclosure, manifest_digest(manifest))
    assert not verify_disclosure_integrity({**disclosure, "manifest": {**manifest, "package_id": "PKG-2"}}, manifest_digest(manifest))
