from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.evidence.canonicalization import canonical_bytes, digest_text
from backend.evidence.fixtures import carbon_schema
from backend.evidence.manifest import manifest_digest
from backend.evidence.merkle import encode_salt, generate_inclusion_proof, merkle_root
from backend.evidence.schema import schema_digest

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "test-vectors" / "evidence-v1.json"


def e(path: str, value: str, salt_byte: int, unit: str = "kWh") -> dict:
    return {"path": path, "item": {"value_type": "decimal", "value": value, "unit": unit,
            "provenance": {"source_type": "manual", "source_id": "MES-001", "producer_organization_id": "ORG-MANUFACTURER",
                           "captured_at": "2026-10-11T11:20:00.420+08:00"}}, "salt": encode_salt(bytes([salt_byte]) * 32)}


def leaf_record(item: dict) -> dict:
    leaf = {"protocol": "cc-evidence-leaf", "version": "1", "path": item["path"], "item": item["item"], "salt": item["salt"]}
    return {"input": leaf, "canonical_json": canonical_bytes(leaf).decode(), "canonical_utf8_hex": canonical_bytes(leaf).hex(),
            "leaf_hash": digest_text(leaf, b"\x00")}


def build() -> dict:
    sizes = {str(size): [e(f"/activity/a/{i}", str(i), i + 1) for i in range(size)] for size in (1, 2, 3, 4, 5, 7, 8, 9)}
    merkle_vectors = []
    for name, items in sizes.items():
        ordered = sorted(items, key=lambda x: x["path"].encode())
        merkle_vectors.append({"name": f"merkle-{name}", "items": ordered, "root": "sha256:" + merkle_root(ordered).hex(),
                               "proofs": [{"index": i, "audit_path": generate_inclusion_proof(ordered, i)} for i in range(len(ordered))]})
    items = [e("/activity/electricity/manufacturing", "2200.0", 11), e("/results/carbon-intensity", "0.42", 12, "kgCO2e/kWh")]
    manifest = {"protocol": "cc-evidence-manifest", "version": "1", "package_id": "PKG-VECTOR-0001",
                "subject": {"type": "battery", "id": "BAT-0001"}, "operation": {"id": "OP-CARBON-0001", "type": "carbon.calculation"},
                "evidence": {"series_id": "SERIES-0001", "version": 1, "previous_manifest_digest": None},
                "schema": {"id": "cc-carbon-evidence", "version": "1", "digest": schema_digest(carbon_schema())},
                "canonicalization": {"scheme": "cc-evidence-c14n-v1"},
                "merkle": {"scheme": "cc-merkle-rfc6962-v1", "hash_algorithm": "sha-256", "root": "sha256:" + merkle_root(items).hex(), "leaf_count": len(items)},
                "prepared_at": "2026-10-11T03:25:17.420Z"}
    manifest_v2 = {**manifest, "package_id": "PKG-VECTOR-0002",
                   "evidence": {"series_id": "SERIES-0001", "version": 2, "previous_manifest_digest": manifest_digest(manifest)}}
    return {"protocol": "CarbonChain Evidence Protocol v1 test vectors", "encoding": {"text": "UTF-8", "bytes": "hex where named"},
            "vectors": {"unicode_nfc": {"input": {"text": "e\u0301"}, "canonical_json": canonical_bytes({"text": "e\u0301"}).decode()},
                        "decimal": {"input": {"value_type": "decimal", "value": "2200.0"}, "normalized": {"value_type": "decimal", "value": "2200"}},
                        "timestamp": {"input": "2026-10-11T11:25:17.420+08:00", "normalized": "2026-10-11T03:25:17.420Z"},
                        "schema": {"input": carbon_schema(), "canonical_json": canonical_bytes(carbon_schema()).decode(), "canonical_utf8_hex": canonical_bytes(carbon_schema()).hex(), "digest": schema_digest(carbon_schema())},
                        "leaves": [leaf_record(item) for item in items], "merkle": merkle_vectors,
                        "manifest": {"input": manifest, "canonical_json": canonical_bytes(manifest).decode(), "canonical_utf8_hex": canonical_bytes(manifest).hex(), "digest": manifest_digest(manifest)},
                        "manifest_v2": {"input": manifest_v2, "canonical_json": canonical_bytes(manifest_v2).decode(), "canonical_utf8_hex": canonical_bytes(manifest_v2).hex(), "digest": manifest_digest(manifest_v2)},
                        "tampered_disclosure": {"manifest": {**manifest, "package_id": "PKG-TAMPERED"}, "expected_valid": False}}}


if __name__ == "__main__":
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(build(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(OUT)
