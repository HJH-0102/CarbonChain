from __future__ import annotations

import time
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.evidence.merkle import encode_salt, generate_inclusion_proof, merkle_root, verify_inclusion_proof


def item(index: int) -> dict:
    return {"path": f"/activity/item/{index:05d}", "item": {"value_type": "decimal", "value": str(index), "unit": "kWh"}, "salt": encode_salt(bytes([index % 251]) * 32)}


for size in (100, 1000, 10000):
    values = [item(i) for i in range(size)]
    start = time.perf_counter()
    root = "sha256:" + merkle_root(values).hex()
    root_ms = (time.perf_counter() - start) * 1000
    index = size // 2
    start = time.perf_counter()
    proof = generate_inclusion_proof(values, index)
    proof_ms = (time.perf_counter() - start) * 1000
    ordered = sorted(values, key=lambda value: value["path"].encode("utf-8"))
    selected = ordered[index]
    leaf = {"protocol": "cc-evidence-leaf", "version": "1", "path": selected["path"], "item": selected["item"], "salt": selected["salt"]}
    start = time.perf_counter()
    ok = verify_inclusion_proof(leaf, index, size, proof, root)
    verify_ms = (time.perf_counter() - start) * 1000
    print(f"leaves={size} root_ms={root_ms:.3f} proof_ms={proof_ms:.3f} verify_ms={verify_ms:.3f} verified={ok}")
