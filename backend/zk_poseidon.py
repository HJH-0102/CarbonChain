"""Frozen ZK-A Poseidon commitment implementation (BN254, width 7).

Constants are mechanically extracted from the pinned circomlibjs 0.1.7
distribution.  This is the six-input instance used by the frozen circuit.
"""
from __future__ import annotations

import json
from pathlib import Path

from eth_utils import keccak

FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617
_CONSTANTS = json.loads((Path(__file__).with_name("zk_poseidon_constants_width7.json")).read_text())
_C = [int(v, 0) for v in _CONSTANTS["C"]]
_M = [[int(v, 0) for v in row] for row in _CONSTANTS["M"]]
_DOMAIN = int.from_bytes(keccak(b"CarbonChain:ZKCarbonIntensityCommitment:v1"), "big") % FR
_PATH = int.from_bytes(keccak(b"/results/carbon-intensity"), "big") % FR


def _poseidon6(inputs: list[int]) -> int:
    if len(inputs) != 6:
        raise ValueError("the frozen commitment requires six inputs")
    state = [0] + [value % FR for value in inputs]
    rounds_f, rounds_p = 8, 63
    for r in range(rounds_f + rounds_p):
        state = [(value + _C[r * 7 + i]) % FR for i, value in enumerate(state)]
        if r < rounds_f // 2 or r >= rounds_f // 2 + rounds_p:
            state = [pow(value, 5, FR) for value in state]
        else:
            state[0] = pow(state[0], 5, FR)
        state = [sum(_M[i][j] * state[j] for j in range(7)) % FR for i in range(7)]
    return state[0]


def commitment(manifest_digest: str, value_scaled: int, salt_field: int) -> int:
    raw = manifest_digest.removeprefix("sha256:")
    if len(raw) != 64:
        raise ValueError("manifest digest must be sha256:<32 bytes>")
    if not 0 <= salt_field < (1 << 248):
        raise ValueError("salt field must be a 31-byte integer")
    return _poseidon6([
        _DOMAIN,
        _PATH,
        int(raw[:32], 16),
        int(raw[32:], 16),
        value_scaled,
        salt_field,
    ])


def fields() -> tuple[int, int]:
    return _DOMAIN, _PATH
