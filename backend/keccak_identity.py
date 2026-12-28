"""Canonical representation for public Ethereum bytes32 identities."""
from __future__ import annotations

import re
from typing import Any


_HEX32 = re.compile(r"^[0-9a-fA-F]{64}$")


def canonical_keccak(value: Any) -> str:
    """Return a Keccak/bytes32 identity as ``0x`` plus 64 lowercase hex digits."""
    if isinstance(value, str):
        text = value[2:] if value.startswith(("0x", "0X")) else value
        if not _HEX32.fullmatch(text):
            raise ValueError("Keccak identity must be exactly 32 bytes of hexadecimal")
        return "0x" + text.lower()
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if len(raw) != 32:
            raise ValueError("Keccak identity must be exactly 32 bytes")
        return "0x" + raw.hex()
    raise TypeError("Keccak identity must be a string or bytes-like value")


def same_keccak(left: Any, right: Any) -> bool:
    """Compare two identities after strict canonicalization."""
    return canonical_keccak(left) == canonical_keccak(right)
