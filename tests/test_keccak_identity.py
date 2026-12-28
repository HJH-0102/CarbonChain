import pytest
from hexbytes import HexBytes

from backend.keccak_identity import canonical_keccak, same_keccak


RUNTIME = "711c5e871efb2975b56fb9b5543c439a0dca8601f882dd23c3604e2d46e40df9"
EXPECTED = "0x" + RUNTIME


@pytest.mark.parametrize("value", [
    bytes.fromhex(RUNTIME),
    HexBytes(bytes.fromhex(RUNTIME)),
    RUNTIME,
    RUNTIME.upper(),
    EXPECTED,
    "0x" + RUNTIME[:12].upper() + RUNTIME[12:],
])
def test_canonical_keccak_accepts_equivalent_forms(value):
    assert canonical_keccak(value) == EXPECTED


@pytest.mark.parametrize("value", [
    "",
    "0x",
    "g" * 64,
    "0" * 63,
    "0" * 65,
    bytes(31),
    bytes(33),
    123,
])
def test_canonical_keccak_rejects_invalid_forms(value):
    with pytest.raises((TypeError, ValueError)):
        canonical_keccak(value)


def test_server_web3_hex_prefix_difference_is_equivalent():
    web3_style = RUNTIME
    assert same_keccak(EXPECTED, web3_style)

    tampered = "0x" + ("0" if RUNTIME[0] != "0" else "1") + RUNTIME[1:]
    assert not same_keccak(EXPECTED, tampered)
