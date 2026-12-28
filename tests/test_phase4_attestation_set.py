from phase4.attestation_set import (
    ATTESTATION_LEAF_TYPEHASH, ATTESTATION_SET_TYPEHASH, attestation_leaf,
    attestation_set_digest, package_id_hash,
)
import pytest


PACKAGE = "PKG-P4-VECTOR-0001"
PACKAGE_HASH = bytes.fromhex("7467f6506fb13dbe8c0367f62b0f2dcee0f06132dd1ae1afb1f8988138f3b8ec")
MANIFEST = bytes.fromhex("08676d51e2341f89451c62e93805f93a897aa96d99e4c2209bde9c8390225aff")
A0 = bytes.fromhex("d43f975227a1d7e91f1b2dcae8eacd622916e0243fd804e7b97b3ee9547f3032")
A1 = bytes.fromhex("9bc5de3217570fa277ec5ddc4b375a91a3ad0afdbb62eef6ff423858e4a65eca")
S0 = bytes.fromhex("f5f9afac5d94b9c7844a1cee603641994f4688b4ba06eb7542a9a558d1e7864d51d7d5ed2b77f7111ddf6265457d07fd8c9b0b862b381d8c0323429d0f214c411c")
S1 = bytes.fromhex("3661054362c27a96d38b9cef157af27d24ea9d2e4508491d6d7dd3ac547426a50309952decf3f7cc21b66348ac9525c16125afbb8e36a594c97adf7013e8f0d41b")
EXPECTED = bytes.fromhex("ccd557c44d3296ba0d40a0ed440c79275e6d692a6f9eb3b280695cd65f9ae020")


def test_official_vector_and_hash_constants():
    assert package_id_hash(PACKAGE) == PACKAGE_HASH
    assert ATTESTATION_LEAF_TYPEHASH.hex() == "ad0709051a797b32c139d3c12e72e981f41613c511008c489ea31471c20a7197"
    assert ATTESTATION_SET_TYPEHASH.hex() == "be5b531619e66382a7a22f5e611d1cf509b8c447f6b28fc696ec49be8e4a432a"
    assert attestation_leaf(A0, S0).hex() == "820d92ca2ef3e31920d567e319a5decd54d2b1752d34599d4938b4bc3546d9d3"
    assert attestation_leaf(A1, S1).hex() == "029733883a3f2bf334273fef0ad0ffecb5262149aaea2725732970362a22a934"
    assert attestation_set_digest(PACKAGE_HASH, MANIFEST, 7, [(A0, S0), (A1, S1)]) == EXPECTED


def test_order_is_raw_byte_lexicographic_and_mutations_change_digest():
    base = attestation_set_digest(PACKAGE_HASH, MANIFEST, 7, [(A0, S0), (A1, S1)])
    assert attestation_set_digest(PACKAGE_HASH, MANIFEST, 7, [(A1, S1), (A0, S0)]) == base
    assert attestation_set_digest(PACKAGE_HASH, MANIFEST, 8, [(A0, S0), (A1, S1)]) != base
    assert attestation_set_digest(bytes.fromhex("01" * 32), MANIFEST, 7, [(A0, S0), (A1, S1)]) != base
    assert attestation_set_digest(PACKAGE_HASH, bytes.fromhex("02" * 32), 7, [(A0, S0), (A1, S1)]) != base
    assert attestation_set_digest(PACKAGE_HASH, MANIFEST, 7, [(A0, bytes([S0[0] ^ 1]) + S0[1:]), (A1, S1)]) != base


@pytest.mark.parametrize("signatures", [[], [(A0, S0[:64])], [(A0, S0 + b"\x00")], [(A0, S0), (A0, S0)]])
def test_invalid_sets_are_rejected(signatures):
    with pytest.raises(ValueError):
        attestation_set_digest(PACKAGE_HASH, MANIFEST, 7, signatures)


def test_count_is_derived_not_caller_supplied():
    # The Python API derives attestationCount from the leaf set, preventing mismatch.
    assert attestation_set_digest(PACKAGE_HASH, MANIFEST, 7, [(A0, S0)]) != EXPECTED
