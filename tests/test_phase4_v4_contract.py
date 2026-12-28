import json
from pathlib import Path

import pytest
from web3 import Web3
from web3.providers.eth_tester import EthereumTesterProvider


BUILD = Path(__file__).parents[1] / "contracts" / "build" / "v4"
PACKAGE = bytes.fromhex("74" * 32)
MANIFEST = bytes.fromhex("08" * 32)
SET = bytes.fromhex("cc" * 32)


@pytest.fixture()
def chain():
    w3 = Web3(EthereumTesterProvider())
    w3.eth.default_account = w3.eth.accounts[0]
    artifact = json.loads((BUILD / "CarbonPassportRegistryV4.abi.json").read_text())
    bytecode = (BUILD / "CarbonPassportRegistryV4.creation.bin").read_text().strip()
    contract = w3.eth.contract(abi=artifact, bytecode=bytecode)
    address = w3.eth.wait_for_transaction_receipt(
        contract.constructor(w3.eth.accounts[0]).transact()
    ).contractAddress
    return w3, w3.eth.contract(address=address, abi=artifact)


def tx(contract, fn, sender=None):
    return contract.functions[fn[0]](*fn[1:]).transact({"from": sender} if sender else {})


def test_anchor_lifecycle_access_pause_and_immutability(chain):
    w3, c = chain
    writer = w3.eth.accounts[0]
    other = w3.eth.accounts[1]
    writer_role = c.functions.ANCHOR_WRITER_ROLE().call()
    pauser_role = c.functions.PAUSER_ROLE().call()
    admin_role = c.functions.DEFAULT_ADMIN_ROLE().call()
    package = Web3.keccak(text="package-one")
    created = c.functions.anchorEvidence(package, MANIFEST, SET, 2, 7).call({"from": writer})
    assert created is True
    receipt = w3.eth.wait_for_transaction_receipt(c.functions.anchorEvidence(package, MANIFEST, SET, 2, 7).transact({"from": writer}))
    anchor = c.functions.getAnchor(package).call()
    assert anchor[0:4] == (MANIFEST, SET, 7, 2)
    assert anchor[6] == writer
    assert anchor[4] == receipt.blockNumber
    assert anchor[5] > 0
    original = tuple(anchor)
    assert c.functions.anchorEvidence(package, MANIFEST, SET, 2, 7).call({"from": writer}) is False
    w3.eth.wait_for_transaction_receipt(c.functions.anchorEvidence(package, MANIFEST, SET, 2, 7).transact({"from": writer}))
    assert tuple(c.functions.getAnchor(package).call()) == original
    assert c.functions.isAnchored(package).call() is True
    for args in [(package, bytes.fromhex("09" * 32), SET, 2, 7),
                 (package, MANIFEST, bytes.fromhex("0a" * 32), 2, 7),
                 (package, MANIFEST, SET, 3, 7),
                 (package, MANIFEST, SET, 2, 8)]:
        with pytest.raises(Exception):
            c.functions.anchorEvidence(*args).call({"from": writer})
    with pytest.raises(Exception):
        c.functions.anchorEvidence(bytes(32), MANIFEST, SET, 2, 7).call({"from": writer})
    with pytest.raises(Exception):
        c.functions.anchorEvidence(Web3.keccak(text="empty-manifest"), bytes(32), SET, 2, 7).call({"from": writer})
    with pytest.raises(Exception):
        c.functions.anchorEvidence(Web3.keccak(text="empty-set"), MANIFEST, bytes(32), 2, 7).call({"from": writer})
    with pytest.raises(Exception):
        c.functions.anchorEvidence(Web3.keccak(text="empty-count"), MANIFEST, SET, 0, 7).call({"from": writer})
    with pytest.raises(Exception):
        c.functions.anchorEvidence(Web3.keccak(text="empty-version"), MANIFEST, SET, 1, 0).call({"from": writer})
    with pytest.raises(Exception):
        c.functions.anchorEvidence(Web3.keccak(text="unauthorized"), MANIFEST, SET, 1, 1).call({"from": other})
    w3.eth.wait_for_transaction_receipt(c.functions.pause().transact({"from": writer}))
    assert c.functions.isAnchored(package).call() is True
    with pytest.raises(Exception):
        c.functions.anchorEvidence(Web3.keccak(text="paused"), MANIFEST, SET, 1, 1).call({"from": writer})
    w3.eth.wait_for_transaction_receipt(c.functions.unpause().transact({"from": writer}))
    second = Web3.keccak(text="package-two")
    assert c.functions.anchorEvidence(second, MANIFEST, SET, 1, 1).call({"from": writer}) is True
    w3.eth.wait_for_transaction_receipt(
        c.functions.anchorEvidence(second, MANIFEST, SET, 1, 1).transact({"from": writer})
    )
    assert c.functions.isAnchored(second).call() is True
    w3.eth.wait_for_transaction_receipt(c.functions.grantRole(writer_role, other).transact({"from": writer}))
    other_package = Web3.keccak(text="package-by-revoked-writer")
    w3.eth.wait_for_transaction_receipt(
        c.functions.anchorEvidence(other_package, MANIFEST, SET, 1, 1).transact({"from": other})
    )
    w3.eth.wait_for_transaction_receipt(c.functions.revokeRole(writer_role, other).transact({"from": writer}))
    with pytest.raises(Exception):
        c.functions.anchorEvidence(Web3.keccak(text="revoked"), MANIFEST, SET, 1, 1).call({"from": other})
    assert c.functions.getAnchor(other_package).call()[6] == other
    assert c.functions.hasRole(admin_role, writer).call() is True
    assert c.functions.hasRole(pauser_role, writer).call() is True
    function_names = {item["name"] for item in c.abi if item["type"] == "function"}
    assert "update" not in function_names
    assert "delete" not in function_names
    assert not function_names.intersection({"call", "delegatecall"})
    assert not any(item["type"] in {"fallback", "receive"} for item in c.abi)
    with pytest.raises(Exception):
        c.functions.getAnchor(Web3.keccak(text="missing")).call()


def test_solidity_reference_matches_official_vector():
    w3 = Web3(EthereumTesterProvider())
    w3.eth.default_account = w3.eth.accounts[0]
    abi = json.loads((BUILD / "AttestationSetV1Reference.abi.json").read_text())
    bytecode = (BUILD / "AttestationSetV1Reference.bin").read_text().strip()
    factory = w3.eth.contract(abi=abi, bytecode=bytecode)
    address = w3.eth.wait_for_transaction_receipt(factory.constructor().transact()).contractAddress
    ref = w3.eth.contract(address=address, abi=abi)
    a0 = bytes.fromhex("d43f975227a1d7e91f1b2dcae8eacd622916e0243fd804e7b97b3ee9547f3032")
    a1 = bytes.fromhex("9bc5de3217570fa277ec5ddc4b375a91a3ad0afdbb62eef6ff423858e4a65eca")
    s0 = bytes.fromhex("f5f9afac5d94b9c7844a1cee603641994f4688b4ba06eb7542a9a558d1e7864d51d7d5ed2b77f7111ddf6265457d07fd8c9b0b862b381d8c0323429d0f214c411c")
    s1 = bytes.fromhex("3661054362c27a96d38b9cef157af27d24ea9d2e4508491d6d7dd3ac547426a50309952decf3f7cc21b66348ac9525c16125afbb8e36a594c97adf7013e8f0d41b")
    leaves = [ref.functions.attestationLeaf(a0, s0).call(), ref.functions.attestationLeaf(a1, s1).call()]
    result = ref.functions.attestationSetDigest(
        bytes.fromhex("7467f6506fb13dbe8c0367f62b0f2dcee0f06132dd1ae1afb1f8988138f3b8ec"),
        bytes.fromhex("08676d51e2341f89451c62e93805f93a897aa96d99e4c2209bde9c8390225aff"),
        7, leaves,
    ).call()
    assert result.hex() == "ccd557c44d3296ba0d40a0ed440c79275e6d692a6f9eb3b280695cd65f9ae020"
    with pytest.raises(Exception):
        ref.functions.attestationLeaf(a0, s0[:-1]).call()
    with pytest.raises(Exception):
        ref.functions.attestationSetDigest(bytes(32), MANIFEST, 7, []).call()
    with pytest.raises(Exception):
        ref.functions.attestationSetDigest(bytes(32), MANIFEST, 7, [leaves[0], leaves[0]]).call()
