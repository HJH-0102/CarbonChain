// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @notice Solidity reference helper for the frozen AttestationSet v1 encoding.
contract AttestationSetV1Reference {
    bytes32 public constant ATTESTATION_LEAF_TYPEHASH = keccak256(
        "CarbonChainAttestationLeafV1(bytes32 assertionDigest,bytes32 signatureHash)"
    );
    bytes32 public constant ATTESTATION_SET_TYPEHASH = keccak256(
        "CarbonChainAttestationSetV1(bytes32 packageIdHash,bytes32 manifestDigest,uint64 evidenceVersion,uint32 attestationCount,bytes32 leavesHash)"
    );

    error InvalidSignatureLength();
    error EmptySet();
    error DuplicateLeaf();

    function attestationLeaf(bytes32 assertionDigest, bytes calldata signature)
        external pure returns (bytes32)
    {
        if (signature.length != 65) revert InvalidSignatureLength();
        return keccak256(abi.encode(
            ATTESTATION_LEAF_TYPEHASH,
            assertionDigest,
            keccak256(signature)
        ));
    }

    function attestationSetDigest(
        bytes32 packageIdHash,
        bytes32 manifestDigest,
        uint64 evidenceVersion,
        bytes32[] calldata leaves
    ) external pure returns (bytes32) {
        if (leaves.length == 0 || evidenceVersion == 0) revert EmptySet();
        for (uint256 i = 0; i < leaves.length; i++) {
            for (uint256 j = i + 1; j < leaves.length; j++) {
                if (leaves[i] == leaves[j]) revert DuplicateLeaf();
            }
        }
        bytes32[] memory ordered = leaves;
        for (uint256 i = 1; i < ordered.length; i++) {
            bytes32 value = ordered[i];
            uint256 j = i;
            while (j > 0 && uint256(ordered[j - 1]) > uint256(value)) {
                ordered[j] = ordered[j - 1];
                j--;
            }
            ordered[j] = value;
        }
        bytes memory packed;
        for (uint256 i = 0; i < ordered.length; i++) packed = bytes.concat(packed, ordered[i]);
        bytes32 leavesHash = keccak256(packed);
        return keccak256(abi.encode(
            ATTESTATION_SET_TYPEHASH, packageIdHash, manifestDigest,
            evidenceVersion, uint32(leaves.length), leavesHash
        ));
    }
}
