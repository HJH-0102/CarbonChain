// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AccessControlDefaultAdminRules} from "@openzeppelin/contracts/access/extensions/AccessControlDefaultAdminRules.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";

/// @title CarbonChain V4 evidence anchor registry
/// @notice Commits finalized off-chain attestation sets without verifying them on-chain.
contract CarbonPassportRegistryV4 is AccessControlDefaultAdminRules, Pausable {
    bytes32 public constant ANCHOR_WRITER_ROLE = keccak256("ANCHOR_WRITER_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    uint256 public constant EVIDENCE_PROTOCOL_VERSION = 1;
    uint256 public constant ATTESTATION_SET_VERSION = 1;
    string public constant EVIDENCE_DOMAIN_NAME = "CarbonChain Evidence Protocol";
    string public constant EVIDENCE_DOMAIN_VERSION = "1";

    struct EvidenceAnchor {
        bytes32 manifestDigest;
        bytes32 attestationSetDigest;
        uint64 evidenceVersion;
        uint32 attestationCount;
        uint64 anchoredBlock;
        uint64 anchoredAt;
        address writer;
    }

    mapping(bytes32 => EvidenceAnchor) private _anchors;

    error ZeroPackageIdHash();
    error ZeroManifestDigest();
    error ZeroAttestationSetDigest();
    error ZeroAttestationCount();
    error ZeroEvidenceVersion();
    error AnchorConflict();
    error AnchorNotFound();

    event EvidenceAnchored(
        bytes32 indexed packageIdHash,
        bytes32 manifestDigest,
        bytes32 attestationSetDigest,
        uint64 evidenceVersion,
        uint32 attestationCount,
        address indexed writer
    );
    event EvidenceAnchorReplay(bytes32 indexed packageIdHash, address indexed caller);

    constructor(address initialAdmin) AccessControlDefaultAdminRules(0, initialAdmin) {
        _grantRole(ANCHOR_WRITER_ROLE, initialAdmin);
        _grantRole(PAUSER_ROLE, initialAdmin);
    }

    function anchorEvidence(
        bytes32 packageIdHash,
        bytes32 manifestDigest,
        bytes32 attestationSetDigest,
        uint32 attestationCount,
        uint64 evidenceVersion
    ) external onlyRole(ANCHOR_WRITER_ROLE) whenNotPaused returns (bool created) {
        if (packageIdHash == bytes32(0)) revert ZeroPackageIdHash();
        if (manifestDigest == bytes32(0)) revert ZeroManifestDigest();
        if (attestationSetDigest == bytes32(0)) revert ZeroAttestationSetDigest();
        if (attestationCount == 0) revert ZeroAttestationCount();
        if (evidenceVersion == 0) revert ZeroEvidenceVersion();
        EvidenceAnchor storage existing = _anchors[packageIdHash];
        if (existing.writer != address(0)) {
            if (existing.manifestDigest != manifestDigest ||
                existing.attestationSetDigest != attestationSetDigest ||
                existing.attestationCount != attestationCount ||
                existing.evidenceVersion != evidenceVersion) revert AnchorConflict();
            emit EvidenceAnchorReplay(packageIdHash, msg.sender);
            return false;
        }
        existing.manifestDigest = manifestDigest;
        existing.attestationSetDigest = attestationSetDigest;
        existing.evidenceVersion = evidenceVersion;
        existing.attestationCount = attestationCount;
        existing.anchoredBlock = uint64(block.number);
        existing.anchoredAt = uint64(block.timestamp);
        existing.writer = msg.sender;
        emit EvidenceAnchored(packageIdHash, manifestDigest, attestationSetDigest,
            evidenceVersion, attestationCount, msg.sender);
        return true;
    }

    function getAnchor(bytes32 packageIdHash) external view returns (EvidenceAnchor memory) {
        EvidenceAnchor memory anchor = _anchors[packageIdHash];
        if (anchor.writer == address(0)) revert AnchorNotFound();
        return anchor;
    }

    function isAnchored(bytes32 packageIdHash) external view returns (bool) {
        return _anchors[packageIdHash].writer != address(0);
    }

    function pause() external onlyRole(PAUSER_ROLE) { _pause(); }
    function unpause() external onlyRole(PAUSER_ROLE) { _unpause(); }
}
