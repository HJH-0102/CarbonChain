import { concat, encodeAbiParameters, keccak256, stringToBytes, toBytes } from "viem";

export const ATTESTATION_LEAF_TYPE =
  "CarbonChainAttestationLeafV1(bytes32 assertionDigest,bytes32 signatureHash)" as const;
export const ATTESTATION_SET_TYPE =
  "CarbonChainAttestationSetV1(bytes32 packageIdHash,bytes32 manifestDigest,uint64 evidenceVersion,uint32 attestationCount,bytes32 leavesHash)" as const;
export const ATTESTATION_LEAF_TYPEHASH = keccak256(stringToBytes(ATTESTATION_LEAF_TYPE));
export const ATTESTATION_SET_TYPEHASH = keccak256(stringToBytes(ATTESTATION_SET_TYPE));

function bytes32(value: `0x${string}`, name: string): `0x${string}` {
  if (toBytes(value).length !== 32) throw new Error(`${name} must be exactly 32 bytes`);
  return value;
}

function signature65(value: `0x${string}`): `0x${string}` {
  if (toBytes(value).length !== 65) throw new Error("signature must be exactly 65 bytes");
  return value;
}

export function packageIdHash(packageId: string): `0x${string}` {
  return keccak256(stringToBytes(packageId.normalize("NFC")));
}

export function attestationLeaf(assertionDigest: `0x${string}`, signature: `0x${string}`): `0x${string}` {
  const digest = bytes32(assertionDigest, "assertionDigest");
  const signatureHash = keccak256(toBytes(signature65(signature)));
  return keccak256(encodeAbiParameters(
    [{ type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }],
    [ATTESTATION_LEAF_TYPEHASH, digest, signatureHash],
  ));
}

export function attestationSetDigest(
  packageHash: `0x${string}`, manifestDigest: `0x${string}`, evidenceVersion: bigint,
  attestations: Array<[`0x${string}`, `0x${string}`]>,
): `0x${string}` {
  bytes32(packageHash, "packageHash");
  bytes32(manifestDigest, "manifestDigest");
  if (evidenceVersion < 1n || evidenceVersion > 0xffffffffffffffffn) throw new Error("invalid evidenceVersion");
  const leaves = attestations.map(([assertion, signature]) => attestationLeaf(assertion, signature));
  if (leaves.length === 0 || leaves.length > 0xffffffff) throw new Error("invalid attestation count");
  if (new Set(leaves).size !== leaves.length) throw new Error("duplicate attestation leaf");
  const ordered = [...leaves].sort((a, b) => Buffer.from(a.slice(2), "hex").compare(Buffer.from(b.slice(2), "hex")));
  const leavesHash = keccak256(concat(ordered));
  return keccak256(encodeAbiParameters(
    [{ type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "uint64" }, { type: "uint32" }, { type: "bytes32" }] as const,
    [ATTESTATION_SET_TYPEHASH, packageHash, manifestDigest, evidenceVersion, leaves.length, leavesHash],
  ));
}
