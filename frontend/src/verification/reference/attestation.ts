import { keccak256, toBytes, recoverTypedDataAddress, hashTypedData } from "viem";

export const ATTESTATION_PROTOCOL = "cc-evidence-attestation-eip712-v1";
export const DOMAIN = { name: "CarbonChain Evidence Protocol", version: "1" } as const;
export const evidenceAssertionTypes = {
  EvidenceAssertion: [
    { name: "manifestDigest", type: "bytes32" },
    { name: "packageIdHash", type: "bytes32" },
    { name: "subjectTypeHash", type: "bytes32" },
    { name: "subjectIdHash", type: "bytes32" },
    { name: "operationIdHash", type: "bytes32" },
    { name: "operationTypeHash", type: "bytes32" },
    { name: "evidenceVersion", type: "uint256" },
    { name: "organizationIdHash", type: "bytes32" },
    { name: "keyIdHash", type: "bytes32" },
    { name: "purposeHash", type: "bytes32" },
    { name: "signedAt", type: "uint64" },
    { name: "deadline", type: "uint64" },
    { name: "nonce", type: "bytes32" },
  ],
} as const;

export type AttestationInput = {
  manifestDigest: `0x${string}`;
  packageId: string; subjectType: string; subjectId: string;
  operationId: string; operationType: string; evidenceVersion: number;
  organizationCode: string; keyId: string; purpose: string;
  signedAt: number; deadline: number; nonce: `0x${string}`;
};

const hashText = (value: string): `0x${string}` => keccak256(toBytes(value.normalize("NFC")));

export function evidenceMessage(input: AttestationInput) {
  if (input.deadline <= input.signedAt) throw new Error("deadline must be later than signed_at");
  return {
    manifestDigest: input.manifestDigest,
    packageIdHash: hashText(input.packageId), subjectTypeHash: hashText(input.subjectType),
    subjectIdHash: hashText(input.subjectId), operationIdHash: hashText(input.operationId),
    operationTypeHash: hashText(input.operationType), evidenceVersion: BigInt(input.evidenceVersion),
    organizationIdHash: hashText(input.organizationCode), keyIdHash: hashText(input.keyId),
    purposeHash: hashText(input.purpose), signedAt: BigInt(input.signedAt),
    deadline: BigInt(input.deadline), nonce: input.nonce,
  } as const;
}

export function evidenceTypedData(input: AttestationInput, chainId: bigint, verifyingContract: `0x${string}`) {
  return { domain: { ...DOMAIN, chainId, verifyingContract }, types: evidenceAssertionTypes,
    primaryType: "EvidenceAssertion" as const, message: evidenceMessage(input) };
}

export function evidenceTypedDataDigest(input: AttestationInput, chainId: bigint, verifyingContract: `0x${string}`) {
  return hashTypedData(evidenceTypedData(input, chainId, verifyingContract));
}

export async function recoverEvidenceSigner(input: AttestationInput, chainId: bigint,
                                            verifyingContract: `0x${string}`, signature: `0x${string}`) {
  return recoverTypedDataAddress({ ...evidenceTypedData(input, chainId, verifyingContract), signature });
}
