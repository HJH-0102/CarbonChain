import { describe, expect, it } from "vitest";
import vector from "../../../../protocol/test-vectors/attestation-v1.json";
import { evidenceMessage, evidenceTypedDataDigest, recoverEvidenceSigner } from "./attestation";

describe("Phase 3 attestation vector", () => {
  it("rebuilds the frozen TEST-ONLY vector independently", async () => {
    const raw = vector.raw;
    const input = {
      manifestDigest: vector.message.manifestDigest as `0x${string}`,
      packageId: raw.package_id, subjectType: raw.subject_type, subjectId: raw.subject_id,
      operationId: raw.operation_id, operationType: raw.operation_type,
      evidenceVersion: raw.evidence_version, organizationCode: raw.organization_code,
      keyId: raw.key_id, purpose: raw.purpose, signedAt: raw.signed_at,
      deadline: raw.deadline, nonce: raw.nonce as `0x${string}`,
    };
    expect(evidenceMessage(input)).toEqual({ ...vector.message, evidenceVersion: 1n, signedAt: BigInt(raw.signed_at), deadline: BigInt(raw.deadline) });
    expect(evidenceTypedDataDigest(input, BigInt(vector.domain.chainId), vector.domain.verifyingContract as `0x${string}`)).toBe(vector.typed_data_digest);
    await expect(recoverEvidenceSigner(input, BigInt(vector.domain.chainId), vector.domain.verifyingContract as `0x${string}`, vector.signature as `0x${string}`)).resolves.toBe(vector.recovered_address);
  });

  it("changes the typed-data commitment for semantic and domain mutations", () => {
    const raw = vector.raw;
    const base = {
      manifestDigest: vector.message.manifestDigest as `0x${string}`,
      packageId: raw.package_id, subjectType: raw.subject_type, subjectId: raw.subject_id,
      operationId: raw.operation_id, operationType: raw.operation_type, evidenceVersion: raw.evidence_version,
      organizationCode: raw.organization_code, keyId: raw.key_id, purpose: raw.purpose,
      signedAt: raw.signed_at, deadline: raw.deadline, nonce: raw.nonce as `0x${string}`,
    };
    const digest = (value: typeof base, chain = 31337n, contract = vector.domain.verifyingContract as `0x${string}`) => evidenceTypedDataDigest(value, chain, contract);
    expect(digest({ ...base, purpose: "certificate.issue" })).not.toBe(digest(base));
    expect(digest({ ...base, organizationCode: "ORG-SUPPLIER" })).not.toBe(digest(base));
    expect(digest({ ...base, manifestDigest: `0x${"44".repeat(32)}` })).not.toBe(digest(base));
    expect(digest(base, 31338n)).not.toBe(digest(base));
    expect(digest(base, 31337n, "0x0000000000000000000000000000000000000124")).not.toBe(digest(base));
  });
});
