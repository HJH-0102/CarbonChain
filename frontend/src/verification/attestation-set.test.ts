import { describe, expect, it } from "vitest";
import { attestationLeaf, attestationSetDigest, packageIdHash, ATTESTATION_LEAF_TYPEHASH, ATTESTATION_SET_TYPEHASH } from "./attestation-set";

const packageId = "PKG-P4-VECTOR-0001";
const packageHash = "0x7467f6506fb13dbe8c0367f62b0f2dcee0f06132dd1ae1afb1f8988138f3b8ec" as const;
const manifest = "0x08676d51e2341f89451c62e93805f93a897aa96d99e4c2209bde9c8390225aff" as const;
const a0 = "0xd43f975227a1d7e91f1b2dcae8eacd622916e0243fd804e7b97b3ee9547f3032" as const;
const a1 = "0x9bc5de3217570fa277ec5ddc4b375a91a3ad0afdbb62eef6ff423858e4a65eca" as const;
const s0 = "0xf5f9afac5d94b9c7844a1cee603641994f4688b4ba06eb7542a9a558d1e7864d51d7d5ed2b77f7111ddf6265457d07fd8c9b0b862b381d8c0323429d0f214c411c" as const;
const s1 = "0x3661054362c27a96d38b9cef157af27d24ea9d2e4508491d6d7dd3ac547426a50309952decf3f7cc21b66348ac9525c16125afbb8e36a594c97adf7013e8f0d41b" as const;
const expected = "0xccd557c44d3296ba0d40a0ed440c79275e6d692a6f9eb3b280695cd65f9ae020";

describe("AttestationSet v1", () => {
  it("matches the official vector", () => {
    expect(packageIdHash(packageId)).toBe(packageHash);
    expect(ATTESTATION_LEAF_TYPEHASH).toBe("0xad0709051a797b32c139d3c12e72e981f41613c511008c489ea31471c20a7197");
    expect(ATTESTATION_SET_TYPEHASH).toBe("0xbe5b531619e66382a7a22f5e611d1cf509b8c447f6b28fc696ec49be8e4a432a");
    expect(attestationLeaf(a0, s0)).toBe("0x820d92ca2ef3e31920d567e319a5decd54d2b1752d34599d4938b4bc3546d9d3");
    expect(attestationLeaf(a1, s1)).toBe("0x029733883a3f2bf334273fef0ad0ffecb5262149aaea2725732970362a22a934");
    expect(attestationSetDigest(packageHash, manifest, 7n, [[a0, s0], [a1, s1]])).toBe(expected);
  });

  it("is order independent and rejects malformed input", () => {
    expect(attestationSetDigest(packageHash, manifest, 7n, [[a1, s1], [a0, s0]])).toBe(expected);
    expect(() => attestationLeaf(a0, `0x${"00".repeat(64)}`)).toThrow();
    expect(() => attestationSetDigest(packageHash, manifest, 7n, [])).toThrow();
    expect(() => attestationSetDigest(packageHash, manifest, 7n, [[a0, s0], [a0, s0]])).toThrow();
  });
});
