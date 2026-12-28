import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { canonicalBytes, digest, inclusionProof, manifestDigest, merkleRoot, schemaDigest, verifyInclusion } from "./evidence";

const vectors = JSON.parse(readFileSync(new URL("../../../../protocol/test-vectors/evidence-v1.json", import.meta.url), "utf8"));

function leaf(item: any) {
  return { protocol: "cc-evidence-leaf", version: "1", path: item.path, item: item.item, salt: item.salt };
}

describe("Evidence Protocol v1 cross-language vectors", () => {
  it("matches canonical bytes and schema digest", () => {
    const schema = vectors.vectors.schema;
    expect(canonicalBytes(schema.input).toString("utf8")).toBe(schema.canonical_json);
    expect(canonicalBytes(schema.input).toString("hex")).toBe(schema.canonical_utf8_hex);
    expect(schemaDigest(schema.input)).toBe(schema.digest);
  });

  it("matches leaf canonical bytes and hashes", () => {
    for (const expected of vectors.vectors.leaves) {
      expect(canonicalBytes(expected.input).toString("utf8")).toBe(expected.canonical_json);
      expect(canonicalBytes(expected.input).toString("hex")).toBe(expected.canonical_utf8_hex);
      expect(digest(expected.input, Buffer.from([0]))).toBe(expected.leaf_hash);
    }
  });

  it("matches roots, audit paths, and verifies every official proof", () => {
    for (const vector of vectors.vectors.merkle) {
      const leaves = vector.items.map(leaf);
      expect(merkleRoot(leaves)).toBe(vector.root);
      for (const proof of vector.proofs) {
        expect(inclusionProof(leaves, proof.index)).toEqual(proof.audit_path);
        expect(verifyInclusion(leaves[proof.index], proof.index, leaves.length, proof.audit_path, vector.root)).toBe(true);
      }
    }
  });

  it("matches manifest bytes and digest", () => {
    const manifest = vectors.vectors.manifest;
    expect(canonicalBytes(manifest.input).toString("utf8")).toBe(manifest.canonical_json);
    expect(canonicalBytes(manifest.input).toString("hex")).toBe(manifest.canonical_utf8_hex);
    expect(manifestDigest(manifest.input)).toBe(manifest.digest);
    const version2 = vectors.vectors.manifest_v2;
    expect(manifestDigest(version2.input)).toBe(version2.digest);
    expect(version2.input.package_id).toBe("PKG-VECTOR-0002");
    expect(version2.input.evidence.series_id).toBe(manifest.input.evidence.series_id);
    expect(version2.input.evidence.previous_manifest_digest).toBe(manifest.digest);
  });

  it("rejects sub-millisecond timestamps and missing provenance", () => {
    expect(() => canonicalBytes({ captured_at: "2026-10-11T03:25:17.4201Z" })).toThrow();
    expect(() => canonicalBytes({ captured_at: "2026-10-11T03:25:17.420" })).toThrow();
    expect(() => canonicalBytes({ protocol: "cc-evidence-leaf", version: "1", path: "/a", item: { value_type: "string", value: "x" }, salt: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" })).toThrow();
  });

  it("normalizes schema path definitions independently of input array order", () => {
    const schema = vectors.vectors.schema.input as any;
    const reordered = { ...schema, paths: [...schema.paths].reverse() };
    expect(schemaDigest(reordered)).toBe(vectors.vectors.schema.digest);
  });
});
