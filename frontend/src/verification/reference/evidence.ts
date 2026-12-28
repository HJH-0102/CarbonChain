import canonicalize from "canonicalize";
import { createHash } from "node:crypto";

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

const LEAF = Buffer.from([0]);
const NODE = Buffer.from([1]);

export function normalizeDecimal(value: string): string {
  if (!/^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(value)) throw new Error("invalid decimal");
  if (/e/i.test(value) || value.includes(".")) {
    const [coefficient, exponentText] = value.toLowerCase().split("e");
    let digits = coefficient.replace("+", "");
    const negative = digits.startsWith("-");
    digits = digits.replace("-", "");
    const parts = digits.split(".");
    const scale = (parts[1]?.length ?? 0) - Number(exponentText ?? 0);
    digits = parts.join("").replace(/^0+(?=\d)/, "");
    if (scale <= 0) digits += "0".repeat(-scale);
    else if (digits.length <= scale) digits = "0".repeat(scale - digits.length + 1) + digits;
    const at = digits.length - scale;
    digits = scale > 0 ? `${digits.slice(0, at)}.${digits.slice(at)}` : digits;
    digits = digits.replace(/(\.\d*?)0+$/, "").replace(/\.$/, "");
    digits = digits.replace(/^0+(?=\d)/, "");
    if (!digits || /^0(?:\.0*)?$/.test(digits)) return "0";
    return `${negative ? "-" : ""}${digits}`;
  }
  return value.replace(/^\+/, "").replace(/^(-?)0+(?=\d)/, "$1") || "0";
}

function normalize(value: Json, key?: string): Json {
  if (typeof value === "number") {
    if (!Number.isInteger(value)) throw new Error("float protocol input is forbidden");
    return value;
  }
  if (typeof value === "string") {
    if (["captured_at", "prepared_at", "reviewed_at"].includes(key ?? "")) {
      if (/\.\d{4,}(?:Z|[+-]\d{2}:\d{2})$/.test(value)) throw new Error("timestamp precision finer than milliseconds is forbidden");
      if (!/(?:Z|[+-]\d{2}:\d{2})$/.test(value)) throw new Error("timestamp must be timezone-aware");
      const date = new Date(value);
      if (Number.isNaN(date.getTime())) throw new Error("invalid timestamp");
      return date.toISOString().replace(/\.(\d{3})Z$/, ".$1Z");
    }
    return value.normalize("NFC");
  }
  if (Array.isArray(value)) return value.map((entry) => normalize(entry));
  if (value && typeof value === "object") {
    const output: Record<string, Json> = {};
    for (const [rawKey, rawValue] of Object.entries(value)) output[rawKey.normalize("NFC")] = normalize(rawValue, rawKey);
    if (output.value_type === "decimal" && "value" in output) output.value = normalizeDecimal(String(output.value));
    if (output.value_type === "boolean" && "value" in output && output.value !== "true" && output.value !== "false") throw new Error("invalid boolean");
    if (output.protocol === "cc-evidence-leaf" && (!output.item || typeof output.item !== "object" || !("provenance" in output.item))) throw new Error("EvidenceItem provenance is required");
    return output;
  }
  return value;
}

export function canonicalBytes(value: Json): Buffer {
  const text = canonicalize(normalize(value));
  if (text === undefined || text === null) throw new Error("canonicalization failed");
  return Buffer.from(text, "utf8");
}

export function digest(value: Json, domain = Buffer.alloc(0)): string {
  return `sha256:${createHash("sha256").update(domain).update(canonicalBytes(value)).digest("hex")}`;
}

function nodeHash(left: Buffer, right: Buffer): Buffer { return createHash("sha256").update(NODE).update(left).update(right).digest(); }
function leafHash(leaf: Json): Buffer { return createHash("sha256").update(LEAF).update(canonicalBytes(leaf)).digest(); }
function split(n: number): number { let k = 1; while (k * 2 < n) k *= 2; return k; }
function root(hashes: Buffer[]): Buffer {
  if (hashes.length === 0) throw new Error("empty tree");
  if (hashes.length === 1) return hashes[0];
  const k = split(hashes.length);
  return nodeHash(root(hashes.slice(0, k)), root(hashes.slice(k)));
}
function proof(hashes: Buffer[], index: number): Buffer[] {
  if (hashes.length <= 1) return [];
  const k = split(hashes.length);
  if (index < k) return [...proof(hashes.slice(0, k), index), root(hashes.slice(k))];
  return [...proof(hashes.slice(k), index - k), root(hashes.slice(0, k))];
}

export function merkleRoot(leaves: Json[]): string { return `sha256:${root(leaves.map(leafHash)).toString("hex")}`; }
export function inclusionProof(leaves: Json[], index: number): string[] {
  if (index < 0 || index >= leaves.length) throw new Error("index out of range");
  return proof(leaves.map(leafHash), index).map((hash) => `sha256:${hash.toString("hex")}`);
}
export function verifyInclusion(leaf: Json, index: number, size: number, audit: string[], expected: string): boolean {
  if (size < 1 || index < 0 || index >= size) return false;
  let node = leafHash(leaf);
  const siblings = audit.map((text) => Buffer.from(text.slice(7), "hex"));
  if (siblings.some((value) => value.length !== 32)) return false;
  const split = (n: number): number => { let k = 1; while (k * 2 < n) k *= 2; return k; };
  const climb = (at: number, count: number, offset: number): [Buffer, number] => {
    if (count === 1) return [node, offset];
    const k = split(count);
    if (at < k) {
      const [left, next] = climb(at, k, offset);
      if (next >= siblings.length) throw new Error("missing sibling");
      return [nodeHash(left, siblings[next]), next + 1];
    }
    const [right, next] = climb(at - k, count - k, offset);
    if (next >= siblings.length) throw new Error("missing sibling");
    return [nodeHash(siblings[next], right), next + 1];
  };
  try {
    const [calculated, consumed] = climb(index, size, 0);
    return consumed === siblings.length && `sha256:${calculated.toString("hex")}` === expected;
  } catch {
    return false;
  }
}

export const manifestDigest = (manifest: Json): string => digest(manifest, Buffer.from("CarbonChain:EvidenceManifest:v1\0", "utf8"));
export function normalizeSchema(schema: any): any {
  if (!schema || typeof schema !== "object" || !Array.isArray(schema.paths)) throw new Error("invalid schema");
  const paths = schema.paths.map((definition: any) => {
    if (!definition || typeof definition.path !== "string") throw new Error("invalid schema path");
    const normalized: Record<string, Json> = {
      path: definition.path.normalize("NFC"),
      required: Boolean(definition.required ?? false),
      value_type: definition.value_type,
      nullable: Boolean(definition.nullable ?? false),
    };
    if (definition.canonical_unit !== undefined && definition.canonical_unit !== null) normalized.canonical_unit = definition.canonical_unit;
    return normalized;
  }).sort((left: any, right: any) => Buffer.from(left.path, "utf8").compare(Buffer.from(right.path, "utf8")));
  return { ...schema, paths, allow_unknown_paths: Boolean(schema.allow_unknown_paths ?? false) };
}

export const schemaDigest = (schema: Json): string => digest(normalizeSchema(schema), Buffer.from("CarbonChain:EvidenceSchema:v1\0", "utf8"));
