const DB_NAME = "carbonchain-regulator-keys";
const STORE_NAME = "private-keys";

export interface PublicJwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
}

function storageKey(userId: number, fingerprint: string) {
  return `${userId}:${fingerprint}`;
}

function openKeyStore(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE_NAME);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("无法打开浏览器密钥存储"));
  });
}

async function storePrivateKey(key: string, privateKey: CryptoKey) {
  const db = await openKeyStore();
  await new Promise<void>((resolve, reject) => {
    const transaction = db.transaction(STORE_NAME, "readwrite");
    transaction.objectStore(STORE_NAME).put(privateKey, key);
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(transaction.error ?? new Error("无法保存监管密钥"));
  });
  db.close();
}

async function loadPrivateKey(key: string): Promise<CryptoKey | null> {
  const db = await openKeyStore();
  const result = await new Promise<CryptoKey | null>((resolve, reject) => {
    const request = db.transaction(STORE_NAME, "readonly").objectStore(STORE_NAME).get(key);
    request.onsuccess = () => resolve((request.result as CryptoKey | undefined) ?? null);
    request.onerror = () => reject(request.error ?? new Error("无法读取监管密钥"));
  });
  db.close();
  return result;
}

function base64url(bytes: ArrayBuffer) {
  const values = new Uint8Array(bytes);
  let binary = "";
  values.forEach(value => (binary += String.fromCharCode(value)));
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function decodeBase64url(value: string) {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

export async function createSoftwareRegulatorKey(userId: number) {
  if (!window.crypto?.subtle || !window.indexedDB) {
    throw new Error("当前浏览器不支持监管数字密钥")
  }
  const generated = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  ) as CryptoKeyPair;
  const publicKey = await crypto.subtle.exportKey("jwk", generated.publicKey) as PublicJwk;
  const privateJwk = await crypto.subtle.exportKey("jwk", generated.privateKey);
  const privateKey = await crypto.subtle.importKey(
    "jwk", privateJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"],
  );
  return { publicKey, privateKey, userId };
}

export async function persistSoftwareRegulatorKey(
  userId: number,
  fingerprint: string,
  privateKey: CryptoKey,
) {
  await storePrivateKey(storageKey(userId, fingerprint), privateKey);
}

export async function publicKeyFingerprint(publicKey: PublicJwk) {
  const canonical = JSON.stringify({
    crv: publicKey.crv, kty: publicKey.kty, x: publicKey.x, y: publicKey.y,
  });
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical)));
  return `sha256:${Array.from(digest, value => value.toString(16).padStart(2, "0")).join("")}`;
}

export async function signRegulatorChallenge(
  userId: number,
  fingerprint: string,
  challenge: string,
) {
  const privateKey = await loadPrivateKey(storageKey(userId, fingerprint));
  if (!privateKey) throw new Error("当前浏览器未找到对应的监管数字密钥")
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, privateKey, decodeBase64url(challenge),
  );
  return base64url(signature);
}
