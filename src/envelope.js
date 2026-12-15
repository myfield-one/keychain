import { canonicalJson, parseMfid } from "@myfield/mfid";

const utf8 = new TextEncoder();
export const random = length => crypto.getRandomValues(new Uint8Array(length));
export const encode = buffer => btoa(Array.from(new Uint8Array(buffer), byte => String.fromCharCode(byte)).join(""))
  .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
export const decode = text => Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), char => char.charCodeAt(0));

export async function deriveWrappingKey(prf, did, entry) {
  const info = canonicalJson({ v: 1, typ: "auth.root-key.passkey-prf-wrap", mfid: parseMfid(did),
    did, ownerMethodId: entry.ownerMethodId, credentialId: entry.credentialId });
  const key = await crypto.subtle.importKey("raw", prf, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: decode(entry.salt),
    info: utf8.encode(info) }, key, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

function binding(context, entry, typ) {
  return canonicalJson({ typ, mfid: context.mfid, rootKeyId: context.rootKeyId, kind: entry.kind ?? "passkey-prf",
    ownerMethodId: entry.ownerMethodId, ...(entry.credentialId ? { credentialId: entry.credentialId } : {}) });
}

async function seal(key, aad, plaintext) {
  const iv = random(12);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8.encode(aad) }, key, plaintext);
  return { iv: encode(iv), aad, ciphertext: encode(ciphertext) };
}

function open(key, aad, box) {
  if (box.aad !== aad) throw new Error("Keychain envelope binding mismatch");
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: decode(box.iv), additionalData: utf8.encode(aad) },
    key, decode(box.ciphertext));
}

export async function protectOwner(context, owner, wrappingKey, root) {
  const { ownerMethodId, credentialId, salt } = owner;
  const labelKey = await crypto.subtle.importKey("raw", root, "AES-GCM", false, ["encrypt"]);
  const label = utf8.encode(canonicalJson({ v: 1, label: owner.label, updatedAt: new Date().toISOString() }));
  return { kind: owner.kind ?? "passkey-prf", ownerMethodId, ...(credentialId ? { credentialId } : {}), salt,
    ...await seal(wrappingKey, binding(context, owner, "auth.keychain.entry"), root),
    labelEnvelope: await seal(labelKey, binding(context, owner, "auth.keychain.entry.label"), label) };
}

export function unwrapRoot(context, entry, wrappingKey) {
  return open(wrappingKey, binding(context, entry, "auth.keychain.entry"), entry);
}

export async function readLabels(context, root) {
  const key = await crypto.subtle.importKey("raw", root, "AES-GCM", false, ["decrypt"]);
  return Promise.all(context.entries.map(async entry => {
    const bytes = await open(key, binding(context, entry, "auth.keychain.entry.label"), entry.labelEnvelope);
    return JSON.parse(new TextDecoder().decode(bytes)).label;
  }));
}

function nameBinding(context) {
  return canonicalJson({ typ: "auth.keychain.label", mfid: context.mfid, rootKeyId: context.rootKeyId });
}

export async function protectName(context, root, label) {
  const key = await crypto.subtle.importKey("raw", root, "AES-GCM", false, ["encrypt"]);
  const data = utf8.encode(canonicalJson({ v: 1, label, updatedAt: new Date().toISOString() }));
  return seal(key, nameBinding(context), data);
}

export async function readName(context, root) {
  if (!context.labelEnvelope) return null;
  const key = await crypto.subtle.importKey("raw", root, "AES-GCM", false, ["decrypt"]);
  const data = await open(key, nameBinding(context), context.labelEnvelope);
  return JSON.parse(new TextDecoder().decode(data)).label;
}
