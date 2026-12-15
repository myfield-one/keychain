import { argon2idAsync } from "@noble/hashes/argon2.js";
import { canonicalJson, parseMfid } from "@myfield/mfid";
import { encode, decode, random } from "./envelope.js";
import { KeychainError } from "./errors.js";
import { checkPassphrase } from "./phrase-input.ts";

const utf8 = new TextEncoder();
export async function derive(input) {
  const email = input.email.toLowerCase();
  const salt = await crypto.subtle.digest("SHA-256", utf8.encode(canonicalJson({ typ: "auth.passphrase.salt", v: 1, email })));
  const bytes = await argon2idAsync(utf8.encode(input.password), new Uint8Array(salt), { m: 65536, t: 3, p: 1, dkLen: 32 });
  try {
    return await crypto.subtle.importKey("raw", bytes, "HKDF", false, ["deriveBits", "deriveKey"]);
  } finally { bytes.fill(0); }
}

function params(typ, extra = {}, salt = new Uint8Array()) {
  return { name: "HKDF", hash: "SHA-256", salt, info: utf8.encode(canonicalJson({ typ, v: 1, ...extra })) };
}
const aes = { name: "AES-GCM", length: 256 };
const signing = { name: "ECDSA", namedCurve: "P-256" };
export async function newPhrase(input) {
  if (checkPassphrase(input).length) throw new KeychainError("invalid-input", "Invalid email or passphrase");
  const material = await derive(input);
  const pair = await crypto.subtle.generateKey(signing, true, ["sign", "verify"]);
  const { kty, crv, x, y } = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return { kind: "passphrase", label: input.email.toLowerCase(), publicKeyJwk: { kty, crv, x, y },
    salt: encode(random(32)), material, signingKey: pair.privateKey };
}

export async function identify(material) {
  const id = await crypto.subtle.deriveBits(params("auth.passphrase.id"), material, 256);
  return "pp_" + Array.from(new Uint8Array(id), byte => byte.toString(16).padStart(2, "0")).join("");
}

export async function phraseApproval(did, owner, challenge, options, passphraseEnvelope, derivedMaterial) {
  const input = owner.material || derivedMaterial ? null : await options.requestPassphrase?.();
  if (!owner.material && !derivedMaterial && !input) throw new KeychainError("cancelled", "Passphrase entry cancelled");
  const material = owner.material ?? derivedMaterial ?? await derive(input);
  options.signal?.throwIfAborted();
  const mfid = parseMfid(did);
  const ownerMethodId = owner.ownerMethodId;
  const passphraseId = await identify(material);
  const binding = { typ: "auth.passphrase-envelope.v1", mfid, ownerMethodId, passphraseId, kdfVersion: 1 };
  const aad = canonicalJson(binding);
  const key = await crypto.subtle.deriveKey(params("auth.passphrase.envelope-key"), material, aes, false, ["wrapKey","unwrapKey"]);
  let signer = owner.signingKey;
  if (signer) {
    const iv = random(12);
    const ciphertext = await crypto.subtle.wrapKey("pkcs8", signer, key, { name:"AES-GCM", iv, additionalData:utf8.encode(aad) });
    passphraseEnvelope = { ...binding, v:1, aad, iv:encode(iv), ciphertext:encode(ciphertext), createdAt:new Date().toISOString() };
  } else {
    if (passphraseEnvelope?.passphraseId !== passphraseId || passphraseEnvelope.aad !== aad) throw new KeychainError("invalid-input", "Incorrect email or passphrase");
    signer = await crypto.subtle.unwrapKey("pkcs8", decode(passphraseEnvelope.ciphertext), key,
      { name:"AES-GCM", iv:decode(passphraseEnvelope.iv), additionalData:utf8.encode(aad) }, signing, false, ["sign"]);
  }
  const wrappingKey = await crypto.subtle.deriveKey(params("auth.root-key.passphrase-wrap", { mfid,did,ownerMethodId },decode(owner.salt)), material,aes,false,["encrypt","decrypt"]);
  const challengeHash = Array.from(challenge,b=>b.toString(16).padStart(2,"0")).join("");
  const signature = await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"}, signer, utf8.encode(challengeHash));
  return { passphraseEnvelope, wrappingKey, proof:{ type:"jwk.sign", verificationMethod:ownerMethodId, alg:"ES256", challengeHash, signature:encode(signature) } };
}
