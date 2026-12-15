import { KeychainError } from "./errors.js";
import { random, encode, decode, deriveWrappingKey } from "./envelope.js";

export async function enroll(label, signal) {
  if (typeof label !== "string" || !label.trim()) throw new KeychainError("invalid-input", "Enter an Owner Key label");
  const credential = await navigator.credentials.create({ signal, publicKey: {
    rp: { name: "Local Keychain", id: location.hostname },
    user: { id: random(32), name: label.trim(), displayName: label.trim() },
    challenge: random(32), pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    extensions: { prf: {} }
  } });
  const response = credential.response;
  const key = await crypto.subtle.importKey("spki", response.getPublicKey(),
    { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
  const { kty, crv, x, y } = await crypto.subtle.exportKey("jwk", key);
  return { label: label.trim(), credentialId: encode(credential.rawId), publicKeyJwk: { kty, crv, x, y }, salt: encode(random(32)) };
}

export async function assertOwner(did, entry, challenge, signal) {
  const { credential, entry: matched } = await requestAssertion([entry], challenge, signal);
  return assertionProof(credential, did, matched, challenge);
}

export async function requestAssertion(entries, challenge, signal) {
  const credential = await navigator.credentials.get({ signal, publicKey: {
    challenge, rpId: location.hostname, userVerification: "required",
    allowCredentials: entries.map(entry => ({ type: "public-key", id: decode(entry.credentialId) })),
    extensions: { prf: { evalByCredential: Object.fromEntries(entries.map(entry =>
      [entry.credentialId, { first: decode(entry.salt) }])) } }
  } });
  const entry = entries.find(entry => entry.credentialId === encode(credential.rawId));
  if (!entry) throw new KeychainError("invalid-state", "Unexpected credential");
  return { credential, entry };
}

export async function assertionProof(credential, did, entry, challenge) {
  const secret = credential.getClientExtensionResults().prf?.results?.first;
  if (!secret) throw new KeychainError("prf-unavailable", "This Owner Key requires a Passkey with PRF support");
  const wrappingKey = await deriveWrappingKey(secret, did, entry).finally(() => new Uint8Array(secret).fill(0));
  const { clientDataJSON, authenticatorData, signature } = credential.response;
  return { wrappingKey, proof: {
    type: "webauthn.get", verificationMethod: entry.ownerMethodId,
    challengeHash: Array.from(challenge, byte => byte.toString(16).padStart(2, "0")).join(""),
    clientDataJSON: encode(clientDataJSON), authenticatorData: encode(authenticatorData), signature: encode(signature)
  } };
}
