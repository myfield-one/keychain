import { derive, identify, newPhrase, phraseApproval } from "./phrase.js";
import { KeychainError, operation } from "./errors.js";
import { createMfidDocument, createMfidProofChain, updateMfidDocument, appendMfidProofChainEntry,
  verifyMfidProfile, parseMfid, computeMfidDocumentChallengeHash } from "@myfield/mfid";
import { assertionProof, assertOwner, enroll, requestAssertion } from "./passkey.js";
import { random, protectOwner, unwrapRoot, readLabels, protectName, readName } from "./envelope.js";
import { read, commit } from "./store.js";

const format = "local-keychain-v3";

let prompts;

export function setPrompts(value) {
  prompts = value;
}

async function requestPassphrase(purpose, target, label, signal) {
  const input = await prompts?.authorize({
    purpose, target, owner: { kind: "passphrase", label }, input: "email-password", error: null,
  }, { signal });
  return input?.email && input.password ? { email: input.email, password: input.password } : null;
}

function artifactMetadata() {
  return { artifactId: "ae_kc_" + crypto.randomUUID().replaceAll("-", ""), updatedAt: new Date().toISOString() };
}

function approve(did, owner, challenge, options, passphraseEnvelope) {
  return owner.kind === "passphrase" ? phraseApproval(did, owner, challenge, options, passphraseEnvelope)
    : assertOwner(did, owner, challenge, options.signal);
}
async function verified(record) {
  if (record.format !== format) throw new KeychainError("unsupported-format", "Unsupported local Keychain format");
  const result = await verifyMfidProfile({ didDocument: record.document, proofChain: record.proofChain }, {
    webauthn: { allowedRpIds: [location.hostname], allowedOrigins: [location.origin], allowAuthenticatorExtensions: true },
    ownerProofPolicy: { createOwnerProofs: "all-owners" }
  });
  if (!result.ok) throw new KeychainError("invalid-state", result.error);
  const envelope = record.envelope;
  if (envelope?.v !== 1 || envelope.artifactType !== "auth.keychain.v1" ||
      !/^ae_kc_[a-zA-Z0-9_.-]+$/.test(envelope.artifactId) || !Array.isArray(envelope.entries) ||
      envelope.mfid !== result.mfid || envelope.didDocumentVersion !== record.document.version ||
      !/^rk_[0-9a-f]{32}$/.test(envelope.rootKeyId) || envelope.entries.filter(entry => entry.kind === "passphrase").length > 1 ||
      !envelope.entries.every(entry => ["passkey-prf","passphrase"].includes(entry.kind))) {
    throw new KeychainError("invalid-state", "Keychain envelope does not match the Profile");
  }
  const phraseEntry = envelope.entries.find(entry => entry.kind === "passphrase");
  const phrase = record.passphraseEnvelope;
  if (phraseEntry ? phrase?.typ !== "auth.passphrase-envelope.v1" || phrase.v !== 1 ||
      phrase.kdfVersion !== 1 || phrase.mfid !== envelope.mfid || phrase.ownerMethodId !== phraseEntry.ownerMethodId
      : phrase !== undefined) {
    throw new KeychainError("invalid-state", "Passphrase envelope does not match its Owner Key");
  }
  const ids = new Set(envelope.entries.map(entry => entry.ownerMethodId));
  if (envelope.entries.length !== result.ownerMethods.length || !result.ownerMethods.every(method => ids.has(method.id))) {
    throw new KeychainError("invalid-state", "Owner Keys do not match the signed profile");
  }
  return record;
}

async function challengeFor(document) {
  const hash = await computeMfidDocumentChallengeHash(document);
  return Uint8Array.from(hash.match(/../g), byte => parseInt(byte, 16));
}

export async function create(input, options) {
  const { signal } = options;
  if (!options.additional && await read() !== undefined) throw new KeychainError("already-exists", "A local Keychain already exists");
  const owner = input.passphrase ? await newPhrase(input.passphrase) : await enroll(input.label, signal);
  const { document, genesisOwnerMethodId } = await createMfidDocument({ genesisOwner: owner });
  owner.ownerMethodId = genesisOwnerMethodId;
  const { proof, wrappingKey, passphraseEnvelope } = await approve(document.id, owner, await challengeFor(document), options);
  const { proofChain } = await createMfidProofChain({ document, ownerProofs: [proof], policy: { createOwnerProofs: "all-owners" } });
  const root = random(32);
  try {
    const rootKeyId = "rk_" + Array.from(random(16), byte => byte.toString(16).padStart(2, "0")).join("");
    const metadata = artifactMetadata();
    const envelope = { v: 1, artifactType: "auth.keychain.v1", ...metadata, createdAt: metadata.updatedAt,
      mfid: parseMfid(document.id), rootKeyId, didDocumentVersion: document.version, entries: [] };
    envelope.entries.push(await protectOwner(envelope, owner, wrappingKey, root));
    const name = input.label?.trim() || "Keychain";
    envelope.labelEnvelope = await protectName(envelope, root, name);
    const record = await verified({ format, document, proofChain, envelope, ...(passphraseEnvelope && { passphraseEnvelope }) });
    const storageKey = options.additional ? envelope.mfid : "current";
    const saved = await commit(undefined, record, () => signal?.throwIfAborted(), storageKey);
    return handle(saved, owner.ownerMethodId, [owner.label], name, storageKey);
  } finally {
    root.fill(0);
  }
}

export async function load(mfid) {
  const current = await read();
  if (!mfid) return current === undefined ? null : handle(await verified(current));
  const record = await read(mfid);
  if (record) return handle(await verified(record), null, [], null, mfid);
  return current?.envelope?.mfid === mfid ? handle(await verified(current)) : null;
}

export async function unlockLocal(kind, mfid, options) {
  const current = await read();
  const records = mfid
    ? [(await read(mfid)) ?? (current?.envelope?.mfid === mfid ? current : undefined)]
    : await read(null);
  const candidates = [];
  for (const record of records) {
    if (record?.format !== format) continue;
    for (const entry of (await verified(record)).envelope.entries) {
      if (entry.kind === kind) candidates.push({ record, entry });
    }
  }
  if (!candidates.length) throw new KeychainError("invalid-input", "No matching local Keychain");
  const challenge = random(32);
  let candidate;
  let approval;
  if (kind === "passkey-prf") {
    const { credential, entry } = await requestAssertion(candidates.map(item => item.entry), challenge, options.signal);
    candidate = candidates.find(item => item.entry === entry);
    approval = await assertionProof(credential, candidate.record.document.id, entry, challenge);
  } else {
    const input = await requestPassphrase("open", null, "Passphrase", options.signal);
    if (!input) throw new KeychainError("cancelled", "Passphrase entry cancelled");
    const material = await derive(input);
    const passphraseId = await identify(material);
    const matches = candidates.filter(item => item.record.passphraseEnvelope.passphraseId === passphraseId);
    if (matches.length !== 1) {
      throw new KeychainError("invalid-input", matches.length ? "Use a Passkey or open the most recent Keychain" : "Incorrect email or passphrase");
    }
    candidate = matches[0];
    approval = await phraseApproval(candidate.record.document.id, candidate.entry, challenge,
      options, candidate.record.passphraseEnvelope, material);
  }
  const { record, entry } = candidate;
  const root = await unwrapRoot(record.envelope, entry, approval.wrappingKey);
  try {
    options.signal?.throwIfAborted();
    return handle(record, entry.ownerMethodId, await readLabels(record.envelope, root),
      await readName(record.envelope, root), record.envelope.mfid === current?.envelope?.mfid
        ? "current" : record.envelope.mfid);
  } finally {
    new Uint8Array(root).fill(0);
  }
}

function handle(initial, active = null, labels = [], name = null, storageKey = "current") {
  let record = initial;
  let epoch = 0;
  function guard(start, signal) {
    signal?.throwIfAborted();
    if (epoch !== start) throw new KeychainError("conflict", "Keychain session changed");
  }
  async function authenticate(options) {
    const { signal } = options;
    const previousOwner = active;
    const start = ++epoch;
    active = null;
    name = null;
    labels = [];
    const entries = record.envelope.entries;
    const passkeys = entries.filter(entry => entry.kind === "passkey-prf");
    const current = entries.find(entry => entry.ownerMethodId === previousOwner);
    const challenge = random(32);
    let owner;
    let wrappingKey;
    if (current?.kind !== "passphrase" && passkeys.length) {
      const { credential, entry } = await requestAssertion(passkeys, challenge, signal);
      owner = entry;
      ({ wrappingKey } = await assertionProof(credential, record.document.id, owner, challenge));
    } else {
      owner = current ?? entries.find(entry => entry.kind === "passphrase");
      if (!owner) throw new KeychainError("invalid-state", "No Owner Key found");
      ({ wrappingKey } = await approve(record.document.id, owner, challenge, {
        ...options, requestPassphrase: () => requestPassphrase("open", null, "Passphrase", signal),
      }, record.passphraseEnvelope));
    }
    const root = await unwrapRoot(record.envelope, owner, wrappingKey);
    try {
      const decrypted = await readLabels(record.envelope, root);
      const decryptedName = await readName(record.envelope, root);
      guard(start, signal);
      name = decryptedName;
      labels = decrypted;
      active = owner.ownerMethodId;
    } finally {
      new Uint8Array(root).fill(0);
    }
  }
  async function add(input, options) {
    const { signal, beforeOwnerApproval } = options;
    if (input.passphrase && record.envelope.entries.some(entry => entry.kind === "passphrase")) throw new KeychainError("invalid-input", "Only one passphrase Owner is allowed");
    const current = record.envelope.entries.find(entry => entry.ownerMethodId === active);
    if (!current) throw new KeychainError("locked", "Unlock the Keychain first");
    const start = epoch;
    const previous = record;
    const owner = input.passphrase ? await newPhrase(input.passphrase) : await enroll(input.label, signal);
    const { document, addedOwnerMethodIds } = await updateMfidDocument({
      currentDocument: previous.document, currentProofChain: previous.proofChain,
      nextOwners: [...previous.document.verificationMethod, owner]
    });
    owner.ownerMethodId = addedOwnerMethodIds[0];
    const challenge = await challengeFor(document);
    const incoming = await approve(document.id, owner, challenge, options);
    guard(start, signal);
    await beforeOwnerApproval?.();
    guard(start, signal);
    const approval = await approve(document.id, current, challenge, {
      ...options, requestPassphrase: () => requestPassphrase(input.passphrase ? "add-passphrase" : "add-owner",
        owner.label, activeLabel(), signal),
    }, previous.passphraseEnvelope);
    const { proofChain } = await appendMfidProofChainEntry({ document, previousProofChain: previous.proofChain,
      ownerProofs: [approval.proof, incoming.proof] });
    const root = await unwrapRoot(previous.envelope, current, approval.wrappingKey);
    try {
      const entry = await protectOwner(previous.envelope, owner, incoming.wrappingKey, root);
      const envelope = { ...previous.envelope, ...artifactMetadata(), didDocumentVersion: document.version, entries: [...previous.envelope.entries, entry] };
      const passphraseEnvelope = incoming.passphraseEnvelope ?? previous.passphraseEnvelope;
      const next = await verified({ format, document, proofChain, envelope, ...(passphraseEnvelope && { passphraseEnvelope }) });
      record = await commit(previous, next, () => guard(start, signal), storageKey);
      if (epoch === start) labels = [...labels, owner.label];
    } finally {
      new Uint8Array(root).fill(0);
    }
  }
  function activeLabel() {
    const index = record.envelope.entries.findIndex(entry => entry.ownerMethodId === active);
    return labels[index] ?? "Passphrase";
  }
  function requireOwner() {
    const owner = record.envelope.entries.find(entry => entry.ownerMethodId === active);
    if (!owner) throw new KeychainError("locked", "Unlock the Keychain first");
    return owner;
  }
  async function rename(value, options) {
    const { signal } = options;
    const owner = requireOwner();
    const label = value?.trim();
    if (!label) throw new KeychainError("invalid-input", "Enter a Keychain name");
    const previous = record;
    const start = epoch;
    const approval = await approve(previous.document.id, owner, random(32), {
      ...options, requestPassphrase: () => requestPassphrase("rename", label, activeLabel(), signal),
    }, previous.passphraseEnvelope);
    const root = await unwrapRoot(previous.envelope, owner, approval.wrappingKey);
    try {
      const labelEnvelope = await protectName(previous.envelope, root, label);
      const envelope = { ...previous.envelope, ...artifactMetadata(), labelEnvelope };
      record = await commit(previous, { ...previous, envelope }, () => guard(start, signal), storageKey);
      if (epoch === start) name = label;
    } finally {
      new Uint8Array(root).fill(0);
    }
  }
  async function remove(id, options) {
    const { signal } = options;
    const owner = requireOwner();
    const start = epoch;
    const previous = record;
    const index = previous.envelope.entries.findIndex(entry => entry.ownerMethodId === id);
    if (index < 0 || id === active || previous.envelope.entries.length === 1) {
      throw new KeychainError("invalid-input", "Choose a different, non-current Owner Key");
    }
    const { document } = await updateMfidDocument({
      currentDocument: previous.document, currentProofChain: previous.proofChain,
      nextOwners: previous.document.verificationMethod.filter(method => method.id !== id)
    });
    const approval = await approve(document.id, owner, await challengeFor(document), {
      ...options, requestPassphrase: () => requestPassphrase("remove-owner", labels[index] ?? null, activeLabel(), signal),
    }, previous.passphraseEnvelope);
    const { proofChain } = await appendMfidProofChainEntry({ document, previousProofChain: previous.proofChain,
      ownerProofs: [approval.proof] });
    const envelope = { ...previous.envelope, ...artifactMetadata(), didDocumentVersion: document.version,
      entries: previous.envelope.entries.filter(entry => entry.ownerMethodId !== id) };
    const passphraseEnvelope = previous.passphraseEnvelope;
    const next = await verified({ format, document, proofChain, envelope,
      ...(passphraseEnvelope && passphraseEnvelope.ownerMethodId !== id && { passphraseEnvelope }) });
    record = await commit(previous, next, () => guard(start, signal), storageKey);
    if (epoch === start) labels = labels.filter((_, i) => i !== index);
  }
  return Object.freeze({
    info: async () => ({ mfid: record.envelope.mfid, label: name }),
    rename: (label, options = {}) => operation(() => rename(label, options), options.signal),
    authenticate: (input, options = {}) => operation(() => {
      if (input !== undefined) throw new KeychainError("invalid-input", "Local authentication takes options as the second argument");
      return authenticate(options);
    }, options.signal),
    signOut: (options = {}) => operation(async () => {
      name = null;
      ++epoch;
      active = null;
      labels = [];
    }, options.signal),
    ownerKeys: Object.freeze({ list: async () => record.envelope.entries.map(({ ownerMethodId, kind }, i) => ({
      id: ownerMethodId,
      kind: kind === "passkey-prf" ? "passkey" : "passphrase",
      current: active === ownerMethodId,
      label: labels[i] ?? (kind === "passphrase" ? "Passphrase" : "Passkey"),
      canManage: true,
    })),
      remove: (id, options = {}) => operation(() => remove(id, options), options.signal),
      add: (input, options = {}) => operation(() => add(input, options), options.signal) })
  });
}
