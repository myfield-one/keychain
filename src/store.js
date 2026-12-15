import { KeychainError } from "./errors.js";
async function open() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open("myfield-local-keychain", 1);
    request.onupgradeneeded = () => request.result.createObjectStore("identity");
    request.onerror = () => reject(request.error);
    request.onsuccess = () => resolve(request.result);
  });
}

async function transaction(mode, key, run) {
  const db = await open();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction("identity", mode);
      let result;
      let failure;
      tx.oncomplete = () => resolve(result);
      tx.onabort = () => reject(failure ?? tx.error ?? new Error("Storage transaction aborted"));
      const store = tx.objectStore("identity");
      const read = key === null ? store.getAll() : store.get(key);
      read.onsuccess = () => {
        try {
          result = run(store, read.result);
        } catch (error) {
          failure = error;
          tx.abort();
        }
      };
    });
  } finally {
    db.close();
  }
}

export function read(key = "current") {
  return transaction("readonly", key, (_, value) => value);
}

export function commit(previous, next, check, key = "current") {
  return transaction("readwrite", key, (store, value) => {
    check();
    if (previous === undefined ? value !== undefined :
        value?.format !== previous.format || value?.revision !== previous.revision ||
        value?.proofChain?.chainHeadHash !== previous.proofChain.chainHeadHash) {
      throw new KeychainError("conflict", "Local identity changed. Reload before retrying.");
    }
    const saved = { ...next, revision: crypto.randomUUID() };
    store.put(saved, key);
    return saved;
  });
}
