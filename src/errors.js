/** @typedef {"already-exists" | "cancelled" | "conflict" | "locked" | "unsupported-format" | "prf-unavailable" | "invalid-input" | "invalid-state" | "passkey-unavailable" | "operation-failed"} KeychainErrorCode */

export class KeychainError extends Error {
  /** @param {KeychainErrorCode} code @param {string} message @param {ErrorOptions} [options] */
  constructor(code, message, options) {
    super(message, options);
    this.name = "KeychainError";
    this.code = code;
  }
}

/** @template T @param {() => Promise<T>} fn @param {AbortSignal} [signal] @returns {Promise<T>} */
export async function operation(fn, signal) {
  try {
    signal?.throwIfAborted();
    return await fn();
  } catch (cause) {
    if (cause instanceof KeychainError) throw cause;
    if (signal?.aborted || cause?.name === "AbortError") {
      throw new KeychainError("cancelled", "Operation cancelled", { cause });
    }
    if (cause?.name === "NotAllowedError") {
      throw new KeychainError("passkey-unavailable", "Passkey request was declined or unavailable", { cause });
    }
    throw new KeychainError("operation-failed", cause?.message ?? "Keychain operation failed", { cause });
  }
}
