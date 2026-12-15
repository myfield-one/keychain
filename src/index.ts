import * as engine from "./engine.js";
import { operation } from "./errors.js";

export { KeychainError } from "./errors.js";
export type { KeychainErrorCode } from "./errors.js";
export const API_VERSION = 1;

export interface PassphraseInput { readonly email: string; readonly password: string }

export type CreateKeychainInput = Readonly<
  { label: string; passphrase?: never } | { label: string; passphrase: PassphraseInput }
>;

export interface ActionOptions {
  readonly signal?: AbortSignal;
  readonly beforeOwnerApproval?: () => void | Promise<void>;
}

export type AuthorizePurpose = "open" | "rename" | "add-owner" | "add-passphrase" | "remove-owner";

export interface AuthorizeRequest {
  readonly purpose: AuthorizePurpose;
  readonly target: string | null;
  readonly owner: Readonly<{ kind: "passphrase"; label: string }>;
  readonly input: "email-password";
  readonly error: null;
}

export interface AuthorizePrompts {
  authorize(request: AuthorizeRequest, options?: { readonly signal?: AbortSignal }): Promise<Partial<PassphraseInput>>;
}

export interface OwnerKeyInfo {
  readonly id: string;
  readonly kind: "passkey" | "passphrase";
  readonly label: string;
  readonly current: boolean;
  readonly canManage: boolean;
}

export interface OwnerKeys {
  list(): Promise<readonly OwnerKeyInfo[]>;
  add(input: Readonly<{ label: string }> | Readonly<{ passphrase: PassphraseInput }>, options?: ActionOptions): Promise<void>;
  remove(id: string, options?: ActionOptions): Promise<void>;
}

export interface KeychainInfo {
  readonly mfid: string;
  readonly label: string | null;
}

export interface Keychain {
  info(): Promise<KeychainInfo>;
  authenticate(input?: undefined, options?: ActionOptions): Promise<void>;
  signOut(options?: ActionOptions): Promise<void>;
  rename(label: string, options?: ActionOptions): Promise<void>;
  readonly ownerKeys: OwnerKeys;
}

export function setPrompts(value: AuthorizePrompts | undefined): void {
  engine.setPrompts(value);
}

export function create(input: CreateKeychainInput, options: ActionOptions & { readonly additional?: boolean } = {}): Promise<Keychain> {
  return operation(() => engine.create(input, options), options.signal);
}

export function load(mfid?: string): Promise<Keychain | null> {
  return operation(() => engine.load(mfid));
}

export function unlockLocal(kind: OwnerKeyInfo["kind"], options: ActionOptions & { readonly mfid?: string } = {}): Promise<Keychain> {
  return operation(() => engine.unlockLocal(kind === "passkey" ? "passkey-prf" : kind, options.mfid, options), options.signal);
}
