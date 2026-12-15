export interface PassphraseInput {
  readonly email: string;
  readonly password: string;
}

export type PassphraseIssue =
  | "invalid-email"
  | "invalid-character"
  | "edge-space"
  | "too-short"
  | "too-long"
  | "repeated"
  | "sequence"
  | "contains-email";

export interface PassphraseValidationIssue {
  readonly field: "email" | "passphrase";
  readonly code: PassphraseIssue;
}

export const PASSPHRASE_MIN_LENGTH = 12;
export const PASSPHRASE_MAX_LENGTH = 256;

const EMAIL_LOCAL_PART = "[a-z0-9!#$%&'*+/=?^_`{|}~-]+";
const EMAIL_DOMAIN_LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const EMAIL = new RegExp(`^(${EMAIL_LOCAL_PART}(?:\\.${EMAIL_LOCAL_PART})*)@` +
  `(${EMAIL_DOMAIN_LABEL}(?:\\.${EMAIL_DOMAIN_LABEL})+)$`);
const PRINTABLE_ASCII = /^[\x20-\x7e]+$/;

export function normalizePassphraseEmail(email: string): string {
  return String(email || "").toLowerCase();
}

export function checkPassphraseFormat(input: PassphraseInput): PassphraseIssue | null {
  const emailIssue = checkPassphraseEmail(input.email);
  if (emailIssue) return emailIssue;
  return checkPassphrasePasswordFormat(input.password);
}

export function checkPassphrase(input: PassphraseInput): readonly PassphraseValidationIssue[] {
  const issues: PassphraseValidationIssue[] = [];
  const emailIssue = checkPassphraseEmail(input.email);
  if (emailIssue) issues.push({ field: "email", code: emailIssue });
  const password = input.password;
  if (!password) {
    issues.push({ field: "passphrase", code: "too-short" });
    return issues;
  }
  const addPassphraseIssue = (code: PassphraseIssue) => {
    issues.push({ field: "passphrase", code });
  };
  if (password.startsWith(" ") || password.endsWith(" ")) addPassphraseIssue("edge-space");
  if (!PRINTABLE_ASCII.test(password)) addPassphraseIssue("invalid-character");
  const lower = password.toLowerCase();
  if (/(.)\1{3}/u.test(lower)) addPassphraseIssue("repeated");
  if (hasSequence(lower)) addPassphraseIssue("sequence");
  const normalizedEmail = normalizePassphraseEmail(input.email);
  if (!emailIssue && lower.includes(normalizedEmail)) addPassphraseIssue("contains-email");
  if (password.length < PASSPHRASE_MIN_LENGTH) addPassphraseIssue("too-short");
  if (password.length > PASSPHRASE_MAX_LENGTH) addPassphraseIssue("too-long");
  return issues;
}

function checkPassphraseEmail(value: string): PassphraseIssue | null {
  const email = normalizePassphraseEmail(value);
  const match = EMAIL.exec(email);
  const localPart = match?.[1];
  const domain = match?.[2];
  return !localPart || !domain || localPart.length > 64 || domain.length > 253 || email.length > 254
    ? "invalid-email" : null;
}

function checkPassphrasePasswordFormat(password: string): PassphraseIssue | null {
  if (!password) return "too-short";
  if (password.length > PASSPHRASE_MAX_LENGTH) return "too-long";
  if (!PRINTABLE_ASCII.test(password)) return "invalid-character";
  if (password.startsWith(" ") || password.endsWith(" ")) return "edge-space";
  return null;
}

function hasSequence(value: string): boolean {
  let up = 1;
  let down = 1;
  for (let index = 1; index < value.length; index += 1) {
    const previous = value.charCodeAt(index - 1);
    const current = value.charCodeAt(index);
    const sameClass = (isDigit(previous) && isDigit(current)) ||
      (isLetter(previous) && isLetter(current));
    up = sameClass && current === previous + 1 ? up + 1 : 1;
    down = sameClass && current === previous - 1 ? down + 1 : 1;
    if (up >= 4 || down >= 4) return true;
  }
  return false;
}

function isDigit(code: number): boolean {
  return code >= 48 && code <= 57;
}

function isLetter(code: number): boolean {
  return code >= 97 && code <= 122;
}
