import { Buffer, isUtf8 } from 'node:buffer';
import { createCipheriv, createDecipheriv, createHash, hkdfSync } from 'node:crypto';

export type ErrorCode = 'VERSION' | 'SCHEMA' | 'CANONICAL' | 'LENGTH' | 'AUTH' | 'SIGNATURE'
  | 'CHAIN' | 'FILE' | 'SEQUENCE' | 'KEY' | 'ERASED' | 'KDF' | 'MAC'
  | 'INVENTORY' | 'FILE_SIZE' | 'FILE_HASH' | 'HEAD' | 'ANCHOR' | 'ERASE_NOT_ALLOWED'
  // P-4a (A-58): a second copy read in place only. CHANGED: the copy is not the chain the keyless inspection verified
  // (or it changed between passes); KEY_MISSING: a record under a key id the copy's keyring does not hold as a
  // collection key; SIGNING_KEY: the copy's keyring signing seed does not match VAULT.json; INSIDE_COPY: a staging
  // path (the throwaway keyring or the index folder) is inside the copy, also through a link or junction.
  | 'CHANGED' | 'KEY_MISSING' | 'SIGNING_KEY' | 'INSIDE_COPY';

export class VaultFormatError extends Error {
  readonly code: ErrorCode;

  constructor(code: ErrorCode, detail?: string) {
    super(detail === undefined ? code : code + ': ' + detail);
    this.code = code;
    this.name = 'VaultFormatError';
  }
}

export function check(condition: unknown, code: ErrorCode = 'SCHEMA'): asserts condition {
  if (!condition) throw new VaultFormatError(code);
}

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

const byCodeUnits = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

export function canonical(value: Json): string {
  if (typeof value === 'number') check(Number.isSafeInteger(value));
  if (typeof value === 'string') check(value.isWellFormed());
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  return '{' + Object.keys(value).sort(byCodeUnits).map(key => canonical(key) + ':' + canonical(value[key])).join(',') + '}';
}

export function parseCanonical(raw: Buffer): Json {
  check(isUtf8(raw), 'CANONICAL');
  let value: Json;
  try {
    value = JSON.parse(raw.toString());
    check(Buffer.from(canonical(value)).equals(raw), 'CANONICAL');
  } catch {
    throw new VaultFormatError('CANONICAL');
  }
  return value;
}

export function object(value: unknown, fields: string): asserts value is Record<string, Json> {
  check(value !== null && typeof value === 'object' && !Array.isArray(value));
  check(Object.keys(value).sort(byCodeUnits).join(' ') === fields.split(' ').sort(byCodeUnits).join(' ')
    && fields.split(' ').every(field => Object.hasOwn(value, field)));
}

export function integer(value: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): asserts value is number {
  check(typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max);
}

export function hex(value: unknown, size: number): asserts value is string {
  check(typeof value === 'string' && value.length === size * 2 && !/[^0-9a-f]/u.test(value));
}

export function timestamp(value: unknown): asserts value is string {
  check(typeof value === 'string' && value.length === 20
    && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/u.test(value) && !value.startsWith('0000'));
  const date = new Date(value);
  check(Number.isFinite(date.valueOf()) && date.toISOString() === value.slice(0, -1) + '.000Z');
}

export function base64(value: unknown, size?: number): Buffer {
  check(typeof value === 'string');
  const bytes = Buffer.from(value, 'base64');
  check(bytes.toString('base64') === value && (size === undefined || bytes.length === size));
  return bytes;
}

export function sha256(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

export function derive(key: Buffer, label: string, salt = Buffer.alloc(0)): Buffer {
  check(key.length === 32, 'KEY');
  return Buffer.from(hkdfSync('sha256', key, salt, Buffer.from('foundry/' + label + '/v1'), 32));
}

function sealParts(key: Buffer, nonce: Buffer, aad: Buffer, plaintext: Buffer): Buffer[] {
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  return [cipher.update(plaintext), cipher.final(), cipher.getAuthTag()];
}

export function seal(key: Buffer, nonce: Buffer, aad: Buffer, plaintext: Buffer): Buffer {
  return Buffer.concat(sealParts(key, nonce, aad, plaintext));
}

export function sealInto(key: Buffer, nonce: Buffer, aad: Buffer, plaintext: Buffer, target: Buffer, offset: number): void {
  for (const part of sealParts(key, nonce, aad, plaintext)) {
    target.set(part, offset);
    offset += part.length;
    // Release each dedicated ciphertext allocation once it is in the record's write buffer.
    if (part.length >= 64 * 1024 && part.byteOffset === 0 && part.length === part.buffer.byteLength) {
      part.buffer.transfer(0);
    }
  }
}

/** Wipe an owned plaintext buffer and immediately release dedicated frame-sized allocations. */
export function clearPlaintext(buffer: Buffer): void {
  buffer.fill(0);
  if (buffer.length >= 64 * 1024 && buffer.byteOffset === 0 && buffer.length === buffer.buffer.byteLength) {
    buffer.buffer.transfer(0);
  }
}

export function open(key: Buffer, nonce: Buffer, aad: Buffer, sealed: Buffer): Buffer {
  const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(sealed.subarray(-16));
  let plaintext: Buffer | undefined;
  let tail: Buffer | undefined;
  try {
    plaintext = decipher.update(sealed.subarray(0, -16));
    tail = decipher.final();
    return Buffer.concat([plaintext, tail]);
  } catch {
    throw new VaultFormatError('AUTH');
  } finally {
    if (plaintext) clearPlaintext(plaintext);
    if (tail) clearPlaintext(tail);
  }
}
