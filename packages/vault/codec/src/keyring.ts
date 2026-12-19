import { Buffer, isUtf8 } from 'node:buffer';
import { createHmac, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import {
  base64, canonical, check, derive, hex, integer, object, open, parseCanonical, seal, timestamp, VaultFormatError,
} from './bytes.ts';
import type { Json } from './bytes.ts';

const FORMAT = 'foundry-keyring/2';
const MAX_MEMORY = 256 * 1024 * 1024;

interface Kdf {
  name: 'scrypt';
  N: 131072;
  r: 8;
  p: 1 | 2;
  salt: string;
}

type Kind = 'profile' | 'collection' | 'index' | 'signing';
interface EntryIdentity {
  key_id: string;
  kind: Kind;
  parent: string;
}
type Entry = EntryIdentity & (
  | { state: 'active'; created_at: string; wrapped: string; label_enc?: string }
  | { state: 'destroyed'; destroyed_at: string; wrapped: null }
);
type EntryInput = EntryIdentity & (
  | { state: 'active'; created_at: string; key: Buffer; label?: string }
  | { state: 'destroyed'; destroyed_at: string }
);
interface Keyring {
  format: typeof FORMAT;
  vault_id: string;
  version: number;
  kdf: Kdf;
  master: { by_passphrase: string; by_recovery: string };
  keys: Entry[];
  mac: string;
}
interface KeyringInput {
  vaultId: string;
  version: number;
  masterKey: Buffer;
  entries: readonly EntryInput[];
  parallelism?: Kdf['p'];
}
export type VaultCredential = { passphrase: string } | { recoveryKey: Buffer };
export type Unlock = VaultCredential | { session: UnlockSession };
export type KdfParallelism = Kdf['p'];

const SESSION_TOKEN = Symbol('foundry.vault.unlock-session');
const sessionState = new WeakMap<UnlockSession, { vaultId: string; masterKey: Buffer; disposed: boolean }>();
let kdfCalls = 0;

/** @internal Test-only hook for counting scrypt KDF invocations. */
export function getKdfCallCountForTest(): number {
  return kdfCalls;
}

/** @internal Test-only hook for resetting the scrypt KDF counter. */
export function resetKdfCallCountForTest(): void {
  kdfCalls = 0;
}

/** @internal Test-only hook verifying that dispose() zeroed the owned master-key bytes. */
export function isSessionMasterKeyZeroedForTest(session: UnlockSession): boolean {
  const state = sessionState.get(session);
  return state !== undefined && state.masterKey.every(byte => byte === 0);
}

/** Holds an unwrapped vault master key for one command so the KDF runs at most once. */
export class UnlockSession {
  readonly vaultId: string;

  /** @internal Construct via unlockVault(). */
  constructor(vaultId: string, masterKey: Buffer, token: symbol) {
    check(token === SESSION_TOKEN && masterKey.length === 32, 'KEY');
    hex(vaultId, 16);
    this.vaultId = vaultId;
    sessionState.set(this, { vaultId, masterKey, disposed: false });
  }

  get disposed(): boolean {
    return sessionState.get(this)?.disposed ?? true;
  }

  dispose(): void {
    const state = sessionState.get(this);
    if (!state || state.disposed) return;
    state.masterKey.fill(0);
    state.disposed = true;
  }
}

export function validateParallelism(value: unknown): asserts value is KdfParallelism {
  check(value === 1 || value === 2, 'KDF');
}

function validateKdf(value: unknown): asserts value is Kdf {
  object(value, 'name N r p salt');
  check(value.name === 'scrypt' && value.N === 131072 && value.r === 8, 'KDF');
  validateParallelism(value.p);
  base64(value.salt, 32);
}

function validateKeyring(value: unknown): asserts value is Keyring {
  check(value !== null && typeof value === 'object' && Object.hasOwn(value, 'format'));
  check((value as { format: unknown }).format === FORMAT, 'VERSION');
  object(value, 'format vault_id version kdf master keys mac');
  hex(value.vault_id, 16);
  integer(value.version, 1);
  validateKdf(value.kdf);
  object(value.master, 'by_passphrase by_recovery');
  base64(value.master.by_passphrase, 60);
  base64(value.master.by_recovery, 60);
  base64(value.mac, 32);
  check(Array.isArray(value.keys));
  const byId = new Map<string, Entry>();
  let previous = '';
  for (const entry of value.keys) {
    check(entry !== null && typeof entry === 'object' && !Array.isArray(entry));
    const { key_id, kind, parent, state } = entry;
    hex(key_id, 16);
    check(key_id > previous);
    check(kind === 'profile' || kind === 'collection' || kind === 'index' || kind === 'signing');
    if (kind === 'collection') hex(parent, 16);
    else check(parent === 'master');

    const fields = 'key_id kind parent state wrapped ';
    if (state === 'active') {
      // A-53: format 2. An active profile AND an active collection carry an encrypted name label.
      const labelled = kind === 'profile' || kind === 'collection';
      object(entry, fields + (labelled ? 'created_at label_enc' : 'created_at'));
      timestamp(entry.created_at);
      base64(entry.wrapped, 60);
      if (labelled) check(base64(entry.label_enc).length >= 29);
    } else {
      check(state === 'destroyed');
      object(entry, fields + 'destroyed_at');
      timestamp(entry.destroyed_at);
      check(entry.wrapped === null);
    }
    byId.set(key_id, entry as unknown as Entry);
    previous = key_id;
  }
  for (const entry of byId.values()) {
    if (entry.kind !== 'collection') continue;
    const parent = byId.get(entry.parent);
    check(parent?.kind === 'profile' && (entry.state === 'destroyed' || parent.state === 'active'), 'KEY');
  }
}

function passphraseKey(passphrase: string, kdf: Kdf): Buffer {
  check(typeof passphrase === 'string' && passphrase.isWellFormed(), 'KEY');
  const { N, r, p, salt } = kdf;
  const secret = Buffer.from(passphrase);
  try {
    kdfCalls++;
    return scryptSync(secret, base64(salt, 32), 32, { N, r, p, maxmem: MAX_MEMORY });
  } finally {
    secret.fill(0);
  }
}

export function vaultKey(key: Buffer, vaultId: string, label: string): Buffer {
  return derive(key, label, Buffer.from(vaultId, 'hex'));
}

/**
 * A-49 (P-2b), A-53 (P-2c1a, owner decision 2026-12-05 option B): the vault-wide tombstone key,
 * `vaultKey(signing seed, vaultId, 'tombstone')` = HKDF-SHA256(signing seed, salt = the 16 raw vault ID bytes, info
 * `foundry/tombstone/v1`). It is derived from the keyring's one active signing entry, not from the master key:
 * `rekeyAll` retains the signing seed unchanged and no erase path destroys the signing entry, so this key never
 * rotates and a tombstone made before a rekey still matches after it. A redaction stores HMAC-SHA256(this key,
 * original bytes); the index and the importer match against it. Takes an unlocked keyring (`decodeKeyring` /
 * `unlockKeyring` result); no active signing entry, more than one, or no unwrapped seed: KEY. The caller zeroes the
 * returned buffer and still owns the unlocked keys.
 */
export function tombstoneKey(unlocked: { keyring: Keyring; keys: ReadonlyMap<string, Buffer> }): Buffer {
  const { keyring, keys } = unlocked;
  const vaultId = keyring.vault_id;
  hex(vaultId, 16);
  const signing = keyring.keys.filter(entry => entry.kind === 'signing' && entry.state === 'active');
  check(signing.length === 1, 'KEY');
  const seed = keys.get(signing[0]!.key_id);
  check(seed !== undefined && seed.length === 32, 'KEY');
  return vaultKey(seed, vaultId, 'tombstone');
}

export function collectionIdKey(collectionKey: Buffer, vaultId: string): Buffer {
  hex(vaultId, 16);
  return vaultKey(collectionKey, vaultId, 'collection-id');
}

export function blobId(idKey: Buffer, plaintext: Buffer): string {
  check(idKey.length === 32, 'KEY');
  return createHmac('sha256', idKey).update(plaintext).digest('hex');
}

function aad(vaultId: string, keyId: string, kind: string, parent: string, kdf?: Kdf): Buffer {
  return Buffer.from(canonical([FORMAT, vaultId, keyId, kind, parent, (kdf as unknown as Json) ?? null]));
}

function wrap(key: Buffer, nonce: Buffer, data: Buffer, plaintext: Buffer): string {
  check(key.length === 32 && nonce.length === 12, 'KEY');
  return Buffer.concat([nonce, seal(key, nonce, data, plaintext)]).toString('base64');
}

function unwrap(key: Buffer, data: Buffer, wrapped: string): Buffer {
  const bytes = base64(wrapped);
  return open(key, bytes.subarray(0, 12), data, bytes.subarray(12));
}

/**
 * Encrypt an entry's name label (`label_enc`). A profile uses `vaultKey(MK, vaultId, 'profile-label')` and AAD kind
 * `profile-label`; A-53: a collection uses `vaultKey(MK, vaultId, 'collection-label')` (HKDF info
 * `foundry/collection-label/v1`) and AAD `(vaultId, key_id, 'collection-label', parent)`. The caller validates `label`.
 */
function sealLabel(
  masterKey: Buffer, vaultId: string, keyId: string, kind: 'profile' | 'collection', parent: string, label: string,
  entropy: typeof randomBytes,
): string {
  const info = kind === 'profile' ? 'profile-label' : 'collection-label';
  const key = vaultKey(masterKey, vaultId, info);
  let plaintext: Buffer | undefined;
  try {
    plaintext = Buffer.from(label);
    return wrap(key, entropy(12), aad(vaultId, keyId, info, parent), plaintext);
  } finally {
    key.fill(0);
    plaintext?.fill(0);
  }
}

function mac(body: Omit<Keyring, 'mac'>, master: Buffer): Buffer {
  const key = vaultKey(master, body.vault_id, 'keyring-mac');
  try {
    return createHmac('sha256', key).update(Buffer.from(canonical(body as unknown as Json))).digest();
  } finally {
    key.fill(0);
  }
}

function encodeBody(body: Omit<Keyring, 'mac'>, masterKey: Buffer): Buffer {
  const data = { ...body, mac: mac(body, masterKey).toString('base64') };
  validateKeyring(data);
  return Buffer.from(canonical(data as unknown as Json));
}

function newKdf(p: KdfParallelism, entropy: typeof randomBytes): Kdf {
  const kdf: Kdf = { name: 'scrypt', N: 131072, r: 8, p, salt: entropy(32).toString('base64') };
  validateKdf(kdf);
  return kdf;
}

function passphraseWrap(
  passphrase: string, kdf: Kdf, vaultId: string, masterKey: Buffer, entropy: typeof randomBytes,
): string {
  const key = passphraseKey(passphrase, kdf);
  try {
    return wrap(key, entropy(12), aad(vaultId, 'master', 'master', 'passphrase', kdf), masterKey);
  } finally {
    key.fill(0);
  }
}

export function replacementParallelism(
  current: KdfParallelism, requested = current,
): KdfParallelism {
  check(requested >= current, 'KDF');
  return requested;
}

export function nextKeyringVersion(version: number): number {
  integer(version + 1, 2);
  return version + 1;
}

export function updateIndexEntry(
  bytes: Buffer, vaultId: string, credential: Unlock, keyId: string, operation: 'stage' | 'retire',
): { next?: Buffer; key?: Buffer } {
  hex(keyId, 16);
  const ring = readKeyring(bytes, vaultId);
  const { mac: _mac, ...body } = ring;
  const master = unlockMaster(ring, credential);
  try {
    const existing = body.keys.find(entry => entry.key_id === keyId);
    const slot = aad(vaultId, keyId, 'index', 'master');
    if (operation === 'stage' && existing) {
      check(existing.kind === 'index' && existing.state === 'active', 'KEY');
      return { key: unwrap(master, slot, existing.wrapped) };
    }
    const date = new Date().toISOString().replace(/\.\d{3}Z$/u, 'Z');
    if (operation === 'retire') {
      check(existing?.kind === 'index', 'KEY');
      if (existing.state === 'destroyed') return {};
      const retired: Entry = { key_id: keyId, kind: 'index', parent: 'master', state: 'destroyed',
        destroyed_at: date, wrapped: null };
      const keys = body.keys.map(entry => entry === existing ? retired : entry);
      return { next: encodeBody({ ...body, version: nextKeyringVersion(body.version), keys }, master) };
    }
    const key = randomBytes(32);
    try {
      const staged: Entry = { key_id: keyId, kind: 'index', parent: 'master', state: 'active',
        created_at: date, wrapped: wrap(master, randomBytes(12), slot, key) };
      const keys = [...body.keys, staged].sort((a, b) => a.key_id < b.key_id ? -1 : 1);
      return { next: encodeBody({ ...body, version: nextKeyringVersion(body.version), keys }, master), key };
    } catch (error) {
      key.fill(0);
      throw error;
    }
  } finally {
    master.fill(0);
  }
}

/**
 * A-48 (P-2a): encode an authenticated keyring with the listed profile and collection entries marked destroyed
 * (`state: 'destroyed'`, `destroyed_at` now, `wrapped: null`, no label) in ONE version step, modelled on
 * `updateIndexEntry('retire')`. An entry that is already destroyed stays byte-identical. Every listed ID must name an
 * existing profile or collection entry (KEY). The KDF block, both master wraps and every other entry are reused
 * unchanged; the MAC is recomputed under the same master key. Returns undefined when nothing is left to destroy.
 * The caller owns `masterKey`.
 */
export function destroyKeyringEntries(ring: Keyring, masterKey: Buffer, keyIds: readonly string[]): Buffer | undefined {
  const { mac: _mac, ...body } = ring;
  const wanted = new Set<string>();
  for (const keyId of keyIds) {
    hex(keyId, 16);
    const entry = body.keys.find(candidate => candidate.key_id === keyId);
    check(entry && (entry.kind === 'profile' || entry.kind === 'collection'), 'KEY');
    if (entry.state === 'active') wanted.add(keyId);
  }
  if (wanted.size === 0) return undefined;
  const date = new Date().toISOString().replace(/\.\d{3}Z$/u, 'Z');
  const keys = body.keys.map((entry): Entry => !wanted.has(entry.key_id) ? entry
    : { key_id: entry.key_id, kind: entry.kind, parent: entry.parent, state: 'destroyed', destroyed_at: date, wrapped: null });
  return encodeBody({ ...body, version: nextKeyringVersion(body.version), keys }, masterKey);
}

/** A new active profile or collection entry for appendKeyringEntries (A-41). A-53: both kinds need a label. */
export interface KeyringAddition {
  key_id: string;
  kind: 'profile' | 'collection';
  parent: string;
  key: Buffer;
  label?: string;
}

/**
 * A-41: encode an authenticated keyring with new active entries appended, the next version and a MAC under the same
 * master key. Existing entries, both master wraps and the KDF block are reused unchanged, so they serialize to the same
 * bytes. A profile is wrapped under the master key with an encrypted label; a collection is wrapped under its parent's
 * raw profile key, taken from `parentKeys` or from a profile added in the same call, and (A-53) carries its encrypted
 * collection name as `label_enc`. A missing or invalid label fails KEY. The caller owns every key buffer.
 */
export function appendKeyringEntries(
  ring: Keyring, masterKey: Buffer, parentKeys: ReadonlyMap<string, Buffer>, additions: readonly KeyringAddition[],
): Buffer {
  const { mac: _mac, ...body } = ring;
  const vaultId = body.vault_id;
  const createdAt = new Date().toISOString().replace(/\.\d{3}Z$/u, 'Z');
  const ids = new Set(body.keys.map(entry => entry.key_id));
  const wrappingKeys = new Map(parentKeys);
  for (const addition of additions) if (addition.kind === 'profile') wrappingKeys.set(addition.key_id, addition.key);
  const added = additions.map(({ key_id, kind, parent, key, label }): Entry => {
    hex(key_id, 16);
    check(!ids.has(key_id), 'KEY');
    ids.add(key_id);
    check(kind === 'profile' ? parent === 'master' : kind === 'collection' && parent !== 'master', 'KEY');
    const wrappingKey = parent === 'master' ? masterKey : wrappingKeys.get(parent);
    check(wrappingKey && key.length === 32, 'KEY');
    const entry: Entry = { key_id, kind, parent, state: 'active', created_at: createdAt,
      wrapped: wrap(wrappingKey, randomBytes(12), aad(vaultId, key_id, kind, parent), key) };
    check(typeof label === 'string' && label.length > 0 && label.isWellFormed(), 'KEY');
    entry.label_enc = sealLabel(masterKey, vaultId, key_id, kind, parent, label, randomBytes);
    return entry;
  });
  const keys = [...body.keys, ...added].sort((a, b) => a.key_id < b.key_id ? -1 : 1);
  return encodeBody({ ...body, version: nextKeyringVersion(body.version), keys }, masterKey);
}

export function changeKeyringPassphrase(
  bytes: Buffer, vaultId: string, current: string, replacement: string, parallelism?: KdfParallelism,
): Buffer {
  return rewrapPassphraseSlot(bytes, vaultId, { passphrase: current }, replacement, parallelism);
}

/** Re-wrap the unchanged master key under a new passphrase after unlocking it with the 32-byte recovery key. */
export function resetKeyringPassphrase(
  bytes: Buffer, vaultId: string, recoveryKey: Buffer, replacement: string, parallelism?: KdfParallelism,
): Buffer {
  return rewrapPassphraseSlot(bytes, vaultId, { recoveryKey }, replacement, parallelism);
}

/**
 * Shared body of changeKeyringPassphrase and resetKeyringPassphrase: unlock the master key with the given credential,
 * then encode the same keyring with a new KDF block, a new passphrase wrap of the same master key, `by_recovery` and
 * `keys` unchanged, the next version and a MAC under the same master key. Nothing is rotated.
 */
function rewrapPassphraseSlot(
  bytes: Buffer, vaultId: string, input: VaultCredential, replacement: string, parallelism?: KdfParallelism,
): Buffer {
  const credential = snapshotCredential(input, false) as VaultCredential;
  if (parallelism !== undefined) validateParallelism(parallelism);
  const keyring = readKeyring(bytes, vaultId);
  const version = nextKeyringVersion(keyring.version);
  const kdf = newKdf(replacementParallelism(keyring.kdf.p, parallelism), randomBytes);
  const masterKey = unlockMaster(keyring, credential);
  try {
    return encodeBody({
      format: FORMAT, vault_id: vaultId, version, kdf, keys: keyring.keys,
      master: {
        by_passphrase: passphraseWrap(replacement, kdf, vaultId, masterKey, randomBytes),
        by_recovery: keyring.master.by_recovery,
      },
    }, masterKey);
  } finally {
    masterKey.fill(0);
  }
}

/** The optional entropy source is for synthetic vectors and must never be reused in production. */
export function encodeKeyring(
  input: KeyringInput, passphrase: string, recoveryKey: Buffer, entropy = randomBytes,
): Buffer {
  const { vaultId, version, masterKey, entries, parallelism = 1 } = input;
  hex(vaultId, 16);
  check(masterKey.length === 32, 'KEY');
  const kdf = newKdf(parallelism, entropy);
  const recovery = vaultKey(recoveryKey, vaultId, 'recovery-wrap');
  let master: Keyring['master'];
  try {
    master = {
      by_passphrase: passphraseWrap(passphrase, kdf, vaultId, masterKey, entropy),
      by_recovery: wrap(recovery, entropy(12), aad(vaultId, 'master', 'master', 'recovery'), masterKey),
    };
  } finally {
    recovery.fill(0);
  }
  const keysById = new Map(entries.flatMap(entry => entry.state === 'active' ? [[entry.key_id, entry.key]] : []));
  const keys: Entry[] = [...entries].sort((a, b) => a.key_id < b.key_id ? -1 : Number(a.key_id > b.key_id))
    .map(({ key_id, kind, parent, ...entry }) => {
      const identity = { key_id, kind, parent };
      if (entry.state === 'destroyed') return { ...identity, ...entry, wrapped: null };
      const wrappingKey = parent === 'master' ? masterKey : keysById.get(parent);
      check(wrappingKey && entry.key.length === 32, 'KEY');
      const wrapped = wrap(wrappingKey, entropy(12), aad(vaultId, key_id, kind, parent), entry.key);
      const serialized: Entry = { ...identity, state: entry.state, created_at: entry.created_at, wrapped };
      if (kind === 'profile') {
        check(entry.label && entry.label.isWellFormed());
        serialized.label_enc = sealLabel(masterKey, vaultId, key_id, kind, parent, entry.label, entropy);
      } else if (kind === 'collection') {
        // A-53: every active collection entry carries its name. Missing or invalid: KEY.
        check(typeof entry.label === 'string' && entry.label.length > 0 && entry.label.isWellFormed(), 'KEY');
        serialized.label_enc = sealLabel(masterKey, vaultId, key_id, kind, parent, entry.label, entropy);
      } else {
        check(entry.label === undefined);
      }
      return serialized;
    });
  return encodeBody({ format: FORMAT, vault_id: vaultId, version, kdf, master, keys }, masterKey);
}

export function readKeyring(bytes: Buffer, expectedVaultId: string): Keyring {
  const keyring: unknown = parseCanonical(bytes);
  validateKeyring(keyring);
  check(keyring.vault_id === expectedVaultId, 'KEY');
  return keyring;
}

/**
 * Reads `passphrase`, `recoveryKey` and `session` from the caller's object at most once each into a fresh object that
 * holds only the chosen field, so later validation never sees a getter's second answer. `passphrase` and `recoveryKey`
 * use `in` for presence; `session` is read exactly once by value, and a credential is a session only when that value
 * is defined. With `allowSession: false`, a defined session fails KEY. Field values are returned raw; callers validate
 * their types.
 */
export function snapshotCredential(
  credential: unknown, allowSession: boolean,
): { passphrase: unknown } | { recoveryKey: unknown } | { session: unknown } {
  check(credential !== null && typeof credential === 'object', 'KEY');
  const source = credential as Record<string, unknown>;
  const hasPassphrase = 'passphrase' in source;
  const hasRecovery = 'recoveryKey' in source;
  const passphrase = hasPassphrase ? source.passphrase : undefined;
  const recoveryKey = hasRecovery ? source.recoveryKey : undefined;
  const session = source.session;
  const hasSession = session !== undefined;
  check(allowSession || !hasSession, 'KEY');
  check(Number(hasPassphrase) + Number(hasRecovery) + Number(hasSession) === 1, 'KEY');
  return hasPassphrase ? { passphrase } : hasRecovery ? { recoveryKey } : { session };
}

/**
 * A-53 (R36-4): true when `recovery` unwraps this keyring's `master.by_recovery` (no KDF: the recovery wrap key is
 * HKDF). Only the unwrap's AUTH failure means false; any other error propagates. The unwrapped master key and the
 * wrap key are zeroed. The caller has read the keyring with `readKeyring`.
 */
export function recoveryKeyOpens(keyring: Keyring, recovery: Buffer): boolean {
  const vaultId = keyring.vault_id;
  const wrappingKey = vaultKey(recovery, vaultId, 'recovery-wrap');
  try {
    unwrap(wrappingKey, aad(vaultId, 'master', 'master', 'recovery'), keyring.master.by_recovery).fill(0);
    return true;
  } catch (error) {
    if (error instanceof VaultFormatError && error.code === 'AUTH') return false;
    throw error;
  } finally {
    wrappingKey.fill(0);
  }
}

function unlockMaster(keyring: Keyring, input: Unlock): Buffer {
  const { mac: storedMac, ...body } = keyring;
  const { vault_id: vaultId, kdf, master } = body;
  const credential = snapshotCredential(input, true);
  const passphrase = 'passphrase' in credential;
  const session = 'session' in credential;

  if (session) {
    const state = sessionState.get(credential.session as UnlockSession);
    check(state && !state.disposed && state.vaultId === vaultId, 'KEY');
    const masterKey = Buffer.from(state.masterKey);
    try {
      check(timingSafeEqual(base64(storedMac, 32), mac(body, masterKey)), 'KEY');
      return masterKey;
    } catch (error) {
      masterKey.fill(0);
      throw error;
    }
  }

  const slot = passphrase ? 'passphrase' : 'recovery';
  const wrappingKey = passphrase ? passphraseKey((credential as { passphrase: string }).passphrase, kdf)
    : vaultKey((credential as { recoveryKey: Buffer }).recoveryKey, vaultId, 'recovery-wrap');
  let masterKey: Buffer;
  try {
    masterKey = unwrap(wrappingKey, aad(vaultId, 'master', 'master', slot, passphrase ? kdf : undefined),
      passphrase ? master.by_passphrase : master.by_recovery);
  } finally {
    wrappingKey.fill(0);
  }
  try {
    check(timingSafeEqual(base64(storedMac, 32), mac(body, masterKey)), 'MAC');
    return masterKey;
  } catch (error) {
    masterKey.fill(0);
    throw error;
  }
}

export function createUnlockSession(bytes: Buffer, vaultId: string, input: VaultCredential): UnlockSession {
  const credential = snapshotCredential(input, false) as VaultCredential;
  const ring = readKeyring(bytes, vaultId);
  const masterKey = unlockMaster(ring, credential);
  try {
    return new UnlockSession(vaultId, masterKey, SESSION_TOKEN);
  } catch (error) {
    masterKey.fill(0);
    throw error;
  }
}

export function decodeKeyring(bytes: Buffer, credential: Unlock, expectedVaultId: string) {
  return unlockKeyring(readKeyring(bytes, expectedVaultId), credential);
}

/**
 * P-4a (A-58, A2; fix r2 M2): the throwaway index keyring of a drill that reads a second copy in place. Same format
 * (2) and vault id, version 1, NO key entries, and its OWN fresh random master key, never the copy's master wraps (a
 * retired passphrase plus this file must not open anything). The one usable wrap is the recovery-style slot under
 * `ephemeral`, a random 32-byte key the caller generates in memory per rebuild and never writes anywhere (no KDF to
 * unwrap: `{ recoveryKey: ephemeral }` opens it). The passphrase slot is a wrap under a random key that is discarded at
 * once, with a fresh KDF salt: no passphrase opens it. No format change. Once `ephemeral` is wiped the file is useless.
 */
export function encodeIndexKeyring(vaultId: string, ephemeral: Buffer, entropy = randomBytes): Buffer {
  hex(vaultId, 16);
  check(ephemeral instanceof Uint8Array && ephemeral.length === 32, 'KEY');
  const masterKey = entropy(32);
  const discarded = entropy(32);
  const ephemeralCopy = Buffer.from(ephemeral);
  const recovery = vaultKey(ephemeralCopy, vaultId, 'recovery-wrap');
  try {
    const kdf = newKdf(1, entropy);
    return encodeBody({
      format: FORMAT, vault_id: vaultId, version: 1, kdf, keys: [],
      master: {
        by_passphrase: wrap(discarded, entropy(12), aad(vaultId, 'master', 'master', 'passphrase', kdf), masterKey),
        by_recovery: wrap(recovery, entropy(12), aad(vaultId, 'master', 'master', 'recovery'), masterKey),
      },
    }, masterKey);
  } finally {
    masterKey.fill(0);
    discarded.fill(0);
    recovery.fill(0);
    ephemeralCopy.fill(0);
  }
}

/**
 * P-4a fix r2 (M2, B3): keyless. True when `bytes` is a well-formed keyring of `vaultId` whose entries are all index
 * keys (a throwaway index keyring an earlier drill left behind). Any parse or schema failure is false.
 */
export function isIndexOnlyKeyring(bytes: Buffer, vaultId: string): boolean {
  try {
    return readKeyring(bytes, vaultId).keys.every(entry => entry.kind === 'index');
  } catch (error) {
    if (error instanceof VaultFormatError) return false;
    throw error;
  }
}

/** P-4a (A-58, S3, A2): what a keyless comparison of a second copy's keyring with the working keyring shows. */
export interface KeyringComparison {
  copyVersion: number;
  workingVersion: number;
  /** Same KDF block and passphrase wrap: the passphrase that opens the working keyring opens the copy's. */
  passphraseSlotSame: boolean;
  /** Same recovery wrap: the recovery key that opens the working keyring opens the copy's. */
  recoverySlotSame: boolean;
  /**
   * Profile and collection key ids destroyed (`wrapped: null`) in the working keyring but still wrapped in the copy's
   * (sorted). Index keys are left out: every index rebuild retires one, and they encrypt no record.
   */
  destroyedHereStillWrapped: string[];
}

/** P-4a (A-58): keyless; reads both keyrings' schema and vault id only. No secret in, no secret out. */
export function compareKeyrings(copyBytes: Buffer, workingBytes: Buffer, vaultId: string): KeyringComparison {
  const copy = readKeyring(copyBytes, vaultId);
  const working = readKeyring(workingBytes, vaultId);
  const copyById = new Map(copy.keys.map(entry => [entry.key_id, entry]));
  const destroyedHereStillWrapped = working.keys
    .filter(entry => (entry.kind === 'profile' || entry.kind === 'collection') && entry.state === 'destroyed'
      && copyById.get(entry.key_id)?.state === 'active')
    .map(entry => entry.key_id)
    .sort();
  return {
    copyVersion: copy.version,
    workingVersion: working.version,
    passphraseSlotSame: canonical(copy.kdf as unknown as Json) === canonical(working.kdf as unknown as Json)
      && copy.master.by_passphrase === working.master.by_passphrase,
    recoverySlotSame: copy.master.by_recovery === working.master.by_recovery,
    destroyedHereStillWrapped,
  };
}

export function unlockKeyring(keyring: Keyring, credential: Unlock) {
  const { vault_id: vaultId, keys } = keyring;
  const masterKey = unlockMaster(keyring, credential);
  const unwrapped = new Map<string, Buffer>();
  const labels = new Map<string, string>();
  // A-53: collection names live in their own map, so a profile lookup by label can never match a collection.
  const collectionLabels = new Map<string, string>();
  const erased = new Map<string, string>();
  try {
    for (const entry of [...keys.filter(key => key.kind !== 'collection'), ...keys.filter(key => key.kind === 'collection')]) {
      const { key_id, kind, parent } = entry;
      if (entry.state === 'destroyed') {
        erased.set(key_id, entry.destroyed_at);
        continue;
      }
      const wrappingKey = parent === 'master' ? masterKey : unwrapped.get(parent);
      check(wrappingKey, 'KEY');
      unwrapped.set(key_id, unwrap(wrappingKey, aad(vaultId, key_id, kind, parent), entry.wrapped));
      if (kind === 'profile' || kind === 'collection') {
        const info = kind === 'profile' ? 'profile-label' : 'collection-label';
        const key = vaultKey(masterKey, vaultId, info);
        let label: Buffer | undefined;
        try {
          label = unwrap(key, aad(vaultId, key_id, info, parent), entry.label_enc!);
          check(isUtf8(label));
          (kind === 'profile' ? labels : collectionLabels).set(key_id, label.toString());
        } finally {
          key.fill(0);
          label?.fill(0);
        }
      }
    }
  } catch (error) {
    masterKey.fill(0);
    for (const key of unwrapped.values()) key.fill(0);
    throw error;
  }
  return {
    keyring, masterKey, keys: unwrapped, labels, collectionLabels, erased,
    collectionEncryptionKey(keyId: string): Buffer {
      const entry = keys.find(entry => entry.key_id === keyId && entry.kind === 'collection');
      check(entry, 'KEY');
      check(entry.state === 'active', 'ERASED');
      const key = unwrapped.get(keyId);
      check(key, 'KEY');
      return vaultKey(key, vaultId, 'collection-encryption');
    },
  };
}
