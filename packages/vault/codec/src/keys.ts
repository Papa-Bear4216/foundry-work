import { Buffer } from 'node:buffer';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { check } from './bytes.ts';
import { deriveCollectionKeyIds, probeCollectionGenerations } from './collection-keys.ts';
import type { ErasedTargets } from './collection-keys.ts';
import {
  changeKeyringPassphrase, createUnlockSession, decodeKeyring, encodeKeyring, nextKeyringVersion, readKeyring,
  recoveryKeyOpens, replacementParallelism, resetKeyringPassphrase, snapshotCredential, unlockKeyring, validateParallelism,
} from './keyring.ts';
import type { KdfParallelism, UnlockSession, VaultCredential } from './keyring.ts';
import { publishKeyring } from './keyring-file.ts';
import { signingPublicKey } from './manifest.ts';
import { decodeRecoveryKey, formatRecoveryKey } from './recovery.ts';

interface PassphraseOptions {
  passphrase: string;
  parallelism?: KdfParallelism;
}

type Credential = { passphrase: string } | { recoveryKey: string } | { session: UnlockSession };

function now(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/u, 'Z');
}

/** Create version 1. The recovery key is available only in this result. */
export function create(path: string, { passphrase, parallelism = 1 }: PassphraseOptions) {
  validateParallelism(parallelism);
  const vaultId = randomBytes(16).toString('hex');
  const masterKey = randomBytes(32);
  const seed = randomBytes(32);
  const recovery = randomBytes(32);
  const createdAt = now();
  try {
    const entry = {
      key_id: randomBytes(16).toString('hex'), kind: 'signing', parent: 'master',
      state: 'active', created_at: createdAt, key: seed,
    } as const;
    const bytes = encodeKeyring({ vaultId, version: 1, masterKey, entries: [entry], parallelism }, passphrase, recovery);
    const result = { vaultId, createdAt, signingPublicKey: signingPublicKey(seed), recoveryKey: formatRecoveryKey(recovery) };
    publishKeyring(path, bytes);
    return result;
  } finally {
    masterKey.fill(0);
    seed.fill(0);
    recovery.fill(0);
  }
}

/** Run the KDF (or recovery unwrap) once and hold the unwrapped master key until dispose(). */
export function unlockVault(
  keyringPath: string, vaultId: string, input: VaultCredential,
): UnlockSession {
  const credential = snapshotCredential(input, false) as VaultCredential;
  return createUnlockSession(readFileSync(keyringPath), vaultId, credential);
}

export function unlockByPassphrase(path: string, vaultId: string, passphrase: string): ReturnType<typeof decodeKeyring> {
  return decodeKeyring(readFileSync(path), { passphrase }, vaultId);
}

export function unlockByRecovery(path: string, vaultId: string, recoveryKey: string): ReturnType<typeof decodeKeyring> {
  const recovery = decodeRecoveryKey(recoveryKey);
  try {
    return decodeKeyring(readFileSync(path), { recoveryKey: recovery }, vaultId);
  } finally {
    recovery.fill(0);
  }
}

export function changePassphrase(
  path: string, vaultId: string, currentPassphrase: string, replacement: PassphraseOptions,
): void {
  const previous = readFileSync(path);
  const next = changeKeyringPassphrase(previous, vaultId, currentPassphrase, replacement.passphrase, replacement.parallelism);
  publishKeyring(path, next, previous);
}

/**
 * Forgotten passphrase: unlock with the printed recovery key and publish the same keyring with a new passphrase wrap of
 * the SAME master key (new KDF salt). Rotates nothing; use rekeyAll when a credential may be known to someone else.
 * On any failure before the atomic rename this call leaves the keyring file untouched (if this call reaches its
 * previous-bytes check and the current keyring is missing or differs from the bytes this call read, the check fails
 * this call and the current keyring stays in place; a call that fails earlier, for example on an invalid replacement,
 * runs no check and leaves the keyring file untouched, although the publish step may already have created its lock
 * file); as for changePassphrase, a failure after the rename (directory sync or writer-lock release) throws although
 * the complete new keyring is already in place, so a caller that gets an error tries the new passphrase before it
 * repeats the reset.
 */
export function resetPassphrase(
  path: string, vaultId: string, recoveryKey: string, replacement: PassphraseOptions,
): void {
  const recovery = decodeRecoveryKey(recoveryKey);
  try {
    const previous = readFileSync(path);
    const next = resetKeyringPassphrase(previous, vaultId, recovery, replacement.passphrase, replacement.parallelism);
    publishKeyring(path, next, previous);
  } finally {
    recovery.fill(0);
  }
}

interface RekeyOptions extends PassphraseOptions {
  /**
   * A-53: the new recovery key, chosen and shown by the caller BEFORE any lock (P-2c1b). 32 bytes or its printed form
   * (validated as `decodeRecoveryKey` does). `rekeyAll` copies it and zeroes its copy; the caller owns its own buffer.
   */
  recoveryKey: Buffer | string;
  /**
   * A-53 (R36-3, required): the vault's erased targets, the same shape `ensureCollectionKeys` takes (from the vault's
   * `key.destroyed` events). An erasure that is recorded but not finished refuses the rekey with ERASED.
   */
  erased: ErasedTargets;
  /** Called synchronously under the writer lock, after the new keyring is encoded and before it is published. */
  beforePublish?: (handoff: RekeyHandoff) => undefined;
}

export interface RekeyHandoff {
  collectionIds: ReadonlyMap<string, string>;
  indexKeyId: string;
}

/** A-53: read the caller's new recovery key once into a fresh 32-byte buffer that this call owns. */
function newRecoveryKey(value: unknown): Buffer {
  if (typeof value === 'string') return decodeRecoveryKey(value);
  check(value instanceof Uint8Array && value.length === 32, 'KEY');
  return Buffer.from(value);
}

/**
 * Rotate keys for future writes (A-32, A-53). The new master key is random; the new recovery key comes from the caller.
 * A-53 (R-C1, R-C2): the current/historical split of collection keys is derived, not passed in. For each active
 * collection entry the CURRENT entry of its (parent profile, label) pair is the active entry whose key ID equals the
 * A-41 ID of that name under the OLD master key; every other active entry with that parent and label is historical.
 * Each current collection (the A-41 rule marker included) gets a new entry with the A-41 ID under the NEW master key,
 * the same label and a new random key; the old entry is retained as historical WITH its label. A pair whose derived
 * ID is absent or destroyed has no current entry: its entries are retained as historical and nothing new is created
 * (a rekey never revives an erased collection). An active collection under an inactive profile cannot occur:
 * `validateKeyring` refuses it. Profile key IDs stay with new keys and the same labels; the signing entry is retained
 * unchanged; the active index key is destroyed and a new one returned; destroyed entries stay destroyed.
 * R36-3: an active profile, an active collection or its parent profile named in the required `erased` targets means an
 * erasure is recorded but not finished: ERASED before any write. R36-4: a new recovery key that unwraps the current
 * `master.by_recovery` is the current one: KEY before any write.
 * A-55: "the A-41 ID under the OLD master key" is the CURRENT generation's ID of the name (probed under the old NK);
 * its new entry is generation 0 under the NEW master key, so every collection restarts at generation 0. A current
 * generation that is destroyed means the name is erased: nothing new. A collection rekey in progress (an active
 * generation below an active current one) refuses with KEY before any write: finish it first, because the in-progress
 * state would be lost. Probing restarts at generation 0 under the new master key, so after this rekey no generation
 * lies below the new current one and a later begin would start a new collection rekey instead of resuming this one.
 * The result holds the new collection IDs (old current ID -> new current ID) and the new index key ID.
 */
export function rekeyAll(path: string, vaultId: string, credential: Credential, options: RekeyOptions) {
  if (options.parallelism !== undefined) validateParallelism(options.parallelism);
  const erased = options.erased;
  check(typeof erased === 'object' && erased !== null, 'KEY');
  const recovery = newRecoveryKey(options.recoveryKey);
  try {
    const previous = readFileSync(path);
    const ring = readKeyring(previous, vaultId);
    const version = nextKeyringVersion(ring.version);
    const parallelism = replacementParallelism(ring.kdf.p, options.parallelism);
    // R36-4: the new recovery key must differ from the current one (a holder of the old key must not unlock the result).
    check(!recoveryKeyOpens(ring, recovery), 'KEY');
    const snapshot = snapshotCredential(credential, true);
    const hasPassphrase = 'passphrase' in snapshot;
    const hasRecovery = 'recoveryKey' in snapshot;
    const oldRecovery = hasRecovery ? decodeRecoveryKey((snapshot as { recoveryKey: string }).recoveryKey) : undefined;
    try {
      const unlocked = unlockKeyring(
        ring,
        hasRecovery ? { recoveryKey: oldRecovery! }
          : hasPassphrase ? { passphrase: (snapshot as { passphrase: string }).passphrase }
            : { session: (snapshot as { session: UnlockSession }).session },
      );
      const generated: Buffer[] = [];
      try {
        const newKey = () => {
          const key = randomBytes(32);
          generated.push(key);
          return key;
        };
        const masterKey = newKey();
        const created_at = now();
        const ids = new Set(ring.keys.map(entry => entry.key_id));
        const newId = () => {
          let id: string;
          do id = randomBytes(16).toString('hex'); while (ids.has(id));
          ids.add(id);
          return id;
        };

        // R36-3: an erasure recorded in the vault but not finished (a key of its target still active) refuses the rekey
        // before any write: the erasure must finish first.
        for (const entry of ring.keys) {
          if (entry.state !== 'active') continue;
          if (entry.kind === 'profile') check(!erased.profiles?.has(unlocked.labels.get(entry.key_id)!), 'ERASED');
          if (entry.kind !== 'collection') continue;
          check(!erased.collections?.has(unlocked.collectionLabels.get(entry.key_id)!), 'ERASED');
          const parentLabel = unlocked.labels.get(entry.parent);
          check(parentLabel === undefined || !erased.profiles?.has(parentLabel), 'ERASED');
        }

        // Derived partition: an active collection is current when its ID is the CURRENT generation's A-41 ID of its
        // label under the old MK (A-55).
        const activeCollections = ring.keys.filter(entry => entry.kind === 'collection' && entry.state === 'active');
        const pairs = activeCollections.map(entry => {
          const label = unlocked.collectionLabels.get(entry.key_id);
          check(label !== undefined, 'KEY');
          return [entry.parent, label] as const;
        });
        const oldGenerations = probeCollectionGenerations(unlocked.masterKey, vaultId, ring.keys, pairs);
        const newIds = deriveCollectionKeyIds(masterKey, vaultId, pairs);
        const activeIds = new Set(activeCollections.map(entry => entry.key_id));
        const nextIdFor = new Map<string, string>();
        activeCollections.forEach((entry, index) => {
          const present = oldGenerations[index]!;
          if (entry.key_id !== present.at(-1)) return;
          // A-55: a collection rekey in progress must finish first.
          check(!present.slice(0, -1).some(id => activeIds.has(id)), 'KEY');
          const nextId = newIds[index]!;
          check(!ids.has(nextId), 'KEY');
          ids.add(nextId);
          nextIdFor.set(entry.key_id, nextId);
        });

        const collectionIds = new Map<string, string>();
        const entries = ring.keys.flatMap<Parameters<typeof encodeKeyring>[0]['entries'][number]>(entry => {
          if (entry.state === 'destroyed') return [entry];
          const { key_id, kind, parent, state } = entry;
          if (kind === 'index') return [{ key_id, kind, parent, state: 'destroyed', destroyed_at: created_at }];
          const identity = { key_id, kind, parent, state };
          const oldKey = unlocked.keys.get(key_id)!;
          if (kind === 'signing') return [{ ...identity, created_at: entry.created_at, key: oldKey }];
          if (kind === 'collection') {
            const label = unlocked.collectionLabels.get(key_id)!;
            const retained = { ...identity, created_at: entry.created_at, key: oldKey, label };
            const nextId = nextIdFor.get(key_id);
            if (nextId === undefined) return [retained];
            collectionIds.set(key_id, nextId);
            return [retained, { ...identity, key_id: nextId, created_at, key: newKey(), label }];
          }
          return [{ ...identity, created_at, key: newKey(), label: unlocked.labels.get(key_id) }];
        });
        const indexKeyId = newId();
        entries.push({ key_id: indexKeyId, kind: 'index', parent: 'master', state: 'active', created_at, key: newKey() });
        const next = encodeKeyring({ vaultId, version, masterKey, entries, parallelism }, options.passphrase, recovery);
        const verified = decodeKeyring(next, { recoveryKey: recovery }, vaultId);
        verified.masterKey.fill(0);
        for (const key of verified.keys.values()) key.fill(0);

        const result = { collectionIds, indexKeyId };
        const beforePublish = options.beforePublish;
        publishKeyring(path, next, previous, beforePublish && (() => {
          check(beforePublish({ collectionIds: new Map(collectionIds), indexKeyId }) === undefined, 'KEY');
        }));
        return result;
      } finally {
        for (const key of generated) key.fill(0);
        for (const key of unlocked.keys.values()) key.fill(0);
        unlocked.masterKey.fill(0);
      }
    } finally {
      oldRecovery?.fill(0);
    }
  } finally {
    recovery.fill(0);
  }
}
