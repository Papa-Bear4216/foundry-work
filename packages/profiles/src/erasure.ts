/**
 * A-48 (P-2a): erase a whole profile or one collection by key destruction (Architecture 5.7, steps 1 to 3).
 *
 * Order of operations, each step durable before the next starts:
 * 1. Append `key.destroyed` under `me`'s `system` key. Body `{ profile }` for a profile, `{ collection }` (the full
 *    `<profile>/...` name) for a collection, nothing else: the index hides one target per body field (`recordHidden`),
 *    and the profiles replay erases a profile only for `body.profile`. From here on every read path hides the target
 *    and the importer and `ensureCollectionKeys` refuse it with ERASED, even while its keys are still active.
 * 2. Destroy `erasureKeyIds(current keyring, target)` in the working keyring (one publish, `destroyErasureKeys`).
 *    Steps 1 and 2 run inside ONE vault writer session (the vault writer lock is held across both).
 * 3. Bring the index up to date and build a new index generation, retiring the old index key (the existing index
 *    rebuild path, under the index writer lock). The profiles package does not depend on the index package, so the
 *    caller passes this step in (`ErasureIndex`); the CLI passes `rebuildIndexUnlessCurrent` and the catalog reader.
 *
 * The state is DERIVED, never stored in a progress file: step 1 done = the event exists; step 2 done = every key that
 * `erasureKeyIds` lists is destroyed (after a profile erasure the destroyed profile key has no label, so with the event
 * present and no active profile of that label, step 2 is done); step 3 done = the published index generation covers the
 * event's sequence, no generation is staged or retiring, and no other index key is active. A repeated erase continues
 * from the first step not done and is a no-op when all are done.
 *
 * R26-2 crash rule: each step's "done" check runs only after the matching writer has recovered and under its lock
 * (the vault writer for steps 1 and 2; the index writer for step 3, whose catalog is opened for writing so SQLite rolls
 * back a hot journal first). The lock order is not a convention here: it is the global order of A-51, defined and
 * enforced at run time in the codec's `lock-order.ts` (the vault writer is released before the index writer is taken).
 * Step 2 starts only after step 1 is durable: an event reused from an earlier, interrupted
 * run is synced (its open stream files and folders) under the vault writer lock first. The second copies are counted
 * only after the steps; a register that cannot be read gives "copies not counted", never a failed erase.
 * `erasureStatus` never recovers or writes: an interrupted seal or a hot index catalog journal gives "recovery needed"
 * for the states it affects.
 *
 * Credentials (V6_KEY_CACHE_FINDING item 7, A-34): an erasure always runs on a fresh passphrase or recovery key that
 * the caller has just read. No key cache is read or written here; `none` is the only key-cache adapter that exists.
 */
import type { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  assertErasable,
  collectionKeyId,
  decodeKeyring,
  decodeVaultMetadata,
  destroyErasureKeys,
  EraseNotAllowedError,
  erasureEventKeyId,
  erasureKeyIds,
  openVaultReplay,
  unlockVault,
  vaultNeedsRecovery,
  VaultWriter,
} from 'vault';
import type { Unlock, VaultCredential, VaultWriterOptions } from 'vault';
import { ProfileError } from './errors.ts';
import { withSystemEventWriter } from './store.ts';
import type { ProfileId } from './types.ts';
import { assertProfileCollectionName, assertProfileId, formatUtcTimestamp, SYSTEM_COLLECTION } from './validation.ts';

const OWNER_PROFILE: ProfileId = 'me';

/** A whole profile, or one collection of it (`collection` is the full `<profile>/...` name). */
export type ErasureTarget = { readonly profile: ProfileId; readonly collection?: string };

/** The index generation catalog as the index package reads it (no key needed). */
export interface ErasureIndexGeneration {
  readonly active: string | null;
  readonly staged: string | null;
  readonly retiring: string | null;
  readonly lastSeq: number;
  /**
   * R26-3: the non-index key IDs that were destroyed when the active generation's build started. Null: no record.
   * Step 3 is done only when this lists every key of the target; the current keyring version is never compared.
   */
  readonly destroyedKeys: readonly string[] | null;
  /**
   * R32-2: the result of the index's prefix proof, when the caller ran it (the read-only status paths do). False: step
   * 3 is reported as `rebuild-needed`. Absent: not checked here (the mutating paths decide step 3 under the index
   * writer lock, where the same proof runs).
   */
  readonly proven?: boolean;
}

/** A state that a read-only status cannot derive until the matching writer has recovered (R26-2). */
export type RecoveryNeeded = 'recovery-needed';
export const RECOVERY_NEEDED: RecoveryNeeded = 'recovery-needed';

/**
 * R32-2 (A-49): step 3 as a read-only status reports it when the vault does not provably extend the prefix the
 * published generation's projection covers ("not yet (index must be rebuilt)"); never `true` then.
 */
export type IndexRebuildNeeded = 'rebuild-needed';
export const INDEX_REBUILD_NEEDED: IndexRebuildNeeded = 'rebuild-needed';

/** Step 3, supplied by the caller (the profiles package does not depend on the index package). */
export interface ErasureIndex {
  /**
   * The published generation, read-only (it never recovers or writes): undefined when no index exists yet,
   * `'recovery-needed'` when only the index writer can recover the catalog (a hot journal).
   */
  generation(): ErasureIndexGeneration | RecoveryNeeded | undefined;
  /**
   * Under the index writer lock, after the catalog's own recovery: when `isCurrent(published generation)` is false,
   * the existing rebuild path builds a new generation from a full replay (withdrawals first) and retires the old index
   * key. True when it rebuilt. The CLI passes `rebuildIndexUnlessCurrent`.
   */
  ensure(isCurrent: (generation: ErasureIndexGeneration) => boolean): boolean;
}

/** One registered second copy: its label and the digest of the keyring it last received. */
export interface ErasureCopy {
  readonly label: string;
  /**
   * R27-1: SHA-256 (64 lowercase hex) of the exact keyring bytes the last seal wrote to the copy; null when none is
   * recorded (never sealed, or a register or `copy.sealed` event written before the digest existed).
   */
  readonly keyringSha256: string | null;
}

/**
 * The registered second copies: a list, or a function the erasure calls only after its steps (R26-2). The function
 * returns undefined when the copy register cannot be read or replayed: the copies are then "not counted".
 */
export type ErasureCopies = readonly ErasureCopy[] | (() => readonly ErasureCopy[] | undefined);

/**
 * The key state. Counted: `ofCopies` = 1 (the working keyring) + the registered second copies; `onCopies` = 1 when step
 * 2 is done, plus every copy whose recorded keyring digest equals the digest of the current working keyring (R27-1,
 * A-48); `stillHolding` lists the other copies by label (not confirmed). Not counted (R26-2): the copy register could not be read or replayed, so only the working
 * keyring is known.
 */
export type KeyDestroyedState =
  | { readonly onCopies: number; readonly ofCopies: number; readonly stillHolding: readonly string[] }
  | { readonly copiesCounted: false; readonly onWorkingKeyring: boolean };

/** The three states, always reported separately (Architecture 5.7). */
export interface ErasureState {
  /** Step 1: the `key.destroyed` event exists. */
  readonly hidden: boolean | RecoveryNeeded;
  /**
   * Step 3: the published index generation was built after the event and the old generation key is destroyed.
   * `rebuild-needed` (R32-2): the vault does not provably extend what that generation indexed.
   */
  readonly removedFromIndex: boolean | RecoveryNeeded | IndexRebuildNeeded;
  /** Steps 2 and 4. */
  readonly keyDestroyed: KeyDestroyedState | RecoveryNeeded;
  /** The event's sequence, when step 1 is done. */
  readonly eventSeq: number | null;
}

export interface EraseResult extends ErasureState {
  /** True when this call appended the event (false: an earlier run had, so this run resumed). */
  readonly appendedEvent: boolean;
  /** Keyring entries this call destroyed (0 when an earlier run had destroyed them). */
  readonly keysDestroyed: number;
  /** True when this call ran the index rebuild. */
  readonly rebuiltIndex: boolean;
}

/**
 * Test-only points between the steps (the CLI passes a hook to the index rebuild for step 3): `after-event` (step 1
 * durable), `before-keys` (step 2 starts), `after-keys` (step 2 durable, the vault writer released).
 */
export type ErasureCheckpoint = 'after-event' | 'before-keys' | 'after-keys';

export interface EraseOptions {
  readonly index: ErasureIndex;
  readonly copies?: ErasureCopies;
  readonly now?: () => Date;
  /** TEST ONLY: called at each point; throwing from it simulates a crash at that boundary. */
  readonly checkpoint?: (point: ErasureCheckpoint) => void;
  /** TEST ONLY: the vault writer's own checkpoints (crash points and the `syncOpen` order), for every writer opened. */
  readonly writerCheckpoint?: VaultWriterOptions['checkpoint'];
}

export interface ErasureStatusOptions {
  readonly index: Pick<ErasureIndex, 'generation'>;
  readonly copies?: ErasureCopies;
}

/**
 * Validate a target before any key derivation: a generic profile (INVALID_PROFILE) and, for a collection, a
 * `<profile>/...` name of that profile (INVALID_COLLECTION). `me` and `<profile>/system` are ERASE_NOT_ALLOWED (codec).
 */
export function assertErasureTarget(input: unknown): ErasureTarget {
  const fields = input !== null && typeof input === 'object' ? input as { profile?: unknown; collection?: unknown } : {};
  const profile = assertProfileId(fields.profile);
  if (fields.collection === undefined) {
    assertErasable({ profile });
    return { profile };
  }
  const { collection, profile: owner } = assertProfileCollectionName(fields.collection);
  if (owner !== profile) {
    throw new ProfileError('INVALID_COLLECTION', 'The collection must belong to the profile of the erasure target.');
  }
  assertErasable({ profile, collection });
  return { profile, collection };
}

/**
 * A-42 pattern: one `UnlockSession` per call (one KDF run with a passphrase, none with a recovery key), disposed in
 * `finally`. A caller's `{ session }` is used unchanged and never disposed.
 */
export function withSession<T>(keyringPath: string, vaultId: string, credential: Unlock, work: (credential: Unlock) => T): T {
  if (credential !== null && typeof credential === 'object' && (credential as { session?: unknown }).session !== undefined) {
    return work(credential);
  }
  const session = unlockVault(keyringPath, vaultId, credential as VaultCredential);
  try {
    return work({ session });
  } finally {
    session.dispose();
  }
}

export function paths(vaultDir: string) {
  const root = resolve(vaultDir);
  const vaultId = decodeVaultMetadata(readFileSync(join(root, 'VAULT.json'))).vault_id;
  return { root, vaultId, keyringPath: join(root, 'keyring', 'keyring.json') };
}

/**
 * R26-5: the body also names the destroyed key (`key_id`): the profile key for a profile, the collection key for a
 * collection (`erasureEventKeyId`). No record is encrypted under a profile key, and a collection key encrypts exactly
 * that collection, so the index hides the same data as the name.
 */
function eventBody(target: ErasureTarget, keyId: string): Record<string, string> {
  return target.collection === undefined ? { profile: target.profile, key_id: keyId }
    : { collection: target.collection, key_id: keyId };
}

/** The pinned body shape: a profile erasure names only `profile`, a collection erasure only `collection`. */
function matchesTarget(body: unknown, target: ErasureTarget): boolean {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) return false;
  const fields = body as Record<string, unknown>;
  return target.collection === undefined
    ? fields.profile === target.profile && fields.collection === undefined
    : fields.collection === target.collection && fields.profile === undefined;
}

/** The sequence of the first `key.destroyed` event for `target` under `me`/`system` (withdrawal replay only). */
interface ErasureEvent {
  readonly seq: number;
  /** The body's `key_id` (R26-5); undefined for an event written before it existed. */
  readonly keyId: string | undefined;
}

function findErasureEvent(vaultDir: string, credential: Unlock, target: ErasureTarget): ErasureEvent | undefined {
  const source = openVaultReplay(vaultDir, credential);
  try {
    for (const entry of source.replay({ withdrawalsOnly: true })) {
      if (entry.type !== 'event') continue;
      const { kind, profile, collection, body } = entry.event;
      if (kind === 'key.destroyed' && profile === OWNER_PROFILE && collection === SYSTEM_COLLECTION
        && matchesTarget(body, target)) {
        const keyId = (body as { key_id?: unknown }).key_id;
        return { seq: entry.seq, keyId: typeof keyId === 'string' && /^[0-9a-f]{32}$/u.test(keyId) ? keyId : undefined };
      }
    }
    return undefined;
  } finally {
    source.close();
  }
}

export type Unlocked = ReturnType<typeof decodeKeyring>;

/**
 * Decode the working keyring once. `work` also gets the exact bytes that were decoded (R27-1: the copy count compares
 * their digest, so it never reads the file a second time).
 */
export function withKeyring<T>(
  keyringPath: string, vaultId: string, credential: Unlock, work: (unlocked: Unlocked, bytes: Buffer) => T,
): T {
  const bytes = readFileSync(keyringPath);
  const unlocked = decodeKeyring(bytes, credential, vaultId);
  try {
    return work(unlocked, bytes);
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
    unlocked.labels.clear();
    unlocked.collectionLabels.clear();
  }
}

/** `erasureKeyIds` for a target whose event exists: an unknown target then means nothing is left (step 2 done). */
function listedKeys(unlocked: Unlocked, target: ErasureTarget, recordedKeyId?: string): string[] {
  try {
    return erasureKeyIds(unlocked, target, recordedKeyId);
  } catch (error) {
    if (error instanceof EraseNotAllowedError && error.reason === 'unknown-target') return [];
    throw error;
  }
}

function keysDestroyed(unlocked: Unlocked, target: ErasureTarget, recordedKeyId: string | undefined): boolean {
  const ids = new Set(listedKeys(unlocked, target, recordedKeyId));
  return unlocked.keyring.keys.every(entry => !ids.has(entry.key_id) || entry.state === 'destroyed');
}

/**
 * The generation half of "step 3 done", shared by the erasure (A-48) and the redaction (A-49): one published
 * generation (nothing staged or retiring) whose replay covers event `seq`, and no other index key active (the old
 * generation's key is retired, that is destroyed).
 */
export function generationCovers(
  unlocked: Unlocked, generation: ErasureIndexGeneration | undefined, seq: number,
): generation is ErasureIndexGeneration {
  if (!generation || generation.active === null || generation.staged !== null || generation.retiring !== null) return false;
  if (generation.lastSeq < seq) return false;
  return unlocked.keyring.keys.every(entry => entry.kind !== 'index' || entry.state !== 'active'
    || entry.key_id === generation.active);
}

/**
 * Step 3 done: one published generation, built after the event and after every key of the target was destroyed. A
 * generation built while a target key was still live may hold that target's importer item keys (R26-3), so the
 * generation's own record of destroyed keys must contain every target key ID. No record, or no known target key, is
 * "not done".
 */
function indexCurrent(
  unlocked: Unlocked, generation: ErasureIndexGeneration | undefined, event: ErasureEvent, target: ErasureTarget,
): boolean {
  if (!generationCovers(unlocked, generation, event.seq)) return false;
  const targetKeys = listedKeys(unlocked, target, event.keyId);
  const recorded = new Set(generation.destroyedKeys ?? []);
  return targetKeys.length > 0 && targetKeys.every(id => recorded.has(id));
}

function copiesOf(option: ErasureCopies | undefined): readonly ErasureCopy[] | undefined {
  if (option === undefined) return [];
  return typeof option === 'function' ? option() : option;
}

function stateOf(
  unlocked: Unlocked, keyringBytes: Buffer, target: ErasureTarget, event: ErasureEvent | undefined,
  generation: ErasureIndexGeneration | RecoveryNeeded | undefined, copies: readonly ErasureCopy[] | undefined,
): ErasureState {
  const eventSeq = event?.seq;
  const hidden = event !== undefined;
  const keysGone = hidden && keysDestroyed(unlocked, target, event.keyId);
  const removedFromIndex = !hidden ? false
    : generation === RECOVERY_NEEDED ? RECOVERY_NEEDED
      : generation?.proven === false ? INDEX_REBUILD_NEEDED : indexCurrent(unlocked, generation, event, target);
  if (copies === undefined) {
    return {
      hidden, removedFromIndex, keyDestroyed: { copiesCounted: false, onWorkingKeyring: keysGone }, eventSeq: eventSeq ?? null,
    };
  }
  // R27-1: a copy counts only with positive evidence that it holds the working keyring in which the target keys are
  // destroyed: the digest recorded at its last seal (of the exact bytes written to the drive) equals the digest of the
  // working keyring bytes decoded here. A version or a seal time cannot tell two histories apart (a restore of older
  // working data), so anything else is "not confirmed": no digest, another digest, or any key change since the seal
  // (until the next seal). Under-counting is the safe direction.
  const digest = keysGone ? createHash('sha256').update(keyringBytes).digest('hex') : undefined;
  const current = copies.filter(copy => digest !== undefined && typeof copy.keyringSha256 === 'string'
    && copy.keyringSha256 === digest);
  return {
    hidden,
    removedFromIndex,
    keyDestroyed: {
      onCopies: keysGone ? 1 + current.length : 0,
      ofCopies: 1 + copies.length,
      stillHolding: copies.filter(copy => !current.includes(copy)).map(copy => copy.label),
    },
    eventSeq: eventSeq ?? null,
  };
}

/** Open the vault writer once and release it: it finishes or rolls back an interrupted earlier append or seal. */
export function recoverVault(
  root: string, vaultId: string, keyringPath: string, credential: Unlock, writerOptions: VaultWriterOptions | undefined,
): void {
  withKeyring(keyringPath, vaultId, credential, unlocked => VaultWriter.open(root, unlocked, writerOptions).release());
}

/** An empty erased-profile set: the lookup of `me`'s key below must not fall back to the conservative label rule. */
const NO_ERASED_LABELS = { profiles: new Set<string>() };

/**
 * Run (or resume) the erasure of `target`. The caller has the CLI's command lock and a fresh credential; see the
 * module comment for the steps and the derived resume rule. Refusals (before anything is written): INVALID_PROFILE,
 * INVALID_COLLECTION, ERASE_NOT_ALLOWED (`owner-profile`, `unknown-target`).
 */
export function eraseTarget(vaultDir: string, credential: Unlock, input: ErasureTarget, options: EraseOptions): EraseResult {
  const target = assertErasureTarget(input);
  const { root, vaultId, keyringPath } = paths(vaultDir);
  return withSession(keyringPath, vaultId, credential, session => eraseUnlocked(root, vaultId, keyringPath, session, target,
    options));
}

function eraseUnlocked(
  root: string, vaultId: string, keyringPath: string, credential: Unlock, target: ErasureTarget, options: EraseOptions,
): EraseResult {
  let appendedEvent = false;
  let destroyed = 0;
  const writerOptions: VaultWriterOptions | undefined = options.writerCheckpoint === undefined ? undefined
    : { checkpoint: options.writerCheckpoint };
  const listedNow = (): number => withKeyring(keyringPath, vaultId, credential, unlocked => listedKeys(unlocked, target).length);
  // Unknown target, refused before anything is written: no keys can be listed for it and no event names it. With no
  // key left to list, only an earlier erasure's event can make the target known, and such an event lives under
  // `me`/`system`: without that key there is none. Otherwise the vault writer recovers first (R26-2) and the event is
  // looked up in the recovered vault.
  if (listedNow() === 0) {
    const hasSystemKey = withKeyring(keyringPath, vaultId, credential,
      unlocked => collectionKeyId(unlocked, OWNER_PROFILE, SYSTEM_COLLECTION, NO_ERASED_LABELS) !== undefined);
    if (!hasSystemKey) throw new EraseNotAllowedError('unknown-target');
    recoverVault(root, vaultId, keyringPath, credential, writerOptions);
    if (findErasureEvent(root, credential, target) === undefined) throw new EraseNotAllowedError('unknown-target');
  }
  // Steps 1 and 2 under one vault writer session: opening it recovers an interrupted earlier write first, so both
  // "done" checks below read the recovered vault and keyring under the vault writer lock.
  const event = withSystemEventWriter(root, credential, OWNER_PROFILE, (append, _createdKey, syncOpen) => {
    let found = findErasureEvent(root, credential, target);
    if (found === undefined) {
      const keyId = withKeyring(keyringPath, vaultId, credential, unlocked => erasureEventKeyId(unlocked, target));
      if (keyId === undefined) throw new EraseNotAllowedError('unknown-target');
      const ts = formatUtcTimestamp(options.now?.() ?? new Date());
      const [seq] = append([{
        ts, kind: 'key.destroyed', profile: OWNER_PROFILE, collection: SYSTEM_COLLECTION, sensitivity: 'personal',
        body: eventBody(target, keyId),
      }]);
      found = { seq: seq!, keyId };
      appendedEvent = true;
    } else {
      // R26-2: the event of an earlier run may have been written but never synced. Make it durable before step 2.
      syncOpen();
    }
    options.checkpoint?.('after-event');
    options.checkpoint?.('before-keys');
    // Step 2: recomputed from the CURRENT keyring, so a key created after the event is destroyed too.
    destroyed = destroyErasureKeys(keyringPath, vaultId, credential, target, found.keyId).destroyed;
    return found;
  }, undefined, writerOptions);
  options.checkpoint?.('after-keys');
  // Step 3: decided under the index writer lock, after the catalog's own recovery.
  const rebuiltIndex = options.index.ensure(generation => withKeyring(keyringPath, vaultId, credential,
    unlocked => indexCurrent(unlocked, generation, event, target)));
  // R26-2: the copies are counted only now, after the steps.
  const copies = copiesOf(options.copies);
  const state = withKeyring(keyringPath, vaultId, credential,
    (unlocked, bytes) => stateOf(unlocked, bytes, target, event, options.index.generation(), copies));
  return { ...state, appendedEvent, keysDestroyed: destroyed, rebuiltIndex };
}

/**
 * The three states of `target` without changing anything. It needs the credential: the event and the profile labels
 * are encrypted, and Architecture 5.4 accepts erasure states only from a MAC-verified keyring. A target that was never
 * erased and has no keys is ERASE_NOT_ALLOWED `unknown-target`. R26-2: it never recovers or writes. A vault that only
 * the vault writer can recover (an interrupted seal) gives "recovery needed" for all three states, because each is
 * derived from the erasure event; a catalog that only the index writer can recover gives it for the index state.
 */
export function erasureStatus(
  vaultDir: string, credential: Unlock, input: ErasureTarget, options: ErasureStatusOptions,
): ErasureState {
  const target = assertErasureTarget(input);
  const { root, vaultId, keyringPath } = paths(vaultDir);
  return withSession(keyringPath, vaultId, credential, session => {
    if (vaultNeedsRecovery(root)) {
      return { hidden: RECOVERY_NEEDED, removedFromIndex: RECOVERY_NEEDED, keyDestroyed: RECOVERY_NEEDED, eventSeq: null };
    }
    const event = findErasureEvent(root, session, target);
    const known = withKeyring(keyringPath, vaultId, session, unlocked => listedKeys(unlocked, target).length > 0);
    if (event === undefined && !known) throw new EraseNotAllowedError('unknown-target');
    const generation = options.index.generation();
    const copies = copiesOf(options.copies);
    return withKeyring(keyringPath, vaultId, session,
      (unlocked, bytes) => stateOf(unlocked, bytes, target, event, generation, copies));
  });
}
