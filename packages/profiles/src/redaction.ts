/**
 * A-49 (P-2b): erase ONE item (or one consent record or collection binding of an erased subject) by redaction
 * (Architecture 5.7, "Erase one item", order of operations, "Tombstones").
 *
 * Order of operations, each step durable before the next starts:
 * 1. Append one `redaction.applied` event per target under `me`'s `system` key (the existing system-event writer, as
 *    A-48 does for `key.destroyed`): a redaction under the item's own collection key would become unreadable when that
 *    collection is erased later, and its tombstone would be lost with it. The body shape is PINNED:
 *    `{ target_ref: <seq as a JSON number>, tombstone: <64 lowercase hex> }` for an imported item and
 *    `{ target_ref: <seq> }` for a consent record or a collection binding. The body never names `profile`,
 *    `collection`, `key_id` or `item_id`: the index hides one whole scope per such field (`recordHidden`). The event's
 *    own envelope (`me`/`system`) hides nothing: the index reads the envelope only for a `consent.withdrawn` without a
 *    body target. From here on the index hides the target event and every blob whose bytes match the tombstone, the
 *    profiles replay skips a redacted consent record or binding, and the importer refuses the same bytes.
 * 2. Does not apply: no key is destroyed (the ciphertext stays until `foundry vault rekey`, P-2c).
 * 3. The A-48 index path, reused through the same port (`ErasureIndex`): under the index writer lock, when the
 *    published generation does not cover the redaction, the existing rebuild builds a new generation from a full replay
 *    (withdrawals first) and retires (destroys) the old index key.
 *
 * The state is DERIVED, never stored in a progress file: step 1 done = a `redaction.applied` event names the target;
 * step 3 done = the published generation covers that event's sequence, nothing is staged or retiring, and no other
 * index key is active (`generationCovers`, shared with the erasure). A repeated redaction continues from the first step
 * not done and appends no second event.
 *
 * Refusals (REDACT_NOT_ALLOWED with a fixed reason) are decided for the whole batch before anything is written.
 *
 * Credentials (V6_KEY_CACHE_FINDING item 7, A-34): a redaction always runs on a fresh passphrase or recovery key that
 * the caller has just read. No key cache is read or written here; `none` is the only key-cache adapter that exists.
 */
import type { Buffer } from 'node:buffer';
import { createHmac } from 'node:crypto';
import { collectionIdKey, openVaultReplay, tombstoneKey, VaultFormatError, vaultNeedsRecovery } from 'vault';
import type { Unlock, VaultWriterOptions } from 'vault';
import { isDefaultCollectionName } from './default-collection.ts';
import { replayedErasures } from './policy-registry.ts';
import { RedactNotAllowedError } from './errors.ts';
import { generationCovers, INDEX_REBUILD_NEEDED, paths, RECOVERY_NEEDED, withKeyring, withSession } from './erasure.ts';
import type { ErasureIndex, ErasureIndexGeneration, IndexRebuildNeeded, RecoveryNeeded, Unlocked } from './erasure.ts';
import { loadVaultProfileState, redactedEventSeqs, withSystemEventWriter } from './store.ts';
import type { ProfileId, VaultProfileState } from './types.ts';
import {
  assertProfileId, formatUtcTimestamp, isConsentSubjectProfile, isProfileId, profileOfCollection, SYSTEM_COLLECTION,
  validateCollectionName,
} from './validation.ts';
import { isTargetWithdrawn } from './withdrawn.ts';

const OWNER_PROFILE = 'me';
/** At most this many targets per call (one index generation covers the whole batch). */
export const MAX_REDACTION_TARGETS = 256;
const WITHDRAWAL_KINDS: ReadonlySet<unknown> = new Set(['key.destroyed', 'consent.withdrawn', 'redaction.applied']);
const HEX64 = /^[0-9a-f]{64}$/u;
type Hmac = ReturnType<typeof createHmac>;

/** The key state of a redaction. Fixed meaning: the ciphertext stays in the vault until `foundry vault rekey` (P-2c). */
export type KeyDestroyedNotYet = 'not-yet';
export const KEY_DESTROYED_NOT_YET: KeyDestroyedNotYet = 'not-yet';

/** The three states of one redaction target, always reported separately (Architecture 5.7). */
export interface RedactionState {
  /** The target event's sequence. */
  readonly seq: number;
  /**
   * R31-10: `item` for an imported item (its redaction carries a tombstone, so its bytes are refused at later imports),
   * `record` for a consent record or a collection binding (no bytes to match, no tombstone).
   */
  readonly target: 'item' | 'record';
  /** Step 1: a `redaction.applied` event names the target. */
  readonly hidden: boolean | RecoveryNeeded;
  /**
   * Step 3: the published index generation covers the redaction and the old generation key is destroyed.
   * `rebuild-needed` (R32-2): the vault does not provably extend what that generation indexed.
   */
  readonly removedFromIndex: boolean | RecoveryNeeded | IndexRebuildNeeded;
  /** Steps 2 and 4 do not run for a redaction: always `not-yet` (until `foundry vault rekey`, P-2c). */
  readonly keyDestroyed: KeyDestroyedNotYet;
  /** The sequence of the `redaction.applied` event, when step 1 is done. */
  readonly eventSeq: number | null;
  /**
   * F1: set only when the target itself was never redacted but its bytes match the tombstone of another redaction
   * (so it is hidden by that redaction): the sequence of the event THAT redaction names. `hidden`,
   * `removedFromIndex` and `eventSeq` then describe that redaction. Null otherwise.
   */
  readonly sameBytesAs: number | null;
  /**
   * Imported items whose bytes equal the target's (Architecture 5.7: a tombstone matches bytes, not paths), the target
   * included: the items this redaction hides. 0 for a consent record or a binding, and for a target not redacted yet;
   * null when the original can no longer be read (its key is destroyed) or the vault needs recovery.
   */
  readonly itemsHidden: number | null;
}

export interface RedactResult {
  readonly redactions: readonly RedactionState[];
  /** Distinct items the whole batch hides; null when one target's count is null. */
  readonly itemsHiddenTotal: number | null;
  /** Events this call appended (0 when an earlier run had appended every one). */
  readonly appendedEvents: number;
  /** True when this call ran the index rebuild. */
  readonly rebuiltIndex: boolean;
}

/** TEST ONLY point: `after-event` (step 1 durable, the vault writer released, step 3 not started). */
export type RedactionCheckpoint = 'after-event';

export interface RedactOptions {
  /** Step 3, supplied by the caller exactly as for an erasure (the CLI passes `rebuildIndexUnlessCurrent`). */
  readonly index: ErasureIndex;
  readonly now?: () => Date;
  /** TEST ONLY: called at each point; throwing from it simulates a crash at that boundary. */
  readonly checkpoint?: (point: RedactionCheckpoint) => void;
  /** TEST ONLY: the vault writer's own checkpoints, for every writer opened. */
  readonly writerCheckpoint?: VaultWriterOptions['checkpoint'];
}

export interface RedactionStatusOptions {
  readonly index: Pick<ErasureIndex, 'generation'>;
}

type Replay = ReturnType<typeof openVaultReplay>;

/** Positive safe integers, at most `MAX_REDACTION_TARGETS`, duplicates dropped (first occurrence kept). */
function assertSeqs(seqs: unknown): number[] {
  if (!Array.isArray(seqs) || seqs.length === 0) throw new RedactNotAllowedError('unknown-seq');
  const out: number[] = [];
  for (const seq of seqs) {
    if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 1) throw new RedactNotAllowedError('unknown-seq');
    if (!out.includes(seq)) out.push(seq);
  }
  if (out.length > MAX_REDACTION_TARGETS) throw new RangeError(`At most ${MAX_REDACTION_TARGETS} targets per redaction.`);
  return out;
}

interface FoundEvent {
  readonly kind: unknown;
  readonly profile: unknown;
  readonly collection: unknown;
  readonly body: Record<string, unknown> | undefined;
  readonly keyId: string;
}

/** One target after analysis. */
interface Target {
  readonly seq: number;
  /** The sequence of an existing `redaction.applied` event that names it. */
  readonly redactedBy: number | undefined;
  /** An imported item under a live key: its blob, to read for the tombstone and the count. */
  readonly blob: { readonly keyId: string; readonly blobId: string } | undefined;
  /** False for a target whose original cannot be read any more (its key is destroyed): no count. */
  readonly countable: boolean;
  /** R31-10: an imported item (or an event under a destroyed key, which only an item can be redacted as) or a record. */
  readonly target: 'item' | 'record';
}

interface Analysis {
  readonly targets: readonly Target[];
  /** Target seq -> HMAC(tombstone key, original bytes), for every target with a readable blob. */
  readonly tombstones: ReadonlyMap<number, string>;
  /**
   * R31-7: tombstone -> the imported items (event sequences, not withdrawn) whose bytes it matches. Grouped by
   * tombstone, so a batch of targets with identical bytes shares ONE set and each matching event is counted once.
   */
  readonly sameBytes: ReadonlyMap<string, ReadonlySet<number>>;
  /**
   * F1 (status only): target seq -> the earlier redaction whose tombstone equals the target's own (the target was never
   * redacted itself): the event that redaction names, and the redaction's own sequence.
   */
  readonly shared: ReadonlyMap<number, { readonly target: number; readonly redaction: number }>;
}

/** F1: tombstone -> the first `redaction.applied` that carries it (the event it names, and its own sequence). Events only. */
function redactionTombstones(source: Replay): Map<string, { target: number; redaction: number }> {
  const out = new Map<string, { target: number; redaction: number }>();
  for (const entry of source.replay()) {
    if (entry.type === 'blob' || (entry.type === 'skipped' && entry.recordType === 'blob')) break;
    if (entry.type !== 'event' || entry.event.kind !== 'redaction.applied') continue;
    const body = plainObject(entry.event.body);
    const target = body?.target_ref;
    const tombstone = body?.tombstone;
    if (typeof target === 'number' && Number.isSafeInteger(target) && typeof tombstone === 'string' && HEX64.test(tombstone)
      && !out.has(tombstone)) {
      out.set(tombstone, { target, redaction: entry.seq });
    }
  }
  return out;
}

function plainObject(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

/** One pass over the event streams only (stopped at the first blob record): the wanted events, by sequence. */
function findEvents(source: Replay, wanted: ReadonlySet<number>): Map<number, FoundEvent | 'skipped'> {
  const found = new Map<number, FoundEvent | 'skipped'>();
  for (const entry of source.replay()) {
    if (entry.type === 'blob' || (entry.type === 'skipped' && entry.recordType === 'blob')) break;
    if (!wanted.has(entry.seq)) continue;
    if (entry.type === 'skipped') {
      found.set(entry.seq, 'skipped');
      continue;
    }
    const { kind, profile, collection, body } = entry.event;
    found.set(entry.seq, { kind, profile, collection, body: plainObject(body), keyId: entry.keyId });
  }
  return found;
}

function underOwnerSystem(event: FoundEvent): boolean {
  return event.profile === OWNER_PROFILE && event.collection === SYSTEM_COLLECTION;
}

/** True when an event's own profile or collection is withdrawn (A-48 step 1 done for it). */
function eventWithdrawn(state: VaultProfileState, profile: unknown, collection: unknown): boolean {
  return isTargetWithdrawn(state, {
    ...(isProfileId(profile) ? { profile } : {}),
    ...(validateCollectionName(collection) ? { collection } : {}),
  });
}

/** The blob an `item.imported` event names, under the event's own (live) key. */
function blobOf(event: FoundEvent): { keyId: string; blobId: string } | undefined {
  const blob = event.body?.blob;
  return typeof blob === 'string' && HEX64.test(blob) ? { keyId: event.keyId, blobId: blob } : undefined;
}

/**
 * Case (i) or (ii) eligibility of a target that is not redacted yet (Architecture 5.7; A-49). Returns the refusal, or
 * undefined when the target may be redacted.
 */
function refusalOf(state: VaultProfileState, found: FoundEvent | 'skipped' | undefined): RedactNotAllowedError | undefined {
  if (found === undefined) return new RedactNotAllowedError('unknown-seq');
  if (found === 'skipped') return new RedactNotAllowedError('key-destroyed');
  if (WITHDRAWAL_KINDS.has(found.kind)) return new RedactNotAllowedError('withdrawal-event');
  if (found.kind === 'item.imported') {
    // R31-5: eligibility follows the authenticated KEY STATE only. A destroyed key replays the event as `skipped` (above:
    // `key-destroyed`). An item whose collection has a `key.destroyed` event while its key is still active (an erasure
    // stopped between A-48 steps 1 and 2) can still be hashed, so it may be redacted: that records its vault-wide
    // tombstone before the key is destroyed, and the same bytes stay refused in every other collection afterwards.
    return blobOf(found) === undefined ? new RedactNotAllowedError('not-redactable') : undefined;
  }
  if (!underOwnerSystem(found)) return new RedactNotAllowedError('not-redactable');
  if (found.kind === 'consent.recorded') {
    const subject = found.body?.profile ?? found.body?.subject_profile;
    if (!isConsentSubjectProfile(subject)) return new RedactNotAllowedError('not-redactable');
    return isTargetWithdrawn(state, { profile: subject }) ? undefined : new RedactNotAllowedError('subject-not-erased');
  }
  if (found.kind === 'collection.created') {
    // The binding of a CUSTOM collection name (P-1 `recordCollectionBindings` / prompt policy): `{ collection, ... }`.
    const name = found.body?.collection;
    if (!validateCollectionName(name) || profileOfCollection(name) === undefined || isDefaultCollectionName(name)) {
      return new RedactNotAllowedError('not-redactable');
    }
    return isTargetWithdrawn(state, { collection: name }) ? undefined : new RedactNotAllowedError('subject-not-erased');
  }
  return new RedactNotAllowedError('not-redactable');
}

/**
 * Stream each wanted blob ONCE and feed every frame (zeroed after use, exactly the bytes the index's `projectBlob`
 * hashes) into HMAC(tombstone key) and into HMAC(collection ID key) of every active collection key: the second gives
 * the blob ID the same bytes have in every collection, so one events-only pass can count the items they hide. Only
 * records under the wanted keys are decrypted (`blobFilter`).
 */
function digestBlobs(
  source: Replay, unlocked: Unlocked, vaultId: string, wanted: ReadonlyMap<string, { keyId: string; blobId: string }>,
): Map<string, { tombstone: string; idsByKey: ReadonlySet<string> }> {
  const out = new Map<string, { tombstone: string; idsByKey: ReadonlySet<string> }>();
  if (wanted.size === 0) return out;
  const keyIds = new Set([...wanted.values()].map(blob => blob.keyId));
  // A-53: derived from the keyring's signing seed; it does not change with a rekey.
  const tombKey = tombstoneKey(unlocked);
  const idKeys = new Map<string, Buffer>();
  try {
    for (const entry of unlocked.keyring.keys) {
      const key = unlocked.keys.get(entry.key_id);
      if (entry.kind === 'collection' && entry.state === 'active' && key) idKeys.set(entry.key_id, collectionIdKey(key, vaultId));
    }
    for (const entry of source.replay({ blobFilter: keyId => keyIds.has(keyId) })) {
      if (entry.type !== 'blob') continue;
      const name = `${entry.keyId}/${entry.blobId}`;
      if (!wanted.has(name) || out.has(name)) continue;
      const tomb = createHmac('sha256', tombKey);
      const ids: [string, Hmac][] = [...idKeys].map(([keyId, key]) => [keyId, createHmac('sha256', key)]);
      for (const frame of source.streamBlob(entry.location)) {
        try {
          tomb.update(frame);
          for (const [, hmac] of ids) hmac.update(frame);
        } finally {
          frame.fill(0);
        }
      }
      out.set(name, { tombstone: tomb.digest('hex'), idsByKey: new Set(ids.map(([keyId, hmac]) => `${keyId}/${hmac.digest('hex')}`)) });
      if (out.size === wanted.size) break;
    }
  } finally {
    tombKey.fill(0);
    for (const key of idKeys.values()) key.fill(0);
  }
  // An item whose blob is missing under its collection key: the vault is damaged (the index fails the same way).
  if (out.size !== wanted.size) throw new VaultFormatError('INVENTORY');
  return out;
}

/**
 * One events-only pass: the imported items (not withdrawn) whose `(key, blob)` is one of `candidates` (`key/blob` ->
 * tombstone), grouped by tombstone (R31-7: each event joins exactly one set, whatever the number of targets).
 */
function countSameBytes(
  source: Replay, state: VaultProfileState, candidates: ReadonlyMap<string, string>,
): Map<string, Set<number>> {
  const out = new Map<string, Set<number>>();
  if (candidates.size === 0) return out;
  for (const entry of source.replay()) {
    if (entry.type === 'blob' || (entry.type === 'skipped' && entry.recordType === 'blob')) break;
    if (entry.type !== 'event' || entry.event.kind !== 'item.imported') continue;
    const blob = plainObject(entry.event.body)?.blob;
    if (typeof blob !== 'string') continue;
    const tombstone = candidates.get(`${entry.keyId}/${blob}`);
    if (tombstone === undefined || eventWithdrawn(state, entry.event.profile, entry.event.collection)) continue;
    let set = out.get(tombstone);
    if (!set) out.set(tombstone, set = new Set());
    set.add(entry.seq);
  }
  return out;
}

/**
 * Read-only analysis of `seqs` in the vault as it is now. `refuse`: decide every refusal (the first refused target in
 * the given order throws, before anything is written). Without it (status), only an unknown target is refused.
 */
function analyse(
  root: string, vaultId: string, keyringPath: string, credential: Unlock, seqs: readonly number[], refuse: boolean,
  eligibilityOnly = false,
): Analysis {
  const source = openVaultReplay(root, credential);
  try {
    // R32-4: an incomplete tail record (which only the vault writer repairs) is checked FIRST, before any eligibility
    // check and before any writer opens, for every batch: refused `recovery-needed`, nothing written or repaired.
    if (eligibilityOnly && source.boundary.repairs.length > 0) throw new RedactNotAllowedError(RECOVERY_NEEDED);
    const state = loadVaultProfileState(root, credential);
    const redacted = redactedEventSeqs(source);
    const found = findEvents(source, new Set(seqs));
    const targets: Target[] = [];
    for (const seq of seqs) {
      const event = found.get(seq);
      const redactedBy = redacted.get(seq);
      if (event === undefined) throw new RedactNotAllowedError('unknown-seq');
      // Already redacted: not an error, no second event (checked before eligibility, so a rerun after the item's
      // collection was erased is still a no-op).
      if (redactedBy === undefined && refuse) {
        const refusal = refusalOf(state, event);
        if (refusal) throw refusal;
      }
      const item = event !== 'skipped' && event.kind === 'item.imported' ? blobOf(event) : undefined;
      // F1: status reads the blob of an item not redacted itself too, to find a redaction whose tombstone hides it.
      const blob = item;
      const target = event === 'skipped' || event.kind === 'item.imported' ? 'item' : 'record';
      targets.push({ seq, redactedBy, blob, countable: event !== 'skipped', target });
    }
    // R31-4: the read-only pre-check stops here (no original is decrypted).
    if (eligibilityOnly) return { targets, tombstones: new Map(), sameBytes: new Map(), shared: new Map() };
    const wanted = new Map<string, { keyId: string; blobId: string }>();
    for (const target of targets) if (target.blob) wanted.set(`${target.blob.keyId}/${target.blob.blobId}`, target.blob);
    const digests = withKeyring(keyringPath, vaultId, credential, unlocked => digestBlobs(source, unlocked, vaultId, wanted));
    const tombstones = new Map<number, string>();
    for (const target of targets) {
      if (target.blob) tombstones.set(target.seq, digests.get(`${target.blob.keyId}/${target.blob.blobId}`)!.tombstone);
    }
    // R31-7: one entry per `(key, blob)` naming its tombstone; identical bytes give identical entries.
    const candidates = new Map<string, string>();
    for (const digest of digests.values()) for (const id of digest.idsByKey) candidates.set(id, digest.tombstone);
    const shared = new Map<number, { target: number; redaction: number }>();
    if (!refuse) {
      const known = redactionTombstones(source);
      for (const target of targets) {
        const tombstone = tombstones.get(target.seq);
        const match = tombstone === undefined || target.redactedBy !== undefined ? undefined : known.get(tombstone);
        if (match !== undefined && match.target !== target.seq) shared.set(target.seq, match);
      }
    }
    return { targets, tombstones, sameBytes: countSameBytes(source, state, candidates), shared };
  } finally {
    source.close();
  }
}

/** The pinned event body (see the module comment). Never `profile`, `collection`, `key_id` or `item_id`. */
function eventBody(target: Target, analysis: Analysis): Record<string, unknown> {
  if (target.blob === undefined) return { target_ref: target.seq };
  const tombstone = analysis.tombstones.get(target.seq);
  if (tombstone === undefined || !HEX64.test(tombstone)) throw new Error('A redacted item has no tombstone.');
  return { target_ref: target.seq, tombstone };
}

function itemsHiddenOf(target: Target, analysis: Analysis, hidden: boolean): number | null {
  if (!hidden) return 0;
  if (!target.countable) return null;
  const tombstone = analysis.tombstones.get(target.seq);
  if (target.blob === undefined || tombstone === undefined) return 0;
  return analysis.sameBytes.get(tombstone)?.size ?? 0;
}

function stateOf(
  unlocked: Unlocked, generation: ErasureIndexGeneration | RecoveryNeeded | undefined, target: Target,
  eventSeq: number | undefined, analysis: Analysis,
): RedactionState {
  const hidden = eventSeq !== undefined;
  const removedFromIndex = !hidden ? false
    : generation === RECOVERY_NEEDED ? RECOVERY_NEEDED
      : generation?.proven === false ? INDEX_REBUILD_NEEDED : generationCovers(unlocked, generation, eventSeq);
  return {
    seq: target.seq, target: target.target, hidden, removedFromIndex, keyDestroyed: KEY_DESTROYED_NOT_YET,
    eventSeq: eventSeq ?? null,
    sameBytesAs: target.redactedBy === undefined && hidden ? analysis.shared.get(target.seq)?.target ?? null : null,
    itemsHidden: itemsHiddenOf(target, analysis, hidden),
  };
}

/** R31-7: the sum over the DISTINCT tombstones of the hidden targets (each event belongs to one tombstone's set). */
function totalOf(states: readonly RedactionState[], analysis: Analysis): number | null {
  if (states.some(state => state.itemsHidden === null)) return null;
  const tombstones = new Set<string>();
  for (const state of states) {
    const tombstone = analysis.tombstones.get(state.seq);
    if (state.hidden === true && tombstone !== undefined) tombstones.add(tombstone);
  }
  let total = 0;
  for (const tombstone of tombstones) total += analysis.sameBytes.get(tombstone)?.size ?? 0;
  return total;
}

/**
 * Run (or resume) the redaction of `seqs` (event sequence numbers). The caller holds the CLI's command lock and has
 * just read a fresh credential; see the module comment for the steps and the derived resume rule. Refusals (before
 * anything is written, vault recovery included): REDACT_NOT_ALLOWED `unknown-seq`, `withdrawal-event`, `key-destroyed`,
 * `subject-not-erased`, `not-redactable`, `recovery-needed` (R31-4).
 */
export function redactEvents(vaultDir: string, credential: Unlock, seqs: readonly number[], options: RedactOptions): RedactResult {
  const wanted = assertSeqs(seqs);
  const { root, vaultId, keyringPath } = paths(vaultDir);
  return withSession(keyringPath, vaultId, credential, session => {
    const writerOptions: VaultWriterOptions | undefined = options.writerCheckpoint === undefined ? undefined
      : { checkpoint: options.writerCheckpoint };
    // R31-4: every target is validated READ-ONLY before anything can write, recovery included: a refused batch leaves
    // every vault byte unchanged. A vault in a state only the writer can recover (a pending HEAD, seal artifacts in
    // `open/`, a renamed segment HEAD does not name yet) cannot be validated read-only, and R32-4: neither is a vault
    // whose authenticated replay reports an incomplete tail (`boundary.repairs`, checked first inside `analyse`): both
    // are refused `recovery-needed`, nothing written, for every batch (a valid-only one included).
    if (vaultNeedsRecovery(root)) throw new RedactNotAllowedError(RECOVERY_NEEDED);
    analyse(root, vaultId, keyringPath, session, wanted, true, true);
    let analysis: Analysis | undefined;
    let appendedEvents = 0;
    // Step 1, under the vault writer lock. Opening the writer recovers an interrupted earlier write (R26-2); then every
    // target is validated AGAIN on the recovered vault under the lock before the append (R31-4), and the existing
    // redactions are read from it, so a rerun appends nothing for a target an earlier (interrupted) run already
    // redacted, and makes that event durable.
    const eventSeqs = withSystemEventWriter(root, session, OWNER_PROFILE, (append, _createdKey, syncOpen) => {
      const checked = analysis = analyse(root, vaultId, keyringPath, session, wanted, true);
      const existing = new Map<number, number>();
      for (const target of checked.targets) if (target.redactedBy !== undefined) existing.set(target.seq, target.redactedBy);
      const result = new Map<number, number>();
      const missing = checked.targets.filter(target => !existing.has(target.seq));
      for (const target of checked.targets) if (existing.has(target.seq)) result.set(target.seq, existing.get(target.seq)!);
      if (result.size > 0) syncOpen();
      if (missing.length > 0) {
        const ts = formatUtcTimestamp(options.now?.() ?? new Date());
        const sequences = append(missing.map(target => ({
          ts, kind: 'redaction.applied', profile: OWNER_PROFILE, collection: SYSTEM_COLLECTION, sensitivity: 'personal',
          body: eventBody(target, checked),
        })));
        missing.forEach((target, index) => result.set(target.seq, sequences[index]!));
        appendedEvents = missing.length;
      }
      return result;
    }, undefined, writerOptions);
    options.checkpoint?.('after-event');
    // Step 3: decided under the index writer lock, after the catalog's own recovery (the A-48 path).
    const newest = Math.max(...eventSeqs.values());
    const rebuiltIndex = options.index.ensure(generation => withKeyring(keyringPath, vaultId, session,
      unlocked => generationCovers(unlocked, generation, newest)));
    const generation = options.index.generation();
    const final = analysis!;
    const redactions = withKeyring(keyringPath, vaultId, session, unlocked => final.targets.map(target =>
      stateOf(unlocked, generation, target, eventSeqs.get(target.seq), final)));
    return { redactions, itemsHiddenTotal: totalOf(redactions, final), appendedEvents, rebuiltIndex };
  });
}

/**
 * The three states of the redaction of event `seq`, without changing anything (it never recovers or writes). It needs
 * the credential: the events are encrypted, and the count reads the original. An unknown sequence is REDACT_NOT_ALLOWED
 * `unknown-seq`. A vault that only the vault writer can recover gives "recovery needed" for the derived states.
 */
export function redactionStatus(
  vaultDir: string, credential: Unlock, seq: number, options: RedactionStatusOptions,
): RedactionState {
  const [target] = assertSeqs([seq]);
  const { root, vaultId, keyringPath } = paths(vaultDir);
  return withSession(keyringPath, vaultId, credential, session => {
    if (vaultNeedsRecovery(root)) {
      return {
        seq: target!, target: 'item', hidden: RECOVERY_NEEDED, removedFromIndex: RECOVERY_NEEDED, keyDestroyed: KEY_DESTROYED_NOT_YET,
        eventSeq: null, sameBytesAs: null, itemsHidden: null,
      };
    }
    const analysis = analyse(root, vaultId, keyringPath, session, [target!], false);
    const found = analysis.targets[0]!;
    const generation = options.index.generation();
    // F1: an item never redacted itself is hidden by the redaction whose tombstone matches its bytes, if there is one.
    const eventSeq = found.redactedBy ?? analysis.shared.get(found.seq)?.redaction;
    return withKeyring(keyringPath, vaultId, session, unlocked => stateOf(unlocked, generation, found, eventSeq, analysis));
  });
}

/** F2: one record that `redactEvents` would accept for an erased subject (case ii), not redacted yet. */
export interface RedactionCandidate {
  readonly seq: number;
  readonly kind: 'consent.recorded' | 'collection.created';
  /** The custom collection name of a binding; null for a consent record (its note is never returned). */
  readonly collection: string | null;
}

export interface RedactionCandidates {
  readonly profile: ProfileId;
  /** True when the profile is erased or at least one of its collections is erased. */
  readonly erased: boolean;
  /** In vault order. Empty for a live subject, and when every such record is already redacted. */
  readonly candidates: readonly RedactionCandidate[];
}

/**
 * F2 (fix round 0): the consent records and custom collection bindings of `profile` that a redaction would accept now:
 * the same eligibility rule as `redactEvents` (`refusalOf`), minus the records already redacted. A profile that is not
 * erased and has no erased collection lists nothing (`erased: false`). Read-only; it needs the credential, because the
 * events are encrypted. One profile replay plus one events-only pass (no stored item is decrypted).
 */
export function redactionCandidates(vaultDir: string, credential: Unlock, profile: unknown): RedactionCandidates {
  const subject = assertProfileId(profile);
  const { root, vaultId, keyringPath } = paths(vaultDir);
  return withSession(keyringPath, vaultId, credential, session => {
    const state = loadVaultProfileState(root, session);
    const erasedCollections = replayedErasures(state)?.erasedCollections ?? new Set<string>();
    const erased = isTargetWithdrawn(state, { profile: subject })
      || [...erasedCollections].some(name => profileOfCollection(name) === subject);
    if (!erased) return { profile: subject, erased, candidates: [] };
    const source = openVaultReplay(root, session);
    try {
      const redacted = redactedEventSeqs(source);
      const candidates: RedactionCandidate[] = [];
      for (const entry of source.replay()) {
        if (entry.type === 'blob' || (entry.type === 'skipped' && entry.recordType === 'blob')) break;
        if (entry.type !== 'event' || redacted.has(entry.seq)) continue;
        const kind = entry.event.kind;
        if (kind !== 'consent.recorded' && kind !== 'collection.created') continue;
        const found: FoundEvent = {
          kind, profile: entry.event.profile, collection: entry.event.collection, body: plainObject(entry.event.body),
          keyId: entry.keyId,
        };
        if (refusalOf(state, found) !== undefined) continue;
        if (kind === 'consent.recorded') {
          if ((found.body?.profile ?? found.body?.subject_profile) === subject) candidates.push({ seq: entry.seq, kind, collection: null });
        } else {
          const name = found.body?.collection;
          if (typeof name === 'string' && profileOfCollection(name) === subject) candidates.push({ seq: entry.seq, kind, collection: name });
        }
      }
      return { profile: subject, erased, candidates };
    } finally {
      source.close();
    }
  });
}
