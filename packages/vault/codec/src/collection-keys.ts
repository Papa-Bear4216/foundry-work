import { Buffer } from 'node:buffer';
import { createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { check, VaultFormatError } from './bytes.ts';
import { publishKeyring, syncDirectory } from './keyring-file.ts';
import { appendKeyringEntries, destroyKeyringEntries, readKeyring, unlockKeyring, vaultKey } from './keyring.ts';
import type { KeyringAddition, Unlock } from './keyring.ts';
import type { UnlockedKeyring } from './record-file.ts';

/*
 * A-41: collection keys on demand. The key ID of the collection key for name N in the profile with key ID P is the
 * first 16 bytes (32 lowercase hex characters) of HMAC-SHA256(NK, UTF-8(P + "\n" + N)), where
 * NK = HKDF-SHA256(ikm = raw master key, salt = 16 raw vault ID bytes, info = "foundry/collection-key-id/v1"), which is
 * exactly vaultKey(masterKey, vaultId, 'collection-key-id'). No case folding, normalisation or trimming. This rule can
 * never change once real vaults exist.
 * A-55 (amends A-41, owner decision 2026-12-17, before any real vault): that input is GENERATION 0 of the name.
 * Generation g >= 1 uses P + "\n" + N + "\n" + decimal(g) (ASCII digits, no leading zeros) under the same NK, HMAC
 * and truncation. Nothing is stored: the current generation is found by probing the derived IDs for g = 0, 1, 2, ...
 * under the CURRENT NK while the ID is present in the keyring (any state); the last present one is current, the first
 * missing one is next. Reserved names (the rule marker) have generation 0 only.
 */
const ID_LABEL = 'collection-key-id';
const RESERVED_PREFIX = 'foundry:';
const RULE_MARKER = 'foundry:collection-key-id-rule/v1';
const MAX_TEXT_BYTES = 512;
const MAX_NAMES = 4096;

type Entries = UnlockedKeyring['keyring']['keys'];

export interface EnsureCollectionKeysResult {
  profileKeyId: string;
  /** Requested name -> collection key ID, for every distinct requested name. */
  keyIds: Map<string, string>;
  /** New collection entries for requested names (not the profile, not the rule marker). */
  created: number;
}

/**
 * Every profile label and collection name the codec takes goes through here. A-55 (fix r1): LF (U+000A) is refused, so
 * a name in the A-41/A-55 ID input never contains LF: the generation 0 input then holds exactly one LF and every
 * generation >= 1 input exactly two, and no two (name, generation) pairs share an input. Callers refuse control
 * characters already (profiles `validateCollectionName`).
 */
function validText(value: unknown): asserts value is string {
  check(typeof value === 'string' && value.isWellFormed(), 'KEY');
  check(!value.includes('\n'), 'KEY');
  const size = value.length > MAX_TEXT_BYTES ? MAX_TEXT_BYTES + 1 : Buffer.from(value, 'utf8').length;
  check(size >= 1 && size <= MAX_TEXT_BYTES, 'KEY');
}

function validName(value: unknown): asserts value is string {
  validText(value);
  check(!value.startsWith(RESERVED_PREFIX), 'KEY');
}

/** Validates before any file read. Returns the distinct names in first-seen order. */
function validateRequest(profileLabel: unknown, names: unknown): string[] {
  validText(profileLabel);
  check(Array.isArray(names), 'KEY');
  const copy: unknown[] = Array.prototype.slice.call(names);
  const distinct = new Set<string>();
  for (const name of copy) {
    validName(name);
    distinct.add(name);
    check(distinct.size <= MAX_NAMES, 'KEY');
  }
  check(distinct.size > 0, 'KEY');
  return [...distinct];
}

function deriveId(nk: Buffer, profileKeyId: string, name: string, generation = 0): string {
  const input = generation === 0 ? profileKeyId + '\n' + name : profileKeyId + '\n' + name + '\n' + String(generation);
  return createHmac('sha256', nk).update(Buffer.from(input, 'utf8')).digest().subarray(0, 16).toString('hex');
}

interface Generations {
  /** The present IDs of the name, generation 0 first, current last. Empty: generation 0 is absent. */
  present: string[];
  /** The first missing ID: generation 0 when `present` is empty, else generation current + 1. */
  next: string;
}

/**
 * A-55: probe the generations of `name` under `profileKeyId` with the NK given. A present entry at g >= 1 must be a
 * collection entry of that profile (KEY otherwise), as the callers check for generation 0. Names never contain LF
 * (`validText`), so a generation's input cannot equal another name's. Reserved names (the rule marker) are probed at
 * generation 0 only.
 */
function probeGenerations(
  nk: Buffer, byId: ReadonlyMap<string, Entries[number]>, profileKeyId: string, name: string,
): Generations {
  const present: string[] = [];
  for (let generation = 0; generation <= byId.size; generation++) {
    const id = deriveId(nk, profileKeyId, name, generation);
    const entry = byId.get(id);
    if (entry === undefined) return { present, next: id };
    if (generation > 0) {
      check(entry.kind === 'collection' && entry.parent === profileKeyId, 'KEY');
    }
    present.push(id);
    if (name.startsWith(RESERVED_PREFIX)) return { present, next: '' };
  }
  // Every probed ID present: more generations than entries. Cannot occur in a valid keyring.
  throw new VaultFormatError('KEY');
}

/**
 * A-55 (`rekeyAll`): for each (profile key ID, name) pair, the present generation IDs of the name under `masterKey`
 * (current last; empty when generation 0 is absent), probed against `entries`. Zeroes NK; does not touch `masterKey`.
 */
export function probeCollectionGenerations(
  masterKey: Buffer, vaultId: string, entries: Entries,
  pairs: readonly (readonly [profileKeyId: string, name: string])[],
): string[][] {
  const byId = new Map(entries.map(entry => [entry.key_id, entry]));
  const nk = vaultKey(masterKey, vaultId, ID_LABEL);
  try {
    return pairs.map(([profileKeyId, name]) => probeGenerations(nk, byId, profileKeyId, name).present);
  } finally {
    nk.fill(0);
  }
}

/**
 * A-53: the A-41 IDs (A-55: generation 0) of (profile key ID, collection name) pairs under one master key, in input
 * order. `rekeyAll` uses it for each current collection's new ID under the NEW MK, where every collection restarts at
 * generation 0; the current entry under the OLD MK is found by probing its generations (`probeCollectionGenerations`),
 * and a collection rekey in progress refuses the master rekey. The name is the entry's collection label (the rule
 * marker's label is its reserved marker name). Zeroes NK; does not touch `masterKey`.
 */
export function deriveCollectionKeyIds(
  masterKey: Buffer, vaultId: string, pairs: readonly (readonly [profileKeyId: string, name: string])[],
): string[] {
  const nk = vaultKey(masterKey, vaultId, ID_LABEL);
  try {
    return pairs.map(([profileKeyId, name]) => deriveId(nk, profileKeyId, name));
  } finally {
    nk.fill(0);
  }
}

/**
 * A-48 (P-2a): what the caller knows from the vault's `key.destroyed` events (the profiles store derives both sets).
 * `profiles` holds erased profile labels, `collections` erased collection names (keyring names, `<profile>/...`).
 * A set that is given replaces the conservative rule below; a caller that passes nothing keeps it.
 */
export interface ErasedTargets {
  readonly profiles?: ReadonlySet<string>;
  readonly collections?: ReadonlySet<string>;
}

/**
 * The active profile labelled `profileLabel`. More than one: KEY.
 * A label in `erased.profiles`: ERASED, even while its keys are still active (step 1 of an erasure is done, step 2 not
 * yet: Architecture 5.7, "the importer refuses to bring it back").
 * None found and no `erased.profiles` given: ERASED while any destroyed profile entry exists (a destroyed profile has no
 * label, so it might be this one), else undefined. None found with `erased.profiles` given: undefined (a new label).
 */
function findProfile(
  entries: Entries, labels: ReadonlyMap<string, string>, profileLabel: string, erased?: ErasedTargets,
): string | undefined {
  check(!erased?.profiles?.has(profileLabel), 'ERASED');
  const matches = entries.filter(entry => entry.kind === 'profile' && entry.state === 'active'
    && labels.get(entry.key_id) === profileLabel);
  check(matches.length <= 1, 'KEY');
  if (matches.length === 1) return matches[0]!.key_id;
  if (erased?.profiles === undefined) {
    check(!entries.some(entry => entry.kind === 'profile' && entry.state === 'destroyed'), 'ERASED');
  }
  return undefined;
}

/** A name in `erased.collections`: ERASED (step 1 done; the key may still be active). */
function refuseErasedNames(names: readonly string[], erased?: ErasedTargets): void {
  const collections = erased?.collections;
  if (collections === undefined) return;
  for (const name of names) check(!collections.has(name), 'ERASED');
}

interface Resolved {
  /** Name -> the CURRENT generation's ID (A-55), or the generation 0 ID for an absent name. */
  ids: Map<string, string>;
  /** Name -> its probed generations. */
  generations: Map<string, Generations>;
  markerId: string;
  hasCollections: boolean;
  absent: string[];
}

/**
 * Shared checks after the profile is known, in this order: generation probe (KEY, see probeGenerations), marker rule
 * (KEY), distinct current IDs including the marker (KEY), then per name in order: an entry below the current generation
 * of another kind or parent (KEY), current generation destroyed (ERASED), current entry of another kind or parent (KEY).
 * A-55: a destroyed generation below an active current one is a rotated collection, not an erased one. Zeroes NK.
 */
function resolveNames(
  entries: Entries, masterKey: Buffer, vaultId: string,
  profileKeyId: string, names: readonly string[],
): Resolved {
  const byId = new Map(entries.map(entry => [entry.key_id, entry]));
  const nk = vaultKey(masterKey, vaultId, ID_LABEL);
  let markerId: string;
  const ids = new Map<string, string>();
  const generations = new Map<string, Generations>();
  try {
    markerId = deriveId(nk, profileKeyId, RULE_MARKER);
    for (const name of names) {
      const probed = probeGenerations(nk, byId, profileKeyId, name);
      generations.set(name, probed);
      ids.set(name, probed.present.at(-1) ?? probed.next);
    }
  } finally {
    nk.fill(0);
  }
  const hasCollections = entries.some(entry => entry.kind === 'collection' && entry.parent === profileKeyId);
  if (hasCollections) {
    const marker = byId.get(markerId);
    check(marker?.kind === 'collection' && marker.parent === profileKeyId && marker.state === 'active', 'KEY');
  }
  const seen = new Set([markerId]);
  for (const id of ids.values()) {
    check(!seen.has(id), 'KEY');
    seen.add(id);
  }
  const absent: string[] = [];
  for (const [name, id] of ids) {
    const entry = byId.get(id);
    if (!entry) {
      absent.push(name);
      continue;
    }
    for (const below of generations.get(name)!.present.slice(0, -1)) {
      const lower = byId.get(below)!;
      check(lower.kind === 'collection' && lower.parent === profileKeyId, 'KEY');
    }
    check(entry.state !== 'destroyed', 'ERASED');
    check(entry.kind === 'collection' && entry.parent === profileKeyId, 'KEY');
  }
  return { ids, generations, markerId, hasCollections, absent };
}

/**
 * A-41: make sure the profile labelled `profileLabel` and one collection key per name exist, creating what is missing in
 * ONE atomic keyring publish (one version step). Nothing missing: no write. Returns IDs only, never key bytes. The
 * caller holds the vault's command lock; a concurrent writer makes publishKeyring fail and nothing is retried.
 * A-48: `erased` (from the vault's `key.destroyed` events) refuses an erased profile or collection with ERASED before
 * any file read, so no key is created for it; see `findProfile` for the label rule.
 */
export function ensureCollectionKeys(
  keyringPath: string, vaultId: string, credential: Unlock, profileLabel: string, names: readonly string[],
  erased?: ErasedTargets,
): EnsureCollectionKeysResult {
  const requested = validateRequest(profileLabel, names);
  check(!erased?.profiles?.has(profileLabel), 'ERASED');
  refuseErasedNames(requested, erased);
  const previous = readFileSync(keyringPath);
  const ring = readKeyring(previous, vaultId);
  const unlocked = unlockKeyring(ring, credential);
  const generated: Buffer[] = [];
  const fresh = (): Buffer => {
    const key = randomBytes(32);
    generated.push(key);
    return key;
  };
  try {
    const entries = ring.keys;
    let profileKeyId = findProfile(entries, unlocked.labels, profileLabel, erased);
    const additions: KeyringAddition[] = [];
    if (profileKeyId === undefined) {
      const ids = new Set(entries.map(entry => entry.key_id));
      do profileKeyId = randomBytes(16).toString('hex'); while (ids.has(profileKeyId));
      additions.push({ key_id: profileKeyId, kind: 'profile', parent: 'master', key: fresh(), label: profileLabel });
    }
    const { ids, markerId, hasCollections, absent } = resolveNames(entries, unlocked.masterKey,
      vaultId, profileKeyId, requested);
    if (absent.length === 0) {
      syncDirectory(dirname(keyringPath));
    } else {
      if (!hasCollections) {
        check(!entries.some(entry => entry.key_id === markerId), 'KEY');
        additions.push({ key_id: markerId, kind: 'collection', parent: profileKeyId, key: fresh(), label: RULE_MARKER });
      }
      // A-53: every new collection entry carries its name as its label (the marker: its reserved marker name).
      for (const name of absent) {
        additions.push({ key_id: ids.get(name)!, kind: 'collection', parent: profileKeyId, key: fresh(), label: name });
      }
      publishKeyring(keyringPath, appendKeyringEntries(ring, unlocked.masterKey, unlocked.keys, additions), previous);
    }
    return { profileKeyId, keyIds: ids, created: absent.length };
  } finally {
    for (const key of generated) key.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
    unlocked.masterKey.fill(0);
  }
}

/**
 * A-41: the ID of the active collection key for `name` in the profile labelled `profileLabel`, or undefined when the
 * profile or the key does not exist yet. A-55: the CURRENT generation's ID (new writes go there, also while a
 * collection rekey is in progress). Pure: reads no file and does not zero the caller's keys. Destroyed current key or
 * erased-profile rule: ERASED. Ambiguous label or broken rule marker: KEY. A-48: `erased` as for ensureCollectionKeys
 * (an erased profile or collection is ERASED even while its key is still active).
 */
export function collectionKeyId(
  unlocked: UnlockedKeyring, profileLabel: string, name: string, erased?: ErasedTargets,
): string | undefined {
  validText(profileLabel);
  validName(name);
  refuseErasedNames([name], erased);
  const { keyring, labels, masterKey } = unlocked;
  const profileKeyId = findProfile(keyring.keys, labels, profileLabel, erased);
  if (profileKeyId === undefined) return undefined;
  const { ids, absent } = resolveNames(keyring.keys, masterKey, keyring.vault_id, profileKeyId,
    [name]);
  return absent.length === 0 ? ids.get(name) : undefined;
}

export interface CollectionGenerations {
  /** The current generation number (0 before any collection rekey). */
  current: number;
  /** The current generation's key ID (the ID `collectionKeyId` returns). */
  currentKeyId: string;
  /** IDs of ACTIVE generations below the current one, lowest first. Non-empty: a collection rekey is in progress. */
  activeBelow: string[];
}

/**
 * A-55: the generations of `name` in the profile labelled `profileLabel` under the current master key, or undefined
 * when the profile or the name has no key yet. Same refusals as `collectionKeyId`. Pure: reads no file and does not
 * zero the caller's keys.
 */
export function collectionGenerations(
  unlocked: UnlockedKeyring, profileLabel: string, name: string, erased?: ErasedTargets,
): CollectionGenerations | undefined {
  validText(profileLabel);
  validName(name);
  refuseErasedNames([name], erased);
  const { keyring, labels, masterKey } = unlocked;
  const profileKeyId = findProfile(keyring.keys, labels, profileLabel, erased);
  if (profileKeyId === undefined) return undefined;
  const { generations } = resolveNames(keyring.keys, masterKey, keyring.vault_id,
    profileKeyId, [name]);
  return summarize(keyring.keys, generations.get(name)!.present);
}

function summarize(entries: Entries, present: readonly string[]): CollectionGenerations | undefined {
  if (present.length === 0) return undefined;
  const active = new Set(entries.filter(entry => entry.state === 'active').map(entry => entry.key_id));
  return {
    current: present.length - 1,
    currentKeyId: present.at(-1)!,
    activeBelow: present.slice(0, -1).filter(id => active.has(id)),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// A-48 (P-2a): erasure of a profile or a collection by key destruction (Architecture 5.7, step 2).

/** The owner profile. Every erasure event lives under its `system` collection, so it is never erased (A-48). */
export const OWNER_PROFILE_LABEL = 'me';
/** The keyring name of every profile's own structure collection (A-43). It goes only with its whole profile. */
export const SYSTEM_COLLECTION_NAME = 'system';

/**
 * What to erase: a whole profile (`{ profile }`), or one collection of it (`{ profile, collection }`, where
 * `collection` is the full keyring and event name, `<profile>/...`, R14).
 */
export type ErasureTarget = { readonly profile: string; readonly collection?: string };

export type EraseRefusal = 'owner-profile' | 'unknown-target';

/** ERASE_NOT_ALLOWED with a fixed reason (never input text). */
export class EraseNotAllowedError extends VaultFormatError {
  readonly reason: EraseRefusal;

  constructor(reason: EraseRefusal) {
    super('ERASE_NOT_ALLOWED', reason);
    this.reason = reason;
  }
}

/**
 * Validate a target before any file read. A profile target `me` is refused (`owner-profile`): every erasure event lives
 * under `me`/`system`, and it must stay readable for ever or the restore rule (Architecture 5.7) breaks. R26-6: a data
 * collection named `<profile>/system` has its own key (the A-41 ID of its full name), separate from the profile's
 * structural `system` key, so erasing it is allowed and never touches the structural key. A collection must start with
 * `<profile>/` and name at least one more segment (KEY); the structural name (bare `system`) is therefore never a target.
 */
export function assertErasable(target: unknown): asserts target is ErasureTarget {
  check(target !== null && typeof target === 'object', 'KEY');
  const { profile, collection } = target as { profile?: unknown; collection?: unknown };
  validText(profile);
  if (collection === undefined) {
    if (profile === OWNER_PROFILE_LABEL) throw new EraseNotAllowedError('owner-profile');
    return;
  }
  validName(collection);
  check(collection.startsWith(`${profile}/`) && collection.length > profile.length + 1, 'KEY');
}

/**
 * A-48: the ONLY function that maps an erasure target to the keyring entries to destroy. Every erasure lookup goes
 * through it.
 * - Profile target: the active profile key with that label and every collection key whose parent is that profile key
 *   (its data collections, its `system` collection and the A-41 rule marker), active or already destroyed.
 * - Collection target (A-53 lineage, R36-1): found by its authenticated LABEL, never by the derived ID alone. Every
 *   active collection entry whose parent is the active profile key and whose label is the name (the current entry and
 *   every historical one: `rekeyAll` retains each old current entry with its label), plus `recordedKeyId` only when it
 *   names a DESTROYED collection entry with that parent, plus the entry at the name's A-41 ID when that entry is a
 *   DESTROYED collection entry with that parent (destroyed entries keep no label; listing it again destroys nothing
 *   and keeps a finished erasure listed). A-55: "the name's A-41 ID" means every generation of the name under the
 *   current NK, so an erase after a collection rekey destroys every generation. An active entry is always resolved strictly by authenticated label. Sorted.
 *   One erasure therefore destroys every ID the collection ever had; no caller may compute erasure IDs any other way.
 *
 * Returns [] when no active profile has the label but some destroyed profile entry exists: a destroyed profile has no
 * label, so the keyring alone cannot say whether this target was already destroyed. The caller decides from the
 * vault's `key.destroyed` events (step 2 done when the event exists; unknown target otherwise).
 * R26-5: `recordedKeyId` is the `key_id` that the target's `key.destroyed` event names (see `erasureEventKeyId`).
 * When the keyring can no longer resolve the target from its label (the profile key is destroyed), a recorded
 * destroyed profile key ID gives that key and every collection key whose parent it is (destroyed entries keep `parent`),
 * and a recorded collection key ID whose parent profile is destroyed (and is destroyed or matches the label) gives
 * that one key, so a finished erasure still knows exactly which keys were its own.
 * Unknown target (no such profile and no destroyed profile at all, or no key for the collection name): ERASE_NOT_ALLOWED
 * `unknown-target`. Two active profiles with the label: KEY.
 * Pure: reads no file and does not zero the caller's keys.
 */
export function erasureKeyIds(unlocked: UnlockedKeyring, target: ErasureTarget, recordedKeyId?: string): string[] {
  assertErasable(target);
  const { keyring, labels } = unlocked;
  const entries = keyring.keys;
  const matches = entries.filter(entry => entry.kind === 'profile' && entry.state === 'active'
    && labels.get(entry.key_id) === target.profile);
  check(matches.length <= 1, 'KEY');
  if (matches.length === 0) {
    const recorded = recordedKeyId === undefined ? undefined : entries.find(entry => entry.key_id === recordedKeyId);
    if (recorded !== undefined && target.collection === undefined
      && recorded.kind === 'profile' && recorded.state === 'destroyed') {
      return [recorded.key_id, ...entries.filter(entry => entry.kind === 'collection' && entry.parent === recorded.key_id)
        .map(entry => entry.key_id)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    }
    if (recorded !== undefined && target.collection !== undefined && recorded.kind === 'collection') {
      const parent = entries.find(entry => entry.key_id === recorded.parent);
      const parentDestroyed = parent !== undefined && parent.kind === 'profile' && parent.state === 'destroyed';
      const labelMatches = recorded.state === 'destroyed'
        || unlocked.collectionLabels.get(recorded.key_id) === target.collection;
      if (parentDestroyed && labelMatches) return [recorded.key_id];
    }
    if (entries.some(entry => entry.kind === 'profile' && entry.state === 'destroyed')) return [];
    throw new EraseNotAllowedError('unknown-target');
  }
  const profileKeyId = matches[0]!.key_id;
  if (target.collection === undefined) {
    return [profileKeyId, ...entries.filter(entry => entry.kind === 'collection' && entry.parent === profileKeyId)
      .map(entry => entry.key_id)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  }
  const name = target.collection;
  const ids = new Set(entries.filter(candidate => candidate.kind === 'collection' && candidate.state === 'active'
    && candidate.parent === profileKeyId && unlocked.collectionLabels.get(candidate.key_id) === name)
    .map(candidate => candidate.key_id));
  const recorded = recordedKeyId === undefined ? undefined : entries.find(entry => entry.key_id === recordedKeyId);
  if (recorded !== undefined && recorded.kind === 'collection' && recorded.state === 'destroyed'
    && recorded.parent === profileKeyId) ids.add(recorded.key_id);
  // A-55: every generation of the name under the current NK (active generations already match by label above).
  for (const derived of generationIds(unlocked, profileKeyId, name).present) {
    const atDerived = entries.find(entry => entry.key_id === derived);
    if (atDerived !== undefined && atDerived.kind === 'collection' && atDerived.state === 'destroyed'
      && atDerived.parent === profileKeyId) ids.add(derived);
  }
  if (ids.size === 0) throw new EraseNotAllowedError('unknown-target');
  return [...ids].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/** A-55: the probed generations of `name` under the profile key `profileKeyId` and the CURRENT master key. */
function generationIds(unlocked: UnlockedKeyring, profileKeyId: string, name: string): Generations {
  const { keyring, masterKey } = unlocked;
  const byId = new Map(keyring.keys.map(entry => [entry.key_id, entry]));
  const nk = vaultKey(masterKey, keyring.vault_id, ID_LABEL);
  try {
    return probeGenerations(nk, byId, profileKeyId, name);
  } finally {
    nk.fill(0);
  }
}

/**
 * R26-5: the key ID that a target's `key.destroyed` event names (`key_id`): the profile key for a profile target, the
 * collection key for a collection target. Taken from `erasureKeyIds` (the one mapping), so it names the same data the
 * erasure destroys. Undefined when the keyring cannot resolve the target (no active profile with the label).
 */
export function erasureEventKeyId(unlocked: UnlockedKeyring, target: ErasureTarget): string | undefined {
  let ids: string[];
  try {
    ids = erasureKeyIds(unlocked, target);
  } catch (error) {
    if (error instanceof EraseNotAllowedError && error.reason === 'unknown-target') return undefined;
    throw error;
  }
  if (target.collection !== undefined) {
    // A-53 (R36-1): the event names the CURRENT entry, the active entry at the name's A-41 ID (A-55: the current
    // generation's ID), but only when that entry's label is the name. Otherwise (no current entry: only historical keys, or a foreign label at the derived
    // ID) it names the lowest-sorted matching ID. A non-empty result means one active profile has the label.
    if (ids.length === 0) return undefined;
    const { keyring, labels, collectionLabels } = unlocked;
    const profile = keyring.keys.find(entry => entry.kind === 'profile' && entry.state === 'active'
      && labels.get(entry.key_id) === target.profile)!;
    const probed = generationIds(unlocked, profile.key_id, target.collection);
    const derived = probed.present.at(-1) ?? probed.next;
    const current = keyring.keys.find(entry => entry.key_id === derived);
    if (current !== undefined && current.kind === 'collection' && current.state === 'active'
      && current.parent === profile.key_id && collectionLabels.get(derived) === target.collection) return derived;
    return ids[0];
  }
  return ids.find(id => unlocked.keyring.keys.find(entry => entry.key_id === id)?.kind === 'profile');
}

export interface DestroyErasureKeysResult {
  /** `erasureKeyIds` of the keyring this call read. */
  keyIds: string[];
  /** Entries this call changed from active to destroyed (0: nothing to do, no write). */
  destroyed: number;
  /** The keyring version after this call: the new version when it published, else the version it read. */
  version: number;
}

let erasureKeysObserver: ((keys: { masterKey: Buffer; keys: readonly Buffer[] }) => void) | undefined;

/** @internal Test-only hook observing the unlocked key buffers of destroyErasureKeys (to check they are zeroed). */
export function setErasureKeysObserverForTest(
  observer: ((keys: { masterKey: Buffer; keys: readonly Buffer[] }) => void) | undefined,
): void {
  erasureKeysObserver = observer;
}

/**
 * A-48, Architecture 5.7 step 2: mark every entry of `erasureKeyIds(current keyring, target)` destroyed in ONE keyring
 * publish (pending file, fsync, rename, MAC), like `retireIndexKey`. Already destroyed entries are a no-op, so a
 * repeated call writes nothing. The IDs are recomputed from the keyring read here, so a resumed erasure also destroys
 * a key created after its `key.destroyed` event. R36-2: `recordedKeyId` (the event's `key_id`) is passed to
 * `erasureKeyIds`, so a finished collection erasure stays known after a rekey (its destroyed entry keeps the old ID).
 * Validation (and the me / system refusals) run before any file read.
 * Every unlocked key buffer is zeroed before return. The caller holds the vault writer lock.
 */
export function destroyErasureKeys(
  keyringPath: string, vaultId: string, credential: Unlock, target: ErasureTarget, recordedKeyId?: string,
): DestroyErasureKeysResult {
  assertErasable(target);
  const previous = readFileSync(keyringPath);
  const ring = readKeyring(previous, vaultId);
  const unlocked = unlockKeyring(ring, credential);
  try {
    erasureKeysObserver?.({ masterKey: unlocked.masterKey, keys: [...unlocked.keys.values()] });
    const keyIds = erasureKeyIds(unlocked, target, recordedKeyId);
    const active = keyIds.filter(id => ring.keys.find(entry => entry.key_id === id)?.state === 'active');
    const next = destroyKeyringEntries(ring, unlocked.masterKey, active);
    if (next === undefined) {
      syncDirectory(dirname(keyringPath));
      return { keyIds, destroyed: 0, version: ring.version };
    }
    publishKeyring(keyringPath, next, previous);
    return { keyIds, destroyed: active.length, version: ring.version + 1 };
  } finally {
    for (const key of unlocked.keys.values()) key.fill(0);
    unlocked.masterKey.fill(0);
    unlocked.labels.clear();
    unlocked.collectionLabels.clear();
  }
}

// ---------------------------------------------------------------------------------------------------------------
// A-55 (P-2c2a): the two keyring steps of a collection rekey. The copy-forward and the `key.destroyed` event between
// them belong to the CLI (P-2c2b). Both publish under the rank-5 keyring publish lock (A-51) through publishKeyring.

export interface BeginCollectionRekeyResult {
  /**
   * The copy-forward source set: every ACTIVE key of the name's lineage (the `erasureKeyIds` rule for the collection
   * target) except the new current generation, that is the active generations below it plus every active historical
   * key from an earlier `rekey --all`. Sorted. `finishCollectionRekey` destroys exactly this set.
   */
  oldKeyIds: string[];
  /** The generation that new writes and copied records go to. */
  newKeyId: string;
  /** True when a rekey was already in progress: nothing was written. */
  resumed: boolean;
}

export interface FinishCollectionRekeyResult {
  /** The source set this call found and destroyed (see BeginCollectionRekeyResult.oldKeyIds); [] when not in progress. */
  keyIds: string[];
  /** Entries this call changed from active to destroyed (0: nothing to do, no write). */
  destroyed: number;
  /** The keyring version after this call: the new version when it published, else the version it read. */
  version: number;
}

/**
 * Validation before any file read: the target must be an erasable collection target (`assertErasable`: the name starts
 * with `<profile>/`, so the lineage is the one `erasureKeyIds` computes); the bare structural name `system` (A-43) is
 * refused with KEY (a data collection `<profile>/system` has its own key, R26-6, and may be rekeyed); the reserved
 * prefix (and so the rule marker) is refused with KEY by `validName`.
 */
function validateRekeyTarget(profileLabel: unknown, name: unknown): asserts name is string {
  validText(profileLabel);
  validName(name);
  check(name !== SYSTEM_COLLECTION_NAME, 'KEY');
  assertErasable({ profile: profileLabel, collection: name });
}

/** Read and unlock the keyring, resolve the name's generations, run `work`, zero every unlocked key buffer. */
function withGenerations<T>(
  keyringPath: string, vaultId: string, credential: Unlock, profileLabel: string, name: string,
  erased: ErasedTargets | undefined,
  work: (context: {
    previous: Buffer; ring: ReturnType<typeof readKeyring>; unlocked: ReturnType<typeof unlockKeyring>;
    profileKeyId: string; generations: CollectionGenerations; next: string; lineage: string[];
  }) => T,
): T {
  const previous = readFileSync(keyringPath);
  const ring = readKeyring(previous, vaultId);
  const unlocked = unlockKeyring(ring, credential);
  try {
    const profileKeyId = findProfile(ring.keys, unlocked.labels, profileLabel, erased);
    check(profileKeyId !== undefined, 'KEY');
    const { generations: probed } = resolveNames(ring.keys, unlocked.masterKey, vaultId,
      profileKeyId, [name]);
    const { present, next } = probed.get(name)!;
    const generations = summarize(ring.keys, present);
    check(generations !== undefined, 'KEY');
    // The name's ACTIVE lineage, from the one lineage rule (A-48/A-53/A-55): every generation and every historical key.
    const active = new Set(ring.keys.filter(entry => entry.state === 'active').map(entry => entry.key_id));
    const lineage = erasureKeyIds(unlocked, { profile: profileLabel, collection: name }).filter(id => active.has(id));
    return work({ previous, ring, unlocked, profileKeyId, generations, next, lineage });
  } finally {
    for (const key of unlocked.keys.values()) key.fill(0);
    unlocked.masterKey.fill(0);
    unlocked.labels.clear();
    unlocked.collectionLabels.clear();
  }
}

/**
 * A-55 step 1 of a collection rekey: publish generation current + 1 ACTIVE beside the current one (random 32-byte key,
 * label = name, ONE keyring publish). Already in progress (an active generation below the current one): resume, return
 * the current generation unchanged and write nothing. `oldKeyIds` is the copy-forward source set: the whole active
 * lineage of the name except the new current generation. Refusals, nothing written: unknown profile or name (KEY), the
 * bare `system` collection or a reserved name (KEY), an erased profile or collection (ERASED, `erased` before any file
 * read as for ensureCollectionKeys, and a destroyed current generation). Never creates a profile. The caller holds the
 * vault writer lock. Every unlocked key buffer is zeroed before return.
 */
export function beginCollectionRekey(
  keyringPath: string, vaultId: string, credential: Unlock, profileLabel: string, name: string, erased?: ErasedTargets,
): BeginCollectionRekeyResult {
  validateRekeyTarget(profileLabel, name);
  check(!erased?.profiles?.has(profileLabel), 'ERASED');
  refuseErasedNames([name], erased);
  return withGenerations(keyringPath, vaultId, credential, profileLabel, name, erased,
    ({ previous, ring, unlocked, profileKeyId, generations, next, lineage }) => {
      if (generations.activeBelow.length > 0) {
        syncDirectory(dirname(keyringPath));
        const oldKeyIds = lineage.filter(id => id !== generations.currentKeyId);
        return { oldKeyIds, newKeyId: generations.currentKeyId, resumed: true };
      }
      const key = randomBytes(32);
      try {
        publishKeyring(keyringPath, appendKeyringEntries(ring, unlocked.masterKey, unlocked.keys,
          [{ key_id: next, kind: 'collection', parent: profileKeyId, key, label: name }]), previous);
      } finally {
        key.fill(0);
      }
      return { oldKeyIds: lineage, newKeyId: next, resumed: false };
    });
}

/**
 * A-55 last keyring step of a collection rekey: while a rekey is in progress (an active generation below the current
 * one), destroy the copy-forward source set (`beginCollectionRekey`'s `oldKeyIds`: the whole active lineage of the name
 * except the current generation, historical keys from an earlier `rekey --all` included) in ONE keyring publish
 * (destroyKeyringEntries + publishKeyring, as destroyErasureKeys). Afterwards the name has exactly one active key, the
 * current generation, and is not erased. Not in progress: no write (directory sync only), so a repeated call is a
 * no-op, and a finish without a begin never destroys a historical key whose records were not copied. Same refusals as
 * beginCollectionRekey; a destroyed current generation is ERASED. The `key.destroyed` event (system key) is the
 * caller's, written before this call (A-48 order). The caller holds the vault writer lock. Every unlocked key buffer
 * is zeroed before return.
 */
export function finishCollectionRekey(
  keyringPath: string, vaultId: string, credential: Unlock, profileLabel: string, name: string,
): FinishCollectionRekeyResult {
  validateRekeyTarget(profileLabel, name);
  return withGenerations(keyringPath, vaultId, credential, profileLabel, name, undefined,
    ({ previous, ring, unlocked, generations, lineage }) => {
      const keyIds = generations.activeBelow.length > 0 ? lineage.filter(id => id !== generations.currentKeyId) : [];
      const next = destroyKeyringEntries(ring, unlocked.masterKey, keyIds);
      if (next === undefined) {
        syncDirectory(dirname(keyringPath));
        return { keyIds, destroyed: 0, version: ring.version };
      }
      publishKeyring(keyringPath, next, previous);
      return { keyIds, destroyed: keyIds.length, version: ring.version + 1 };
    });
}
