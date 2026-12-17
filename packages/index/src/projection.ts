import { createHmac } from 'node:crypto';
import type { openVaultReplay, VaultReplayItem } from 'vault';
import { IndexError, transaction } from './driver.ts';
import type { SqlDriver } from './driver.ts';
import { integer, object, optionalString, string } from './event.ts';
import { isGraphEvent, projectGraph } from './graph.ts';
import { OLDER_SCHEMA_VERSIONS, SCHEMA_SQL, SCHEMA_VERSION } from './schema.ts';
import { importDate } from './search.ts';
import { chunkText, MAX_CHUNKS } from './text.ts';

type Replay = ReturnType<typeof openVaultReplay>;
type Event = Extract<VaultReplayItem, { type: 'event' }>;
type Blob = Extract<VaultReplayItem, { type: 'blob' }>;
const withdrawalKinds = new Set(['consent.withdrawn', 'redaction.applied', 'key.destroyed']);
const batchSize = 128;

export interface DeriveItem {
  itemId: string;
  eventSeq: number;
  mime: string | null;
  source: string;
}

export interface ProjectionOptions {
  version?: number;
  /** Frames are borrowed until the next read. Copy any bytes needed after advancing. */
  derive?: (item: DeriveItem, frames: Iterable<Uint8Array>) => Iterable<string>;
  /** Test hook called after a rebuild batch is durably committed. */
  checkpoint?: (phase: 'hidden' | 'events' | 'blobs', position: number) => void;
}

export interface ProjectionResult {
  lastEventSeq: number;
  skipped: number;
  hiddenChanged: boolean;
}

/** Thrown when an index file uses an older supported schema. The caller replaces it with a rebuild. */
export class OutdatedSchemaError extends IndexError {
  constructor() {
    super('PROJECTION', 'The working index uses an older format. Update or rebuild it.');
    this.name = 'OutdatedSchemaError';
  }
}

function isOlderVersion(version: unknown): boolean {
  return typeof version === 'number' && OLDER_SCHEMA_VERSIONS.has(version);
}

export function initializeSchema(db: SqlDriver): void {
  transaction(db, () => {
    const version = db.prepare('PRAGMA user_version').get()?.user_version;
    if (version === SCHEMA_VERSION) return;
    if (isOlderVersion(version)) throw new OutdatedSchemaError();
    if (version !== 0 || db.prepare('SELECT name FROM sqlite_schema LIMIT 1').get()) {
      throw new IndexError('FORMAT', 'The file is not a supported Foundry index.');
    }
    db.exec(SCHEMA_SQL);
    db.exec(`PRAGMA user_version = ${SCHEMA_VERSION}`);
  });
}

export function assertSchema(db: SqlDriver): void {
  const version = db.prepare('PRAGMA user_version').get()?.user_version;
  const hasState = db.prepare("SELECT name FROM sqlite_schema WHERE name='projection_state' AND type='table'").get();
  if (hasState && isOlderVersion(version)) throw new OutdatedSchemaError();
  if (version !== SCHEMA_VERSION || !hasState) {
    throw new IndexError('FORMAT', 'The file is not a supported Foundry index.');
  }
}

export function validateVersion(options: ProjectionOptions): number {
  const version = integer(options.version ?? 1, 'deriver version');
  if (version < 1) throw new IndexError('PROJECTION', 'Deriver version must be positive.');
  return version;
}

function progress(db: SqlDriver, phase: string, version: number): number {
  const row = db.prepare('SELECT deriver_version, last_event_seq FROM projection_state WHERE projection = ?').get(phase);
  if (!row) return 0;
  if (row.deriver_version !== version) {
    throw new IndexError('PROJECTION', 'Deriver version changed. Rebuild the working index.');
  }
  return row.last_event_seq as number;
}

function prepareStatements(db: SqlDriver) {
  return {
    saveProgress: db.prepare(`
      INSERT INTO projection_state VALUES (?, ?, ?)
      ON CONFLICT (projection) DO UPDATE SET deriver_version=excluded.deriver_version,
        last_event_seq=excluded.last_event_seq
    `),
    saveBlobCursor: db.prepare("INSERT OR REPLACE INTO meta VALUES ('rebuild_blob_cursor', ?)"),
    insertHidden: db.prepare('INSERT OR IGNORE INTO hidden VALUES (?, ?)'),
    insertErased: db.prepare('INSERT OR IGNORE INTO erased VALUES (?, ?)'),
    isErased: db.prepare("SELECT 1 FROM erased WHERE (scope, target) IN (('key', ?), ('profile', ?), ('collection', ?))"),
    isHidden: db.prepare(`
      SELECT 1 FROM hidden WHERE (scope, target) IN (
        ('item', ?), ('event', ?), ('key', ?), ('profile', ?), ('collection', ?)
      )
    `),
    insertOrigin: db.prepare('INSERT INTO event_origin VALUES (?, ?, ?, ?)'),
    insertGraphEvent: db.prepare('INSERT INTO graph_events VALUES (?, ?, ?)'),
    insertItemKey: db.prepare('INSERT OR IGNORE INTO item_keys VALUES (?)'),
    insertItem: db.prepare(`
      INSERT INTO items (item_id, event_seq, source, profile, collection, tier, sensitivity,
        title, path, mime, size, source_at, imported_at, blob_id, key_id)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `),
    insertPlace: db.prepare('INSERT INTO places VALUES (?, ?, ?, ?, ?, ?)'),
    pendingItems: db.prepare(`
      SELECT item_id, event_seq, mime, source, collection FROM items
      WHERE key_id=? AND blob_id=? AND derived=0 AND event_seq>? ORDER BY event_seq LIMIT ${batchSize}
    `),
    hasItemForBlob: db.prepare('SELECT 1 FROM items WHERE key_id=? AND blob_id=? LIMIT 1'),
    hasTombstone: db.prepare("SELECT 1 FROM hidden WHERE scope='tombstone' AND target=?"),
    deleteTombstonedOrigin: db.prepare(
      'DELETE FROM event_origin WHERE event_seq IN (SELECT event_seq FROM items WHERE key_id=? AND blob_id=?)',
    ),
    // P-2c2b R-D3b (A-56): the item rows of a rekey copy's source (only an item of the same profile and collection).
    deleteRekeySource: db.prepare(
      'DELETE FROM event_origin WHERE event_seq IN (SELECT event_seq FROM items WHERE event_seq=? AND profile=? AND collection=?)',
    ),
    insertChunk: db.prepare('INSERT INTO chunks VALUES (?, ?, ?, ?)'),
    insertLocation: db.prepare('INSERT OR IGNORE INTO blob_locator VALUES (?, ?, ?, ?, ?, ?, ?)'),
    markDerived: db.prepare('UPDATE items SET derived=1 WHERE event_seq=?'),
  };
}

type Statements = ReturnType<typeof prepareStatements>;

function saveProgress(stmts: Statements, phase: string, version: number, position: number): void {
  stmts.saveProgress.run(phase, version, position);
}

/**
 * R31-3 (A-49): `destroyed` holds the non-index key IDs already destroyed when this capture started. A `key.destroyed`
 * event whose body names such a key (`key_id`, R26-5) records its collection by key ID only: every record under that
 * key now replays as `skipped` (hidden by scope `key`), and the importer refuses the name from the vault's own
 * `key.destroyed` event, never from these rows. So the literal (possibly custom) collection name is written only
 * while its key is still active (the A-48 step-1 window); the new generation that every erasure builds after
 * destroying the key (step 3) holds no name.
 */
function recordHidden(stmts: Statements, entry: VaultReplayItem, destroyed?: ReadonlySet<string>): void {
  const insert = stmts.insertHidden;
  if (entry.type === 'skipped') {
    insert.run('key', entry.keyId);
    return;
  }
  if (entry.type !== 'event') return;
  const { kind, profile, collection } = entry.event;
  const body = object(entry.event.body, 'withdrawal body');
  const keyGone = kind === 'key.destroyed' && typeof body.key_id === 'string' && destroyed?.has(body.key_id) === true;
  let targets = 0;
  for (const [scope, field] of [['item', 'item_id'], ['collection', 'collection'], ['profile', 'profile'],
    ['key', 'key_id'], ['tombstone', 'tombstone']] as const) {
    if (body[field] === undefined) continue;
    const target = string(body[field], field);
    if (scope === 'tombstone' && !/^[0-9a-f]{64}$/u.test(target)) {
      throw new IndexError('PROJECTION', 'Expected a lowercase hexadecimal tombstone HMAC.');
    }
    if (scope === 'collection' && keyGone) {
      targets++;
      continue;
    }
    insert.run(scope, target);
    // R26-3: an erasure (A-48 step 1) also blocks the importer item keys of its target.
    if (kind === 'key.destroyed' && (scope === 'collection' || scope === 'profile' || scope === 'key')) {
      stmts.insertErased.run(scope, target);
    }
    targets++;
  }
  const reference = body.target_ref ?? body.event_seq;
  if (reference !== undefined) {
    if (typeof reference === 'number') insert.run('event', String(integer(reference, 'target event')));
    else insert.run('item', string(reference, 'target item'));
    targets++;
  }
  if (targets === 0 && kind === 'consent.withdrawn') {
    if (typeof collection === 'string' && collection !== 'system') insert.run('collection', collection);
    else if (typeof profile === 'string' && profile !== 'system') insert.run('profile', profile);
    else throw new IndexError('PROJECTION', 'Consent withdrawal has no projection target.');
  } else if (targets === 0) {
    throw new IndexError('PROJECTION', 'Erasure event has no projection target.');
  }
}

function purge(db: SqlDriver): void {
  db.exec(`
    DELETE FROM event_origin AS o WHERE EXISTS (
      SELECT 1 FROM hidden h WHERE (h.scope, h.target) IN (
        ('event', CAST(o.event_seq AS TEXT)), ('key', o.key_id), ('profile', o.profile), ('collection', o.collection)
      )
    ) OR EXISTS (
      SELECT 1 FROM items i JOIN hidden h ON h.scope='item' AND h.target=i.item_id WHERE i.event_seq=o.event_seq
    );
    DELETE FROM blob_locator AS b WHERE NOT EXISTS (
      SELECT 1 FROM items i WHERE i.collection=b.collection AND i.blob_id=b.blob_id
    );
  `);
}

function projectEvent(stmts: Statements, { event, seq, keyId }: Event): void {
  const { kind } = event;
  if (typeof kind !== 'string' || withdrawalKinds.has(kind)) return;
  const graph = isGraphEvent(kind);
  const body = kind === 'item.imported' || graph ? object(event.body, kind) : undefined;
  const profile = optionalString(event.profile, 'profile');
  const collection = optionalString(event.collection, 'collection');
  const itemId = kind === 'item.imported' ? optionalString(body?.item_id, 'item_id') ?? String(seq) : null;
  // Same rule as the importer's vault scan: every item.imported event under a live key counts,
  // hidden or not. Only the stored body.item_key is used; the index never recomputes a key.
  // R26-3: except an erased target (a key.destroyed event names it): checked first, before the key is recorded.
  if (kind === 'item.imported' && typeof body?.item_key === 'string' && body.item_key.length === 64
    && !stmts.isErased.get(keyId, profile ?? null, collection ?? null)) {
    stmts.insertItemKey.run(body.item_key);
  }
  // P-2c2b R-D3b (A-56): a collection rekey copy (`body.rekeyed_from = S`) replaces seq S, so an item is never listed
  // twice between the copy and the destroy step. Honoured only when S < seq and S projected an item row (so S is an
  // `item.imported`) of the same profile and collection; otherwise the field is ignored and the copy is a normal item.
  // The cascade removes S's items, places, graph sources and chunks. Events project in sequence order (S first).
  const from = kind === 'item.imported' ? body?.rekeyed_from : undefined;
  if (typeof from === 'number' && Number.isSafeInteger(from) && from > 0 && from < seq
    && profile !== null && collection !== null) {
    stmts.deleteRekeySource.run(from, profile, collection);
  }
  if (stmts.isHidden.get(itemId, String(seq), keyId, profile, collection)) return;

  stmts.insertOrigin.run(seq, keyId, profile, collection);
  if (graph) {
    stmts.insertGraphEvent.run(seq, kind, JSON.stringify(body));
  } else if (itemId !== null && body) {
    const blob = string(body.blob, 'blob id');
    if (!/^[0-9a-f]{64}$/u.test(blob)) throw new IndexError('PROJECTION', 'Invalid blob id.');
    const sourceAt = optionalString(body.source_ts, 'source timestamp');
    stmts.insertItem.run(itemId, seq, string(event.source, 'source'), string(profile, 'profile'), string(collection, 'collection'),
      optionalString(event.tier ?? body.tier, 'tier') ?? 'public', optionalString(event.sensitivity, 'sensitivity'),
      optionalString(body.title, 'title'), optionalString(body.path, 'path'), optionalString(body.mime, 'mime'),
      body.size === undefined ? null : integer(body.size, 'size'), sourceAt === null ? null : importDate(sourceAt),
      importDate(string(event.ts, 'timestamp')), blob, keyId);
    if (body.place !== undefined) {
      const place = object(body.place, 'place');
      stmts.insertPlace.run(
        seq, itemId, integer(place.ts, 'place timestamp'), integer(place.lat_e7, 'latitude'),
        integer(place.lng_e7, 'longitude'), place.accuracy_m == null ? null : integer(place.accuracy_m, 'accuracy'),
      );
    }
  }
}

function* clearingFrames(replay: Replay, location: Blob['location'], status: { complete: boolean; failure?: { error: unknown } }) {
  try {
    for (const frame of replay.streamBlob(location)) {
      try {
        yield frame;
      } finally {
        frame.fill(0);
      }
    }
    status.complete = true;
  } catch (error) {
    status.failure = { error };
    throw error;
  }
}

/**
 * A-49 (P-2b): HMAC-SHA256(tombstone key, the blob's plaintext), fed frame by frame (each frame zeroed after use). This
 * is the one digest the index matches against `redaction.applied` tombstones; the importer feeds the same bytes.
 */
export function blobTombstone(replay: Replay, location: Blob['location'], tombstoneKey: Uint8Array): string {
  const digest = createHmac('sha256', tombstoneKey);
  for (const frame of clearingFrames(replay, location, { complete: false })) digest.update(frame);
  return digest.digest('hex');
}

function projectBlob(
  stmts: Statements, replay: Replay, entry: Blob, tombstoneKey: Uint8Array | undefined,
  derive: ProjectionOptions['derive'],
): void {
  const { keyId, blobId, location } = entry;
  if (tombstoneKey && stmts.hasItemForBlob.get(keyId, blobId)) {
    if (stmts.hasTombstone.get(blobTombstone(replay, location, tombstoneKey))) {
      stmts.deleteTombstonedOrigin.run(keyId, blobId);
      return;
    }
  }

  let after = 0;
  for (;;) {
    const batch = stmts.pendingItems.all(keyId, blobId, after);
    if (!batch.length) break;
    for (const row of batch) {
      const itemId = row.item_id as string;
      const eventSeq = row.event_seq as number;
      const mime = row.mime as string | null;
      const status: { complete: boolean; failure?: { error: unknown } } = { complete: false };
      const frames = clearingFrames(replay, location, status);
      // Keep ownership here so a deriver's iterator close cannot abort authentication.
      const borrowed = { [Symbol.iterator]: () => ({ next: () => frames.next() }) };
      let ord = 0;
      try {
        const chunks = derive?.({ itemId, eventSeq, mime, source: row.source as string }, borrowed) ??
          (mime?.split(';', 1)[0].trim().toLowerCase() === 'text/plain' ? chunkText(borrowed) : []);
        for (const chunk of chunks) {
          if (ord >= MAX_CHUNKS) throw new IndexError('PROJECTION', 'Deriver exceeded the chunk limit.');
          const chunkId = BigInt(eventSeq) * BigInt(MAX_CHUNKS) + BigInt(ord);
          stmts.insertChunk.run(chunkId, itemId, ord++, chunk);
        }
        if (status.failure) throw status.failure.error;
        if (!status.complete) for (const _frame of frames) { /* Authenticate and clear the rest. */ }
      } finally {
        frames.return();
      }
      stmts.insertLocation.run(blobId, row.collection, location.segment, location.stream, location.offset,
        location.encodedLength, location.headerSha256);
      stmts.markDerived.run(eventSeq);
      after = eventSeq;
    }
  }
}

/**
 * R32-1 (A-49): the meta key of the indexed-vault record (the vault prefix the projection covers, see the store). It is
 * written in the SAME transaction as the projection progress (`finish`), so a cursor never exists without the prefix
 * it was computed against.
 */
export const INDEXED_VAULT_META = 'indexed_vault';

function finish(
  db: SqlDriver, stmts: Statements, version: number, lastEventSeq: number, skipped: number, indexed?: string,
): void {
  if (db.prepare('SELECT 1 FROM items WHERE derived=0 LIMIT 1').get()) {
    throw new IndexError('PROJECTION', 'An unhidden item refers to a missing blob under its collection key.');
  }
  purge(db);
  projectGraph(db);
  for (const phase of ['hidden', 'events', 'blobs', 'complete']) saveProgress(stmts, phase, version, lastEventSeq);
  if (indexed === undefined) db.prepare('DELETE FROM meta WHERE key=?').run(INDEXED_VAULT_META);
  else db.prepare('INSERT OR REPLACE INTO meta VALUES (?, ?)').run(INDEXED_VAULT_META, indexed);
  db.prepare("INSERT OR REPLACE INTO meta VALUES ('skipped_records', ?)").run(String(skipped));
  db.prepare("DELETE FROM meta WHERE key IN ('rebuild_hidden_done', 'rebuild_blob_cursor')").run();
  // Merge residual FTS segments and remove obsolete terms from the searchable snapshot.
  db.exec("INSERT INTO chunks_fts(chunks_fts) VALUES ('optimize')");
}

function keyForTombstones(db: SqlDriver, key: Uint8Array | undefined): Uint8Array | undefined {
  if (!db.prepare("SELECT 1 FROM hidden WHERE scope='tombstone' LIMIT 1").get()) return;
  if (!key) throw new IndexError('KEY', 'A tombstone key is required to verify redacted originals.');
  return key;
}

function requireForward(last: number, replay: Replay): number {
  const seq = replay.boundary.lastEventSequence;
  if (last > seq) throw new IndexError('PROJECTION', 'The vault is older than the last indexed event.');
  return seq;
}

/** Apply new events atomically while removing records made invisible since the last update. */
export function applyIncremental(
  db: SqlDriver, replay: Replay, options: ProjectionOptions = {}, tombstoneKey?: Uint8Array,
  beforeApply?: (hiddenChanged: boolean) => void, beforeCommit?: () => void, destroyedKeys?: ReadonlySet<string>,
  indexed?: string,
): ProjectionResult {
  const version = validateVersion(options);
  const stmts = prepareStatements(db);
  return transaction(db, () => {
    const last = progress(db, 'complete', version);
    const lastEventSeq = requireForward(last, replay);
    const hiddenBefore = db.prepare('SELECT count(*) AS n FROM hidden').get()?.n;
    for (const entry of replay.replay({ withdrawalsOnly: true })) recordHidden(stmts, entry, destroyedKeys);
    const hiddenChanged = hiddenBefore !== db.prepare('SELECT count(*) AS n FROM hidden').get()?.n;
    beforeApply?.(hiddenChanged);
    purge(db);
    const key = keyForTombstones(db, tombstoneKey);
    for (const entry of replay.replay()) {
      if (entry.type === 'event' && entry.seq > last) projectEvent(stmts, entry);
      if (entry.type === 'blob') projectBlob(stmts, replay, entry, key, options.derive);
    }
    // R32-1: every event the lookup's pending keys stand for is in the replayed (proven) vault, so its key is in
    // item_keys now; a pending key of another history has no event here and is dropped with the rest.
    db.exec('DELETE FROM item_keys_pending');
    finish(db, stmts, version, lastEventSeq, replay.skipped, indexed);
    beforeCommit?.();
    return { lastEventSeq, skipped: replay.skipped, hiddenChanged };
  });
}

function replayBatches(
  db: SqlDriver, entries: Iterable<VaultReplayItem>, visit: (entry: VaultReplayItem) => void,
  checkpoint: () => void, afterCommit?: () => void,
): void {
  // Consume the iterator before committing its last batch, so the replay's final
  // integrity checks run before the phase is marked complete.
  const iterator = entries[Symbol.iterator]();
  let complete = false;
  try {
    while (!complete) {
      transaction(db, () => {
        for (let i = 0; i < batchSize; i++) {
          const entry = iterator.next();
          if (entry.done) {
            complete = true;
            break;
          }
          visit(entry.value);
        }
        checkpoint();
      });
      afterCommit?.();
    }
  } finally {
    iterator.return?.();
  }
}

/** Resume only with the same authenticated replay boundary and deriver version. */
export function applyRebuild(
  db: SqlDriver, replay: Replay, options: ProjectionOptions = {}, tombstoneKey?: Uint8Array,
  destroyedKeys?: ReadonlySet<string>, indexed?: string,
): ProjectionResult {
  const version = validateVersion(options);
  // A rebuild starts from an empty generation, or resumes one staged with the same stamp (the same vault): a cursor
  // ahead of this vault cannot be rebuilt over, so this error stays (R32-1).
  const lastEventSeq = requireForward(progress(db, 'complete', version), replay);
  const result = { lastEventSeq, skipped: replay.skipped, hiddenChanged: false };
  if (db.prepare("SELECT 1 FROM projection_state WHERE projection='complete'").get()) return result;
  const stmts = prepareStatements(db);
  if (!db.prepare("SELECT 1 FROM meta WHERE key='rebuild_hidden_done'").get()) {
    let cursor = progress(db, 'hidden', version);
    const write = (entry: VaultReplayItem) => {
      if (entry.type === 'blob') return;
      if ('seq' in entry) {
        if (entry.seq <= cursor) return;
        cursor = entry.seq;
      }
      recordHidden(stmts, entry, destroyedKeys);
    };
    replayBatches(db, replay.replay({ withdrawalsOnly: true }), write,
      () => saveProgress(stmts, 'hidden', version, cursor), () => options.checkpoint?.('hidden', cursor));
    db.prepare("INSERT INTO meta VALUES ('rebuild_hidden_done', '1')").run();
  }

  let seq = progress(db, 'events', version);
  const savedBlob = Number(db.prepare("SELECT value FROM meta WHERE key='rebuild_blob_cursor'").get()?.value ?? 0);
  let blob = 0;
  const key = keyForTombstones(db, tombstoneKey);
  replayBatches(db, replay.replay(), entry => {
    if (entry.type === 'event' && entry.seq > seq) {
      projectEvent(stmts, entry);
      seq = entry.seq;
    } else if (entry.type === 'blob' && ++blob > savedBlob) {
      projectBlob(stmts, replay, entry, key, options.derive);
    }
  }, () => {
    saveProgress(stmts, 'events', version, seq);
    if (blob > savedBlob) {
      stmts.saveBlobCursor.run(String(blob));
    }
  }, () => {
    if (blob) options.checkpoint?.('blobs', blob);
    else options.checkpoint?.('events', seq);
  });
  transaction(db, () => finish(db, stmts, version, lastEventSeq, replay.skipped, indexed));
  return result;
}
