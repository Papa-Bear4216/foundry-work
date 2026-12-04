// V-7 phase 1 (A-36 (d)): the durable, index-backed item-key lookup and the item_keys projection.
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { mkdtempDisposableSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { importArchive, mailImporter, openArchive } from 'importers';
import { generateSyntheticMbox, writeZipArchive } from 'importers/fixtures';
import { openVaultReplay, readVaultRecord, VaultWriter } from 'vault';
import { applyIncremental, initializeSchema, openItemKeyLookup, openSqlDriver, rebuildIndex, searchIndex, updateIndex } from '../dist/index.js';
import { ids, note, syntheticVault, systemEvent, tombstone } from './fixture.mjs';
// A-51 (AR-2): the global lock order (tested at the end of this file).
import { heldLockNames } from 'vault';

const MESSAGES = 10;
const BATCH = 4; // 10 messages -> import batches of 4, 4 and 2: the vault is larger than one batch.
const itemKey = n => n.toString(16).padStart(64, '0');

function fixture(t) {
  const temp = mkdtempDisposableSync(join(tmpdir(), 'foundry-v7-item-keys-'));
  const vault = syntheticVault(join(temp.path, 'vault'));
  t.after(() => {
    vault.writable();
    temp.remove();
  });
  const options = { directory: join(temp.path, 'index'), vaultDirectory: vault.directory, credential: vault.credential };
  return { vault, options, temp };
}

function catalog(options) {
  const db = new DatabaseSync(join(options.directory, 'generations.sqlite'), { readOnly: true });
  try { return db.prepare('SELECT * FROM catalog').get(); } finally { db.close(); }
}

function withGeneration(vault, options, id, work) {
  const ring = vault.unlock();
  const db = openSqlDriver(join(options.directory, `generation-${id}.sqlite`), { key: ring.keys.get(id) });
  try { return work(db); } finally {
    db.close();
    ring.masterKey.fill(0);
    for (const key of ring.keys.values()) key.fill(0);
  }
}

const rows = (db, table = 'item_keys') => db.prepare(`SELECT item_key FROM ${table} ORDER BY item_key`).all().map(row => row.item_key);
const activeRows = (vault, options, table) => withGeneration(vault, options, catalog(options).active, db => rows(db, table));

/** Every body.item_key of item.imported events the replay yields (live keys only). */
function vaultItemKeys(vault) {
  const replay = openVaultReplay(vault.directory, vault.credential);
  try {
    const keys = [];
    for (const entry of replay.replay()) {
      if (entry.type === 'event' && entry.event.kind === 'item.imported' && entry.event.body.item_key) {
        keys.push(entry.event.body.item_key);
      }
    }
    return keys.sort();
  } finally {
    replay.close();
  }
}

/**
 * The CLI pattern (A-51, `commands.ts:687` then `:698`): the vault writer first, then, with `extra.lookup` (index
 * options), the index lookup under it; the lookup is closed in finally before the writer is released.
 */
async function importMail(vault, zipPath, extra = {}) {
  const unlocked = vault.unlock();
  const archive = await openArchive(zipPath);
  const writer = VaultWriter.open(vault.directory, unlocked);
  let itemKeys;
  try {
    itemKeys = extra.lookup === undefined ? undefined : openItemKeyLookup(extra.lookup);
    return await importArchive({
      archive, writer, importers: [mailImporter], resolveCollectionKeyId: () => ids.live,
      vaultDir: vault.directory, unlocked, readVaultRecord: extra.readVaultRecord ?? readVaultRecord,
      batchMaxItems: BATCH, itemKeys,
    });
  } finally {
    // AR2-F4: nested as the CLI does (commands.ts), so each later step runs even if an earlier one throws.
    try {
      itemKeys?.close();
    } finally {
      try {
        writer.release();
      } finally {
        try {
          await archive.close();
        } finally {
          unlocked.masterKey.fill(0);
          for (const key of unlocked.keys.values()) key.fill(0);
        }
      }
    }
  }
}

test('index-backed lookup: an import larger than one batch is recorded durably and a second import adds nothing', async t => {
  const { vault, options, temp } = fixture(t);
  const zipPath = join(temp.path, 'mail.zip');
  await writeZipArchive(zipPath, [{ path: 'Takeout/Mail/All mail.mbox', data: generateSyntheticMbox(MESSAGES, 4242), compression: 'deflate' }]);
  updateIndex(options); // empty vault: the CLI runs this catch-up update before every import

  const first = await importMail(vault, zipPath, { lookup: options });
  assert.equal(first.totalItemsImported, MESSAGES);
  // R32-1: the lookup wrote the keys into the open generation as PENDING (ahead of the index checkpoint); they
  // persist after close and equal the keys stored in the vault, before any index update has run.
  const stored = vaultItemKeys(vault);
  assert.equal(stored.length, MESSAGES);
  assert.deepEqual(activeRows(vault, options, 'item_keys_pending'), stored);
  assert.deepEqual(activeRows(vault, options), []);

  updateIndex(options);
  assert.deepEqual(activeRows(vault, options), stored, 'the checkpoint projects the same rows from the vault');
  assert.deepEqual(activeRows(vault, options, 'item_keys_pending'), [], 'and reconciles every pending row');

  // Second import: a reopened lookup knows every key, so nothing is added and the vault is never scanned.
  const reader = () => assert.fail('loadExistingItemKeys must not run when itemKeys is given');
  const second = await importMail(vault, zipPath, { lookup: options, readVaultRecord: reader });
  assert.equal(second.totalItemsImported, 0);
  assert.equal(second.totalItemsSkipped, MESSAGES);
  assert.deepEqual(vaultItemKeys(vault), stored);
  updateIndex(options);
  assert.deepEqual(activeRows(vault, options), stored);
});

test('a rebuild yields the same item_keys rows as the incremental path, including hidden items and destroyed keys', t => {
  const { vault, options, temp } = fixture(t);
  vault.write(writer => {
    for (let i = 1; i <= 150; i++) note(writer, `first-${i}`, `TEST ONLY first ${i}`, { body: { item_key: itemKey(i) } });
    note(writer, 'no-key', 'TEST ONLY event without an item key');
    note(writer, 'short-key', 'TEST ONLY malformed key', { body: { item_key: 'abc' } });
  });
  updateIndex(options);
  const firstGeneration = catalog(options).active;
  vault.write(writer => {
    for (let i = 151; i <= 300; i++) note(writer, `second-${i}`, `TEST ONLY second ${i}`, { body: { item_key: itemKey(i) } });
    note(writer, 'erased', 'TEST ONLY erased item', { keyId: ids.erase, collection: 'test-erased', body: { item_key: itemKey(999) } });
  });
  updateIndex(options);
  assert.equal(catalog(options).active, firstGeneration, 'the second update was incremental');
  const incremental = activeRows(vault, options);
  assert.equal(incremental.length, 301);
  assert.ok(incremental.includes(itemKey(999)));

  rebuildIndex(options);
  assert.notEqual(catalog(options).active, firstGeneration);
  assert.deepEqual(activeRows(vault, options), incremental);

  // Withdrawals hide items but keep their keys (same rule as the importer's vault scan). Raw incremental
  // projection with withdrawals must match a rebuild.
  vault.write(writer => {
    writer.appendBatch([
      systemEvent('consent.withdrawn', { collection: 'test-live' }),
      systemEvent('redaction.applied', { target_ref: 'first-1' }),
    ]);
  });
  const scratch = openSqlDriver(join(temp.path, 'scratch.sqlite'), { key: Buffer.alloc(32, 77), create: true });
  try {
    initializeSchema(scratch);
    const input = openVaultReplay(vault.directory, vault.credential);
    try { applyIncremental(scratch, input); } finally { input.close(); }
    rebuildIndex(options);
    assert.deepEqual(activeRows(vault, options), rows(scratch));
    assert.deepEqual(rows(scratch), incremental);
  } finally {
    scratch.close();
  }

  // A destroyed collection key contributes nothing: its events reach the projection as skipped records.
  vault.destroyCollection();
  updateIndex(options);
  const afterDestroy = activeRows(vault, options);
  assert.equal(afterDestroy.includes(itemKey(999)), false);
  assert.equal(afterDestroy.length, 300);
  rebuildIndex(options);
  assert.deepEqual(activeRows(vault, options), afterDestroy);
});

test('the lookup needs a current index, validates keys, and releases the writer lock on close', t => {
  const { vault, options } = fixture(t);
  vault.write(writer => note(writer, 'one', 'TEST ONLY one', { body: { item_key: itemKey(1) } }));
  assert.throws(() => openItemKeyLookup(options), /Working index is stale/);
  updateIndex(options);
  vault.write(writer => note(writer, 'two', 'TEST ONLY two', { body: { item_key: itemKey(2) } }));
  assert.throws(() => openItemKeyLookup(options), { code: 'PROJECTION' });
  updateIndex(options); // a failed open left no lock behind

  const lookup = openItemKeyLookup(options);
  try {
    assert.equal(lookup.has(itemKey(1)), true);
    assert.equal(lookup.has(itemKey(2)), true);
    assert.equal(lookup.has(itemKey(3)), false);
    assert.throws(() => lookup.add('short'), { code: 'PROJECTION' });
    assert.throws(() => lookup.has(42), { code: 'PROJECTION' });
  } finally {
    lookup.close();
  }
  lookup.close(); // idempotent
  assert.throws(() => lookup.has(itemKey(1)), { code: 'CONFIG' });
  assert.equal(updateIndex(options).lastEventSeq, 2);
  assert.equal(searchIndex(options, 'two').length, 1);
});

test('R31-6: the lookup carries the tombstone set of the same current generation, packed and binary-searchable', t => {
  const { vault, options } = fixture(t);
  const texts = ['TEST ONLY redacted a', 'TEST ONLY redacted b', 'TEST ONLY redacted c'];
  const digests = texts.map(text => tombstone(vault, Buffer.from(text)));
  vault.write(writer => {
    const seqs = texts.map((text, i) => note(writer, `r-${i}`, text));
    writer.appendBatch(seqs.map((seq, i) => systemEvent('redaction.applied', { target_ref: seq, tombstone: digests[i] })));
    note(writer, 'kept', 'TEST ONLY kept');
  });
  // No current index: the lookup (and so the tombstone set) refuses; nothing reads the tombstones from a stale index.
  assert.throws(() => openItemKeyLookup(options), { code: 'PROJECTION' });
  updateIndex(options);
  const lookup = openItemKeyLookup(options);
  try {
    assert.equal(lookup.tombstones.size, 3);
    for (const digest of digests) assert.equal(lookup.tombstones.has(digest), true);
    assert.equal(lookup.tombstones.has(tombstone(vault, Buffer.from('TEST ONLY kept'))), false);
    assert.equal(lookup.tombstones.has('not hex'), false);
  } finally {
    lookup.close();
  }
});

test('R32-7: a later lookup of the same command reuses the packed tombstone set while the generation is the same; it packs again after a rebuild', t => {
  const { vault, options } = fixture(t);
  const first = tombstone(vault, Buffer.from('TEST ONLY redacted first'));
  vault.write(writer => {
    const seq = note(writer, 'r-first', 'TEST ONLY redacted first');
    writer.appendBatch([systemEvent('redaction.applied', { target_ref: seq, tombstone: first })]);
  });
  updateIndex(options);
  const passA = openItemKeyLookup(options);
  const packed = passA.tombstones;
  passA.close();
  // Between the passes the command appends events that change no hidden row (an incremental update).
  const generation = catalog(options).active;
  vault.write(writer => note(writer, 'between', 'TEST ONLY between the passes'));
  updateIndex(options);
  assert.equal(catalog(options).active, generation, 'the same generation (incremental update)');
  const passB = openItemKeyLookup(options, { tombstones: packed });
  try {
    assert.equal(passB.tombstones, packed, 'the same packed set: no second count, iteration or allocation');
  } finally {
    passB.close();
  }
  // A further redaction changes the hidden rows: the update rebuilds, and the next lookup packs the new set.
  const second = tombstone(vault, Buffer.from('TEST ONLY redacted second'));
  vault.write(writer => {
    const seq = note(writer, 'r-second', 'TEST ONLY redacted second');
    writer.appendBatch([systemEvent('redaction.applied', { target_ref: seq, tombstone: second })]);
  });
  updateIndex(options);
  assert.notEqual(catalog(options).active, generation);
  const passC = openItemKeyLookup(options, { tombstones: packed });
  try {
    assert.notEqual(passC.tombstones, packed);
    assert.deepEqual([passC.tombstones.size, passC.tombstones.has(first), passC.tombstones.has(second)], [2, true, true]);
  } finally {
    passC.close();
  }
  // Each pass keeps its own freshness check: a stale index refuses even with a set to reuse.
  vault.write(writer => note(writer, 'stale', 'TEST ONLY not indexed yet'));
  assert.throws(() => openItemKeyLookup(options, { tombstones: packed }), { code: 'PROJECTION' });
});

test('an index at schema version 1 is replaced by a rebuild that fills item_keys', t => {
  const { vault, options } = fixture(t);
  vault.write(writer => {
    for (let i = 1; i <= 3; i++) note(writer, `old-${i}`, `TEST ONLY old schema ${i}`, { body: { item_key: itemKey(i) } });
  });
  updateIndex(options);
  const old = catalog(options).active;
  withGeneration(vault, options, old, db => db.exec('DROP TABLE item_keys; PRAGMA user_version = 1;'));
  assert.throws(() => searchIndex(options, 'schema'), { code: 'PROJECTION' });
  assert.throws(() => openItemKeyLookup(options), { code: 'PROJECTION' });

  updateIndex(options);
  assert.notEqual(catalog(options).active, old);
  assert.deepEqual(activeRows(vault, options), [itemKey(1), itemKey(2), itemKey(3)]);
  assert.equal(searchIndex(options, 'schema').length, 3);

  // A staged generation left by the older schema is started again, not resumed.
  assert.throws(() => rebuildIndex({ ...options, projection: {
    checkpoint() { throw new Error('TEST ONLY interrupted rebuild'); },
  } }), /TEST ONLY interrupted rebuild/);
  const staged = catalog(options).staged;
  withGeneration(vault, options, staged, db => db.exec('DROP TABLE item_keys; PRAGMA user_version = 1;'));
  rebuildIndex(options);
  assert.equal(catalog(options).active, staged);
  assert.deepEqual(activeRows(vault, options), [itemKey(1), itemKey(2), itemKey(3)]);
});

// A-51 (AR-2). TEST ONLY: a synthetic vault and index.
test('A-51: the index writer (an open lookup) then the vault writer throws the internal error; after close both work', t => {
  const { vault, options } = fixture(t);
  vault.write(writer => note(writer, 'one', 'TEST ONLY one', { body: { item_key: itemKey(1) } }));
  updateIndex(options);
  assert.deepEqual(heldLockNames(), []);
  const lookup = openItemKeyLookup(options);
  try {
    assert.deepEqual(heldLockNames(), ['index writer']);
    assert.throws(() => vault.write(() => assert.fail('TEST ONLY not reached')), { code: 'LOCK_ORDER', name: 'LockOrderError' });
    assert.deepEqual(heldLockNames(), ['index writer']);
  } finally {
    lookup.close();
  }
  assert.deepEqual(heldLockNames(), []);
  // The right order: the vault writer, then the index writer under it (the import path).
  vault.write(writer => {
    note(writer, 'two', 'TEST ONLY two', { body: { item_key: itemKey(2) } });
    assert.throws(() => openItemKeyLookup(options), { code: 'PROJECTION' }); // stale: taken and released in order
    assert.deepEqual(heldLockNames(), ['vault writer']);
  });
  assert.equal(updateIndex(options).lastEventSeq, 2);
  assert.deepEqual(heldLockNames(), []);
});