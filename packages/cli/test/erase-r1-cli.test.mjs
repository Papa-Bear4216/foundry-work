// TEST ONLY: P-2a fix round 1 (R26) CLI tests. Imported from `profiles-cli.test.mjs` (the package test script lists its
// files explicitly). Every archive, word and label here is synthetic. Each test is named with the review finding it
// covers, "(P-2a r1 #N)".
import assert from 'node:assert/strict';
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { syntheticEmail } from 'importers/fixtures';
import { openSqlDriver, readIndexGeneration } from 'foundry-index';
import { decodeKeyring, decodeVaultMetadata, ensureCollectionKeys, openVaultReplay, VaultWriter } from 'vault';
import { ERASE_CONSENT_NOTE } from '../dist/errors.js';
import { COLLECTION_2023, erasureHome, keyStates, mailArchive, WORDS } from './erase-cli.test.mjs';
import { makeWritableTree, PASSPHRASE } from './helpers.mjs';

const STDIN = { stdin: `${PASSPHRASE}\n` };
const CUSTOM = 'partner/custom-zqvlabel';
const crashAt = wanted => ({ ...STDIN, hooks: { eraseCheckpoint: at => { if (at === wanted) throw new Error(`TEST ONLY crash at ${at}`); } } });

const Y2022 = { mbox: 'Wed Jun 01 09:00:00 +0000 2022', rfc: 'Wed, 01 Jun 2022 09:00:00 +0000' };

function customMessage() {
  return [
    `From 3001@xxx ${Y2022.mbox}`, `From: <${syntheticEmail('sender-p2a-r1')}>`, `To: <${syntheticEmail('recipient-p2a-r1')}>`,
    `Date: ${Y2022.rfc}`, 'Subject: Custom', 'Content-Type: text/plain; charset="utf-8"', '', 'Custom text plimvortag.', '',
  ].join('\r\n');
}

async function listed(h) {
  const result = await h.run(['collection', 'list', '--reveal', '--json']);
  assert.equal(result.code, 0, result.stderr);
  return { json: JSON.parse(result.stdout).collections, raw: result.stdout };
}

test('(P-2a r1 #1) collection list --reveal shows no name, count or policy of a withdrawn collection or of any collection of a withdrawn profile; prompt-policy writes are ERASED', async t => {
  const h = await erasureHome(t);
  const archive = await mailArchive(h.dir, 'custom.zip', [customMessage()]);
  await h.ok(['import', archive, '--profile', 'partner', '--collection', CUSTOM]);
  await h.ok(['collection', 'prompt-policy', CUSTOM, '--child-prompts', 'on']);
  const before = await listed(h);
  assert.ok(before.json.some(c => c.collection === CUSTOM), 'listed before the erasure');
  // Step 1 only.
  const crashed = await h.run(['collection', 'erase', CUSTOM, '--confirm', CUSTOM], crashAt('after-event'));
  assert.equal(crashed.code, 2);
  let after = await listed(h);
  assert.equal(after.raw.includes(CUSTOM), false, 'no name after step 1');
  assert.equal(after.json.length, before.json.length - 1, 'no row (count or policy) for it either');
  const policy = await h.run(['collection', 'prompt-policy', CUSTOM, '--child-prompts', 'off']);
  assert.equal(policy.code, 2);
  assert.match(policy.stderr, /\[ERASED\]\n$/u);
  // All steps done: still nothing.
  await h.ok(['collection', 'erase', CUSTOM, '--confirm', CUSTOM]);
  after = await listed(h);
  assert.equal(after.raw.includes(CUSTOM), false, 'no name after step 2 (the binding event survives under me/system)');
  // A profile erase stopped after step 1, then finished: no collection of the profile is listed at any point.
  const profileCrash = await h.run(['profile', 'erase', 'partner', '--confirm', 'partner'], crashAt('after-event'));
  assert.equal(profileCrash.code, 2);
  after = await listed(h);
  assert.equal(after.json.some(c => c.collection.startsWith('partner/') || c.profile === 'partner'), false, 'step 1 only');
  const other = await h.run(['collection', 'prompt-policy', COLLECTION_2023, '--child-prompts', 'on']);
  assert.equal(other.code, 2, 'a collection of a withdrawn profile is ERASED too');
  assert.match(other.stderr, /\[ERASED\]\n$/u);
  await h.ok(['profile', 'erase', 'partner', '--confirm', 'partner']);
  after = await listed(h);
  assert.equal(after.json.some(c => c.collection.startsWith('partner/') || c.profile === 'partner'), false, 'all steps done');
  assert.ok(after.json.some(c => c.collection.startsWith('me/')), 'the owner collections stay');
});

const vaultIdOf = home => decodeVaultMetadata(readFileSync(join(home, 'vault', 'VAULT.json'))).vault_id;

/**
 * The disk state of a writer stopped inside a segment seal after `HEAD.json.pending` is synced and before the segment
 * rename (as when an erase's append crosses the segment limit). The 512 MiB limit is not reached in a test, so the seal
 * is started directly, with one extra synthetic event in the open segment.
 */
export function stopInsideSeal(home) {
  const vaultDir = join(home, 'vault');
  const id = vaultIdOf(home);
  const keyringPath = join(vaultDir, 'keyring', 'keyring.json');
  const keyId = ensureCollectionKeys(keyringPath, id, { passphrase: PASSPHRASE }, 'me', ['system']).keyIds.get('system');
  const unlocked = decodeKeyring(readFileSync(keyringPath), { passphrase: PASSPHRASE }, id);
  try {
    const writer = VaultWriter.open(vaultDir, unlocked, {
      checkpoint: point => { if (point === 'after-head-fsync') throw new Error('TEST ONLY stop inside the seal'); },
    });
    try {
      writer.appendBatch([{ type: 'event', keyId, event: {
        ts: '2026-01-01T00:00:00Z', kind: 'test.only-marker', profile: 'me', collection: 'system', sensitivity: 'personal', body: {},
      } }]);
      assert.throws(() => writer.closeSegment(), /TEST ONLY stop inside the seal/u);
    } finally {
      writer.release();
    }
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
  assert.ok(existsSync(join(vaultDir, 'HEAD.json.pending')), 'the pending head is on disk');
  assert.ok(existsSync(join(vaultDir, 'open')), 'the segment is not renamed yet');
}

/**
 * The disk state of a process killed inside an index catalog transaction: a hot rollback journal next to a catalog
 * whose pages the transaction already changed. A kill cannot be timed inside one SQLite statement, so the files are
 * copied while the transaction is open (after a forced cache spill), then put back after it is rolled back.
 */
export function hotCatalogJournal(home) {
  const path = join(home, 'index', 'generations.sqlite');
  let snapshot;
  const db = new DatabaseSync(path);
  try {
    db.exec('BEGIN IMMEDIATE');
    db.exec('UPDATE catalog SET last_seq = last_seq + 1000 WHERE singleton=1');
    db.exec('PRAGMA cache_size=1');
    db.exec('CREATE TABLE test_only_pad (t TEXT)');
    db.exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<200) INSERT INTO test_only_pad SELECT hex(randomblob(500)) FROM n");
    snapshot = { db: readFileSync(path), journal: readFileSync(`${path}-journal`) };
    db.exec('ROLLBACK');
  } finally {
    db.close();
  }
  writeFileSync(path, snapshot.db);
  writeFileSync(`${path}-journal`, snapshot.journal);
  // The journal is hot: a read-only connection refuses the catalog (it would have to roll the journal back).
  const probe = new DatabaseSync(path, { readOnly: true });
  try {
    assert.throws(() => probe.prepare('SELECT * FROM catalog').get(), /readonly/u);
  } finally {
    probe.close();
  }
}

/** Bytes and modification time of every file under `vault/` and `index/` (the CLI lock file in H is left out). */
export function snapshotFiles(home) {
  const out = {};
  const walk = dir => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else out[full.slice(home.length)] = { bytes: readFileSync(full).toString('base64'), mtime: statSync(full).mtimeMs };
    }
  };
  for (const name of ['vault', 'index']) if (existsSync(join(home, name))) walk(join(home, name));
  return out;
}

test('(P-2a r1 #4) an erase after a stop inside a segment seal (HEAD.json.pending synced, segment not renamed) succeeds with a missing copy register', async t => {
  const h = await erasureHome(t);
  assert.equal(existsSync(join(h.home, 'second-copies.json')), false, 'no copy register: it is rebuilt by replay');
  stopInsideSeal(h.home);
  const erased = await h.run(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023, '--json']);
  assert.equal(erased.code, 0, erased.stderr);
  const state = JSON.parse(erased.stdout);
  assert.deepEqual([state.hidden, state.removedFromIndex], [true, true]);
  assert.equal(state.keyDestroyed.onCopies, 1, 'the copies are counted after the steps');
  assert.equal(state.keyDestroyed.ofCopies, 1);
  assert.equal(existsSync(join(h.home, 'vault', 'HEAD.json.pending')), false, 'the vault writer recovered the seal');
  const again = await h.run(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023, '--json']);
  assert.equal(again.code, 0, again.stderr);
  assert.equal(await h.searchCount(WORDS.a2023), 0);
});

test('(P-2a r1 #5) a kill inside an index catalog transaction (hot journal): the retried erase recovers the catalog under the index writer lock and completes step 3', async t => {
  const h = await erasureHome(t);
  const crashed = await h.run(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023], crashAt('after-keys'));
  assert.equal(crashed.code, 2);
  hotCatalogJournal(h.home);
  const resumed = await h.run(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023, '--json']);
  assert.equal(resumed.code, 0, resumed.stderr);
  const state = JSON.parse(resumed.stdout);
  assert.deepEqual([state.hidden, state.removedFromIndex], [true, true]);
  assert.equal(existsSync(join(h.home, 'index', 'generations.sqlite-journal')), false, 'the journal was rolled back');
  const status = JSON.parse((await h.ok(['erase', 'status', COLLECTION_2023, '--json'])).stdout);
  assert.equal(status.removedFromIndex, true);
  assert.equal(await h.searchCount(WORDS.a2023), 0);
  assert.equal(await h.searchCount(WORDS.b2024), 1);
});

test('(P-2a r1 #10) erase status after an interruption writes nothing and reports "recovery needed" for the affected states', async t => {
  const h = await erasureHome(t);
  const crashed = await h.run(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023], crashAt('after-keys'));
  assert.equal(crashed.code, 2);
  // A hot catalog journal: the index state needs recovery; the vault states are known.
  hotCatalogJournal(h.home);
  let before = snapshotFiles(h.home);
  let status = await h.run(['erase', 'status', COLLECTION_2023, '--json']);
  assert.equal(status.code, 0, status.stderr);
  assert.deepEqual(snapshotFiles(h.home), before, 'status wrote nothing (hot journal)');
  let json = JSON.parse(status.stdout);
  assert.equal(json.hidden, true);
  assert.equal(json.removedFromIndex, 'recovery-needed');
  assert.equal(json.keyDestroyed.onCopies, 1);
  let text = await h.run(['erase', 'status', COLLECTION_2023]);
  assert.equal(text.code, 0, text.stderr);
  assert.match(text.stdout, /^Removed from the index: recovery needed/mu);
  assert.match(text.stdout, /run the same erase again/u);
  assert.deepEqual(snapshotFiles(h.home), before, 'status wrote nothing (text)');
  // A pending vault head as well: the states read from the vault need recovery too.
  stopInsideSeal(h.home);
  before = snapshotFiles(h.home);
  status = await h.run(['erase', 'status', COLLECTION_2023, '--json']);
  assert.equal(status.code, 0, status.stderr);
  assert.deepEqual(snapshotFiles(h.home), before, 'status wrote nothing (pending head)');
  json = JSON.parse(status.stdout);
  assert.deepEqual([json.hidden, json.removedFromIndex, json.keyDestroyed], ['recovery-needed', 'recovery-needed', 'recovery-needed']);
  text = await h.run(['erase', 'status', COLLECTION_2023]);
  assert.match(text.stdout, /^Hidden: recovery needed/mu);
  assert.deepEqual(snapshotFiles(h.home), before, 'status wrote nothing (pending head, text)');
  // The erase itself recovers both and finishes.
  const resumed = await h.run(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023, '--json']);
  assert.equal(resumed.code, 0, resumed.stderr);
  json = JSON.parse((await h.ok(['erase', 'status', COLLECTION_2023, '--json'])).stdout);
  assert.deepEqual([json.hidden, json.removedFromIndex], [true, true]);
});

test('(P-2a r1 #4) a copy register that cannot be read or replayed gives "copies not counted" (text and --json), never a failed erase', async t => {
  const h = await erasureHome(t);
  const fault = { ...STDIN, hooks: { eraseRegisterFault: true } };
  const erased = await h.run(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023], fault);
  assert.equal(erased.code, 0, erased.stderr);
  const lines = erased.stdout.split('\n');
  assert.deepEqual(lines.slice(0, 2), ['Hidden: yes', 'Removed from the index: yes']);
  assert.equal(lines[2], 'Key destroyed: in the working keyring: yes; second copies not counted (the second-copy register could not be read)');
  const json = await h.run(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023, '--json'], fault);
  assert.equal(json.code, 0, json.stderr);
  const state = JSON.parse(json.stdout);
  assert.deepEqual([state.hidden, state.removedFromIndex], [true, true]);
  assert.deepEqual(state.keyDestroyed, { copiesCounted: false, onWorkingKeyring: true });
  const status = await h.run(['erase', 'status', COLLECTION_2023, '--json'], fault);
  assert.equal(status.code, 0, status.stderr);
  assert.deepEqual(JSON.parse(status.stdout).keyDestroyed, { copiesCounted: false, onWorkingKeyring: true });
  // Without the fault the copies are counted again.
  const counted = JSON.parse((await h.ok(['erase', 'status', COLLECTION_2023, '--json'])).stdout);
  assert.deepEqual(counted.keyDestroyed, { onCopies: 1, ofCopies: 1, stillHolding: [] });
});

/** The `item_key` fingerprints that the vault's events record for `collection` (raw replay, keys still active). */
function itemKeysOf(home, collection) {
  const source = openVaultReplay(join(home, 'vault'), { passphrase: PASSPHRASE });
  try {
    const keys = [];
    for (const entry of source.replay()) {
      if (entry.type === 'blob') break;
      if (entry.type === 'event' && entry.event.kind === 'item.imported' && entry.event.collection === collection) {
        keys.push(entry.event.body.item_key);
      }
    }
    return keys;
  } finally {
    source.close();
  }
}

/** The `item_keys` rows of the published generation of the CLI's own (encrypted) index. */
function publishedItemKeys(home) {
  const id = vaultIdOf(home);
  const generation = readIndexGeneration(join(home, 'index'), id);
  const unlocked = decodeKeyring(readFileSync(join(home, 'vault', 'keyring', 'keyring.json')), { passphrase: PASSPHRASE }, id);
  try {
    const db = openSqlDriver(join(home, 'index', `generation-${generation.active}.sqlite`), { key: unlocked.keys.get(generation.active) });
    try {
      return { generation, rows: db.prepare('SELECT item_key FROM item_keys').all().map(row => row.item_key) };
    } finally {
      db.close();
    }
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
}

function keyState(home, keyId) {
  const id = vaultIdOf(home);
  const unlocked = decodeKeyring(readFileSync(join(home, 'vault', 'keyring', 'keyring.json')), { passphrase: PASSPHRASE }, id);
  try {
    return unlocked.keyring.keys.find(entry => entry.key_id === keyId)?.state;
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
}

test('(P-2a r1 #6) stop after step 1, run search (it publishes a generation while the key is live), retry: the fingerprints and that generation are gone, and status says removed only then', async t => {
  const h = await erasureHome(t);
  const fingerprints = itemKeysOf(h.home, COLLECTION_2023);
  assert.equal(fingerprints.length, 1);
  const crashed = await h.run(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023], crashAt('after-event'));
  assert.equal(crashed.code, 2);
  // `search` brings the index up to date: the new withdrawal makes it publish a new generation, the key still live.
  assert.equal(await h.searchCount(WORDS.a2023), 0);
  const live = publishedItemKeys(h.home);
  const built = live.generation.active;
  assert.equal(live.rows.some(row => fingerprints.includes(row)), false, 'the hidden check runs before the fingerprint insert');
  let status = JSON.parse((await h.ok(['erase', 'status', COLLECTION_2023, '--json'])).stdout);
  assert.deepEqual([status.hidden, status.removedFromIndex], [true, false], 'a generation built while the key was live is not step 3');
  // Retry: step 2, then step 3 must build a new generation (the published one has no record of the destroyed key).
  const resumed = await h.run(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023, '--json']);
  assert.equal(resumed.code, 0, resumed.stderr);
  const after = publishedItemKeys(h.home);
  assert.notEqual(after.generation.active, built, 'a new generation was published');
  assert.equal(after.rows.some(row => fingerprints.includes(row)), false, 'no fingerprint of the target');
  assert.equal(existsSync(join(h.home, 'index', `generation-${built}.sqlite`)), false, 'the retired generation file is gone');
  assert.equal(keyState(h.home, built), 'destroyed', 'the retired generation key is destroyed');
  assert.equal(JSON.parse(resumed.stdout).removedFromIndex, true);
  status = JSON.parse((await h.ok(['erase', 'status', COLLECTION_2023, '--json'])).stdout);
  assert.deepEqual([status.hidden, status.removedFromIndex], [true, true]);
});

/** A registered second copy on a fresh folder of `h.dir`, sealed with the CLI (an injected NTFS probe). */
async function sealCopy(h, name) {
  const drive = join(h.dir, name);
  mkdirSync(drive);
  const hooks = { secondCopyProbe: () => ({ type: 'ntfs', method: 'injected' }) };
  const init = await h.run(['vault', 'copy', 'init', drive, '--label', name], { ...STDIN, hooks });
  assert.equal(init.code, 0, init.stderr);
  const sealed = await h.run(['vault', 'seal', drive], { ...STDIN, hooks });
  assert.equal(sealed.code, 0, sealed.stderr);
  return drive;
}

/** The working keyring version. */
function workingVersion(home) {
  const id = vaultIdOf(home);
  const unlocked = decodeKeyring(readFileSync(join(home, 'vault', 'keyring', 'keyring.json')), { passphrase: PASSPHRASE }, id);
  try {
    return unlocked.keyring.version;
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
}

/** Seal times and destroyed_at have whole seconds: a seal before an erasure must fall in an earlier second. */
const nextSecond = () => delay(1100);

test('(P-2a r1 #7) a copy sealed at a higher keyring version before a restore of older working data is "not confirmed", never counted', async t => {
  const h = await erasureHome(t);
  // The working data of this moment is the later restore source (an older, valid, same-vault keyring and vault).
  const backup = join(h.dir, 'backup-vault');
  cpSync(join(h.home, 'vault'), backup, { recursive: true });
  const restoredVersion = workingVersion(h.home);
  // The working keyring moves on (four key changes, strictly above destroy + A5 orphan index retirement + new index key),
  // then copy A is sealed with the target key still active.
  const id = vaultIdOf(h.home);
  const keyringPath = join(h.home, 'vault', 'keyring', 'keyring.json');
  for (const name of ['me/test-source/2031', 'me/test-source/2032', 'me/test-source/2033', 'me/test-source/2034']) {
    ensureCollectionKeys(keyringPath, id, { passphrase: PASSPHRASE }, 'me', [name]);
  }
  await sealCopy(h, 'copy-a');
  await nextSecond();
  assert.ok(workingVersion(h.home) >= restoredVersion + 4);
  // Restore the older working data; the copy register in the Foundry home keeps A's receipt. The index belongs to the
  // newer keyring (its keyring floor), so it goes too and is rebuilt by the erase.
  makeWritableTree(join(h.home, 'vault'));
  rmSync(join(h.home, 'vault'), { recursive: true, force: true });
  cpSync(backup, join(h.home, 'vault'), { recursive: true });
  makeWritableTree(join(h.home, 'index'));
  rmSync(join(h.home, 'index'), { recursive: true, force: true });
  const erased = await h.run(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023, '--json']);
  assert.equal(erased.code, 0, erased.stderr);
  const state = JSON.parse(erased.stdout);
  assert.ok(workingVersion(h.home) < restoredVersion + 4, 'A\'s recorded version is above the destruction version');
  assert.deepEqual(state.keyDestroyed, { onCopies: 1, ofCopies: 2, stillHolding: ['copy-a'] });
  const text = await h.run(['erase', 'status', COLLECTION_2023]);
  assert.equal(text.code, 0, text.stderr);
  assert.match(text.stdout, /^Key destroyed: on 1 of 2 copies; not confirmed: copy-a/mu);
});

test('(P-2a r1 #7) crash after step 1, vault seal, resume: the copy sealed before step 2 is not counted', async t => {
  const h = await erasureHome(t);
  const crashed = await h.run(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023], crashAt('after-event'));
  assert.equal(crashed.code, 2);
  await sealCopy(h, 'copy-b');
  await nextSecond();
  const resumed = await h.run(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023, '--json']);
  assert.equal(resumed.code, 0, resumed.stderr);
  assert.deepEqual(JSON.parse(resumed.stdout).keyDestroyed, { onCopies: 1, ofCopies: 2, stillHolding: ['copy-b'] });
});

test('(P-2a r1 #7) a seal after step 2 is counted', async t => {
  const h = await erasureHome(t);
  await sealCopy(h, 'copy-c');
  await nextSecond();
  const erased = await h.run(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023, '--json']);
  assert.equal(erased.code, 0, erased.stderr);
  assert.deepEqual(JSON.parse(erased.stdout).keyDestroyed, { onCopies: 1, ofCopies: 2, stillHolding: ['copy-c'] });
  // The keyring no longer holds the key; the next seal writes it to the copy, at or after destroyed_at.
  const sealed = await h.run(['vault', 'seal', join(h.dir, 'copy-c')],
    { ...STDIN, hooks: { secondCopyProbe: () => ({ type: 'ntfs', method: 'injected' }) } });
  assert.equal(sealed.code, 0, sealed.stderr);
  const status = JSON.parse((await h.ok(['erase', 'status', COLLECTION_2023, '--json'])).stdout);
  assert.deepEqual(status.keyDestroyed, { onCopies: 2, ofCopies: 2, stillHolding: [] });
  const text = await h.run(['erase', 'status', COLLECTION_2023]);
  assert.match(text.stdout, /^Key destroyed: on 2 of 2 copies$/mu);
});

/** Write one synthetic event into a data collection `name` of `profile` (its own key, created now). */
function writeDataEvent(home, profile, name) {
  const vaultDir = join(home, 'vault');
  const id = vaultIdOf(home);
  const keyringPath = join(vaultDir, 'keyring', 'keyring.json');
  const keyId = ensureCollectionKeys(keyringPath, id, { passphrase: PASSPHRASE }, profile, [name]).keyIds.get(name);
  const unlocked = decodeKeyring(readFileSync(keyringPath), { passphrase: PASSPHRASE }, id);
  try {
    const writer = VaultWriter.open(vaultDir, unlocked);
    try {
      writer.appendBatch([{ type: 'event', keyId, event: {
        ts: '2026-01-01T00:00:00Z', kind: 'test.only-marker', profile, collection: name, sensitivity: 'personal', body: {},
      } }]);
    } finally {
      writer.release();
    }
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
  return keyId;
}

test('(P-2a r1 #11) collection erase me/system (a data collection) is allowed; profile list and consent list keep working', async t => {
  const h = await erasureHome(t);
  const dataKey = writeDataEvent(h.home, 'me', 'me/system');
  const erased = await h.run(['collection', 'erase', 'me/system', '--confirm', 'me/system']);
  assert.equal(erased.code, 0, erased.stderr);
  assert.match(erased.stdout, /^Hidden: yes$/mu);
  const keys = keyStates(h.home);
  assert.ok(keys.includes(`${dataKey}:destroyed`), 'the data collection key is destroyed');
  const profileList = await h.ok(['profile', 'list', '--json']);
  assert.deepEqual(JSON.parse(profileList.stdout).profiles.map(p => p.profile).sort(), ['me', 'partner']);
  const consentList = await h.ok(['consent', 'list', '--json']);
  assert.ok(consentList.stdout.includes('partner'), 'the consent of partner is still listed');
  // Erasing another profile's data collection named `<profile>/system` works the same way.
  writeDataEvent(h.home, 'partner', 'partner/system');
  await h.ok(['collection', 'erase', 'partner/system', '--confirm', 'partner/system']);
  await h.ok(['profile', 'list']);
});

test('(P-2a r1 #11) a new import into <profile>/system is a usage error before anything is written', async t => {
  const h = await erasureHome(t);
  const before = keyStates(h.home);
  const head = readFileSync(join(h.home, 'vault', 'HEAD.json'));
  for (const [profile, collection] of [['partner', 'partner/system'], ['me', 'me/system']]) {
    const result = await h.run(['import', h.archives.partner, '--profile', profile, '--collection', collection]);
    assert.equal(result.code, 1, result.stderr);
    assert.match(result.stderr, /reserved.*\[USAGE\]\n$/u);
    assert.equal(result.kdf, 0, 'refused before any key derivation');
  }
  assert.deepEqual(keyStates(h.home), before, 'no key created');
  assert.deepEqual(readFileSync(join(h.home, 'vault', 'HEAD.json')), head, 'no event written');
});

test('(P-2a r1 #12) the disclosure names consent records AND custom collection names, in plain output and as a --json field', async t => {
  const h = await erasureHome(t);
  assert.match(ERASE_CONSENT_NOTE, /Consent records/u);
  assert.match(ERASE_CONSENT_NOTE, /names of custom collections/u);
  // A-49 (P-2b): the sentence names the command that hides them. P-2c2b fix r1 (M9): the ciphertext stays, because no
  // rekey touches the owner's system key.
  assert.match(ERASE_CONSENT_NOTE, /`backthought redact <event>` hides them/u);
  assert.match(ERASE_CONSENT_NOTE, /encrypted records stay in the vault: no rekey removes them/u);
  const text = await h.run(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023]);
  assert.equal(text.code, 0, text.stderr);
  assert.ok(text.stdout.includes(ERASE_CONSENT_NOTE));
  const json = JSON.parse((await h.ok(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023, '--json'])).stdout);
  assert.deepEqual(Object.keys(json), ['hidden', 'removedFromIndex', 'keyDestroyed', 'disclosure']);
  assert.equal(json.disclosure, ERASE_CONSENT_NOTE);
  // The three states stay separate fields; erase status has no disclosure field.
  const status = JSON.parse((await h.ok(['erase', 'status', COLLECTION_2023, '--json'])).stdout);
  assert.deepEqual(Object.keys(status), ['hidden', 'removedFromIndex', 'keyDestroyed']);
});
