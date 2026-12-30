// TEST ONLY: P-2b (A-49) gate tests 1 to 9 for `foundry redact`. Imported from `profiles-cli.test.mjs` (the package
// test script lists its files explicitly). Every gate needs the P-2b command or library functions, so each one fails on
// main (no `redact` command, no `redactEvents`, no tombstone check in the importer). Synthetic data only.
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { appendFileSync, chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, watch, writeFileSync } from 'node:fs';
import { hostname, tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import {
  blobTombstone, openSqlDriver, readIndexGeneration, readProvenIndexGeneration, rebuildIndex, rebuildIndexUnlessCurrent, searchIndex,
  updateIndex,
} from 'foundry-index';
import { eraseTarget, loadVaultProfileState, redactEvents } from 'foundry-profiles';
import { tombstoneDigest } from 'importers';
import { syntheticEmail, writeZipArchive } from 'importers/fixtures';
import { decodeKeyring, decodeVaultMetadata, ensureCollectionKeys, openVaultReplay, tombstoneKey, VaultWriter } from 'vault';
import { loadProjection } from '../dist/derive.js';
import { REDACT_LIMITS, REDACT_MIXED_LIMIT, REDACT_RECORD_LIMITS, REDACT_REFUSALS, redactLimitsFor } from '../dist/errors.js';
import { keyStates } from './erase-cli.test.mjs';
import { filesUnder } from './erase-gates.test.mjs';
import { initVault, makeWritableTree, PASSPHRASE, runInline, scratch } from './helpers.mjs';

const credential = { passphrase: PASSPHRASE };
const STDIN = { stdin: `${PASSPHRASE}\n` };
const vaultIdOf = vaultDir => decodeVaultMetadata(readFileSync(join(vaultDir, 'VAULT.json'))).vault_id;
/** Synthetic marker words: `gone` is redacted, `kept` shares its collection and stays. */
const WORDS = { gone: 'plovastrine', kept: 'mirquellon', partner: 'tazzelwick' };
const Y2023 = { mbox: 'Tue Apr 11 14:30:00 +0000 2023', rfc: 'Tue, 11 Apr 2023 14:30:00 +0000' };

function message(id, subject, body) {
  return [
    `From ${id}@xxx ${Y2023.mbox}`,
    `From: <${syntheticEmail('sender-p2b')}>`,
    `To: <${syntheticEmail('recipient-p2b')}>`,
    `Date: ${Y2023.rfc}`,
    `Subject: ${subject}`,
    'Content-Type: text/plain; charset="utf-8"',
    '',
    body,
    '',
  ].join('\r\n');
}

async function mailArchive(dir, name, messages, mboxPath = 'Takeout/Mail/All mail Including Spam and Trash.mbox') {
  const path = join(dir, name);
  await writeZipArchive(path, [{ path: mboxPath, data: Buffer.from(messages.join(''), 'utf8'), compression: 'deflate' }]);
  return path;
}

/** A vault with `me` and two owner mails in the same 2023 collection, imported and indexed. */
async function redactionHome(t, { goneBody } = {}) {
  const dir = scratch(t, 'foundry-redact-');
  const { home, recoveryKey } = await initVault(dir);
  const run = (argv, options = STDIN) => runInline(dir, [...argv, '--vault', home, '--passphrase-stdin'], options);
  const ok = async argv => {
    const result = await run(argv);
    assert.equal(result.code, 0, `${argv.join(' ')}: ${result.stderr}`);
    return result;
  };
  await ok(['profile', 'add', 'me', '--display-name', 'TEST ONLY Owner']);
  const goneMessage = message(3001, 'Owner gone', goneBody ?? `Gone text ${WORDS.gone}.`);
  const keptMessage = message(3002, 'Owner kept', `Kept text ${WORDS.kept}.`);
  const archive = await mailArchive(dir, 'owner.zip', [goneMessage, keptMessage]);
  await ok(['import', archive]);
  const hits = async word => JSON.parse((await ok(['search', word, '--json'])).stdout).results;
  const seqOf = async word => {
    const found = await hits(word);
    assert.equal(found.length, 1, `${word} is found once`);
    return found[0].eventSeq;
  };
  const importJson = async (argv) => JSON.parse((await ok([...argv, '--json'])).stdout);
  return { dir, home, recoveryKey, run, ok, hits, seqOf, importJson, archive, goneMessage, keptMessage };
}

const redactArgv = seqs => ['redact', ...seqs.map(String), '--confirm', seqs.join(',')];

/** Every event of the vault (seq, kind, body), and the blob records (keyId, blobId), from one read-only replay. */
function vaultRecords(vaultDir) {
  const source = openVaultReplay(vaultDir, credential);
  const events = [];
  const blobs = [];
  try {
    for (const entry of source.replay()) {
      if (entry.type === 'event') events.push({ seq: entry.seq, kind: entry.event.kind, body: entry.event.body, keyId: entry.keyId });
      else if (entry.type === 'blob') blobs.push({ keyId: entry.keyId, blobId: entry.blobId });
    }
  } finally {
    source.close();
  }
  return { events, blobs };
}

/** SHA-256 of every file of the vault folder, by relative path: a refused redaction must change none of them. */
function vaultSnapshot(vaultDir) {
  const out = {};
  for (const file of filesUnder(vaultDir)) out[relative(vaultDir, file)] = createHash('sha256').update(readFileSync(file)).digest('hex');
  return out;
}

/**
 * R31-3: the DECRYPTED `hidden` and `erased` rows of the published generation of an index folder (a byte scan of an
 * SQLCipher file proves nothing). `plain`: the folder uses the test-only unencrypted adapter.
 */
function withdrawalRows(indexDir, vaultDir, { plain = false } = {}) {
  const id = vaultIdOf(vaultDir);
  const active = readIndexGeneration(indexDir, id).active;
  const ring = decodeKeyring(readFileSync(join(vaultDir, 'keyring', 'keyring.json')), credential, id);
  try {
    const db = openSqlDriver(join(indexDir, `generation-${active}.sqlite`),
      plain ? { adapter: 'plain', allowPlain: true, checkDiskEncryption: () => true } : { key: ring.keys.get(active) });
    try {
      const rows = table => db.prepare(`SELECT scope, target FROM ${table} ORDER BY scope, target`).all()
        .map(row => ({ scope: row.scope, target: row.target }));
      return { hidden: rows('hidden'), erased: rows('erased') };
    } finally {
      db.close();
    }
  } finally {
    ring.masterKey.fill(0);
    for (const key of ring.keys.values()) key.fill(0);
  }
}

/** TEST ONLY: append one event under `me`/`system` (key `keyId`) straight through the vault writer. */
function appendSystemEvent(vaultDir, keyId, { kind, body }) {
  const id = vaultIdOf(vaultDir);
  const unlocked = decodeKeyring(readFileSync(join(vaultDir, 'keyring', 'keyring.json')), credential, id);
  const writer = VaultWriter.open(vaultDir, unlocked);
  try {
    writer.appendBatch([{ type: 'event', keyId, event: {
      ts: '2026-12-03T00:00:00Z', kind, profile: 'me', collection: 'system', sensitivity: 'personal', body,
    } }]);
  } finally {
    writer.release();
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
}

function lastEvent(vaultDir) {
  const { events } = vaultRecords(vaultDir);
  return events.at(-1).seq;
}

test('P-2b gate 1: redacting one item hides it, the other item of the collection stays, verify passes, rebuild = incremental', async t => {
  const h = await redactionHome(t);
  const seq = await h.seqOf(WORDS.gone);
  const done = await h.ok([...redactArgv([seq]), '--json']);
  const out = JSON.parse(done.stdout);
  assert.deepEqual(out.redactions, [{ seq, hidden: true, removedFromIndex: true, keyDestroyed: 'not-yet', itemsHidden: 1 }]);
  assert.equal(out.itemsHiddenTotal, 1);
  assert.deepEqual(out.limits, REDACT_LIMITS.slice(1));
  assert.equal((await h.hits(WORDS.gone)).length, 0, 'the redacted item is no longer found');
  assert.equal((await h.hits(WORDS.kept)).length, 1, 'the other item of the same collection is still found');
  const verified = await runInline(h.dir, ['vault', 'verify', '--vault', h.home]);
  assert.equal(verified.code, 0, verified.stderr);
  const incremental = { gone: (await h.hits(WORDS.gone)).length, kept: (await h.hits(WORDS.kept)).map(hit => hit.itemId) };
  await h.ok(['index', 'rebuild']);
  const rebuilt = { gone: (await h.hits(WORDS.gone)).length, kept: (await h.hits(WORDS.kept)).map(hit => hit.itemId) };
  assert.deepEqual(rebuilt, incremental, 'a full rebuild shows the same result as the incremental path');
  // The text output: three state lines per seq (never one word), the total, and the fixed limits.
  const again = await h.ok(redactArgv([seq]));
  assert.match(again.stdout, new RegExp(`^Event ${seq}:\\n  Hidden: yes\\n  Removed from the index: yes\\n  Key destroyed: not yet `, 'u'));
  assert.match(again.stdout, /^Items hidden in total: 1$/mu);
  assert.ok(again.stdout.includes(REDACT_LIMITS.join('\n')));
  assert.doesNotMatch(again.stdout, /\bdeleted\b/iu);

  // R31-8: a SEPARATE fixture interrupted after step 1 (the event is durable, step 3 never ran). Search right away
  // (which may itself rebuild the index; only visibility is asserted) already hides the item and keeps the other one.
  const cut = await redactionHome(t);
  const cutSeq = await cut.seqOf(WORDS.gone);
  const hooks = { redactCheckpoint: at => { if (at === 'after-event') throw new Error('TEST ONLY crash after step 1'); } };
  const crashed = await cut.run(redactArgv([cutSeq]), { ...STDIN, hooks });
  assert.notEqual(crashed.code, 0);
  assert.equal((await cut.hits(WORDS.gone)).length, 0, 'search between step 1 and step 3 does not show the item');
  assert.equal((await cut.hits(WORDS.kept)).length, 1);
});

test('P-2b gate 2: re-import of redacted bytes is refused for (a) the same archive, (b) a renamed path, (c) a different collection', async t => {
  const h = await redactionHome(t);
  const vaultDir = join(h.home, 'vault');
  const seq = await h.seqOf(WORDS.gone);
  await h.ok(redactArgv([seq]));
  const blobsBefore = vaultRecords(vaultDir).blobs.length;
  const keysBefore = keyStates(h.home);

  // (a) The same archive. The tombstone check runs FIRST, so the redacted item counts as itemsRefusedRedacted and NOT
  // as itemsAlreadyPresent (the kept item is the only one already present).
  const same = await h.importJson(['import', h.archive]);
  assert.deepEqual([same.itemsAdded, same.itemsAlreadyPresent, same.itemsRefusedRedacted, same.itemsSkipped], [0, 1, 1, 0]);
  const text = await h.ok(['import', h.archive]);
  assert.match(text.stdout, /^Refused because an identical item was redacted earlier: 1\.$/mu);

  // (b) The same bytes under another archive name and mbox path: counted as itemsRefusedRedacted; no new blob.
  const renamed = await mailArchive(h.dir, 'renamed-export.zip', [h.goneMessage], 'Takeout/Mail/Renamed folder.mbox');
  const second = await h.importJson(['import', renamed]);
  assert.deepEqual([second.itemsAdded, second.itemsAlreadyPresent, second.itemsRefusedRedacted], [0, 0, 1]);
  assert.equal(vaultRecords(vaultDir).blobs.length, blobsBefore, 'no new blob was written');

  // (c) The same bytes into a different collection: counted as itemsRefusedRedacted; no new blob and no new key.
  const elsewhere = await h.importJson(['import', renamed, '--collection', 'me/test-only-elsewhere']);
  assert.deepEqual([elsewhere.itemsAdded, elsewhere.itemsRefusedRedacted, elsewhere.collectionsCreated], [0, 1, 0]);
  assert.equal(vaultRecords(vaultDir).blobs.length, blobsBefore, 'no new blob was written');
  assert.deepEqual(keyStates(h.home), keysBefore, 'no new key was created');
  assert.equal((await h.hits(WORDS.gone)).length, 0);
});

test('P-2b gate 3: the importer HMAC equals the index (projectBlob) HMAC and the event tombstone on a multi-frame item', async t => {
  // About 1.5 MiB of body: the stored item spans two 1 MiB frames. Hex lines from a fixed seed, so the archive does not
  // compress like a zip bomb (the importer's expansion limit) and the test stays deterministic.
  const filler = Array.from({ length: 20_000 }, (_, i) => createHash('sha256').update(`test-only-${i}`).digest('hex')
    + createHash('sha256').update(`test-only-b-${i}`).digest('hex').slice(0, 12)).join('\r\n');
  const h = await redactionHome(t, { goneBody: `Gone text ${WORDS.gone}.\r\n${filler}` });
  const vaultDir = join(h.home, 'vault');
  const id = vaultIdOf(vaultDir);
  const seq = await h.seqOf(WORDS.gone);
  await h.ok(redactArgv([seq]));
  const { events } = vaultRecords(vaultDir);
  const target = events.find(event => event.seq === seq);
  const redaction = events.find(event => event.kind === 'redaction.applied');
  assert.deepEqual(Object.keys(redaction.body).sort(), ['target_ref', 'tombstone'], 'the pinned case (i) body');
  assert.equal(redaction.body.target_ref, seq);
  const unlocked = decodeKeyring(readFileSync(join(vaultDir, 'keyring', 'keyring.json')), credential, id);
  // A-53: the tombstone key takes the unlocked keyring (it derives from the signing seed).
  const tomb = tombstoneKey(unlocked);
  const source = openVaultReplay(vaultDir, credential);
  try {
    let location;
    for (const entry of source.replay()) {
      if (entry.type === 'blob' && entry.keyId === target.keyId && entry.blobId === target.body.blob) location = entry.location;
    }
    assert.ok(location, 'the original is still in the vault (until P-2c)');
    const frames = [...source.streamBlob(location)].map(frame => Buffer.from(frame));
    assert.ok(frames.length > 1, `the item spans more than one frame (${frames.length})`);
    const plaintext = Buffer.concat(frames);
    assert.ok(plaintext.length > 1024 * 1024);
    const importerDigest = tombstoneDigest(tomb, plaintext);
    assert.equal(importerDigest, blobTombstone(source, location, tomb), 'importer HMAC = projectBlob HMAC');
    assert.equal(importerDigest, redaction.body.tombstone, 'importer HMAC = the redaction event tombstone');
  } finally {
    source.close();
    tomb.fill(0);
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
  // And end to end: the real importer refuses the large item.
  const again = await h.importJson(['import', h.archive]);
  assert.equal(again.itemsRefusedRedacted, 1);
  assert.equal((await h.hits(WORDS.gone)).length, 0);
});

test('P-2b gate 4: identical bytes in two collections are both hidden by one redaction, and the count says so', async t => {
  const h = await redactionHome(t);
  await h.ok(['import', h.archive, '--collection', 'me/test-only-copy']);
  const before = await h.hits(WORDS.gone);
  assert.equal(before.length, 2, 'the same bytes are stored in two collections');
  const out = JSON.parse((await h.ok([...redactArgv([before[0].eventSeq]), '--json'])).stdout);
  assert.equal(out.redactions[0].itemsHidden, 2);
  assert.equal(out.itemsHiddenTotal, 2);
  assert.equal((await h.hits(WORDS.gone)).length, 0, 'both copies are hidden');
  assert.equal((await h.hits(WORDS.kept)).length, 2, 'the other item stays in both collections');
  const [first, second] = before.map(hit => hit.eventSeq);
  const text = await h.ok(['redact', 'status', String(first)]);
  assert.match(text.stdout, /^  Items hidden: 2$/mu, 'the status of the redaction reports both copies');
  assert.match(text.stdout, /^  Hidden: yes$/mu, 'the target itself: hidden, with no "same bytes" reason');
  // F1: the second copy was never a target, but the shared tombstone hides it; its status says so, with the reason.
  const firstJson = JSON.parse((await h.ok(['redact', 'status', String(first), '--json'])).stdout);
  assert.deepEqual(firstJson, { seq: first, hidden: true, removedFromIndex: true, keyDestroyed: 'not-yet', itemsHidden: 2 });
  const secondJson = JSON.parse((await h.ok(['redact', 'status', String(second), '--json'])).stdout);
  assert.deepEqual(secondJson, {
    seq: second, hidden: true, removedFromIndex: true, keyDestroyed: 'not-yet', itemsHidden: 2, sameBytesAs: first,
  });
  const secondText = await h.ok(['redact', 'status', String(second)]);
  assert.match(secondText.stdout, new RegExp(`^  Hidden: yes \\(same bytes as redacted event ${first}\\)$`, 'mu'));
  assert.match(secondText.stdout, /^  Removed from the index: yes$/mu);
});

test('P-2b gate 5: after a redaction the word is absent from every index file (database, WAL, journal); old index key retired', async t => {
  const h = await redactionHome(t);
  const vaultDir = join(h.home, 'vault');
  const id = vaultIdOf(vaultDir);
  const seq = await h.seqOf(WORDS.gone);
  // An unencrypted index (test-only policy), so the bytes on disk can be searched.
  const plain = join(h.dir, 'plain-index');
  mkdirSync(plain);
  const options = {
    directory: plain, vaultDirectory: vaultDir, credential,
    policy: { adapter: 'plain', allowPlain: true, checkDiskEncryption: () => true },
    projection: await loadProjection(),
  };
  rebuildIndex(options);
  const marker = Buffer.from(WORDS.gone, 'utf8');
  const holding = () => filesUnder(plain).filter(file => readFileSync(file).includes(marker));
  assert.ok(holding().length > 0, 'the word is on disk before the redaction (the check can see it)');
  const old = readIndexGeneration(plain, id).active;
  assert.ok(old);
  const result = redactEvents(vaultDir, credential, [seq], {
    index: { generation: () => readIndexGeneration(plain, id), ensure: isCurrent => rebuildIndexUnlessCurrent(options, isCurrent) },
  });
  // A second index folder beside the CLI's own means two active index keys, so the derived `removedFromIndex` stays
  // false by design (it requires no other active index key). This gate checks this folder directly.
  assert.equal(result.rebuiltIndex, true);
  assert.equal(result.appendedEvents, 1);
  assert.deepEqual(holding(), [], 'no index file (database, WAL, journal) holds the word');
  const now = readIndexGeneration(plain, id);
  assert.notEqual(now.active, old, 'a new generation');
  assert.deepEqual([now.staged, now.retiring], [null, null]);
  assert.ok(now.lastSeq >= result.redactions[0].eventSeq, 'the generation covers the redaction event');
  assert.equal(filesUnder(plain).some(file => file.includes(old)), false, 'the old generation files are removed');
  const unlocked = decodeKeyring(readFileSync(join(vaultDir, 'keyring', 'keyring.json')), credential, id);
  try {
    assert.equal(unlocked.keyring.keys.find(entry => entry.key_id === old)?.state, 'destroyed', 'the old index key is retired');
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
  assert.equal(searchIndex(options, WORDS.kept, {}).length, 1, 'the other item stays searchable');

  // R31-3: a custom collection name erased (key destroyed) and its binding redacted is in no file of this unencrypted
  // index and in neither decrypted withdrawal table.
  const CUSTOM = 'partner/test-only-custom-brassolune';
  await h.ok(['profile', 'add', 'partner']);
  await h.ok(['consent', 'record', 'partner', '--basis', 'exported-by-them']);
  const partnerArchive = await mailArchive(h.dir, 'partner.zip', [message(4001, 'Partner', `Partner text ${WORDS.partner}.`)]);
  await h.ok(['import', partnerArchive, '--profile', 'partner', '--collection', CUSTOM]);
  updateIndex(options);
  const name = Buffer.from(CUSTOM, 'utf8');
  assert.ok(JSON.stringify(withdrawalRows(plain, vaultDir, { plain: true })).includes(CUSTOM) === false);
  await h.ok(['collection', 'erase', CUSTOM, '--confirm', CUSTOM]);
  const bindingSeq = JSON.parse((await h.ok(['redact', 'candidates', 'partner', '--reveal', '--json'])).stdout).candidates
    .find(c => c.collection === CUSTOM).seq;
  redactEvents(vaultDir, credential, [bindingSeq], {
    index: { generation: () => readIndexGeneration(plain, id), ensure: isCurrent => rebuildIndexUnlessCurrent(options, isCurrent) },
  });
  const rows = withdrawalRows(plain, vaultDir, { plain: true });
  assert.equal(JSON.stringify(rows).includes(CUSTOM), false, 'the custom name is in neither withdrawal table');
  assert.deepEqual(filesUnder(plain).filter(file => readFileSync(file).includes(name)), [],
    'no index file (database, WAL, journal) holds the custom name');
});

test('P-2b gate 6: a restore from a copy sealed before the redaction keeps the item hidden and still refuses its import', async t => {
  const h = await redactionHome(t);
  const vaultDir = join(h.home, 'vault');
  const seq = await h.seqOf(WORDS.gone);
  const drive = join(h.dir, 'drive');
  mkdirSync(drive);
  const hooks = { secondCopyProbe: () => ({ type: 'ntfs', method: 'injected' }) };
  for (const argv of [['vault', 'copy', 'init', drive, '--label', 'test-copy'], ['vault', 'seal', drive]]) {
    const done = await h.run(argv, { ...STDIN, hooks });
    assert.equal(done.code, 0, done.stderr);
  }
  await h.ok(redactArgv([seq]));
  // R31-2 (the P-2a gate 4 way): an EMPTY restore home whose vault is built from the copy's sealed files and keyring,
  // plus the working open segment (the redaction event is there). No index: it is rebuilt from the restored vault.
  const restoreHome = join(h.dir, 'restore-home');
  const restoredVault = join(restoreHome, 'vault');
  mkdirSync(restoredVault, { recursive: true });
  for (const name of ['VAULT.json', 'HEAD.json', 'segments', 'keyring']) {
    cpSync(join(drive, name), join(restoredVault, name), { recursive: true });
  }
  cpSync(join(vaultDir, 'open'), join(restoredVault, 'open'), { recursive: true });
  // A sealed copy's folders are read-only on POSIX and cpSync keeps that mode. Every restored folder is made
  // owner-writable (0700) BEFORE anything writes to it (the rebuild stages an index key, the import appends). Doing
  // this for users belongs to a real restore command (follow-up PF-1, P-4); the scratch teardown restores write bits
  // before it removes the tree (`makeWritableTree`), so cleanup cannot fail on Linux.
  const writable = dir => {
    chmodSync(dir, 0o700);
    for (const entry of readdirSync(dir, { withFileTypes: true })) if (entry.isDirectory()) writable(join(dir, entry.name));
  };
  writable(restoreHome);
  const restored = { directory: join(h.dir, 'restore-index'), vaultDirectory: restoredVault, credential, projection: await loadProjection() };
  rebuildIndex(restored);
  assert.equal(searchIndex(restored, WORDS.gone, {}).length, 0, 'the item stays hidden after the restore');
  assert.equal(searchIndex(restored, WORDS.kept, {}).length, 1, 'the other item is restored');
  const runRestored = argv => runInline(h.dir, [...argv, '--vault', restoreHome, '--passphrase-stdin', '--json'], STDIN);
  const imported = await runRestored(['import', h.archive]);
  assert.equal(imported.code, 0, imported.stderr);
  assert.equal(JSON.parse(imported.stdout).itemsRefusedRedacted, 1, 'an import from the restored state is still refused');
  const found = await runRestored(['search', WORDS.gone]);
  assert.equal(JSON.parse(found.stdout).results.length, 0);
});

test('P-2b gate 7: after erasing partner, its consent record and custom binding can be redacted (seqs from redact candidates); a live profile\'s cannot', async t => {
  const h = await redactionHome(t);
  const vaultDir = join(h.home, 'vault');
  const NOTE = 'TEST ONLY consent note qorvanthel';
  const CUSTOM = 'partner/test-only-custom-zephyrine';
  await h.ok(['profile', 'add', 'partner']);
  await h.ok(['profile', 'add', 'other']);
  await h.ok(['consent', 'record', 'partner', '--basis', 'exported-by-them', '--note', NOTE]);
  await h.ok(['consent', 'record', 'other', '--basis', 'exported-by-them']);
  const partnerArchive = await mailArchive(h.dir, 'partner.zip', [message(4001, 'Partner', `Partner text ${WORDS.partner}.`)]);
  await h.ok(['import', partnerArchive, '--profile', 'partner', '--collection', CUSTOM]);
  const candidates = async (profile, extra = ['--reveal']) =>
    JSON.parse((await h.ok(['redact', 'candidates', profile, ...extra, '--json'])).stdout);

  // F2: a live subject lists nothing, and says so.
  assert.deepEqual(await candidates('partner'), { profile: 'partner', erased: false, candidates: [] });
  const liveText = await h.ok(['redact', 'candidates', 'partner']);
  assert.equal(liveText.stdout, 'Nothing to redact: partner is not erased and has no erased collection.\n');

  // Erase only the custom collection: its binding is listed; the consent record is not (partner is still live), and
  // redacting the consent record is refused.
  await h.ok(['collection', 'erase', CUSTOM, '--confirm', CUSTOM]);
  const afterCollection = await candidates('partner');
  assert.equal(afterCollection.erased, true);
  assert.deepEqual(afterCollection.candidates.map(c => [c.kind, c.collection]), [['collection.created', CUSTOM]]);
  const bindingSeq = afterCollection.candidates[0].seq;
  const consentSeq = JSON.parse((await h.ok(['consent', 'list', '--json'])).stdout).consents.find(c => c.profile === 'partner').eventSeq;
  const early = await h.run(redactArgv([consentSeq]));
  assert.equal(early.code, 2);
  assert.equal(early.stderr, `backthought: ${REDACT_REFUSALS['subject-not-erased']} [REDACT_NOT_ALLOWED]\n`);

  // Erase partner: now the consent record is listed too (vault order), never with its note.
  await h.ok(['profile', 'erase', 'partner', '--confirm', 'partner']);
  const listedJson = await candidates('partner');
  assert.deepEqual(listedJson, {
    profile: 'partner', erased: true,
    candidates: [
      { seq: consentSeq, kind: 'consent.recorded' },
      { seq: bindingSeq, kind: 'collection.created', collection: CUSTOM },
    ],
  });
  const hiddenNames = await candidates('partner', []);
  assert.deepEqual(hiddenNames.candidates[1], { seq: bindingSeq, kind: 'collection.created', collectionNameHidden: true });
  const listedText = await h.ok(['redact', 'candidates', 'partner']);
  assert.ok(!listedText.stdout.includes(NOTE) && !listedText.stdout.includes(CUSTOM), 'no note; no custom name without --reveal');
  assert.match(listedText.stdout, new RegExp(`^event ${consentSeq}  consent\.recorded  consent record$`, 'mu'));
  const stateBefore = loadVaultProfileState(vaultDir, credential);
  const traces = state => JSON.stringify({
    history: state.consentHistory, consents: [...state.consents.values()], collections: [...state.collections.keys()],
  });
  assert.ok(traces(stateBefore).includes(CUSTOM) || traces(stateBefore).includes(NOTE),
    'the erasure alone leaves a trace of the consent record or the custom name in the replay (the reason for case ii)');

  const seqs = listedJson.candidates.map(c => c.seq);
  const out = JSON.parse((await h.ok([...redactArgv(seqs), '--json'])).stdout);
  assert.deepEqual(out.redactions.map(r => [r.seq, r.hidden, r.removedFromIndex, r.keyDestroyed, r.itemsHidden]),
    [[consentSeq, true, true, 'not-yet', 0], [bindingSeq, true, true, 'not-yet', 0]]);
  // R31-10: record targets get their own fixed disclosure; no byte-based re-import refusal is promised (both formats).
  assert.deepEqual(out.limits, REDACT_RECORD_LIMITS.slice(1));
  assert.equal(JSON.stringify(out.limits).includes('tombstone'), false);
  const recordText = await h.ok(redactArgv(seqs));
  assert.ok(recordText.stdout.includes(REDACT_RECORD_LIMITS.join('\n')));
  assert.equal(recordText.stdout.includes(REDACT_LIMITS[2]), false, 'no promise that the same bytes are refused');
  assert.equal(recordText.stdout.includes('tombstone'), false);
  const redactions = vaultRecords(vaultDir).events.filter(e => e.kind === 'redaction.applied');
  assert.deepEqual(redactions.map(e => e.body), [{ target_ref: consentSeq }, { target_ref: bindingSeq }], 'the pinned case (ii) body');
  const stateAfter = loadVaultProfileState(vaultDir, credential);
  assert.equal(stateAfter.consentHistory.some(c => c.eventSeq === consentSeq), false, 'the consent record is gone from the replay');
  assert.equal(stateAfter.collections.has(CUSTOM), false, 'the custom binding is gone from the replay');
  assert.ok(!traces(stateAfter).includes(CUSTOM) && !traces(stateAfter).includes(NOTE), 'no trace of either is left');
  const listed = await h.ok(['consent', 'list', '--reveal', '--json']);
  assert.ok(!listed.stdout.includes(NOTE));
  const collections = await h.ok(['collection', 'list', '--reveal', '--json']);
  assert.ok(!collections.stdout.includes(CUSTOM));
  // R31-3: after the erasure (key destroyed) and the binding redaction, the new generation hides the erased collection
  // by key ID only: its custom name is in neither decrypted table.
  const rows = withdrawalRows(join(h.home, 'index'), vaultDir);
  assert.equal(JSON.stringify(rows).includes(CUSTOM), false, 'the custom name is in neither the hidden nor the erased table');
  assert.equal(JSON.stringify(rows).includes('test-only-custom-zephyrine'), false);
  assert.ok(rows.hidden.some(row => row.scope === 'key') && rows.erased.some(row => row.scope === 'key'),
    'the erased collection is hidden and blocked by its key ID');
  assert.deepEqual((await candidates('partner')).candidates, [], 'nothing is left to redact');
  assert.equal((await h.ok(['redact', 'candidates', 'partner'])).stdout, 'Nothing left to redact for partner.\n');

  // A live profile's consent record: refused, and the live profile lists nothing.
  const otherSeq = JSON.parse((await h.ok(['consent', 'list', '--json'])).stdout).consents.find(c => c.profile === 'other').eventSeq;
  assert.deepEqual((await candidates('other')).candidates, []);
  const live = await h.run(redactArgv([otherSeq]));
  assert.equal(live.code, 2);
  assert.match(live.stderr, /\[REDACT_NOT_ALLOWED\]\n$/u);
  assert.ok(live.stderr.includes(REDACT_REFUSALS['subject-not-erased']));
});

/** R31-8: the visible and recorded state of a redaction home, without vault-specific bytes (keys, tombstones). */
async function finalState(h, seq) {
  const vaultDir = join(h.home, 'vault');
  const { events } = vaultRecords(vaultDir);
  const { staged, retiring, lastSeq } = readIndexGeneration(join(h.home, 'index'), vaultIdOf(vaultDir));
  return {
    gone: (await h.hits(WORDS.gone)).map(hit => hit.eventSeq),
    kept: (await h.hits(WORDS.kept)).map(hit => hit.eventSeq),
    status: JSON.parse((await h.ok(['redact', 'status', String(seq), '--json'])).stdout),
    kinds: events.map(e => e.kind),
    redactions: events.filter(e => e.kind === 'redaction.applied')
      .map(e => ({ seq: e.seq, keys: Object.keys(e.body).sort(), target: e.body.target_ref })),
    generation: { staged, retiring, lastSeq },
  };
}

test('P-2b gate 8: a crash after step 1 (and inside the rebuild) resumes on the next run; a further run is a no-op', async t => {
  // R31-8: an uninterrupted control fixture gives the final state every resumed run must reach.
  const control = await redactionHome(t);
  const controlSeq = await control.seqOf(WORDS.gone);
  await control.ok(redactArgv([controlSeq]));
  const expected = await finalState(control, controlSeq);
  for (const point of ['after-event', 'index-before-publish']) {
    const h = await redactionHome(t);
    const vaultDir = join(h.home, 'vault');
    const seq = await h.seqOf(WORDS.gone);
    assert.equal(seq, controlSeq, 'the same synthetic history gives the same sequence numbers');
    const hooks = { redactCheckpoint: at => { if (at === point) throw new Error(`TEST ONLY crash at ${at}`); } };
    const crashed = await h.run(redactArgv([seq]), { ...STDIN, hooks });
    assert.notEqual(crashed.code, 0, `${point}: the command stops`);
    const afterCrash = lastEvent(vaultDir);
    const status = JSON.parse((await h.ok(['redact', 'status', String(seq), '--json'])).stdout);
    assert.deepEqual([status.hidden, status.removedFromIndex, status.keyDestroyed], [true, false, 'not-yet'],
      `${point}: step 1 is durable, the index is not yet rebuilt`);
    const resumed = JSON.parse((await h.ok([...redactArgv([seq]), '--json'])).stdout);
    assert.deepEqual([resumed.redactions[0].hidden, resumed.redactions[0].removedFromIndex], [true, true]);
    assert.equal(lastEvent(vaultDir), afterCrash, `${point}: the resume appends no second redaction event`);
    assert.equal(vaultRecords(vaultDir).events.filter(e => e.kind === 'redaction.applied').length, 1);
    assert.deepEqual(await finalState(h, seq), expected, `${point}: the resumed state equals the uninterrupted control`);
    const snapshot = vaultSnapshot(vaultDir);
    const generation = readIndexGeneration(join(h.home, 'index'), vaultIdOf(vaultDir)).active;
    await h.ok(redactArgv([seq]));
    assert.deepEqual(vaultSnapshot(vaultDir), snapshot, `${point}: a further run writes nothing to the vault`);
    assert.equal(readIndexGeneration(join(h.home, 'index'), vaultIdOf(vaultDir)).active, generation, 'and does not rebuild');
  }
});

test('P-2b gate 9: every refusal reason; a batch with one bad seq writes nothing', async t => {
  const h = await redactionHome(t);
  const vaultDir = join(h.home, 'vault');
  await h.ok(['profile', 'add', 'partner']);
  await h.ok(['consent', 'record', 'partner', '--basis', 'exported-by-them']);
  const partnerArchive = await mailArchive(h.dir, 'partner.zip', [message(4001, 'Partner', `Partner text ${WORDS.partner}.`)]);
  await h.ok(['import', partnerArchive, '--profile', 'partner']);
  const partnerSeq = await h.seqOf(WORDS.partner);
  const goneSeq = await h.seqOf(WORDS.gone);
  const keptSeq = await h.seqOf(WORDS.kept);
  const consentSeq = JSON.parse((await h.ok(['consent', 'list', '--json'])).stdout).consents[0].eventSeq;
  await h.ok(redactArgv([goneSeq]));
  await h.ok(['collection', 'erase', 'partner/google-takeout/mail/2023', '--confirm', 'partner/google-takeout/mail/2023']);
  // R31-4: a `consent.withdrawn` event too (no CLI command writes one yet; appended under me/system like the others).
  const systemKey = vaultRecords(vaultDir).events.find(e => e.kind === 'consent.recorded').keyId;
  appendSystemEvent(vaultDir, systemKey, { kind: 'consent.withdrawn', body: { profile: 'partner' } });
  await h.hits(WORDS.kept); // bring the index up to date before the snapshot below
  const events = vaultRecords(vaultDir).events;
  const redactionSeq = events.find(e => e.kind === 'redaction.applied').seq;
  const destroyedSeq = events.find(e => e.kind === 'key.destroyed').seq;
  const withdrawnSeq = events.find(e => e.kind === 'consent.withdrawn').seq;
  const profileSeq = events.find(e => e.kind === 'profile.created').seq;
  const cases = [
    ['unknown-seq', 999_999],
    ['withdrawal-event', redactionSeq],
    ['withdrawal-event', destroyedSeq],
    ['withdrawal-event', withdrawnSeq],
    ['key-destroyed', partnerSeq],
    ['subject-not-erased', consentSeq],
    ['not-redactable', profileSeq],
  ];
  const snapshot = vaultSnapshot(vaultDir);
  for (const [reason, seq] of cases) {
    const refused = await h.run(redactArgv([seq]));
    assert.equal(refused.code, 2, `${reason}: ${refused.stderr}`);
    assert.equal(refused.stderr, `backthought: ${REDACT_REFUSALS[reason]} [REDACT_NOT_ALLOWED]\n`, reason);
    assert.ok(!refused.stderr.includes(String(seq)), `${reason}: the seq is not echoed`);
  }
  // A batch with one good and one bad seq: the whole batch is refused before anything is written.
  const batch = await h.run(redactArgv([keptSeq, 999_999]));
  assert.equal(batch.code, 2);
  assert.match(batch.stderr, /\[REDACT_NOT_ALLOWED\]\n$/u);
  assert.deepEqual(vaultSnapshot(vaultDir), snapshot, 'no refused redaction changed any vault file');
  assert.equal((await h.hits(WORDS.kept)).length, 1, 'the good seq of the refused batch is still found');
  // Usage errors (no key read): a missing or different --confirm.
  for (const argv of [['redact', String(keptSeq)], ['redact', String(keptSeq), '--confirm', String(goneSeq)]]) {
    const bad = await h.run(argv);
    assert.equal(bad.code, 1);
    assert.equal(bad.kdf, 0, 'a usage error runs no KDF');
    assert.match(bad.stderr, /\[USAGE\]\n$/u);
  }
  assert.deepEqual(vaultSnapshot(vaultDir), snapshot);
});

/** R31-1: replace the vault history of `home` (sealed segments, HEAD, open segment) with `from`'s; keep its keyring and index. */
function restoreHistoryUnder(home, from) {
  const vaultDir = join(home, 'vault');
  makeWritableTree(vaultDir);
  for (const name of ['HEAD.json', 'segments', 'open']) {
    rmSync(join(vaultDir, name), { recursive: true, force: true });
    cpSync(join(from, 'vault', name), join(vaultDir, name), { recursive: true });
  }
}

/** R31-1 (R32-8): seal the open segment of `h` into `segments/<n>/` through a second copy (a non-genesis chain position). */
async function sealOpenSegment(h) {
  const drive = join(h.dir, 'drive');
  mkdirSync(drive);
  const hooks = { secondCopyProbe: () => ({ type: 'ntfs', method: 'injected' }) };
  for (const argv of [['vault', 'copy', 'init', drive, '--label', 'test-copy'], ['vault', 'seal', drive]]) {
    const done = await h.run(argv, { ...STDIN, hooks });
    assert.equal(done.code, 0, done.stderr);
  }
  assert.ok(readdirSync(join(h.home, 'vault', 'segments')).length > 0, 'the common history is sealed');
}

/**
 * R31-1, R32-8: two equal-size histories. One indexed home; with `seal` (the default) its common history is sealed
 * first, so the fork point is a non-genesis chain position. Home B is forked from it, then A and B each redact a
 * DIFFERENT item: both histories end at the same sequence with the same stream sizes. `restoredCase(name)` starts from
 * home A's state (its keyring and index) with home B's vault history restored under it.
 */
async function equalSizeHistories(t, { seal = true, prepare } = {}) {
  const h = await redactionHome(t);
  await prepare?.(h);
  const goneSeq = await h.seqOf(WORDS.gone);
  const keptSeq = await h.seqOf(WORDS.kept);
  assert.equal(String(goneSeq).length, String(keptSeq).length, 'same digit count: the two redaction events have the same size');
  if (seal) await sealOpenSegment(h);
  // Fork two homes from one state; each redacts a DIFFERENT item.
  const homeA = h.home;
  const homeB = join(h.dir, 'home-b');
  cpSync(homeA, homeB, { recursive: true });
  await h.ok(redactArgv([goneSeq]));
  const runB = argv => runInline(h.dir, [...argv, '--vault', homeB, '--passphrase-stdin', '--json'], STDIN);
  const redactedB = await runB(redactArgv([keptSeq]));
  assert.equal(redactedB.code, 0, redactedB.stderr);
  const sizes = home => readdirSync(join(home, 'vault', 'open')).map(name => [name, readFileSync(join(home, 'vault', 'open', name)).length]);
  assert.deepEqual(sizes(homeB), sizes(homeA), 'both histories end at the same sequence with the same stream sizes');
  const snapshotA = join(h.dir, 'snapshot-a');
  cpSync(homeA, snapshotA, { recursive: true });
  // Each check starts from home A's state (its keyring and index) with home B's vault history restored under it.
  const restoredCase = name => {
    const home = join(h.dir, name);
    cpSync(snapshotA, home, { recursive: true });
    restoreHistoryUnder(home, homeB);
    const run = argv => runInline(h.dir, [...argv, '--vault', home, '--passphrase-stdin', '--json'], STDIN);
    return { home, run, vaultDir: join(home, 'vault'), activeOf: () => readIndexGeneration(join(home, 'index'), vaultIdOf(join(home, 'vault'))).active };
  };
  return { h, goneSeq, keptSeq, homeB, restoredCase };
}

test('R31-1: an index of one history is never reused for another history with the same sequence and sizes', async t => {
  // R32-8: the common history is sealed before the fork (non-genesis chain position).
  const { h, keptSeq, restoredCase } = await equalSizeHistories(t);
  assert.ok(readdirSync(join(h.home, 'vault', 'segments')).length > 0);

  const searchCase = restoredCase('restored-search');
  const found = await searchCase.run(['search', WORDS.kept]);
  assert.equal(found.code, 0, found.stderr);
  assert.equal(JSON.parse(found.stdout).results.length, 0, 'search does not return B\'s redacted item');
  const visible = await searchCase.run(['search', WORDS.gone]);
  assert.equal(JSON.parse(visible.stdout).results.length, 1, 'B never redacted A\'s item: it is visible in B\'s history');

  const importCase = restoredCase('restored-import');
  const imported = await importCase.run(['import', h.archive]);
  assert.equal(imported.code, 0, imported.stderr);
  const summary = JSON.parse(imported.stdout);
  assert.deepEqual([summary.itemsAdded, summary.itemsRefusedRedacted], [0, 1], 'import refuses B\'s redacted bytes');

  const retryCase = restoredCase('restored-retry');
  const before = retryCase.activeOf();
  const retried = await retryCase.run(redactArgv([keptSeq]));
  assert.equal(retried.code, 0, retried.stderr);
  assert.equal(JSON.parse(retried.stdout).redactions[0].removedFromIndex, true);
  assert.notEqual(retryCase.activeOf(), before, 'step 3 is reported done only after a rebuild happened');
  const after = await retryCase.run(['search', WORDS.kept]);
  assert.equal(JSON.parse(after.stdout).results.length, 0);
});

test('R31-1: the same holds when the two histories fork at genesis (nothing sealed)', async t => {
  const { restoredCase } = await equalSizeHistories(t, { seal: false });
  const searchCase = restoredCase('restored-search-genesis');
  const found = await searchCase.run(['search', WORDS.kept]);
  assert.equal(found.code, 0, found.stderr);
  assert.equal(JSON.parse(found.stdout).results.length, 0);
  assert.equal(JSON.parse((await searchCase.run(['search', WORDS.gone])).stdout).results.length, 1);
});

test('R31-1: a normal append after indexing keeps the incremental path (no rebuild)', async t => {
  const h = await redactionHome(t);
  const indexDir = join(h.home, 'index');
  const vaultDir = join(h.home, 'vault');
  const active = readIndexGeneration(indexDir, vaultIdOf(vaultDir)).active;
  assert.ok(active);
  const extra = await mailArchive(h.dir, 'extra.zip', [message(3003, 'Owner extra', 'Extra text quindarvel.')], 'Takeout/Mail/Extra.mbox');
  await h.ok(['import', extra]);
  assert.equal((await h.hits('quindarvel')).length, 1, 'the appended item is found');
  assert.equal(readIndexGeneration(indexDir, vaultIdOf(vaultDir)).active, active, 'the same generation: incremental, not rebuilt');
  // The indexed open streams are sealed into segments/<n>/ (a second-copy seal): the manifest chain covers the recorded
  // prefix, so the next update is still incremental.
  const drive = join(h.dir, 'drive');
  mkdirSync(drive);
  const hooks = { secondCopyProbe: () => ({ type: 'ntfs', method: 'injected' }) };
  for (const argv of [['vault', 'copy', 'init', drive, '--label', 'test-copy'], ['vault', 'seal', drive]]) {
    const done = await h.run(argv, { ...STDIN, hooks });
    assert.equal(done.code, 0, done.stderr);
  }
  assert.ok(readdirSync(join(vaultDir, 'segments')).length > 0, 'the open segment was sealed');
  const later = await mailArchive(h.dir, 'later.zip', [message(3004, 'Owner later', 'Later text vemborquil.')], 'Takeout/Mail/Later.mbox');
  await h.ok(['import', later]);
  assert.equal((await h.hits('vemborquil')).length, 1);
  assert.equal((await h.hits('quindarvel')).length, 1);
  assert.equal(readIndexGeneration(indexDir, vaultIdOf(vaultDir)).active, active, 'still the same generation after the seal');
});

test('R31-5: between erase steps 1 and 2 the item key is still active, so the item can be redacted; its tombstone then blocks the bytes elsewhere', async t => {
  const h = await redactionHome(t);
  const COLLECTION = 'partner/google-takeout/mail/2023';
  await h.ok(['profile', 'add', 'partner']);
  await h.ok(['consent', 'record', 'partner', '--basis', 'exported-by-them']);
  const partnerArchive = await mailArchive(h.dir, 'partner.zip', [message(4001, 'Partner', `Partner text ${WORDS.partner}.`)]);
  await h.ok(['import', partnerArchive, '--profile', 'partner']);
  const partnerSeq = await h.seqOf(WORDS.partner);
  // The erasure stops after step 1: the key.destroyed event is durable, the collection key is still active.
  const hooks = { eraseCheckpoint: at => { if (at === 'after-event') throw new Error('TEST ONLY crash after step 1'); } };
  const stopped = await h.run(['collection', 'erase', COLLECTION, '--confirm', COLLECTION], { ...STDIN, hooks });
  assert.notEqual(stopped.code, 0);
  const status = JSON.parse((await h.ok(['erase', 'status', COLLECTION, '--json'])).stdout);
  assert.equal(status.hidden, true);
  assert.equal(status.keyDestroyed.onCopies, 0, 'step 2 has not run: the key is still active');
  // The redaction is accepted (the item's key is active), so its vault-wide tombstone is recorded.
  const redacted = JSON.parse((await h.ok([...redactArgv([partnerSeq]), '--json'])).stdout);
  assert.deepEqual([redacted.redactions[0].hidden, redacted.redactions[0].removedFromIndex], [true, true]);
  const redaction = vaultRecords(join(h.home, 'vault')).events.find(e => e.kind === 'redaction.applied');
  assert.deepEqual(Object.keys(redaction.body).sort(), ['target_ref', 'tombstone']);
  // The erasure completes; afterwards the same bytes are refused in another collection of another profile.
  await h.ok(['collection', 'erase', COLLECTION, '--confirm', COLLECTION]);
  const elsewhere = await h.importJson(['import', partnerArchive, '--collection', 'me/test-only-elsewhere']);
  assert.deepEqual([elsewhere.itemsAdded, elsewhere.itemsRefusedRedacted], [0, 1], 'the tombstone blocks the bytes elsewhere');
  assert.equal((await h.hits(WORDS.partner)).length, 0);
});

test('R31-4, R32-4: every batch on a vault with a torn open tail is refused recovery-needed and leaves every vault byte unchanged', async t => {
  const h = await redactionHome(t);
  const vaultDir = join(h.home, 'vault');
  const keptSeq = await h.seqOf(WORDS.kept);
  // A torn tail: the first bytes of a record header at the end of the last open events stream (an append that stopped).
  const openDir = join(vaultDir, 'open');
  const last = readdirSync(openDir).filter(name => name.startsWith('events-')).sort().at(-1);
  appendFileSync(join(openDir, last), Buffer.from('FVR'));
  const snapshot = vaultSnapshot(vaultDir);
  // R32-4: the incomplete tail is checked FIRST, before any eligibility check and before any writer opens, for every
  // batch: a batch with an unknown seq and a valid-only batch get the same reason, and nothing is repaired.
  for (const seqs of [[keptSeq, 999_999], [keptSeq]]) {
    const batch = await h.run(redactArgv(seqs));
    assert.equal(batch.code, 2, batch.stderr);
    assert.equal(batch.stderr, `backthought: ${REDACT_REFUSALS['recovery-needed']} [REDACT_NOT_ALLOWED]
`, `batch ${seqs.join(',')}`);
    assert.deepEqual(vaultSnapshot(vaultDir), snapshot, `batch ${seqs.join(',')}: read-only, the torn tail was not even repaired`);
  }
  // The guidance of the refusal works: `profile list` lets the vault writer repair the tail; then the redaction runs.
  await h.ok(['profile', 'list']);
  assert.notDeepEqual(vaultSnapshot(vaultDir), snapshot, 'the writer repaired the tail');
  const done = JSON.parse((await h.ok([...redactArgv([keptSeq]), '--json'])).stdout);
  assert.deepEqual([done.redactions[0].hidden, done.redactions[0].removedFromIndex], [true, true]);
  assert.equal((await h.hits(WORDS.kept)).length, 0);
});

test('R31-4: a vault that only the writer can recover is refused before anything is written', async t => {
  const h = await redactionHome(t);
  const vaultDir = join(h.home, 'vault');
  const keptSeq = await h.seqOf(WORDS.kept);
  // A pending HEAD (an interrupted seal) is a state the read-only replay cannot validate.
  cpSync(join(vaultDir, 'HEAD.json'), join(vaultDir, 'HEAD.json.pending'));
  const snapshot = vaultSnapshot(vaultDir);
  const refused = await h.run(redactArgv([keptSeq]));
  assert.equal(refused.code, 2, refused.stderr);
  assert.equal(refused.stderr, `backthought: ${REDACT_REFUSALS['recovery-needed']} [REDACT_NOT_ALLOWED]
`);
  assert.deepEqual(vaultSnapshot(vaultDir), snapshot);
});

test('R31-7: a 256-target batch of identical bytes counts each hidden item once', async t => {
  const h = await redactionHome(t);
  const shared = message(5001, 'Shared', 'Shared text trevalquine.');
  const archive = await mailArchive(h.dir, 'shared.zip', Array.from({ length: 256 }, () => shared), 'Takeout/Mail/Shared.mbox');
  await h.ok(['import', archive, '--collection', 'me/test-only-shared']);
  const found = JSON.parse((await h.ok(['search', 'trevalquine', '--limit', '500', '--json'])).stdout).results;
  assert.equal(found.length, 256, '256 items with identical bytes');
  const seqs = found.map(hit => hit.eventSeq).sort((a, b) => a - b);
  const out = JSON.parse((await h.ok([...redactArgv(seqs), '--json'])).stdout);
  assert.equal(out.redactions.length, 256);
  assert.ok(out.redactions.every(r => r.hidden === true && r.removedFromIndex === true && r.itemsHidden === 256));
  assert.equal(out.itemsHiddenTotal, 256, 'each matching event counted once for the whole batch');
  assert.equal(JSON.parse((await h.ok(['search', 'trevalquine', '--json'])).stdout).results.length, 0);
});

test('R31-10: the redaction disclosure follows the target kinds (items, records, or both)', () => {
  assert.deepEqual(redactLimitsFor(['item']), REDACT_LIMITS);
  assert.deepEqual(redactLimitsFor(['record', 'record']), REDACT_RECORD_LIMITS);
  assert.deepEqual(redactLimitsFor(['record', 'item']), [...REDACT_LIMITS, REDACT_MIXED_LIMIT]);
  assert.ok(REDACT_RECORD_LIMITS.every(line => !/refused at every later import|tombstone/u.test(line)));
});

/** R32-1: one extra message per history, same layout and sizes; only one word differs (same length). */
const WORDS_R32 = { a: 'brontheval', b: 'quistrafel' };

/**
 * R32-1: an indexed home with its common history sealed (non-genesis), saved as `base`; `homeB` is `base` plus archive
 * B imported. `caseHome(name)` is a fresh copy of `base`. `importAheadOfIndex` imports with the final index update
 * failing: the vault holds the new item and the lookup wrote its key, ahead of any index checkpoint.
 */
async function r32Fixture(t) {
  const h = await redactionHome(t);
  await sealOpenSegment(h);
  const archive = (name, word) => mailArchive(h.dir, name, [message(5001, 'Owner extra', `Extra text ${word}.`)], 'Takeout/Mail/Extra.mbox');
  const archA = await archive('extra-a.zip', WORDS_R32.a);
  const archB = await archive('extra-b.zip', WORDS_R32.b);
  const base = join(h.dir, 'base');
  cpSync(h.home, base, { recursive: true });
  const runIn = (home, argv, options = STDIN) => runInline(h.dir, [...argv, '--vault', home, '--passphrase-stdin'], options);
  const json = async (home, argv) => {
    const result = await runIn(home, [...argv, '--json']);
    assert.equal(result.code, 0, `${argv.join(' ')}: ${result.stderr}`);
    return JSON.parse(result.stdout);
  };
  const homeB = join(h.dir, 'home-b');
  cpSync(base, homeB, { recursive: true });
  assert.equal((await json(homeB, ['import', archB])).itemsAdded, 1);
  const caseHome = (name, from = base) => {
    const home = join(h.dir, name);
    cpSync(from, home, { recursive: true });
    return home;
  };
  const hits = async (home, word) => (await json(home, ['search', word])).results;
  const importAheadOfIndex = async (home, archivePath) => {
    const result = await runIn(home, ['import', archivePath], { ...STDIN, hooks: { failFinalIndexUpdate: true } });
    assert.notEqual(result.code, 0, 'the final index update failed (TEST ONLY hook)');
  };
  const openSizes = home => readdirSync(join(home, 'vault', 'open')).map(name => [name, readFileSync(join(home, 'vault', 'open', name)).length]);
  return { h, archA, archB, base, homeB, caseHome, json, hits, importAheadOfIndex, openSizes };
}

test('R32-1: a crash between the projection commit and the catalog commit never certifies the index for an equal-size other history', async t => {
  const f = await r32Fixture(t);
  const crashed = f.caseHome('crashed');
  await f.importAheadOfIndex(crashed, f.archA);
  const options = {
    directory: join(crashed, 'index'), vaultDirectory: join(crashed, 'vault'), credential, projection: await loadProjection(),
    afterProjectionCommit: () => { throw new Error('TEST ONLY crash after the projection commit'); },
  };
  assert.throws(() => updateIndex(options), /TEST ONLY crash after the projection commit/u);
  assert.deepEqual(f.openSizes(crashed), f.openSizes(f.homeB), 'A and B end at the same sequence with the same stream sizes');
  restoreHistoryUnder(crashed, f.homeB);

  // Each operation starts from the crashed state with B restored, and behaves exactly as for B (after a rebuild).
  const searched = f.caseHome('crashed-search', crashed);
  assert.equal((await f.hits(searched, WORDS_R32.b)).length, 1, 'B\'s item is found');
  assert.equal((await f.hits(searched, WORDS_R32.a)).length, 0, 'A\'s item is not: it is not in B');

  const imported = f.caseHome('crashed-import', crashed);
  const again = await f.json(imported, ['import', f.archB]);
  assert.deepEqual([again.itemsAdded, again.itemsAlreadyPresent], [0, 1], 'B item is already present');
  assert.equal((await f.json(imported, ['import', f.archA])).itemsAdded, 1, 'A\'s item is not in B: it is imported');

  // R33-8: B's sequence comes from a copy of the B control, so `redact` is the first operation on the crashed fixture.
  const seqB = (await f.hits(f.caseHome('control-b', f.homeB), WORDS_R32.b))[0].eventSeq;
  const redacted = f.caseHome('crashed-redact', crashed);
  const out = await f.json(redacted, redactArgv([seqB]));
  assert.deepEqual([out.redactions[0].hidden, out.redactions[0].removedFromIndex], [true, true]);
  assert.equal((await f.hits(redacted, WORDS_R32.b)).length, 0);
});

test('R32-1: item keys an import wrote ahead of the index checkpoint never survive another history or an exact restore', async t => {
  const f = await r32Fixture(t);
  for (const [name, from] of [['ahead-other', f.homeB], ['ahead-exact', f.base]]) {
    const home = f.caseHome(name);
    await f.importAheadOfIndex(home, f.archA);
    restoreHistoryUnder(home, from);
    const added = await f.json(home, ['import', f.archA]);
    assert.equal(added.itemsAdded, 1, `${name}: A's item is not in the restored history, so it is imported`);
    assert.equal((await f.hits(home, WORDS_R32.a)).length, 1, `${name}: and found`);
  }
});

test('R32-1: a restored shorter history is rebuilt instead of failing', async t => {
  const f = await r32Fixture(t);
  const home = f.caseHome('shorter');
  assert.equal((await f.json(home, ['import', f.archA])).itemsAdded, 1);
  assert.equal((await f.hits(home, WORDS_R32.a)).length, 1);
  restoreHistoryUnder(home, f.base);
  assert.equal((await f.hits(home, WORDS_R32.a)).length, 0, 'the item of the newer history is gone from the index');
  assert.equal((await f.hits(home, WORDS.kept)).length, 1, 'the restored history is searchable');
  assert.equal((await f.json(home, ['import', f.archA])).itemsAdded, 1, 'and its missing item imports again');
});

test('R32-2: on an equal-size restore, redact status and erase status report step 3 as "not yet (index must be rebuilt)" and write nothing', async t => {
  const COLLECTION = 'partner/google-takeout/mail/2023';
  const { h, keptSeq, restoredCase } = await equalSizeHistories(t, { prepare: async home => {
    await home.ok(['profile', 'add', 'partner']);
    await home.ok(['consent', 'record', 'partner', '--basis', 'exported-by-them']);
    const partnerArchive = await mailArchive(home.dir, 'partner.zip', [message(4001, 'Partner', `Partner text ${WORDS.partner}.`)]);
    await home.ok(['import', partnerArchive, '--profile', 'partner']);
    await home.ok(['collection', 'erase', COLLECTION, '--confirm', COLLECTION]);
  } });
  const restored = restoredCase('restored-status');
  const text = argv => runInline(h.dir, [...argv, '--vault', restored.home, '--passphrase-stdin'], STDIN);
  const before = vaultSnapshot(restored.home);

  const redactJson = await restored.run(['redact', 'status', String(keptSeq)]);
  assert.equal(redactJson.code, 0, redactJson.stderr);
  const redactState = JSON.parse(redactJson.stdout);
  assert.deepEqual([redactState.hidden, redactState.removedFromIndex], [true, 'rebuild-needed'], 'never "removed" against another history');
  const redactText = await text(['redact', 'status', String(keptSeq)]);
  assert.equal(redactText.code, 0, redactText.stderr);
  assert.match(redactText.stdout, /^ {2}Removed from the index: not yet \(index must be rebuilt\)$/mu);

  const eraseJson = await restored.run(['erase', 'status', COLLECTION]);
  assert.equal(eraseJson.code, 0, eraseJson.stderr);
  const eraseState = JSON.parse(eraseJson.stdout);
  assert.deepEqual([eraseState.hidden, eraseState.removedFromIndex], [true, 'rebuild-needed']);
  const eraseText = await text(['erase', 'status', COLLECTION]);
  assert.equal(eraseText.code, 0, eraseText.stderr);
  assert.match(eraseText.stdout, /^Removed from the index: not yet \(index must be rebuilt\)$/mu);
  assert.deepEqual(vaultSnapshot(restored.home), before, 'both status paths stayed read-only (no rebuild, no file written)');

  // Any writer path rebuilds; afterwards both statuses report step 3 done.
  assert.equal(JSON.parse((await restored.run(['search', WORDS.kept])).stdout).results.length, 0);
  assert.equal(JSON.parse((await restored.run(['redact', 'status', String(keptSeq)])).stdout).removedFromIndex, true);
  assert.equal(JSON.parse((await restored.run(['erase', 'status', COLLECTION])).stdout).removedFromIndex, true);
});

test('R32-3: a search between erase steps 1 and 2, then a stop after step 2: the next refresh rebuilds and no collection name stays in the decrypted index', async t => {
  const h = await redactionHome(t);
  const COLLECTION = 'partner/test-only-r32-custom';
  await h.ok(['profile', 'add', 'partner']);
  await h.ok(['consent', 'record', 'partner', '--basis', 'exported-by-them']);
  const partnerArchive = await mailArchive(h.dir, 'partner.zip', [message(4001, 'Partner', `Partner text ${WORDS.partner}.`)]);
  await h.ok(['import', partnerArchive, '--profile', 'partner', '--collection', COLLECTION]);
  const crashAt = at => ({ ...STDIN, hooks: { eraseCheckpoint: point => { if (point === at) throw new Error(`TEST ONLY crash at ${point}`); } } });
  const indexDir = join(h.home, 'index');
  const vaultDir = join(h.home, 'vault');
  const named = () => {
    const rows = withdrawalRows(indexDir, vaultDir);
    return [...rows.hidden, ...rows.erased].filter(row => row.target === COLLECTION);
  };
  assert.notEqual((await h.run(['collection', 'erase', COLLECTION, '--confirm', COLLECTION], crashAt('after-event'))).code, 0);
  // The step-1 window: a search publishes the withdrawal while the collection key is still live, name included.
  assert.equal((await h.hits(WORDS.kept)).length, 1);
  assert.ok(named().length > 0, 'the step-1 window wrote the collection name (its key was live)');
  // The erase resumes and stops after step 2 (key destroyed, step 3 not run).
  assert.notEqual((await h.run(['collection', 'erase', COLLECTION, '--confirm', COLLECTION], crashAt('after-keys'))).code, 0);
  const before = readIndexGeneration(indexDir, vaultIdOf(vaultDir)).active;
  // The next refresh sees a key destroyed since the generation's capture: a full rebuild, never an incremental update.
  assert.equal((await h.hits(WORDS.kept)).length, 1);
  assert.deepEqual(named(), [], 'no row of the decrypted hidden or erased table names the collection');
  assert.notEqual(readIndexGeneration(indexDir, vaultIdOf(vaultDir)).active, before, 'the refresh rebuilt');
  assert.equal((await h.hits(WORDS.partner)).length, 0);
});

/** R33-3: the redaction home after `redact <gone>`, both statuses read as done, with its active generation file path. */
async function redactedHome(t) {
  const h = await redactionHome(t);
  const goneSeq = await h.seqOf(WORDS.gone);
  await h.ok(redactArgv([goneSeq]));
  const status = async () => JSON.parse((await h.ok(['redact', 'status', String(goneSeq), '--json'])).stdout).removedFromIndex;
  const generationFile = () => join(h.home, 'index', `generation-${readIndexGeneration(join(h.home, 'index'), vaultIdOf(join(h.home, 'vault'))).active}.sqlite`);
  assert.equal(await status(), true, 'done before the generation file is touched');
  return { h, goneSeq, status, generationFile };
}

test('R33-3: with only the active generation file deleted, redact status is not done', async t => {
  const { status, generationFile } = await redactedHome(t);
  const snapshots = () => readdirSync(tmpdir()).filter(name => name.startsWith('foundry-status-'));
  const leftBefore = snapshots();
  rmSync(generationFile());
  assert.equal(await status(), 'rebuild-needed');
  assert.deepEqual(snapshots(), leftBefore, 'every status snapshot folder was removed');
});

test('R33-3: with the active generation file replaced by another copy of it (an older checkpoint), redact status is not done', async t => {
  const { h, status, generationFile } = await redactedHome(t);
  const older = join(h.dir, 'older-generation.sqlite');
  cpSync(generationFile(), older);
  // An incremental update moves the same generation forward (no hidden row changes: same generation ID).
  const extra = await mailArchive(h.dir, 'extra.zip', [message(6001, 'Owner extra', 'Extra text r33older.')], 'Takeout/Mail/Extra.mbox');
  const active = generationFile();
  await h.ok(['import', extra]);
  assert.equal((await h.hits('r33older')).length, 1);
  assert.equal(generationFile(), active, 'the same generation, updated incrementally');
  assert.equal(await status(), true);
  cpSync(older, active);
  assert.equal(await status(), 'rebuild-needed', 'a generation file that is not the catalog\'s checkpoint never certifies');
});

test('R33-4: both statuses run the writers\' destroyed-key check: a name written while a key was live keeps every status at "not yet" until a refresh removes it', async t => {
  const h = await redactionHome(t);
  const DONE = 'partner/google-takeout/mail/2023';
  const CUSTOM = 'partner/test-only-r33-custom';
  await h.ok(['profile', 'add', 'partner']);
  await h.ok(['consent', 'record', 'partner', '--basis', 'exported-by-them']);
  await h.ok(['import', await mailArchive(h.dir, 'partner.zip', [message(4001, 'Partner', `Partner text ${WORDS.partner}.`)]), '--profile', 'partner']);
  await h.ok(['import', await mailArchive(h.dir, 'custom.zip', [message(4002, 'Partner', 'Partner text r33custom.')]), '--profile', 'partner', '--collection', CUSTOM]);
  // An earlier erasure, completed: its status is done.
  await h.ok(['collection', 'erase', DONE, '--confirm', DONE]);
  const eraseStatus = async target => JSON.parse((await h.ok(['erase', 'status', target, '--json'])).stdout).removedFromIndex;
  assert.equal(await eraseStatus(DONE), true);
  const crashAt = at => ({ ...STDIN, hooks: { eraseCheckpoint: point => { if (point === at) throw new Error(`TEST ONLY crash at ${point}`); } } });
  const named = () => {
    const rows = withdrawalRows(join(h.home, 'index'), join(h.home, 'vault'));
    return [...rows.hidden, ...rows.erased].filter(row => row.target === CUSTOM);
  };
  // The review's scenario: the custom erase stops after step 1; the binding is redacted while its key is live (the
  // redaction's rebuild writes the collection name); the erase resumes and stops after step 2.
  assert.notEqual((await h.run(['collection', 'erase', CUSTOM, '--confirm', CUSTOM], crashAt('after-event'))).code, 0);
  const binding = JSON.parse((await h.ok(['redact', 'candidates', 'partner', '--reveal', '--json'])).stdout)
    .candidates.find(c => c.kind === 'collection.created' && c.collection === CUSTOM).seq;
  await h.ok(redactArgv([binding]));
  assert.ok(named().length > 0, 'the redaction ran while the key was live: the name is in the index');
  assert.notEqual((await h.run(['collection', 'erase', CUSTOM, '--confirm', CUSTOM], crashAt('after-keys'))).code, 0);
  const redactStatus = async () => JSON.parse((await h.ok(['redact', 'status', String(binding), '--json'])).stdout).removedFromIndex;
  assert.equal(await redactStatus(), 'rebuild-needed', 'redact status is not done while the name survives');
  assert.equal(await eraseStatus(DONE), 'rebuild-needed', 'nor is an earlier completed erasure');
  assert.equal(await eraseStatus(CUSTOM), 'rebuild-needed');
  assert.ok(named().length > 0, 'status changed nothing');
  // A refresh (any writer) rebuilds: then every status is done and no decrypted row names the collection.
  assert.equal((await h.hits(WORDS.kept)).length, 1);
  assert.deepEqual(named(), []);
  assert.deepEqual([await redactStatus(), await eraseStatus(DONE), await eraseStatus(CUSTOM)], [true, true, true]);
});

test('R33-5: import ahead, restore the exact pre-import history, stop the update after its projection commit: the next update and search make status done again', async t => {
  const f = await r32Fixture(t);
  const home = f.caseHome('r33-5');
  const goneSeq = (await f.hits(home, WORDS.gone))[0].eventSeq;
  await f.json(home, redactArgv([goneSeq]));
  const status = async () => (await f.json(home, ['redact', 'status', String(goneSeq)])).removedFromIndex;
  assert.equal(await status(), true);
  const pre = f.caseHome('r33-5-pre', home);
  await f.importAheadOfIndex(home, f.archA);
  restoreHistoryUnder(home, pre);
  const options = {
    directory: join(home, 'index'), vaultDirectory: join(home, 'vault'), credential, projection: await loadProjection(),
    afterProjectionCommit: () => { throw new Error('TEST ONLY stop after the projection commit'); },
  };
  assert.throws(() => updateIndex(options), /TEST ONLY stop after the projection commit/u);
  // The vault equals the checkpoint again and the stopped update cleared the pending keys in its projection commit: that
  // checkpoint is proven (same last sequence as the catalog), so status may already read done here; it must not stay stuck.
  updateIndex({ ...options, afterProjectionCommit: undefined });
  assert.equal((await f.hits(home, WORDS.kept)).length, 1);
  assert.equal(await status(), true, 'the next update and search re-establish a proven checkpoint');
});

/** R34-1: replace the whole vault of `home` (history AND keyring) with a saved copy, as a restore of a vault backup. */
function restoreWholeVault(home, saved) {
  rmSync(join(home, 'vault'), { recursive: true, force: true });
  cpSync(saved, join(home, 'vault'), { recursive: true });
}

const KEYRING_OLDER_TEXT = 'the vault keyring is older than the one this index last saw (a restored backup?); restore your current keyring and try again';

test('R34-1: after an erase stopped just past the replacement publication, a restored pre-erase keyring and vault are refused by every writer (KEYRING_OLDER), nothing changes and status is not done', async t => {
  const h = await redactionHome(t);
  const COLLECTION = 'partner/google-takeout/mail/2023';
  await h.ok(['profile', 'add', 'partner']);
  await h.ok(['consent', 'record', 'partner', '--basis', 'exported-by-them']);
  await h.ok(['import', await mailArchive(h.dir, 'partner.zip', [message(4001, 'Partner', `Partner text ${WORDS.partner}.`)]), '--profile', 'partner']);
  assert.equal((await h.hits(WORDS.partner)).length, 1);
  const keptSeq = await h.seqOf(WORDS.kept);
  const saved = join(h.dir, 'pre-erase-vault');
  cpSync(join(h.home, 'vault'), saved, { recursive: true });
  // The erase stops after step 2; its step 3 then publishes the replacement generation and stops before retirement.
  const crash = { ...STDIN, hooks: { eraseCheckpoint: point => { if (point === 'after-keys') throw new Error('TEST ONLY crash after step 2'); } } };
  assert.notEqual((await h.run(['collection', 'erase', COLLECTION, '--confirm', COLLECTION], crash)).code, 0);
  const options = {
    directory: join(h.home, 'index'), vaultDirectory: join(h.home, 'vault'), credential, projection: await loadProjection(),
    afterPublish: () => { throw new Error('TEST ONLY stop after the publication'); },
  };
  assert.throws(() => rebuildIndex(options), /TEST ONLY stop after the publication/u);
  assert.notEqual(readIndexGeneration(options.directory, vaultIdOf(options.vaultDirectory)).retiring, null, 'retirement is pending');
  restoreWholeVault(h.home, saved);
  const listing = () => {
    const out = {};
    for (const file of filesUnder(h.home)) out[relative(h.home, file)] = createHash('sha256').update(readFileSync(file)).digest('hex');
    return out;
  };
  const before = listing();
  for (const argv of [
    ['search', WORDS.partner], ['import', h.archive], redactArgv([keptSeq]),
    ['collection', 'erase', COLLECTION, '--confirm', COLLECTION], ['index', 'rebuild'],
    // Commands that would publish the keyring (each publish raises its version towards the floor) refuse as well.
    ['profile', 'add', 'child'], ['consent', 'record', 'partner', '--basis', 'exported-by-them'],
  ]) {
    const refused = await h.run(argv);
    assert.equal(refused.code, 2, `${argv[0]}: ${refused.stderr}`);
    // R34-1 (c): fixed text that asks for the current keyring and never suggests `index rebuild`.
    assert.equal(refused.stderr, `backthought: ${KEYRING_OLDER_TEXT} [KEYRING_OLDER]
`, argv.join(' '));
    assert.doesNotMatch(refused.stderr, /index rebuild/u);
  }
  const status = await h.run(['erase', 'status', COLLECTION, '--json']);
  assert.equal(status.code, 0, status.stderr);
  assert.notEqual(JSON.parse(status.stdout).removedFromIndex, true, 'status is not done');
  const redacted = await h.run(['redact', 'status', String(keptSeq), '--json']);
  assert.equal(redacted.code, 0, redacted.stderr);
  assert.notEqual(JSON.parse(redacted.stdout).removedFromIndex, true);
  assert.deepEqual(listing(), before, 'keyring, catalog, generation files and vault are byte for byte unchanged (no erased item indexed)');
});

/**
 * R33-2: every file-system entry change under `home` while `work` runs, from a recursive watcher. A sentinel file
 * written before `work` (and its event awaited) proves the watcher is live; a second sentinel written after `work`
 * (and awaited) proves every earlier event was delivered, since events arrive in order.
 */
async function entryChangesDuring(home, work) {
  const events = [];
  const watcher = watch(home, { recursive: true }, (type, name) => events.push(`${type}:${name}`));
  const sentinel = async n => {
    const name = `r33-sentinel-${n}`;
    writeFileSync(join(home, name), 'x');
    for (let waited = 0; !events.some(event => event.endsWith(name)); waited += 20) {
      assert.ok(waited < 10_000, `the watcher saw ${name}`);
      await new Promise(resolve => setTimeout(resolve, 20));
    }
    return name;
  };
  try {
    const first = await sentinel(1);
    const start = events.length;
    await work();
    const last = await sentinel(2);
    return events.slice(start).filter(event => !event.endsWith(first) && !event.endsWith(last));
  } finally {
    watcher.close();
    for (const n of [1, 2]) rmSync(join(home, `r33-sentinel-${n}`), { force: true });
  }
}

test('R33-2: redact status and erase status create, change, rename and delete no file in the home (no lock, no stale-lock recovery)', async t => {
  const { h, goneSeq } = await redactedHome(t);
  const COLLECTION = 'partner/google-takeout/mail/2023';
  await h.ok(['profile', 'add', 'partner']);
  await h.ok(['consent', 'record', 'partner', '--basis', 'exported-by-them']);
  await h.ok(['import', await mailArchive(h.dir, 'partner.zip', [message(4001, 'Partner', `Partner text ${WORDS.partner}.`)]), '--profile', 'partner']);
  await h.ok(['collection', 'erase', COLLECTION, '--confirm', COLLECTION]);
  const statuses = async () => {
    for (const json of [true, false]) {
      const extra = json ? ['--json'] : [];
      const redacted = await h.run(['redact', 'status', String(goneSeq), ...extra]);
      assert.equal(redacted.code, 0, redacted.stderr);
      const erased = await h.run(['erase', 'status', COLLECTION, ...extra]);
      assert.equal(erased.code, 0, erased.stderr);
      if (json) {
        assert.equal(JSON.parse(redacted.stdout).removedFromIndex, true);
        assert.equal(JSON.parse(erased.stdout).removedFromIndex, true);
      }
    }
  };
  const listing = () => {
    const out = {};
    for (const file of filesUnder(h.home)) out[relative(h.home, file)] = createHash('sha256').update(readFileSync(file)).digest('hex');
    return out;
  };
  let before = listing();
  assert.deepEqual(await entryChangesDuring(h.home, statuses), [], 'no entry of the home changed');
  assert.deepEqual(listing(), before);
  // A stale lock (a dead holder on this host): status neither recovers nor removes it, and still answers.
  const lockPath = join(h.home, 'backthought.lock');
  writeFileSync(lockPath, JSON.stringify({ pid: 2147483646, command: 'search', started: new Date(0).toISOString(), host: hostname() }));
  before = listing();
  assert.deepEqual(await entryChangesDuring(h.home, statuses), [], 'the stale lock was not recovered');
  assert.deepEqual(listing(), before, 'the stale lock is byte for byte unchanged, and no .recover file exists');
  assert.equal(existsSync(`${lockPath}.recover`), false);
});

test('R34-2: status paused after its first read while the erase of another collection runs through step 2 reports not done', async t => {
  const h = await redactionHome(t);
  const COLLECTION = 'partner/google-takeout/mail/2023';
  await h.ok(['profile', 'add', 'partner']);
  await h.ok(['consent', 'record', 'partner', '--basis', 'exported-by-them']);
  await h.ok(['import', await mailArchive(h.dir, 'partner.zip', [message(4001, 'Partner', `Partner text ${WORDS.partner}.`)]), '--profile', 'partner']);
  const goneSeq = await h.seqOf(WORDS.gone);
  await h.ok(redactArgv([goneSeq]));
  const vaultDirectory = join(h.home, 'vault');
  const directory = join(h.home, 'index');
  const id = vaultIdOf(vaultDirectory);
  const options = { directory, vaultDirectory, credential };
  assert.equal(readProvenIndexGeneration(options).proven, true, 'control: the completed redaction is proven before the race');
  let erased = false;
  const raced = readProvenIndexGeneration({ ...options, afterStatusFirstRead: () => {
    assert.throws(() => eraseTarget(vaultDirectory, credential, { profile: 'partner', collection: COLLECTION }, {
      index: { generation: () => readIndexGeneration(directory, id), ensure: () => { throw new Error('TEST ONLY no step 3'); } },
      checkpoint: point => { if (point === 'after-keys') throw new Error('TEST ONLY stop after step 2'); },
    }), /TEST ONLY stop after step 2/u);
    erased = true;
  } });
  assert.equal(erased, true, 'the erase ran while status was paused');
  assert.equal(raced.proven, false, 'a writer between the first and last read makes status not done');
  assert.equal(readProvenIndexGeneration(options).proven, false, 'after step 2 the index is not proven until step 3');
});

test('R34-3 (b): a failed wipe of the status copy still removes every remaining file and the folder, and status is not done', async t => {
  const { h } = await redactedHome(t);
  const options = { directory: join(h.home, 'index'), vaultDirectory: join(h.home, 'vault'), credential };
  assert.equal(readProvenIndexGeneration(options).proven, true, 'control: proven without a failing wipe');
  for (const supplied of [false, true]) {
    const folder = supplied ? mkdtempSync(join(tmpdir(), 'foundry-r34-3-')) : undefined;
    const seen = [];
    const result = readProvenIndexGeneration({
      ...options, ...(supplied ? { statusScratch: folder } : {}),
      beforeStatusWipe: path => { seen.push(path); if (seen.length === 1) throw new Error('TEST ONLY wipe fails'); },
    });
    assert.equal(result.proven, false, 'a failed cleanup is not done');
    assert.ok(seen.length >= 1, 'the wipe ran');
    for (const path of seen) assert.equal(existsSync(path), false, `${path} is removed although its wipe failed`);
    if (supplied) {
      assert.deepEqual(readdirSync(folder), [], 'the folder of the caller is left empty (the caller removes it)');
      rmSync(folder, { recursive: true, force: true });
    } else {
      assert.equal(existsSync(dirname(seen[0])), false, 'the folder status created is removed');
    }
  }
});

test('R34-3 (c): with TEMP, TMP and TMPDIR set to the home, status creates nothing anywhere in the home and is not done', async t => {
  const { h, goneSeq } = await redactedHome(t);
  const COLLECTION = 'partner/google-takeout/mail/2023';
  await h.ok(['profile', 'add', 'partner']);
  await h.ok(['consent', 'record', 'partner', '--basis', 'exported-by-them']);
  await h.ok(['import', await mailArchive(h.dir, 'partner.zip', [message(4001, 'Partner', `Partner text ${WORDS.partner}.`)]), '--profile', 'partner']);
  await h.ok(['collection', 'erase', COLLECTION, '--confirm', COLLECTION]);
  assert.equal(JSON.parse((await h.ok(['erase', 'status', COLLECTION, '--json'])).stdout).removedFromIndex, true, 'control');
  const saved = { TEMP: process.env.TEMP, TMP: process.env.TMP, TMPDIR: process.env.TMPDIR };
  const changes = await entryChangesDuring(h.home, async () => {
    for (const name of Object.keys(saved)) process.env[name] = h.home;
    try {
      const redacted = await h.run(['redact', 'status', String(goneSeq), '--json']);
      assert.equal(redacted.code, 0, redacted.stderr);
      assert.notEqual(JSON.parse(redacted.stdout).removedFromIndex, true, 'redact status is not done');
      const erased = await h.run(['erase', 'status', COLLECTION, '--json']);
      assert.equal(erased.code, 0, erased.stderr);
      assert.notEqual(JSON.parse(erased.stdout).removedFromIndex, true, 'erase status is not done');
    } finally {
      for (const [name, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
  });
  assert.deepEqual(changes, [], 'no entry in the home was created, changed or removed');
  assert.equal(readdirSync(h.home).some(name => name.startsWith('foundry-status-')), false);
});

test('R34-4: a restored generation file whose checkpoint still proves (saved, sealed without appending, refreshed) is not done: the catalog binds the record by digest', async t => {
  const { h, status, generationFile } = await redactedHome(t);
  const saved = join(h.dir, 'saved-generation.sqlite');
  const active = generationFile();
  cpSync(active, saved);
  // Seal the open segment without appending an event: the same events, a different checkpoint record.
  const vaultDir = join(h.home, 'vault');
  const unlocked = decodeKeyring(readFileSync(join(vaultDir, 'keyring', 'keyring.json')), credential, vaultIdOf(vaultDir));
  try {
    const writer = VaultWriter.open(vaultDir, unlocked);
    try {
      writer.closeSegment();
    } finally {
      writer.release();
    }
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
  await h.hits(WORDS.kept); // the refresh (search brings the index up to date)
  assert.equal(generationFile(), active, 'the same generation, updated incrementally');
  assert.equal(await status(), true, 'control: done after the refresh');
  cpSync(saved, active);
  assert.equal(await status(), 'rebuild-needed', 'the record of the restored file is not the one the catalog bound');
});

test('R34-4: a catalog written before the checkpoint digest is not done until one writer pass (a search) stores the digest', async t => {
  const { h, status } = await redactedHome(t);
  const catalog = new DatabaseSync(join(h.home, 'index', 'generations.sqlite'));
  try {
    catalog.exec('DROP TABLE generation_checkpoint');
  } finally {
    catalog.close();
  }
  assert.equal(await status(), 'rebuild-needed', 'no digest: not done');
  await h.hits(WORDS.kept);
  assert.equal(await status(), true, 'the no-change pass of the search stored the digest');
});

/** R35-1: a fresh home (no `me` profile), with `run` / `ok` bound to it. */
async function bareHome(t, prefix) {
  const dir = scratch(t, prefix);
  const { home } = await initVault(dir);
  const run = (argv, options = STDIN) => runInline(dir, [...argv, '--vault', home, '--passphrase-stdin'], options);
  const ok = async argv => {
    const result = await run(argv);
    assert.equal(result.code, 0, `${argv.join(' ')}: ${result.stderr}`);
    return result;
  };
  const keyringPath = join(home, 'vault', 'keyring', 'keyring.json');
  const version = () => JSON.parse(readFileSync(keyringPath, 'utf8')).version;
  const floor = () => {
    const db = new DatabaseSync(join(home, 'index', 'generations.sqlite'), { readOnly: true });
    try {
      return Number(db.prepare('SELECT keyring_floor FROM catalog WHERE singleton=1').get().keyring_floor);
    } finally {
      db.close();
    }
  };
  /** Lift the keyring through the library (as erase-r2-cli does) to one version below the floor. */
  const liftToJustBelowFloor = () => {
    const id = vaultIdOf(join(home, 'vault'));
    for (let n = 0; version() < floor() - 1; n++) {
      ensureCollectionKeys(keyringPath, id, credential, 'partner', [`partner/test-only-lift/${2030 + n}`]);
    }
    assert.equal(version(), floor() - 1, 'ONE more publish would reach the floor');
  };
  return { dir, home, run, ok, keyringPath, version, floor, liftToJustBelowFloor };
}

const PROBE = { ...STDIN, hooks: { secondCopyProbe: () => ({ type: 'ntfs', method: 'injected' }) } };

test('R35-1: when vault copy init and vault seal would create me/system (no key yet), an older keyring one version below the floor is refused and the keyring stays byte for byte the same; search refuses too', async t => {
  const h = await bareHome(t, 'foundry-r35-1b-');
  const saved = join(h.dir, 'saved-vault');
  cpSync(join(h.home, 'vault'), saved, { recursive: true });
  // A profile (its own `partner/system` key, not `me/system`) and an index whose floor is the keyring that holds it.
  await h.ok(['profile', 'add', 'partner']);
  await h.ok(['search', 'anything', '--json']);
  restoreWholeVault(h.home, saved);
  assert.ok(h.version() < h.floor(), 'the restored keyring is older than the floor');
  h.liftToJustBelowFloor();
  const before = readFileSync(h.keyringPath);
  const drive = join(h.dir, 'copy-a');
  mkdirSync(drive);
  for (const argv of [['vault', 'copy', 'init', drive, '--label', 'copy-a'], ['vault', 'seal', drive]]) {
    const refused = await h.run(argv, PROBE);
    assert.equal(refused.code, 2, `${argv.join(' ')}: ${refused.stderr}`);
    if (argv[1] === 'copy') assert.match(refused.stderr, /\[KEYRING_OLDER\]/u, 'copy init refuses before it creates me/system');
    assert.deepEqual(readFileSync(h.keyringPath), before, `${argv.join(' ')}: the keyring is byte for byte unchanged`);
  }
  const searched = await h.run(['search', 'anything', '--json']);
  assert.equal(searched.code, 2, searched.stderr);
  assert.match(searched.stderr, /\[KEYRING_OLDER\]/u);
  assert.deepEqual(readFileSync(h.keyringPath), before);
});

test('R35-1: the reviewer’s scenario (no second copy; erase stopped after the replacement publication; pre-erase keyring and vault restored): vault copy init and vault seal never publish the keyring, and search refuses KEYRING_OLDER with no erased item indexed', async t => {
  const h = await bareHome(t, 'foundry-r35-1a-');
  const COLLECTION = 'partner/google-takeout/mail/2023';
  await h.ok(['profile', 'add', 'partner']);
  await h.ok(['consent', 'record', 'partner', '--basis', 'exported-by-them']);
  // The import's collection-binding event is written under `me`, so `me/system`'s key exists from here on.
  await h.ok(['import', await mailArchive(h.dir, 'partner.zip', [message(4001, 'Partner', `Partner text ${WORDS.partner}.`)]), '--profile', 'partner']);
  assert.equal(JSON.parse((await h.ok(['search', WORDS.partner, '--json'])).stdout).results.length, 1);
  const saved = join(h.dir, 'pre-erase-vault');
  cpSync(join(h.home, 'vault'), saved, { recursive: true });
  const crash = { ...STDIN, hooks: { eraseCheckpoint: point => { if (point === 'after-keys') throw new Error('TEST ONLY crash after step 2'); } } };
  assert.notEqual((await h.run(['collection', 'erase', COLLECTION, '--confirm', COLLECTION], crash)).code, 0);
  const options = {
    directory: join(h.home, 'index'), vaultDirectory: join(h.home, 'vault'), credential, projection: await loadProjection(),
    afterPublish: () => { throw new Error('TEST ONLY stop after the publication'); },
  };
  assert.throws(() => rebuildIndex(options), /TEST ONLY stop after the publication/u);
  restoreWholeVault(h.home, saved);
  h.liftToJustBelowFloor();
  const before = readFileSync(h.keyringPath);
  const drive = join(h.dir, 'copy-a');
  mkdirSync(drive);
  for (const argv of [['vault', 'copy', 'init', drive, '--label', 'copy-a'], ['vault', 'seal', drive]]) {
    await h.run(argv, PROBE);
    assert.deepEqual(readFileSync(h.keyringPath), before, `${argv.join(' ')}: the keyring is not published (me/system exists)`);
  }
  const searched = await h.run(['search', WORDS.partner, '--json']);
  assert.equal(searched.code, 2, searched.stderr);
  assert.match(searched.stderr, /\[KEYRING_OLDER\]/u, 'search refuses: no erased item is indexed');
  assert.deepEqual(readFileSync(h.keyringPath), before);
});

test('R35-2: with a catalog written before R34-4, an erase or redact resume over a current generation stores the digest, so both statuses are done without a search', async t => {
  const { h, goneSeq, status } = await redactedHome(t);
  const COLLECTION = 'partner/google-takeout/mail/2023';
  await h.ok(['profile', 'add', 'partner']);
  await h.ok(['consent', 'record', 'partner', '--basis', 'exported-by-them']);
  await h.ok(['import', await mailArchive(h.dir, 'partner.zip', [message(4001, 'Partner', `Partner text ${WORDS.partner}.`)]), '--profile', 'partner']);
  await h.ok(['collection', 'erase', COLLECTION, '--confirm', COLLECTION]);
  const eraseStatus = async () => JSON.parse((await h.ok(['erase', 'status', COLLECTION, '--json'])).stdout).removedFromIndex;
  assert.equal(await status(), true);
  assert.equal(await eraseStatus(), true);
  const dropDigests = () => {
    const catalog = new DatabaseSync(join(h.home, 'index', 'generations.sqlite'));
    try {
      catalog.exec('DROP TABLE generation_checkpoint');
    } finally {
      catalog.close();
    }
  };
  for (const resume of [['collection', 'erase', COLLECTION, '--confirm', COLLECTION], redactArgv([goneSeq])]) {
    dropDigests();
    assert.equal(await status(), 'rebuild-needed', 'a pre-R34-4 catalog: not done');
    assert.equal(await eraseStatus(), 'rebuild-needed');
    await h.ok(resume);
    assert.equal(await status(), true, `${resume[0]} resume: redact status done without a search`);
    assert.equal(await eraseStatus(), true, `${resume[0]} resume: erase status done without a search`);
  }
});
