// TEST ONLY: P-2c2b (A-56) `foundry vault rekey <profile>/<name>`: copy-forward to a new collection key generation,
// `key.destroyed { key_id }` for each old key, destroy, index update. Synthetic archives, words and secrets only.
// Run on its own: `node --test test/rekey-collection.test.mjs` (after `npm run build`).
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { decodeKeyring, decodeVaultMetadata, ensureCollectionKeys, erasureKeyIds, openVaultReplay, VaultWriter } from 'vault';
import { syntheticEmail, writeZipArchive } from 'importers/fixtures';
import { parseCommandLine } from '../dist/args.js';
import { initVault, PASSPHRASE, runInline, scratch } from './helpers.mjs';

const NEW_PASSPHRASE = 'TEST ONLY collection rekey passphrase';
/** Synthetic marker words, one per mail of the same 2023 collection. */
const WORDS = { a: 'quorbalene', b: 'vintrossel', c: 'glemmarith' };
const PARTNER_WORD = 'drossenwile';
const Y2023 = { mbox: 'Tue Apr 11 14:30:00 +0000 2023', rfc: 'Tue, 11 Apr 2023 14:30:00 +0000' };
const IN_PROGRESS = /a collection rekey is not finished; run `backthought vault rekey <collection>`/u;

function message(id, subject, body) {
  return [
    `From ${id}@xxx ${Y2023.mbox}`,
    `From: <${syntheticEmail('sender-p2c2b')}>`,
    `To: <${syntheticEmail('recipient-p2c2b')}>`,
    `Date: ${Y2023.rfc}`,
    `Subject: ${subject}`,
    'Content-Type: text/plain; charset="utf-8"',
    '',
    body,
    '',
  ].join('\r\n');
}

async function mailArchive(dir, name, messages) {
  const path = join(dir, name);
  const data = Buffer.from(messages.join(''), 'utf8');
  await writeZipArchive(path, [{ path: 'Takeout/Mail/All mail Including Spam and Trash.mbox', data, compression: 'deflate' }]);
  return path;
}

const vaultIdOf = vaultDir => decodeVaultMetadata(readFileSync(join(vaultDir, 'VAULT.json'))).vault_id;

function withKeyring(home, passphrase, work) {
  const vaultDir = join(home, 'vault');
  const unlocked = decodeKeyring(readFileSync(join(vaultDir, 'keyring', 'keyring.json')), { passphrase }, vaultIdOf(vaultDir));
  try {
    return work(unlocked);
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
}

/** key_id -> state of every non-index key. */
function keyStates(home, passphrase = PASSPHRASE) {
  return withKeyring(home, passphrase, unlocked => Object.fromEntries(
    unlocked.keyring.keys.filter(entry => entry.kind !== 'index').map(entry => [entry.key_id, entry.state])));
}

/** The name's lineage (every key ID the codec maps to it), with states. */
function lineage(home, collection, passphrase = PASSPHRASE) {
  return withKeyring(home, passphrase, unlocked => {
    const states = new Map(unlocked.keyring.keys.map(entry => [entry.key_id, entry.state]));
    return erasureKeyIds(unlocked, { profile: collection.split('/')[0], collection })
      .map(id => ({ id, state: states.get(id) }));
  });
}

/** Every event of the vault (seq, kind, keyId, collection, body); `skipped` records counted. */
function events(home, passphrase = PASSPHRASE) {
  const source = openVaultReplay(join(home, 'vault'), { passphrase });
  const out = [];
  let skipped = 0;
  try {
    for (const entry of source.replay()) {
      if (entry.type === 'event') {
        out.push({ seq: entry.seq, kind: entry.event.kind, keyId: entry.keyId, collection: entry.event.collection, body: entry.event.body, event: entry.event });
      } else if (entry.type === 'skipped' && entry.recordType === 'event') skipped++;
    }
  } finally {
    source.close();
  }
  return { events: out, skipped };
}

/** Every file under a folder (a local copy: importing another test file would run its tests too). */
function filesUnder(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...filesUnder(full));
    else out.push(full);
  }
  return out;
}

/** SHA-256 of every file under a folder, by relative path. */
function snapshot(dir) {
  const out = {};
  for (const file of filesUnder(dir)) out[relative(dir, file)] = createHash('sha256').update(readFileSync(file)).digest('hex');
  return out;
}

const crashAt = point => ({
  rekeyCollectionCheckpoint: reached => {
    if (reached === point) throw new Error(`TEST ONLY crash at ${point}`);
  },
});

/** A vault with `me` and three owner mails in one 2023 collection, imported and indexed. */
async function rekeyHome(t, { partner = false } = {}) {
  const dir = scratch(t, 'foundry-rekey-collection-');
  const { home } = await initVault(dir);
  let passphrase = PASSPHRASE;
  const run = (argv, options = {}) => runInline(dir, [...argv, '--vault', home, '--passphrase-stdin'],
    { stdin: `${passphrase}\n`, ...options });
  const ok = async (argv, options) => {
    const result = await run(argv, options);
    assert.equal(result.code, 0, `${argv.join(' ')}: ${result.stderr}`);
    return result;
  };
  await ok(['profile', 'add', 'me']);
  const archive = await mailArchive(dir, 'owner.zip', [
    message(5001, 'Owner a', `Text ${WORDS.a}.`), message(5002, 'Owner b', `Text ${WORDS.b}.`),
    message(5003, 'Owner c', `Text ${WORDS.c}.`),
  ]);
  await ok(['import', archive]);
  let partnerCollection;
  if (partner) {
    await ok(['profile', 'add', 'partner']);
    await ok(['consent', 'record', 'partner', '--basis', 'exported-by-them']);
    const partnerArchive = await mailArchive(dir, 'partner.zip', [message(6001, 'Partner', `Text ${PARTNER_WORD}.`)]);
    await ok(['import', partnerArchive, '--profile', 'partner']);
    partnerCollection = events(home).events.find(e => e.kind === 'item.imported' && e.collection.startsWith('partner/')).collection;
  }
  const collection = events(home).events.find(e => e.kind === 'item.imported' && e.collection.startsWith('me/')).collection;
  const hits = async word => JSON.parse((await ok(['search', word, '--json'])).stdout).results;
  const seqOf = async word => {
    const found = await hits(word);
    assert.equal(found.length, 1, `${word} is found once`);
    return found[0].eventSeq;
  };
  const setPassphrase = value => { passphrase = value; };
  return { dir, home, run, ok, hits, seqOf, archive, collection, partnerCollection, setPassphrase };
}

/** Check 5: a collection that a rekey touched is NOT erased in any user-facing status. */
async function assertNotErased(h) {
  const status = JSON.parse((await h.ok(['erase', 'status', h.collection, '--json'])).stdout);
  assert.deepEqual({ hidden: status.hidden, removedFromIndex: status.removedFromIndex, keyDestroyed: status.keyDestroyed },
    { hidden: false, removedFromIndex: false, keyDestroyed: { onCopies: 0, ofCopies: 1, stillHolding: [] } });
  const listed = JSON.parse((await h.ok(['collection', 'list', '--json'])).stdout).collections;
  assert.ok(listed.some(entry => entry.collection === h.collection), 'collection list still lists the collection');
}

/** The blob records (keyId, blobId) of the vault. */
function blobRecords(home, passphrase = PASSPHRASE) {
  const source = openVaultReplay(join(home, 'vault'), { passphrase });
  const out = [];
  try {
    for (const entry of source.replay()) if (entry.type === 'blob') out.push({ keyId: entry.keyId, blobId: entry.blobId, location: entry.location });
  } finally {
    source.close();
  }
  return out;
}

const rekeyArgv = collection => ['vault', 'rekey', collection];
const redactArgv = seqs => ['redact', ...seqs.map(String), '--confirm', seqs.join(',')];

/** The `item.imported` events of `collection` under `keyId`. */
const itemsUnder = (home, collection, keyId) => events(home).events
  .filter(e => e.kind === 'item.imported' && e.collection === collection && e.keyId === keyId);

test('vault rekey parse: a collection or --all, exactly one; one credential for a collection', () => {
  const usageLine = /give one collection \(`<profile>\/<name>`\) or --all, not both/u;
  for (const argv of [['vault', 'rekey'], ['vault', 'rekey', '--bogus'], ['vault', 'rekey', 'me/a/2023', 'me/b/2023']]) {
    assert.throws(() => parseCommandLine(argv, {}), error => {
      if (error.code === 'USAGE') assert.match(error.message, usageLine);
      else assert.match(error.message, /Unexpected command-line arguments/u);
      return true;
    }, argv.join(' '));
  }
  // `--all` with a positional: the secret-input guard refuses the extra token first (it might be a pasted secret).
  assert.throws(() => parseCommandLine(['vault', 'rekey', '--all', 'me/a/2023'], {}), /Unexpected command-line arguments/u);
  assert.throws(() => parseCommandLine(['vault', 'rekey', 'me/a/2023', '--passphrase-stdin', '--recovery-key-stdin'], {}),
    error => error.code === 'USAGE' && /either --passphrase-stdin or --recovery-key-stdin/u.test(error.message));
  const parsed = parseCommandLine(['vault', 'rekey', 'me/a/2023', '--json'], {});
  assert.equal(parsed.command, 'vault rekey');
  assert.equal(parsed.rekeyCollection, 'me/a/2023');
  assert.equal(parsed.timeoutSeconds, 21600);
  assert.equal(parseCommandLine(['vault', 'rekey', '--all'], {}).rekeyCollection, undefined);
  // B5 (fix r1): an empty or whitespace-only operand is a usage error at parse time.
  for (const operand of ['', ' ', '\t \t']) {
    assert.throws(() => parseCommandLine(['vault', 'rekey', operand], {}),
      error => error.code === 'USAGE' && error.exit === 1 && usageLine.test(error.message), JSON.stringify(operand));
  }
});

test('B5: vault rekey "" exits 1 before any prompt or credential', async t => {
  const dir = scratch(t, 'foundry-rekey-collection-');
  const { home } = await initVault(dir);
  for (const operand of ['', '   ']) {
    const result = await runInline(dir, ['vault', 'rekey', operand, '--vault', home, '--passphrase-stdin'], { stdin: `${PASSPHRASE}\n` });
    assert.equal(result.code, 1, result.stderr);
    assert.match(result.stderr, /give one collection/u);
    assert.equal(result.kdf, 0, 'no credential is read');
  }
});

test('test 1, happy path: every item found once, old key destroyed, not erased, same archive stores 0', async t => {
  const h = await rekeyHome(t);
  const before = lineage(h.home, h.collection);
  assert.equal(before.length, 1);
  const oldKey = before[0].id;
  const oldSeqs = itemsUnder(h.home, h.collection, oldKey).map(e => e.seq);
  assert.equal(oldSeqs.length, 3);
  const sourceEvents = new Map(itemsUnder(h.home, h.collection, oldKey).map(e => [e.seq, e.event]));

  const result = await h.ok([...rekeyArgv(h.collection), '--json']);
  assert.equal(result.kdf, 1, 'only the current credential is read');
  assert.deepEqual(JSON.parse(result.stdout), {
    ok: true, collection: h.collection, copied: 3, indexRebuilt: true, copies: { confirmed: 0, total: 0 },
  });

  const after = lineage(h.home, h.collection);
  assert.equal(after.find(k => k.id === oldKey).state, 'destroyed');
  const active = after.filter(k => k.state === 'active');
  assert.equal(active.length, 1, 'exactly one active key: the new generation');
  const copies = itemsUnder(h.home, h.collection, active[0].id);
  assert.deepEqual(copies.map(e => e.body.rekeyed_from).sort((x, y) => x - y), oldSeqs);
  // M8 (fix r1): a copy keeps the original top-level fields (ts included) and every body field but the three it sets.
  for (const copy of copies) {
    const { seq: _copySeq, body: copyBody, ...copyTop } = copy.event;
    const source = sourceEvents.get(copy.body.rekeyed_from);
    const { seq: _sourceSeq, body: sourceBody, ...sourceTop } = source;
    assert.deepEqual(copyTop, sourceTop, 'top-level fields (ts, kind, profile, collection, sensitivity, source, tags) unchanged');
    const { blob: _b1, item_key: _k1, rekeyed_from: _r, ...copyRest } = copyBody;
    const { blob: _b2, item_key: _k2, ...sourceRest } = sourceBody;
    assert.deepEqual(copyRest, sourceRest, 'other body fields unchanged');
    assert.notEqual(copyBody.blob, sourceBody.blob, 'the blob ID is keyed by the new collection key');
  }
  for (const word of Object.values(WORDS)) {
    const seq = await h.seqOf(word);
    assert.ok(copies.some(e => e.seq === seq), `${word} is found as its copy`);
  }
  // A-56: one `key.destroyed { key_id }` event, under me/system, naming only the old key.
  const destroyedEvents = events(h.home).events.filter(e => e.kind === 'key.destroyed');
  assert.deepEqual(destroyedEvents.map(e => e.body), [{ key_id: oldKey }]);

  await assertNotErased(h);
  const again = JSON.parse((await h.ok(['import', h.archive, '--json'])).stdout);
  assert.equal(again.itemsAdded, 0, 'the same archive stores nothing');
  assert.equal(again.itemsAlreadyPresent, 3);
  for (const word of Object.values(WORDS)) assert.equal((await h.hits(word)).length, 1);

  // Text output and a second collection rekey (from generation 1 to 2).
  const text = await h.ok(rekeyArgv(h.collection));
  assert.match(text.stdout, new RegExp(`^Collection ${h.collection} now uses a new key\\. 3 items copied; the old key is destroyed\\.\\n`
    + 'The index is rebuilt\\.\\n0 of 0 second copies hold the new keys\\.', 'u'));
  assert.equal(lineage(h.home, h.collection).filter(k => k.state === 'active').length, 1);
  for (const word of Object.values(WORDS)) assert.equal((await h.hits(word)).length, 1);
});

test('test 2, redacted item: not copied and stays hidden; redact of an old seq refused, of a copy seq works', async t => {
  const h = await rekeyHome(t);
  const seqA = await h.seqOf(WORDS.a);
  const seqB = await h.seqOf(WORDS.b);
  await h.ok(redactArgv([seqA]));
  const result = JSON.parse((await h.ok([...rekeyArgv(h.collection), '--json'])).stdout);
  assert.equal(result.copied, 2, 'the redacted item is not copied');
  assert.equal((await h.hits(WORDS.a)).length, 0, 'the redacted item stays hidden');
  const copyB = await h.seqOf(WORDS.b);
  assert.notEqual(copyB, seqB);
  assert.equal(events(h.home).events.some(e => e.body?.rekeyed_from === seqA), false);

  const refused = await h.run(redactArgv([seqB]));
  assert.equal(refused.code, 2);
  assert.match(refused.stderr, /\[REDACT_NOT_ALLOWED\]/u);
  assert.match(refused.stderr, /its key is destroyed/u);
  await h.ok(redactArgv([copyB]));
  assert.equal((await h.hits(WORDS.b)).length, 0, 'the redacted copy is hidden');
  assert.equal((await h.hits(WORDS.c)).length, 1);
  const statusA = JSON.parse((await h.ok(['redact', 'status', String(seqA), '--json'])).stdout);
  assert.equal(statusA.hidden, true);
});

test('test 3, crash after the copy before the destroy: each item found once; a rerun resumes and finishes', async t => {
  const h = await rekeyHome(t);
  const oldKey = lineage(h.home, h.collection)[0].id;
  const crashed = await h.run([...rekeyArgv(h.collection), '--json'], { hooks: crashAt('after-copy') });
  assert.equal(crashed.code, 2, crashed.stderr);
  assert.doesNotMatch(crashed.stderr, /do not run the rekey again/u, 'no finished-guidance before the destroy');
  const mid = lineage(h.home, h.collection);
  assert.equal(mid.filter(k => k.state === 'active').length, 2, 'old and new generation active');
  // M8 (fix r1): the copies are durable before the rerun, each with its blob record under the new key.
  const midKey = mid.find(k => k.state === 'active' && k.id !== oldKey).id;
  const durable = itemsUnder(h.home, h.collection, midKey);
  assert.equal(durable.length, 3, 'three copy events are durable before the rerun');
  const midBlobs = new Set(blobRecords(h.home).filter(b => b.keyId === midKey).map(b => b.blobId));
  for (const copy of durable) assert.ok(midBlobs.has(copy.body.blob), 'each copy event has its blob record');
  for (const word of Object.values(WORDS)) assert.equal((await h.hits(word)).length, 1, `${word} once in the crash window`);
  // The full rebuild goes through the same R-D3b branch as the incremental update.
  await h.ok(['index', 'rebuild']);
  for (const word of Object.values(WORDS)) assert.equal((await h.hits(word)).length, 1, `${word} once after a rebuild`);

  const rerun = JSON.parse((await h.ok([...rekeyArgv(h.collection), '--json'])).stdout);
  assert.equal(rerun.copied, 3, 'the copies of the first run count; none is written twice');
  const newKey = lineage(h.home, h.collection).find(k => k.state === 'active').id;
  assert.equal(itemsUnder(h.home, h.collection, newKey).length, 3, 'no duplicate copy events');
  assert.equal(keyStates(h.home)[oldKey], 'destroyed');
  for (const word of Object.values(WORDS)) assert.equal((await h.hits(word)).length, 1);
});

test('test 4, crash after key.destroyed before finish: a rerun finishes; nothing lost; one event per key', async t => {
  const h = await rekeyHome(t);
  const oldKey = lineage(h.home, h.collection)[0].id;
  const crashed = await h.run(rekeyArgv(h.collection), { hooks: crashAt('after-event') });
  assert.equal(crashed.code, 2, crashed.stderr);
  assert.equal(keyStates(h.home)[oldKey], 'active', 'the event exists, the key is not destroyed yet');
  // M8 (fix r1): before the rerun, exactly one `key.destroyed` event, under me/system, with the body `{ key_id }`.
  const early = events(h.home).events.filter(e => e.kind === 'key.destroyed');
  assert.deepEqual(early.map(e => ({ profile: e.event.profile, collection: e.collection, body: e.body })),
    [{ profile: 'me', collection: 'system', body: { key_id: oldKey } }]);
  for (const word of Object.values(WORDS)) assert.equal((await h.hits(word)).length, 1, `${word} once before finish`);
  await assertNotErased(h);

  await h.ok(rekeyArgv(h.collection));
  assert.equal(keyStates(h.home)[oldKey], 'destroyed');
  const destroyedEvents = events(h.home).events.filter(e => e.kind === 'key.destroyed');
  assert.deepEqual(destroyedEvents.map(e => e.body), [{ key_id: oldKey }], 'the rerun reuses the event');
  for (const word of Object.values(WORDS)) assert.equal((await h.hits(word)).length, 1);
});

test('test 5, in progress: vault rekey --all refuses with the line and changes nothing', async t => {
  const h = await rekeyHome(t);
  await h.run(rekeyArgv(h.collection), { hooks: crashAt('after-copy') });
  const keyring = join(h.home, 'vault', 'keyring', 'keyring.json');
  const bytes = readFileSync(keyring);
  const refused = await h.run(['vault', 'rekey', '--all'], { stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n` });
  assert.equal(refused.code, 2);
  assert.match(refused.stderr, IN_PROGRESS);
  assert.match(refused.stderr, /\[REKEY_IN_PROGRESS\]/u);
  assert.doesNotMatch(refused.stderr, new RegExp(h.collection.replace(/\//gu, '\\/'), 'u'), 'the name is not printed');
  assert.deepEqual(readFileSync(keyring), bytes, 'keyring unchanged');
  await h.ok(rekeyArgv(h.collection));
  const all = await h.run(['vault', 'rekey', '--all'], { stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n` });
  assert.equal(all.code, 0, all.stderr);
});

test('ruling (i): collection erase mid-rekey erases every generation; the rerun is refused ERASED', async t => {
  const h = await rekeyHome(t);
  // P-2c2c (r3 m3): a second collection under the same profile, so an erase that also took a sibling's key would show.
  const vaultDir = join(h.home, 'vault');
  const sibling = 'me/test-only-sibling';
  const siblingKey = ensureCollectionKeys(join(vaultDir, 'keyring', 'keyring.json'), vaultIdOf(vaultDir),
    { passphrase: PASSPHRASE }, 'me', [sibling]).keyIds.get(sibling);
  await h.run(rekeyArgv(h.collection), { hooks: crashAt('after-copy') });
  // Fix r2 (m5): the two active generations, captured before the erase; exactly those are destroyed by it.
  const active = lineage(h.home, h.collection).filter(k => k.state === 'active').map(k => k.id);
  assert.equal(active.length, 2);
  const before = keyStates(h.home);
  assert.equal(before[siblingKey], 'active');
  await h.ok(['collection', 'erase', h.collection, '--confirm', h.collection]);
  const states = keyStates(h.home);
  for (const id of active) assert.equal(states[id], 'destroyed', 'each active generation is destroyed');
  const moved = Object.keys(before).filter(id => before[id] === 'active' && states[id] === 'destroyed');
  assert.deepEqual(moved.sort(), [...active].sort(), 'exactly the two captured generations moved from active to destroyed');
  assert.equal(states[siblingKey], 'active', 'the sibling collection key stays active');
  const rerun = await h.run(rekeyArgv(h.collection));
  assert.equal(rerun.code, 2);
  assert.match(rerun.stderr, /\[ERASED\]/u);
  for (const word of Object.values(WORDS)) assert.equal((await h.hits(word)).length, 0, `${word} is not readable`);
  const { events: list } = events(h.home);
  assert.equal(list.filter(e => e.kind === 'item.imported' && e.collection === h.collection).length, 0,
    'no item event of the collection replays');
});

test('ruling (ii), fix r1: redact is refused while a collection rekey is unfinished; after it, redact of the copy works', async t => {
  for (const point of ['after-begin', 'after-copy']) {
    const h = await rekeyHome(t, { partner: true });
    const seqA = await h.seqOf(WORDS.a);
    const seqPartner = await h.seqOf(PARTNER_WORD);
    await h.run(rekeyArgv(h.collection), { hooks: crashAt(point) });
    const vaultDir = join(h.home, 'vault');
    const before = snapshot(vaultDir);
    // Fix r2 (m5): an item of the rekeyed collection AND an item of a different collection are both refused.
    for (const seq of [seqA, seqPartner]) {
      const refused = await h.run(redactArgv([seq]));
      assert.equal(refused.code, 2, `${point}: ${refused.stderr}`);
      assert.match(refused.stderr, /\[REKEY_IN_PROGRESS\]/u);
      assert.match(refused.stderr, IN_PROGRESS);
      assert.doesNotMatch(refused.stderr, new RegExp(h.collection.replace(/\//gu, '\\/'), 'u'), 'the name is not printed');
    }
    assert.deepEqual(snapshot(vaultDir), before, `${point}: keyring and log unchanged`);
    await h.ok(rekeyArgv(h.collection));
    const copyA = await h.seqOf(WORDS.a);
    assert.notEqual(copyA, seqA);
    await h.ok(redactArgv([copyA]));
    assert.equal((await h.hits(WORDS.a)).length, 0, `${point}: the redacted copy is hidden`);
    for (const word of [WORDS.b, WORDS.c]) assert.equal((await h.hits(word)).length, 1);
    const status = JSON.parse((await h.ok(['redact', 'status', String(copyA), '--json'])).stdout);
    assert.equal(status.hidden, true, `${point}: redact status`);
  }
});

test('ruling Q4: profile erase during a collection rekey destroys both active generations', async t => {
  const h = await rekeyHome(t, { partner: true });
  await h.run(rekeyArgv(h.partnerCollection), { hooks: crashAt('after-copy') });
  const mid = lineage(h.home, h.partnerCollection);
  assert.equal(mid.filter(k => k.state === 'active').length, 2);
  await h.ok(['profile', 'erase', 'partner', '--confirm', 'partner']);
  const states = keyStates(h.home);
  for (const { id } of mid) assert.equal(states[id], 'destroyed', 'every generation is destroyed');
  assert.equal((await h.hits(PARTNER_WORD)).length, 0);
  for (const word of Object.values(WORDS)) assert.equal((await h.hits(word)).length, 1, 'the owner collection stays');
});

test('test 6, refusals before any write: unknown, system, erased; nothing in the vault changes', async t => {
  const h = await rekeyHome(t);
  const vaultDir = join(h.home, 'vault');
  const refuse = async (collection, code) => {
    const before = snapshot(vaultDir);
    const result = await h.run(rekeyArgv(collection));
    assert.equal(result.code, 2, `${collection}: ${result.stderr}`);
    assert.match(result.stderr, new RegExp(`\\[${code}\\]`, 'u'), collection);
    assert.deepEqual(snapshot(vaultDir), before, `${collection}: no vault file changed`);
    return result;
  };
  await refuse('me/nothing-here/2099', 'UNKNOWN_COLLECTION');
  const bare = await refuse('system', 'REKEY_REFUSED');
  assert.equal(bare.kdf, 0, 'refused before the credential is used');
  await refuse('me/system', 'UNKNOWN_COLLECTION');
  for (const reserved of ['foundry:collection-key-id-rule/v1', 'me/foundry:collection-key-id-rule/v1']) {
    const before = snapshot(vaultDir);
    const result = await h.run(rekeyArgv(reserved));
    assert.notEqual(result.code, 0, reserved);
    assert.match(result.stderr, /\[(REKEY_REFUSED|INVALID_COLLECTION|UNKNOWN_COLLECTION)\]/u, `${reserved}: ${result.stderr}`);
    assert.deepEqual(snapshot(vaultDir), before, `${reserved}: no vault file changed`);
  }
  await h.ok(['collection', 'erase', h.collection, '--confirm', h.collection]);
  await refuse(h.collection, 'ERASED');
});

test('test 7, rekey after vault rekey --all: every historical key of the name destroyed, items readable', async t => {
  const h = await rekeyHome(t);
  const all = await h.run(['vault', 'rekey', '--all'], { stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n` });
  assert.equal(all.code, 0, all.stderr);
  h.setPassphrase(NEW_PASSPHRASE);
  const before = lineage(h.home, h.collection, NEW_PASSPHRASE);
  assert.ok(before.filter(k => k.state === 'active').length >= 2, 'a historical key and the current one are active');
  const result = JSON.parse((await h.ok([...rekeyArgv(h.collection), '--json'])).stdout);
  assert.equal(result.copied, 3);
  // A destroyed historical key has no readable label, so the lineage no longer lists it: check the keyring states.
  const states = keyStates(h.home, NEW_PASSPHRASE);
  for (const { id } of before) assert.equal(states[id], 'destroyed', 'every earlier key destroyed');
  const after = lineage(h.home, h.collection, NEW_PASSPHRASE);
  assert.equal(after.filter(k => k.state === 'active').length, 1);
  const destroyedEvents = events(h.home, NEW_PASSPHRASE).events.filter(e => e.kind === 'key.destroyed');
  assert.deepEqual(destroyedEvents.map(e => e.body.key_id).sort(), before.map(k => k.id).sort(), 'one event per old key');
  for (const word of Object.values(WORDS)) assert.equal((await h.hits(word)).length, 1);
  const again = JSON.parse((await h.ok(['import', h.archive, '--json'])).stdout);
  assert.equal(again.itemsAdded, 0);
});

test('check 4: a stop after the destroy, before the index step: guidance, and the next search repairs the index', async t => {
  const h = await rekeyHome(t);
  const oldKey = lineage(h.home, h.collection)[0].id;
  const crashed = await h.run(rekeyArgv(h.collection), { hooks: crashAt('after-finish') });
  assert.equal(crashed.code, 2);
  assert.match(crashed.stderr, /the collection key is already rotated; run `backthought index rebuild`; do not run the rekey again/u);
  assert.equal(keyStates(h.home)[oldKey], 'destroyed');
  for (const word of Object.values(WORDS)) assert.equal((await h.hits(word)).length, 1, `${word} found once without a rerun`);
  await assertNotErased(h);
});

test('fixed rule 2: a blob shared by two kept items and an orphan blob are each written once under the new key', async t => {
  const dir = scratch(t, 'foundry-rekey-collection-');
  const { home } = await initVault(dir);
  const run = argv => runInline(dir, [...argv, '--vault', home, '--passphrase-stdin'], { stdin: `${PASSPHRASE}\n` });
  const ok = async argv => {
    const result = await run(argv);
    assert.equal(result.code, 0, `${argv.join(' ')}: ${result.stderr}`);
    return result;
  };
  await ok(['profile', 'add', 'me']);
  const same = message(5101, 'Same', `Text ${WORDS.a}.`);
  await ok(['import', await mailArchive(dir, 'shared.zip', [same, same, message(5102, 'Other', `Text ${WORDS.b}.`)])]);
  const collection = events(home).events.find(e => e.kind === 'item.imported').collection;
  const oldKey = lineage(home, collection)[0].id;
  const oldItems = itemsUnder(home, collection, oldKey);
  const oldBlobs = blobRecords(home).filter(b => b.keyId === oldKey);
  assert.equal(oldItems.length, 3);
  assert.equal(new Set(oldItems.map(e => e.body.blob)).size, 2, 'two items share one blob');
  assert.equal(oldBlobs.length, 2);

  // An orphan: crash after begin, then write one source blob under the new key with no event (an interrupted copy).
  const crashed = await runInline(dir, [...rekeyArgv(collection), '--vault', home, '--passphrase-stdin'],
    { stdin: `${PASSPHRASE}\n`, hooks: crashAt('after-begin') });
  assert.equal(crashed.code, 2);
  const newKey = lineage(home, collection).find(k => k.state === 'active' && k.id !== oldKey).id;
  const vaultDir = join(home, 'vault');
  const source = openVaultReplay(vaultDir, { passphrase: PASSPHRASE });
  let plaintext;
  try {
    plaintext = Buffer.concat([...source.streamBlob(oldBlobs[0].location)]);
  } finally {
    source.close();
  }
  // P-2c2c (r3 m2): the orphan is complete but NOT synced: the codec writer's own `before-batch-fsync` checkpoint
  // stops the batch after the write and before its fsync.
  withKeyring(home, PASSPHRASE, unlocked => {
    const writer = VaultWriter.open(vaultDir, unlocked, {
      checkpoint: point => {
        if (point === 'before-batch-fsync') throw new Error('TEST ONLY stop before the batch fsync');
      },
    });
    try {
      assert.throws(() => writer.appendBatch([{ type: 'blob', keyId: newKey, plaintext }]), /TEST ONLY stop before the batch fsync/u);
    } finally {
      writer.release();
    }
  });
  assert.equal(blobRecords(home).filter(b => b.keyId === newKey).length, 1, 'the orphan exists');

  // The rerun runs inline, on this process's codec: wrap `VaultWriter.open` to pass the writer's existing `checkpoint`
  // option and record, per writer, every checkpoint it reaches (no hook in src).
  const reached = [];
  const realOpen = VaultWriter.open;
  let writers = 0;
  VaultWriter.open = (directory, unlocked, options = {}) => {
    const writer = ++writers;
    return realOpen.call(VaultWriter, directory, unlocked, {
      ...options,
      checkpoint: point => {
        reached.push({ writer, point });
        options.checkpoint?.(point);
      },
    });
  };
  let rerun;
  try {
    rerun = await ok([...rekeyArgv(collection), '--json']);
  } finally {
    VaultWriter.open = realOpen;
  }
  const firstWrite = reached.findIndex(entry => entry.point === 'before-write');
  assert.ok(firstWrite >= 0, 'the rerun writes a copy');
  const openSync = reached.findIndex(entry => entry.writer === reached[firstWrite].writer && entry.point === 'after-open-sync');
  assert.ok(openSync >= 0 && openSync < firstWrite, 'the copy writer syncs the open segment before its first copy write');

  const result = JSON.parse(rerun.stdout);
  assert.equal(result.copied, 3);
  const newItems = itemsUnder(home, collection, newKey);
  const newBlobs = blobRecords(home).filter(b => b.keyId === newKey);
  assert.equal(newItems.length, 3);
  assert.equal(newBlobs.length, 2, 'one blob record per distinct blob: the orphan is reused, the shared blob written once');
  assert.deepEqual(new Set(newItems.map(e => e.body.blob)), new Set(newBlobs.map(b => b.blobId)));
  assert.equal(JSON.parse((await ok(['search', WORDS.a, '--json'])).stdout).results.length, 2);
});

test('fixed rule 1: rekeyed_from in another collection is ignored; the named item stays found', async t => {
  const h = await rekeyHome(t);
  const seqB = await h.seqOf(WORDS.b);
  const vaultDir = join(h.home, 'vault');
  const other = 'me/test-only-other';
  const otherKey = ensureCollectionKeys(join(vaultDir, 'keyring', 'keyring.json'), vaultIdOf(vaultDir),
    { passphrase: PASSPHRASE }, 'me', [other]).keyIds.get(other);
  const text = Buffer.from('TEST ONLY other text zarvelquin.', 'utf8');
  withKeyring(h.home, PASSPHRASE, unlocked => {
    const writer = VaultWriter.open(vaultDir, unlocked);
    try {
      const [blob] = writer.appendBatch([{ type: 'blob', keyId: otherKey, plaintext: Buffer.from(text) }]);
      writer.appendBatch([{
        type: 'event', keyId: otherKey,
        event: {
          ts: '2026-12-17T00:00:00Z', kind: 'item.imported', profile: 'me', collection: other, sensitivity: 'personal',
          source: 'test-only', tags: [],
          body: { blob: blob.id, path: 'test-only.txt', mime: 'text/plain', size: text.length, item_key: 'a'.repeat(64), rekeyed_from: seqB },
        },
      }]);
    } finally {
      writer.release();
    }
  });
  assert.equal(await h.seqOf(WORDS.b), seqB, 'the item named by a foreign rekeyed_from is still found');
  assert.equal((await h.hits('zarvelquin')).length, 1, 'the foreign event projects as a normal item');
  await h.ok(['index', 'rebuild']);
  assert.equal(await h.seqOf(WORDS.b), seqB, 'also after a full rebuild');
});

/** Plant records with the public vault writer (a test-only stand-in for damage or an older record shape). */
function plant(home, items) {
  const vaultDir = join(home, 'vault');
  return withKeyring(home, PASSPHRASE, unlocked => {
    const writer = VaultWriter.open(vaultDir, unlocked);
    try {
      return items.map(item => writer.appendBatch([item])[0]);
    } finally {
      writer.release();
    }
  });
}

const plantedEvent = (collection, body) => ({
  ts: '2026-12-17T00:00:00Z', kind: 'item.imported', profile: 'me', collection, sensitivity: 'personal',
  source: 'test-only', tags: [], body,
});

/** The plaintext of one blob record. */
function blobBytes(home, location) {
  const source = openVaultReplay(join(home, 'vault'), { passphrase: PASSPHRASE });
  try {
    return Buffer.concat([...source.streamBlob(location)]);
  } finally {
    source.close();
  }
}

test('B1, fix r1: a copy event whose blob is missing refuses as damaged before any destroy; nothing changes', async t => {
  const h = await rekeyHome(t);
  const oldKey = lineage(h.home, h.collection)[0].id;
  const seqA = await h.seqOf(WORDS.a);
  await h.run(rekeyArgv(h.collection), { hooks: crashAt('after-begin') });
  const newKey = lineage(h.home, h.collection).find(k => k.state === 'active' && k.id !== oldKey).id;
  plant(h.home, [{
    type: 'event', keyId: newKey,
    event: plantedEvent(h.collection, {
      blob: 'b'.repeat(64), path: 'test-only.txt', mime: 'text/plain', size: 1, item_key: 'c'.repeat(64), rekeyed_from: seqA,
    }),
  }]);
  const vaultDir = join(h.home, 'vault');
  const before = snapshot(vaultDir);
  const refused = await h.run(rekeyArgv(h.collection));
  assert.equal(refused.code, 2, refused.stderr);
  assert.match(refused.stderr, /\[VAULT_DAMAGED\]/u);
  assert.match(refused.stderr, /the old key is kept and nothing was destroyed/u);
  assert.deepEqual(snapshot(vaultDir), before, 'keyring and log unchanged');
  assert.equal(keyStates(h.home)[oldKey], 'active');
  assert.equal(events(h.home).events.filter(e => e.kind === 'key.destroyed').length, 0);
});

test('B2, fix r1: a kept item whose bytes are redacted is not copied; no blob with those bytes under the new key', async t => {
  const dir = scratch(t, 'foundry-rekey-collection-');
  const { home } = await initVault(dir);
  const run = argv => runInline(dir, [...argv, '--vault', home, '--passphrase-stdin'], { stdin: `${PASSPHRASE}\n` });
  const ok = async argv => {
    const result = await run(argv);
    assert.equal(result.code, 0, `${argv.join(' ')}: ${result.stderr}`);
    return result;
  };
  const hits = async word => JSON.parse((await ok(['search', word, '--json'])).stdout).results;
  await ok(['profile', 'add', 'me']);
  const same = message(5201, 'Same', `Text ${WORDS.a}.`);
  // Fix r2 (M3): four items share the redacted bytes, so a rotation skips several (one by sequence, three by tombstone).
  await ok(['import', await mailArchive(dir, 'shared.zip', [same, same, same, same, message(5202, 'Other', `Text ${WORDS.b}.`)])]);
  const collection = events(home).events.find(e => e.kind === 'item.imported').collection;
  const oldKey = lineage(home, collection)[0].id;
  const oldItems = itemsUnder(home, collection, oldKey);
  const counts = new Map();
  for (const e of oldItems) counts.set(e.body.blob, (counts.get(e.body.blob) ?? 0) + 1);
  const sharedBlob = [...counts].find(([, n]) => n === 4)[0];
  const seqX = oldItems.find(e => e.body.blob === sharedBlob).seq;
  const redactedBytes = blobBytes(home, blobRecords(home).find(b => b.keyId === oldKey && b.blobId === sharedBlob).location);
  // Redact one of the four items: the tombstone hides all four (same bytes); the other three stay kept, unredacted events.
  await ok(redactArgv([seqX]));
  assert.equal((await hits(WORDS.a)).length, 0);

  const noRedactedBytes = keyId => {
    for (const record of blobRecords(home).filter(b => b.keyId === keyId)) {
      assert.equal(blobBytes(home, record.location).equals(redactedBytes), false, 'no blob with the redacted bytes');
    }
  };
  for (let round = 1; round <= 2; round++) {
    const result = JSON.parse((await ok([...rekeyArgv(collection), '--json'])).stdout);
    assert.equal(result.copied, 1, `round ${round}: only the unredacted item is copied`);
    const newKey = lineage(home, collection).find(k => k.state === 'active').id;
    assert.equal(itemsUnder(home, collection, newKey).length, 1);
    noRedactedBytes(newKey);
    assert.equal((await hits(WORDS.a)).length, 0, `round ${round}: still hidden`);
    assert.equal((await hits(WORDS.b)).length, 1);
  }
  const status = JSON.parse((await ok(['redact', 'status', String(seqX), '--json'])).stdout);
  assert.equal(status.hidden, true);
  assert.equal(status.removedFromIndex, true);
});

test('M6, fix r1: an item event without body.path refuses in the read-only pass; nothing changes', async t => {
  const h = await rekeyHome(t);
  const oldKey = lineage(h.home, h.collection)[0].id;
  const text = Buffer.from('TEST ONLY pathless text pelvorant.', 'utf8');
  const [blob] = plant(h.home, [{ type: 'blob', keyId: oldKey, plaintext: Buffer.from(text) }]);
  plant(h.home, [{
    type: 'event', keyId: oldKey,
    event: plantedEvent(h.collection, { blob: blob.id, mime: 'text/plain', size: text.length, item_key: 'd'.repeat(64) }),
  }]);
  assert.equal((await h.hits('pelvorant')).length, 1, 'the index projects the pathless item');
  const vaultDir = join(h.home, 'vault');
  const before = snapshot(vaultDir);
  const refused = await h.run(rekeyArgv(h.collection));
  assert.equal(refused.code, 2, refused.stderr);
  assert.match(refused.stderr, /\[REKEY_REFUSED\]/u);
  assert.match(refused.stderr, /cannot copy; nothing was changed/u);
  assert.deepEqual(snapshot(vaultDir), before, 'keyring and log unchanged');
  assert.equal(lineage(h.home, h.collection).length, 1, 'no new generation');
});

test('B3 known limit, fix r1: a hard stop after finish, before the index step; the rerun loses nothing', async t => {
  const h = await rekeyHome(t);
  const oldKey = lineage(h.home, h.collection)[0].id;
  const child = fileURLToPath(new URL('./rekey-collection-child.mjs', import.meta.url));
  const stopped = spawnSync(process.execPath, [child, h.dir, h.home, h.collection],
    { encoding: 'utf8', windowsHide: true, timeout: 300_000 });
  assert.notEqual(stopped.status, 0, 'the child was stopped');
  assert.doesNotMatch(stopped.stdout ?? '', /NOT STOPPED/u);
  assert.equal(keyStates(h.home)[oldKey], 'destroyed', 'the child finished before it stopped');
  // The known limit (A-56): the rerun starts a new rotation. Nothing is lost; each item is found exactly once.
  const rerun = JSON.parse((await h.ok([...rekeyArgv(h.collection), '--json'])).stdout);
  assert.equal(rerun.copied, 3);
  assert.equal(lineage(h.home, h.collection).filter(k => k.state === 'active').length, 1);
  for (const word of Object.values(WORDS)) assert.equal((await h.hits(word)).length, 1, `${word} found once`);
  const again = JSON.parse((await h.ok(['import', h.archive, '--json'])).stdout);
  assert.equal(again.itemsAdded, 0);
});
