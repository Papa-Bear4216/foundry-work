// TEST ONLY: P-4a (A-58) the throwaway index of a Mode B second copy read in place. Every vault, key and text is synthetic.
import assert from 'node:assert/strict';
import crypto, { createHash } from 'node:crypto';
import {
  chmodSync, copyFileSync, cpSync, existsSync, lstatSync, mkdirSync, mkdtempDisposableSync, readdirSync, readFileSync, renameSync,
  symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { syncBuiltinESMExports } from 'node:module';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { decodeKeyring, unlockVault, writeIndexKeyring } from 'vault';
import { initSecondCopy, inspectSecondCopyRead, openSecondCopySession, readSecondCopyKeyring } from 'vault/second-copy';
import {
  assertKeyringNotOlder, openItemKeyLookup, readProvenIndexGeneration, rebuildIndex, rebuildIndexUnlessCurrent, searchIndex,
  updateIndex,
} from '../dist/index.js';
import { ids, note, syntheticVault } from './fixture.mjs';

const COPY_ID = 'a1'.repeat(16);
const ntfs = () => ({ type: 'ntfs', method: 'injected' });
const MARKER = 'TEST ONLY plaintext marker qz7-copy-rebuild';

function makeWritable(path) {
  if (!existsSync(path)) return;
  chmodSync(path, 0o700);
  for (const entry of readdirSync(path, { withFileTypes: true })) {
    const full = join(path, entry.name);
    // A link (the B2 junction into the copy) is left alone: chmod follows it, and 0o600 on its target folder would
    // remove the search bit on Linux, so the cleanup could not enter the copy (EACCES). rm removes the link itself.
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) makeWritable(full);
    else chmodSync(full, 0o600);
  }
}

/** Every entry below `root` with its type and, for files, the SHA-256 of its bytes (lock files included). */
function tree(root) {
  const out = [];
  const walk = relative => {
    for (const entry of readdirSync(join(root, relative), { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const path = join(relative, entry.name);
      if (entry.isDirectory()) {
        out.push(`${path}/`);
        walk(path);
      } else {
        out.push(`${path} ${createHash('sha256').update(readFileSync(join(root, path))).digest('hex')}`);
      }
    }
  };
  walk('');
  return out;
}

/** True when any file below `path` (a file or a folder) holds `needle`. */
function holds(path, needle) {
  const stat = lstatSync(path, { throwIfNoEntry: false });
  if (stat === undefined) return false;
  if (stat.isFile()) return readFileSync(path).includes(needle);
  if (!stat.isDirectory()) return false;
  return readdirSync(path).some(name => holds(join(path, name), needle));
}

/**
 * A working vault with two notes (one under `erase` when asked) sealed onto a second copy, a staging folder outside the
 * copy with the throwaway index keyring, and the rebuild options bound to the keyless inspection.
 */
function setup(t, { erase = false } = {}) {
  const temp = mkdtempDisposableSync(join(tmpdir(), 'foundry-copy-rebuild-'));
  t.after(() => { makeWritable(temp.path); temp.remove(); });
  const vault = syntheticVault(join(temp.path, 'working'));
  vault.write(writer => {
    note(writer, 'note-1', `${MARKER} one`);
    writer.closeSegment();
  });
  vault.write(writer => note(writer, 'note-2', `${MARKER} two`, erase ? { keyId: ids.erase, collection: 'test-erase' } : {}));
  if (erase) vault.destroyCollection();
  const drive = join(temp.path, 'drive');
  initSecondCopy(vault.directory, drive, { probe: ntfs, copyId: COPY_ID });
  const session = openSecondCopySession(vault.directory, drive, { probe: ntfs, copyId: COPY_ID });
  const unlocked = vault.unlock();
  let sealed;
  try {
    sealed = session.seal(unlocked);
  } finally {
    unlocked.masterKey.fill(0);
    for (const bytes of unlocked.keys.values()) bytes.fill(0);
    session.release();
  }
  const staging = join(temp.path, 'staging');
  mkdirSync(staging);
  const indexKeyring = join(staging, 'index-keyring.json');
  // Fix r1 (B6): ONE snapshot of the copy's keyring. Fix r2 (M2): the rebuild writes its own throwaway keyring at
  // `indexKeyring` under an ephemeral key; nothing is written there beforehand.
  const snapshot = readSecondCopyKeyring(drive);
  const checked = inspectSecondCopyRead(drive, { anchor: sealed.anchor });
  const options = {
    directory: join(staging, 'index'), vaultDirectory: drive, credential: vault.credential,
    secondCopy: { read: checked.read, keyring: snapshot, indexKeyring },
  };
  return { temp, vault, drive, staging, indexKeyring, sealed, checked, snapshot, options };
}

/** The throwaway keyring's entries, read keylessly (fix r2 M2: no credential of this test opens it). */
function indexKeyringKinds(fixture) {
  return { kinds: JSON.parse(readFileSync(fixture.indexKeyring)).keys.map(entry => `${entry.kind}:${entry.state}`) };
}

/** Run `work` with TMP, TEMP and TMPDIR pointing at `folder` (fix r1 M10), then restore them. */
function withTemp(folder, work) {
  const saved = Object.fromEntries(['TMP', 'TEMP', 'TMPDIR'].map(name => [name, process.env[name]]));
  for (const name of Object.keys(saved)) process.env[name] = folder;
  try {
    assert.equal(tmpdir(), folder);
    return work();
  } finally {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
}

test('in place: the copy stays byte-identical, the throwaway keyring holds index keys only, no plaintext anywhere', t => {
  const fixture = setup(t);
  const isolated = join(fixture.temp.path, 'isolated-temp');
  mkdirSync(isolated);
  const before = tree(fixture.drive);
  const result = withTemp(isolated, () => rebuildIndex(fixture.options));
  assert.equal(result.lastEventSeq, 2);
  assert.equal(result.skipped, 0);
  assert.deepEqual(result.copy, {
    segment: 2, hash: fixture.sealed.head.hash, lastEventSequence: 2, recordsChecked: 4, recordsSkipped: 0,
    activeKeysWithoutRecords: 2, keyringSha256: createHash('sha256').update(fixture.snapshot).digest('hex'),
  });
  assert.deepEqual(tree(fixture.drive), before, 'nothing written on the copy');
  assert.deepEqual(indexKeyringKinds(fixture), { kinds: ['index:active'] });
  // M2: its own master key under an ephemeral key: the copy's credential does not open it; salt and slots differ.
  assert.throws(() => decodeKeyring(readFileSync(fixture.indexKeyring), fixture.vault.credential, fixture.vault.vaultId),
    { code: 'AUTH' });
  const ring = JSON.parse(readFileSync(fixture.indexKeyring));
  for (const other of [JSON.parse(fixture.snapshot), JSON.parse(readFileSync(fixture.vault.keyring))]) {
    assert.notEqual(ring.kdf.salt, other.kdf.salt);
    assert.notEqual(ring.master.by_passphrase, other.master.by_passphrase);
    assert.notEqual(ring.master.by_recovery, other.master.by_recovery);
  }
  assert.ok(existsSync(join(fixture.options.directory, 'generations.sqlite')));
  // S10, M10: the marker is in no staging file and in nothing under the isolated temporary folder (recursive).
  assert.equal(holds(fixture.staging, MARKER), false);
  assert.equal(holds(isolated, MARKER), false);
  // The working vault's keyring and index keys were never used: its keyring still has no index entry.
  assert.deepEqual(JSON.parse(readFileSync(fixture.vault.keyring)).keys.filter(entry => entry.kind === 'index'), []);
});

test('in place: a failed and an interrupted rebuild leave the copy byte-identical; a rerun in the same staging passes', t => {
  const fixture = setup(t);
  const before = tree(fixture.drive);
  const wrongHead = { ...fixture.options, secondCopy: { ...fixture.options.secondCopy,
    read: { head: { segment: 2, hash: 'ab'.repeat(32) } } } };
  assert.throws(() => rebuildIndex(wrongHead), { code: 'CHANGED' });
  assert.deepEqual(tree(fixture.drive), before);
  // M10: the hook fires after an event or blob batch has committed (the `events` / `blobs` checkpoints).
  const stop = new Error('TEST ONLY stop mid-rebuild');
  const phases = [];
  const interrupted = { ...fixture.options, projection: { checkpoint: phase => {
    phases.push(phase);
    if (phase === 'events' || phase === 'blobs') throw stop;
  } } };
  assert.throws(() => rebuildIndex(interrupted), error => error === stop);
  assert.ok(phases.at(-1) === 'events' || phases.at(-1) === 'blobs', phases.join(' '));
  assert.deepEqual(tree(fixture.drive), before);
  const result = rebuildIndex(fixture.options);
  assert.equal(result.copy.recordsChecked, 4);
  assert.deepEqual(tree(fixture.drive), before);
  // Fix r2 (M2, m8): the rerun resets the interrupted run's useless files and starts from a fresh throwaway keyring.
  assert.deepEqual(indexKeyringKinds(fixture).kinds.filter(kind => kind === 'index:active').length, 1);
});

test('A3 through the index: records under a key destroyed in the copy keyring are skipped and counted', t => {
  const fixture = setup(t, { erase: true });
  const before = tree(fixture.drive);
  const result = rebuildIndex(fixture.options);
  assert.equal(result.skipped, 2);
  assert.deepEqual([result.copy.recordsChecked, result.copy.recordsSkipped], [2, 2]);
  assert.deepEqual(tree(fixture.drive), before);
});

test('the secondCopy option is for rebuildIndex only, and its index keyring must be outside the copy', t => {
  const fixture = setup(t);
  const before = tree(fixture.drive);
  for (const call of [
    () => updateIndex(fixture.options),
    () => searchIndex(fixture.options, 'note'),
    () => openItemKeyLookup(fixture.options),
    () => assertKeyringNotOlder(fixture.options),
    () => readProvenIndexGeneration(fixture.options),
    () => rebuildIndexUnlessCurrent(fixture.options, () => true),
  ]) {
    assert.throws(call, { code: 'CONFIG' });
  }
  const inside = { ...fixture.options, secondCopy: { ...fixture.options.secondCopy,
    indexKeyring: join(fixture.drive, 'keyring', 'keyring.json') } };
  assert.throws(() => rebuildIndex(inside), { code: 'CONFIG' });
  assert.deepEqual(tree(fixture.drive), before);
});

test('fix r1 B1, B2: an index folder inside the copy, also through a junction, is refused before anything is created', t => {
  const fixture = setup(t);
  const before = tree(fixture.drive);
  const inside = { ...fixture.options, directory: join(fixture.drive, 'index') };
  assert.throws(() => rebuildIndex(inside), { code: 'CONFIG' });
  const link = join(fixture.temp.path, 'link-into-copy');
  try {
    symlinkSync(fixture.drive, link, process.platform === 'win32' ? 'junction' : 'dir');
  } catch (error) {
    t.diagnostic(`link not created (${error.code}); the junction case is skipped on this platform`);
    assert.deepEqual(tree(fixture.drive), before);
    return;
  }
  const throughLink = { ...fixture.options, directory: join(link, 'index') };
  assert.throws(() => rebuildIndex(throughLink), { code: 'CONFIG' });
  const keyringThroughLink = { ...fixture.options,
    secondCopy: { ...fixture.options.secondCopy, indexKeyring: join(link, 'keyring', 'keyring.json') } };
  assert.throws(() => rebuildIndex(keyringThroughLink), { code: 'CONFIG' });
  assert.deepEqual(tree(fixture.drive), before);
});

test('fix r1 B3: a full keyring copy as the index keyring is refused before any catalog, retirement or staging', t => {
  const fixture = setup(t);
  // A first good rebuild: a catalog and a published generation exist, so a retirement or recovery could follow.
  rebuildIndex(fixture.options);
  const catalog = join(fixture.options.directory, 'generations.sqlite');
  const catalogBytes = readFileSync(catalog);
  const throwawayBytes = readFileSync(fixture.indexKeyring);
  const full = join(fixture.staging, 'full-keyring.json');
  copyFileSync(join(fixture.drive, 'keyring', 'keyring.json'), full);
  const bytes = readFileSync(full);
  const options = { ...fixture.options, secondCopy: { ...fixture.options.secondCopy, indexKeyring: full } };
  assert.throws(() => rebuildIndex(options), { code: 'CONFIG' });
  assert.deepEqual(readFileSync(full), bytes, 'no index key was staged into it');
  assert.deepEqual(readFileSync(catalog), catalogBytes, 'the catalog is unchanged');
  assert.deepEqual(readFileSync(fixture.indexKeyring), throwawayBytes, 'nothing was retired');
  // A fresh staging folder: no catalog is created either.
  const fresh = { ...options, directory: join(fixture.staging, 'fresh-index') };
  assert.throws(() => rebuildIndex(fresh), { code: 'CONFIG' });
  assert.equal(existsSync(join(fresh.directory, 'generations.sqlite')), false);
});

test('fix r1 B4: the plain adapter is refused before any staging file is created', t => {
  const fixture = setup(t);
  const options = { ...fixture.options, policy: { adapter: 'plain', allowPlain: true, checkDiskEncryption: () => true } };
  assert.throws(() => rebuildIndex(options), { code: 'CONFIG' });
  assert.equal(existsSync(fixture.options.directory), false);
});

test('fix r1 B6: the rebuild uses the keyring snapshot; swapping the copy keyring file after it has no effect', t => {
  const fixture = setup(t);
  const path = join(fixture.drive, 'keyring', 'keyring.json');
  chmodSync(path, 0o600);
  writeFileSync(path, '{"TEST ONLY":"not a keyring"}');
  const result = rebuildIndex(fixture.options);
  assert.deepEqual([result.copy.recordsChecked, result.copy.keyringSha256],
    [4, createHash('sha256').update(fixture.snapshot).digest('hex')]);
});

test('fix r2 m6b: the B6 swap after a catalog exists: the next rebuild still uses only the snapshot', t => {
  const fixture = setup(t);
  rebuildIndex(fixture.options);
  assert.ok(existsSync(join(fixture.options.directory, 'generations.sqlite')));
  const path = join(fixture.drive, 'keyring', 'keyring.json');
  chmodSync(path, 0o600);
  writeFileSync(path, '{"TEST ONLY":"not a keyring"}');
  const result = rebuildIndex(fixture.options);
  assert.deepEqual([result.copy.recordsChecked, result.copy.keyringSha256],
    [4, createHash('sha256').update(fixture.snapshot).digest('hex')]);
});

test('fix r2 m6a: an index-only keyring inside the copy, directly and through a link, is refused and left as it is', t => {
  const fixture = setup(t);
  // A scratch index-only keyring placed inside the copy (outside it, an earlier drill's leftover would be removed).
  makeWritable(fixture.drive);
  const scratch = join(fixture.drive, 'scratch');
  mkdirSync(scratch);
  const planted = join(scratch, 'index-keyring.json');
  // Written with the working vault as the stand-in copy root, so the codec's own guard lets the plant through.
  writeIndexKeyring(fixture.vault.directory, planted, fixture.vault.vaultId, Buffer.alloc(32, 7));
  const before = tree(fixture.drive);
  const direct = { ...fixture.options, secondCopy: { ...fixture.options.secondCopy, indexKeyring: planted } };
  assert.throws(() => rebuildIndex(direct), { code: 'CONFIG' });
  const link = join(fixture.temp.path, 'link-to-scratch');
  let linked = true;
  try {
    symlinkSync(scratch, link, process.platform === 'win32' ? 'junction' : 'dir');
  } catch (error) {
    linked = false;
    t.diagnostic(`link not created (${error.code}); the link case is skipped on this platform`);
  }
  if (linked) {
    const through = { ...fixture.options, secondCopy: { ...fixture.options.secondCopy,
      indexKeyring: join(link, 'index-keyring.json') } };
    assert.throws(() => rebuildIndex(through), { code: 'CONFIG' });
  }
  assert.deepEqual(tree(fixture.drive), before, 'the planted keyring is neither removed nor written');
});

test('fix r2 m6a: the check before a stage refuses a keyring folder that became a link into the copy', t => {
  const fixture = setup(t);
  const folder = join(fixture.staging, 'kr');
  mkdirSync(folder);
  const steps = [];
  const options = { ...fixture.options,
    secondCopy: { ...fixture.options.secondCopy, indexKeyring: join(folder, 'index-keyring.json') },
    indexKeyringCheckpoint: step => {
      steps.push(step);
      if (step !== 'stage') return;
      renameSync(folder, `${folder}-moved`);
      symlinkSync(join(fixture.drive, 'keyring'), folder, process.platform === 'win32' ? 'junction' : 'dir');
    } };
  const before = tree(fixture.drive);
  assert.throws(() => rebuildIndex(options), { code: 'CONFIG' });
  assert.deepEqual(steps, ['write', 'stage']);
  assert.deepEqual(tree(fixture.drive), before);
});

test('fix r2 m7: a session credential is refused when secondCopy is set', t => {
  const fixture = setup(t);
  const session = unlockVault(fixture.vault.keyring, fixture.vault.vaultId, fixture.vault.credential);
  try {
    assert.throws(() => rebuildIndex({ ...fixture.options, credential: { session } }), { code: 'CONFIG' });
  } finally {
    session.dispose();
  }
  assert.equal(existsSync(fixture.options.directory), false);
});

test('copy mode reads the credential and each getter once, before staging', t => {
  const fixture = setup(t);
  const recovery = Buffer.from(fixture.vault.credential.recoveryKey);
  const reads = { credential: 0, recoveryKey: 0, session: 0 };
  const options = {
    ...fixture.options,
    get credential() {
      assert.equal(++reads.credential, 1);
      return {
        get recoveryKey() { assert.equal(++reads.recoveryKey, 1); return recovery; },
        get session() { assert.equal(++reads.session, 1); return undefined; },
      };
    },
    indexKeyringCheckpoint(step) {
      if (step === 'write') recovery.fill(0);
    },
  };
  assert.equal(rebuildIndex(options).copy.recordsChecked, 4);
  assert.deepEqual(reads, { credential: 1, recoveryKey: 1, session: 1 });
});

test('the exact throwaway key buffer is wiped on return, on write failure and on a later error', t => {
  const fixture = setup(t);
  const stop = new Error('TEST ONLY stop');
  const randomBytes = crypto.randomBytes;
  let lastAllocation;
  const spy = t.mock.method(crypto, 'randomBytes', (...args) => {
    lastAllocation = randomBytes(...args);
    return lastAllocation;
  });
  syncBuiltinESMExports();
  try {
    for (const failAt of [undefined, 'write', 'stage']) {
      let observed;
      const options = { ...fixture.options, indexKeyringCheckpoint(step) {
        if (step === 'write') {
          observed = lastAllocation;
          assert.equal(observed?.length, 32);
          assert.ok(observed.some(byte => byte !== 0));
        }
        if (step === failAt) throw stop;
      } };
      if (failAt === undefined) assert.equal(rebuildIndex(options).copy.recordsChecked, 4);
      else assert.throws(() => rebuildIndex(options), error => error === stop);
      assert.ok(observed?.every(byte => byte === 0), `ephemeral buffer after ${failAt ?? 'success'}`);
    }
  } finally {
    spy.mock.restore();
    syncBuiltinESMExports();
  }
});

test('copy mode resets interrupted store files but leaves a hot working catalog untouched', t => {
  const fixture = setup(t);
  const { options, staging, vault } = fixture;
  // A kill after opening the lock but before opening the catalog leaves only a store-owned lock file.
  mkdirSync(options.directory);
  new DatabaseSync(join(options.directory, 'writer-lock.sqlite')).close();
  assert.equal(rebuildIndex(options).copy.recordsChecked, 4);

  function copyHot(source, dest) {
    const live = new DatabaseSync(join(source, 'generations.sqlite'));
    try {
      live.exec('PRAGMA cache_size=1; BEGIN IMMEDIATE; UPDATE catalog SET last_seq=last_seq+1000;');
      for (let i = 0; i < 100; i++) live.exec(`CREATE TABLE test_only_spill_${i} (x)`);
      cpSync(source, dest, { recursive: true });
    } finally {
      live.close();
    }
    const catalog = join(dest, 'generations.sqlite');
    assert.ok(lstatSync(`${catalog}-journal`).size > 0);
    const readOnly = new DatabaseSync(catalog, { readOnly: true });
    try {
      assert.throws(() => readOnly.prepare('SELECT * FROM catalog').get(), { errcode: 776 });
    } finally {
      readOnly.close();
    }
  }

  const hotCopy = join(staging, 'hot-copy');
  copyHot(options.directory, hotCopy);
  // Also prove recovery for a P-4a catalog (before the writer lock carried its own mark).
  const lock = new DatabaseSync(join(hotCopy, 'writer-lock.sqlite'));
  try { lock.exec('DROP TABLE copy_read'); } finally { lock.close(); }
  assert.equal(rebuildIndex({ ...options, directory: hotCopy }).copy.recordsChecked, 4);
  assert.equal(existsSync(join(hotCopy, 'generations.sqlite-journal')), false);

  const working = join(staging, 'working');
  rebuildIndex({ directory: working, vaultDirectory: vault.directory, credential: vault.credential });
  const hotWorking = join(staging, 'hot-working');
  copyHot(working, hotWorking);
  const before = tree(hotWorking);
  assert.throws(() => rebuildIndex({ ...options, directory: hotWorking }), { code: 'CONFIG' });
  assert.deepEqual(tree(hotWorking), before);
});

test('fix r2 m8: a working index (unmarked catalog) or a non-empty folder is refused; a marked one is reset and rebuilt', t => {
  const fixture = setup(t);
  const workingIndex = join(fixture.staging, 'working-index');
  rebuildIndex({ directory: workingIndex, vaultDirectory: fixture.vault.directory, credential: fixture.vault.credential });
  const catalogBefore = tree(workingIndex);
  assert.throws(() => rebuildIndex({ ...fixture.options, directory: workingIndex }), { code: 'CONFIG' });
  assert.deepEqual(tree(workingIndex), catalogBefore, 'a working index is never touched');
  const other = join(fixture.staging, 'other');
  mkdirSync(other);
  writeFileSync(join(other, 'TEST-ONLY.txt'), 'TEST ONLY');
  assert.throws(() => rebuildIndex({ ...fixture.options, directory: other }), { code: 'CONFIG' });
  assert.deepEqual(readdirSync(other), ['TEST-ONLY.txt']);
  // A marked folder from an earlier copy-mode rebuild is reset: the rerun starts from one fresh index key.
  rebuildIndex(fixture.options);
  const firstRing = readFileSync(fixture.indexKeyring);
  const result = rebuildIndex(fixture.options);
  assert.equal(result.copy.recordsChecked, 4);
  assert.notDeepEqual(readFileSync(fixture.indexKeyring), firstRing, 'a new throwaway keyring');
  assert.deepEqual(indexKeyringKinds(fixture), { kinds: ['index:active'] });
  // Only the store's own files are reset: a marked folder with any other entry is refused, and that entry stays.
  const extra = join(fixture.options.directory, 'TEST-ONLY-notes.txt');
  writeFileSync(extra, 'TEST ONLY');
  const listed = readdirSync(fixture.options.directory).sort();
  assert.throws(() => rebuildIndex(fixture.options), { code: 'CONFIG' });
  assert.deepEqual(readdirSync(fixture.options.directory).sort(), listed);
  assert.equal(readFileSync(extra, 'utf8'), 'TEST ONLY');
  // The index keyring may not sit inside the index folder (a reset would meet it there).
  const nestedRing = { ...fixture.options, directory: join(fixture.staging, 'fresh'),
    secondCopy: { ...fixture.options.secondCopy, indexKeyring: join(fixture.staging, 'fresh', 'k.json') } };
  assert.throws(() => rebuildIndex(nestedRing), { code: 'CONFIG' });
});
