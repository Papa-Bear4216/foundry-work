// TEST ONLY: P-4a (A-58) the throwaway index of a Mode B second copy read in place. Every vault, key and text is synthetic.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  chmodSync, copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempDisposableSync, readdirSync, readFileSync, symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { decodeKeyring, writeIndexKeyring } from 'vault';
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
  // Fix r1 (B6): ONE snapshot of the copy's keyring; the throwaway keyring and the rebuild use it.
  const snapshot = readSecondCopyKeyring(drive);
  writeIndexKeyring(drive, snapshot, indexKeyring, vault.vaultId, vault.credential);
  const checked = inspectSecondCopyRead(drive, { anchor: sealed.anchor });
  const options = {
    directory: join(staging, 'index'), vaultDirectory: drive, credential: vault.credential,
    secondCopy: { read: checked.read, keyring: snapshot, indexKeyring },
  };
  return { temp, vault, drive, staging, indexKeyring, sealed, checked, snapshot, options };
}

function indexKeyringKinds(fixture) {
  const ring = JSON.parse(readFileSync(fixture.indexKeyring));
  const unlocked = decodeKeyring(readFileSync(fixture.indexKeyring), fixture.vault.credential, fixture.vault.vaultId);
  try {
    return { kinds: ring.keys.map(entry => `${entry.kind}:${entry.state}`), unwrapped: unlocked.keys.size };
  } finally {
    unlocked.masterKey.fill(0);
    for (const bytes of unlocked.keys.values()) bytes.fill(0);
  }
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
  assert.deepEqual(indexKeyringKinds(fixture), { kinds: ['index:active'], unwrapped: 1 });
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
  // The staged key of the interrupted run is resumed, so exactly one index key is active.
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

test('the secondCopy option is for rebuildIndex only, and its index keyring must exist outside the copy', t => {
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
  const missing = { ...fixture.options, secondCopy: { ...fixture.options.secondCopy,
    indexKeyring: join(fixture.staging, 'absent.json') } };
  assert.throws(() => rebuildIndex(missing), { code: 'CONFIG' });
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
