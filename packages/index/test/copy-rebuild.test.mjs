// TEST ONLY: P-4a (A-58) the throwaway index of a Mode B second copy read in place. Every vault, key and text is synthetic.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempDisposableSync, readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { decodeKeyring, writeIndexKeyring } from 'vault';
import { initSecondCopy, openSecondCopySession, verifySecondCopy } from 'vault/second-copy';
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
  writeIndexKeyring(join(drive, 'keyring', 'keyring.json'), indexKeyring, vault.vaultId, vault.credential);
  const checked = verifySecondCopy(drive, { anchor: sealed.anchor });
  const options = {
    directory: join(staging, 'index'), vaultDirectory: drive, credential: vault.credential,
    secondCopy: { read: checked.read, indexKeyring },
  };
  return { temp, vault, drive, staging, indexKeyring, sealed, checked, options };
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

test('in place: the copy stays byte-identical, the throwaway keyring holds index keys only, no plaintext anywhere', t => {
  const fixture = setup(t);
  const tempBefore = new Set(readdirSync(tmpdir()));
  const before = tree(fixture.drive);
  const result = rebuildIndex(fixture.options);
  assert.equal(result.lastEventSeq, 2);
  assert.equal(result.skipped, 0);
  assert.deepEqual(result.copy, {
    segment: 2, hash: fixture.sealed.head.hash, lastEventSequence: 2, recordsChecked: 4, recordsSkipped: 0,
    activeKeysWithoutRecords: 2,
  });
  assert.deepEqual(tree(fixture.drive), before, 'nothing written on the copy');
  assert.deepEqual(indexKeyringKinds(fixture), { kinds: ['index:active'], unwrapped: 1 });
  assert.ok(existsSync(join(fixture.options.directory, 'generations.sqlite')));
  // S10: the marker is in no staging file and in no new entry of the OS temporary folder.
  assert.equal(holds(fixture.staging, MARKER), false);
  for (const name of readdirSync(tmpdir())) {
    if (!tempBefore.has(name)) assert.equal(holds(join(tmpdir(), name), MARKER), false, name);
  }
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
  const stop = new Error('TEST ONLY stop mid-rebuild');
  const interrupted = { ...fixture.options, projection: { checkpoint: () => { throw stop; } } };
  assert.throws(() => rebuildIndex(interrupted), error => error === stop);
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
