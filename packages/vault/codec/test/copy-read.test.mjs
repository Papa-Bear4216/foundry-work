// TEST ONLY: P-4a (A-58) in-place read of a Mode B second copy. Every vault, key and text is synthetic.
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import {
  chmodSync, existsSync, mkdirSync, mkdtempDisposableSync, readdirSync, readFileSync, renameSync, rmSync, symlinkSync,
  truncateSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  beginCollectionRekey, checkSigningKey, compareKeyrings, decodeKeyring, encodeKeyring, ensureCollectionKeys,
  finishCollectionRekey, initializeVault, openVaultReplay, rekeyAll,
  resetPassphrase, retireIndexKey, stageIndexKey, VaultWriter, writeIndexKeyring,
} from '../src/index.ts';
import { destroyKeyringEntries, readKeyring } from '../src/keyring.ts';
import { sameFolderAbove } from '../src/copy-path.ts';
import { signingPublicKey } from '../src/manifest.ts';
import { HEADER_BYTES } from '../src/record.ts';
import { formatRecoveryKey } from '../src/recovery.ts';
import {
  initSecondCopy, inspectSecondCopyRead, MAX_MANIFEST_BYTES, openSecondCopySession, readSecondCopyKeyring, verifySecondCopy,
} from '../src/second-copy.ts';

const VAULT_ID = 'c4'.repeat(16);
const OTHER_VAULT_ID = 'd5'.repeat(16);
const COPY_ID = 'a1'.repeat(16);
const DATE = '2026-01-01T00:00:00Z';
const PASSPHRASE = 'TEST ONLY copy-read synthetic passphrase';
const key = value => Buffer.alloc(32, value);
const RECOVERY = key(175);
const credential = { recoveryKey: RECOVERY };
const ids = { profile: '11'.repeat(16), live: '22'.repeat(16), erase: '33'.repeat(16), system: '44'.repeat(16), signing: '55'.repeat(16) };
const ntfs = () => ({ type: 'ntfs', method: 'injected' });
const active = (key_id, kind, parent, value, extra = {}) =>
  ({ key_id, kind, parent, key: key(value), state: 'active', created_at: DATE, ...extra });

/** A keyring like the index fixture's: one profile, three collections, one signing key (master key 6). */
function keyringBytes({ vaultId = VAULT_ID, signing = 5, omit = [] } = {}) {
  const entries = [
    active(ids.profile, 'profile', 'master', 1, { label: 'TEST ONLY profile' }),
    active(ids.live, 'collection', ids.profile, 2, { label: 'test-live' }),
    active(ids.erase, 'collection', ids.profile, 3, { label: 'test-erase' }),
    active(ids.system, 'collection', ids.profile, 4, { label: 'system' }),
    active(ids.signing, 'signing', 'master', signing),
  ].filter(entry => !omit.includes(entry.key_id));
  return encodeKeyring({ vaultId, version: 1, masterKey: key(6), entries }, PASSPHRASE, RECOVERY);
}

function wipe(unlocked) {
  unlocked.masterKey.fill(0);
  for (const bytes of unlocked.keys.values()) bytes.fill(0);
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

function setup(t, vaultId = VAULT_ID, ringBytes = keyringBytes({ vaultId })) {
  const temp = mkdtempDisposableSync(join(tmpdir(), 'foundry-copy-read-'));
  t.after(() => { makeWritable(temp.path); temp.remove(); });
  const working = join(temp.path, 'working');
  mkdirSync(join(working, 'keyring'), { recursive: true });
  const keyring = join(working, 'keyring', 'keyring.json');
  writeFileSync(keyring, ringBytes);
  initializeVault(working, { vaultId, createdAt: DATE, signingPublicKey: signingPublicKey(key(5)) });
  const drive = join(temp.path, 'drive');
  const unlock = () => decodeKeyring(readFileSync(keyring), credential, vaultId);
  let sealed = 0;
  return {
    root: temp.path, working, drive, keyring, vaultId,
    append(items, close = false) {
      const unlocked = unlock();
      const writer = VaultWriter.open(working, unlocked);
      try {
        const result = writer.appendBatch(items);
        if (close) writer.closeSegment();
        return result;
      } finally {
        writer.release();
        wipe(unlocked);
      }
    },
    seal(options = {}) {
      if (sealed++ === 0) initSecondCopy(working, drive, { probe: ntfs, copyId: COPY_ID });
      const session = openSecondCopySession(working, drive, { probe: ntfs, copyId: COPY_ID, ...options });
      const unlocked = unlock();
      try {
        return session.seal(unlocked);
      } finally {
        wipe(unlocked);
        session.release();
      }
    },
    /** The real erase step 2 primitive: the listed keys `wrapped: null`, both master wraps unchanged. */
    destroy(...keyIds) {
      const bytes = readFileSync(keyring);
      const unlocked = decodeKeyring(bytes, credential, vaultId);
      try {
        writeFileSync(keyring, destroyKeyringEntries(readKeyring(bytes, vaultId), unlocked.masterKey, keyIds));
      } finally {
        wipe(unlocked);
      }
    },
    /** Replace the copy's keyring bytes (the drive's keyring is never checked keylessly). */
    driveKeyring(bytes) {
      const path = join(drive, 'keyring', 'keyring.json');
      chmodSync(path, 0o600);
      writeFileSync(path, bytes);
    },
  };
}

const event = (marker, keyId = ids.live) => ({ type: 'event', keyId, event: { kind: 'vault.created', body: { marker } } });
const blob = (text, keyId = ids.live) => ({ type: 'blob', keyId, plaintext: Buffer.from(text) });
const segmentDir = (root, n) => join(root, 'segments', String(n).padStart(6, '0'));

/** Two sealed segments on the drive: 3 events and 2 blobs under `live`, 1 event under `erase`. */
function twoSegments(vault) {
  vault.append([event('TEST ONLY one'), blob('TEST ONLY blob one')], true);
  vault.append([event('TEST ONLY two'), blob('TEST ONLY blob two'), event('TEST ONLY three'), event('TEST ONLY four', ids.erase)]);
  return vault.seal();
}

const sha = bytes => createHash('sha256').update(bytes).digest('hex');

/** An in-place capture bound to `read`, with ONE snapshot of the copy's keyring (taken here unless given). */
function capture(directory, read, keyring = readSecondCopyKeyring(directory)) {
  return openVaultReplay(directory, credential, {}, { secondCopy: { ...read, keyring } });
}

function readAll(directory, read, keyring) {
  const source = capture(directory, read, keyring);
  try {
    const items = [...source.replay()];
    return { items, copy: source.copy, boundary: source.boundary };
  } finally {
    source.close();
  }
}

test('in place: inspectSecondCopyRead gives the read bounds, the capture ends at that head, counts, and writes nothing', t => {
  const vault = setup(t);
  const sealed = twoSegments(vault);
  const before = tree(vault.drive);
  const byAnchor = inspectSecondCopyRead(vault.drive, { anchor: sealed.anchor });
  const byWorking = inspectSecondCopyRead(vault.drive, { workingVault: vault.working, recorded: sealed.head, copyId: COPY_ID });
  assert.equal(byAnchor.lastEventSequence, 4);
  assert.deepEqual(byAnchor.read, { head: { segment: 2, hash: sealed.head.hash } });
  assert.deepEqual(byWorking.read, byAnchor.read);
  assert.equal(byWorking.lastEventSequence, 4);
  const { items, copy, boundary } = readAll(vault.drive, byAnchor.read);
  assert.deepEqual(items.map(item => item.type), ['event', 'event', 'event', 'event', 'blob', 'blob']);
  assert.deepEqual(copy, {
    segment: 2, hash: sealed.head.hash, lastEventSequence: 4, recordsChecked: 6, recordsSkipped: 0,
    activeKeysWithoutRecords: 1, keyringSha256: sha(readFileSync(join(vault.drive, 'keyring', 'keyring.json'))),
  });
  assert.equal(boundary.lastEventSequence, 4);
  assert.deepEqual(boundary.openStreams, []);
  assert.deepEqual(tree(vault.drive), before, 'nothing written on the copy');
  // Default behaviour unchanged: a second copy is refused without the option, a working vault has no report.
  assert.throws(() => openVaultReplay(vault.drive, credential), { code: 'INVENTORY' });
  const working = openVaultReplay(vault.working, credential);
  try {
    assert.equal(working.copy, undefined);
  } finally {
    working.close();
  }
  assert.deepEqual(tree(vault.drive), before);
});

test('in place: a capture that ends past, short of or off the given head fails CHANGED; the copy is unchanged', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one')], true);
  const first = vault.seal();
  vault.append([event('TEST ONLY two')], true);
  const second = vault.seal();
  assert.equal(second.head.segment, 2);
  const before = tree(vault.drive);
  for (const head of [first.head, { segment: 3, hash: 'ab'.repeat(32) }, { segment: 2, hash: first.head.hash }]) {
    assert.throws(() => capture(vault.drive, { head }), { code: 'CHANGED' });
  }
  assert.throws(() => capture(vault.drive, { head: { segment: -1, hash: 'x' } }),
    { code: 'SCHEMA' });
  assert.deepEqual(tree(vault.drive), before);
});

test('in place: segment folders from the inspection bound on are left out exactly as the inspection left them', t => {
  const vault = setup(t);
  const sealed = twoSegments(vault);
  makeWritable(vault.drive);
  // A partial folder (an interrupted copy that wrote no manifest yet).
  mkdirSync(segmentDir(vault.drive, 3));
  writeFileSync(join(segmentDir(vault.drive, 3), 'events-0001.fvr'), 'TEST ONLY partial');
  const before = tree(vault.drive);
  const checked = inspectSecondCopyRead(vault.drive, { anchor: sealed.anchor });
  assert.deepEqual(checked.read, { head: { segment: 2, hash: sealed.head.hash }, exclude: 3 });
  assert.equal(readAll(vault.drive, checked.read).copy.segment, 2);
  // Without the bound the capture reads the partial folder and fails.
  assert.throws(() => capture(vault.drive, { head: checked.read.head }),
    { code: 'INVENTORY' });
  assert.deepEqual(tree(vault.drive), before);
});

test('in place: a copy that changes between the capture and a later pass fails CHANGED', t => {
  const vault = setup(t);
  const sealed = twoSegments(vault);
  const source = capture(vault.drive, { head: sealed.head });
  try {
    makeWritable(vault.drive);
    const path = join(segmentDir(vault.drive, 1), 'pack-0001.fvr');
    const bytes = readFileSync(path);
    bytes[bytes.length - 1] ^= 1;
    writeFileSync(path, bytes);
    assert.throws(() => [...source.replay()], { code: 'CHANGED' });
  } finally {
    source.close();
  }
});

test('A3: records under a key destroyed in the copy keyring are skipped and counted; a missing key id fails KEY_MISSING', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one'), blob('TEST ONLY blob one')], true);
  vault.append([event('TEST ONLY erased one', ids.erase), blob('TEST ONLY erased blob', ids.erase)]);
  vault.destroy(ids.erase);
  const sealed = vault.seal();
  const { items, copy } = readAll(vault.drive, { head: sealed.head });
  assert.equal(items.filter(item => item.type === 'skipped').length, 2);
  assert.equal(copy.recordsSkipped, 2);
  assert.equal(copy.recordsChecked, 2);
  // `erase` is destroyed (never "without records"); `system` is active with no record.
  assert.equal(copy.activeKeysWithoutRecords, 1);
  // The copy's keyring without the `erase` entry at all: a record under an unknown key id is a named failure.
  const before = tree(vault.drive);
  vault.driveKeyring(keyringBytes({ omit: [ids.erase] }));
  const changed = tree(vault.drive);
  assert.notDeepEqual(changed, before);
  assert.throws(() => capture(vault.drive, { head: sealed.head }), { code: 'KEY_MISSING' });
  assert.deepEqual(tree(vault.drive), changed, 'the failed read wrote nothing');
});

test('S2: the copy keyring signing seed must give the vault signing key (SIGNING_KEY)', t => {
  const vault = setup(t);
  const sealed = twoSegments(vault);
  const unlocked = decodeKeyring(readFileSync(vault.keyring), credential, VAULT_ID);
  try {
    const publicKey = signingPublicKey(key(5)).toString('base64');
    assert.doesNotThrow(() => checkSigningKey(unlocked, publicKey));
    assert.throws(() => checkSigningKey(unlocked, signingPublicKey(key(9)).toString('base64')), { code: 'SIGNING_KEY' });
  } finally {
    wipe(unlocked);
  }
  vault.driveKeyring(keyringBytes({ signing: 9 }));
  assert.throws(() => capture(vault.drive, { head: sealed.head }), { code: 'SIGNING_KEY' });
});

test('A2: the keyless keyring comparison (same, reset passphrase, rekey --all, erase sealed before its end, index keys)', t => {
  const vault = setup(t);
  const original = readFileSync(vault.keyring);
  const same = compareKeyrings(original, original, VAULT_ID);
  assert.deepEqual(same, {
    copyVersion: 1, workingVersion: 1, passphraseSlotSame: true, recoverySlotSame: true, destroyedHereStillWrapped: [],
  });
  // An index key staged and retired on the working device is not an erasure.
  stageIndexKey(vault.keyring, VAULT_ID, credential, 'ee'.repeat(16)).fill(0);
  const staged = readFileSync(vault.keyring);
  retireIndexKey(vault.keyring, VAULT_ID, credential, 'ee'.repeat(16));
  assert.deepEqual(compareKeyrings(staged, readFileSync(vault.keyring), VAULT_ID).destroyedHereStillWrapped, []);
  // A collection erased on the working device after the copy's last seal (the copy still wraps its key).
  vault.destroy(ids.erase);
  const erased = compareKeyrings(original, readFileSync(vault.keyring), VAULT_ID);
  assert.deepEqual([erased.passphraseSlotSame, erased.recoverySlotSame, erased.destroyedHereStillWrapped],
    [true, true, [ids.erase]]);
  // reset-passphrase: the passphrase slot differs, the recovery slot is the same.
  resetPassphrase(vault.keyring, VAULT_ID, formatRecoveryKey(RECOVERY), { passphrase: 'TEST ONLY new passphrase' });
  const reset = compareKeyrings(original, readFileSync(vault.keyring), VAULT_ID);
  assert.deepEqual([reset.passphraseSlotSame, reset.recoverySlotSame], [false, true]);
  assert.ok(reset.workingVersion > reset.copyVersion);
  // rekey --all: both slots differ.
  const afterReset = readFileSync(vault.keyring);
  rekeyAll(vault.keyring, VAULT_ID, { recoveryKey: formatRecoveryKey(RECOVERY) }, { passphrase: 'TEST ONLY rekeyed', recoveryKey: key(176), erased: {} });
  const rekeyed = compareKeyrings(afterReset, readFileSync(vault.keyring), VAULT_ID);
  assert.deepEqual([rekeyed.passphraseSlotSame, rekeyed.recoverySlotSame], [false, false]);
  // Another vault's keyring is refused (keyless vault-id check).
  assert.throws(() => compareKeyrings(original, keyringBytes({ vaultId: OTHER_VAULT_ID }), VAULT_ID), { code: 'KEY' });
});

test('A2, fix r2 M2: the throwaway keyring has its own master key under an ephemeral key; nothing of the copy opens it', t => {
  const vault = setup(t);
  const sealed = twoSegments(vault);
  const source = join(vault.drive, 'keyring', 'keyring.json');
  const before = tree(vault.drive);
  const staging = join(vault.root, 'staging');
  mkdirSync(staging);
  const path = join(staging, 'index-keyring.json');
  const ephemeral = randomBytes(32);
  writeIndexKeyring(vault.drive, path, VAULT_ID, ephemeral);
  const ring = JSON.parse(readFileSync(path));
  assert.deepEqual([ring.vault_id, ring.version, ring.keys], [VAULT_ID, 1, []]);
  // Its KDF salt and both master slots differ from the copy's and the working keyring's.
  for (const other of [JSON.parse(readFileSync(source)), JSON.parse(readFileSync(vault.keyring))]) {
    assert.notEqual(ring.kdf.salt, other.kdf.salt);
    assert.notEqual(ring.master.by_passphrase, other.master.by_passphrase);
    assert.notEqual(ring.master.by_recovery, other.master.by_recovery);
  }
  // The copy's (and the working vault's) recovery key and passphrase do not open it; only the ephemeral key does.
  assert.throws(() => decodeKeyring(readFileSync(path), credential, VAULT_ID), { code: 'AUTH' });
  assert.throws(() => decodeKeyring(readFileSync(path), { passphrase: PASSPHRASE }, VAULT_ID), { code: 'AUTH' });
  const unlocked = decodeKeyring(readFileSync(path), { recoveryKey: ephemeral }, VAULT_ID);
  assert.equal(unlocked.keys.size, 0);
  assert.notDeepEqual(unlocked.masterKey, key(6), 'a fresh master key, not the copy\'s');
  wipe(unlocked);
  stageIndexKey(path, VAULT_ID, { recoveryKey: ephemeral }, 'ef'.repeat(16)).fill(0);
  assert.deepEqual(JSON.parse(readFileSync(path)).keys.map(entry => entry.kind), ['index']);
  assert.throws(() => writeIndexKeyring(vault.drive, path, VAULT_ID, ephemeral), /already exists/u);
  // Once the ephemeral key is wiped, the file opens with nothing.
  const kept = Buffer.from(ephemeral);
  ephemeral.fill(0);
  assert.throws(() => decodeKeyring(readFileSync(path), { recoveryKey: ephemeral }, VAULT_ID), { code: 'AUTH' });
  kept.fill(0);
  assert.deepEqual(tree(vault.drive), before, 'the copy was never read for it, let alone written');
  assert.equal(sealed.head.segment, 2);
});

test('S9 keyless refusals on a real sealed copy: swapped segments, flipped bits, another vault, a missing last segment', t => {
  const fresh = () => {
    const vault = setup(t);
    vault.append([event('TEST ONLY one'), blob('TEST ONLY blob one')], true);
    vault.append([event('TEST ONLY two'), blob('TEST ONLY blob two')], true);
    const sealed = vault.seal();
    makeWritable(vault.drive);
    return { vault, sealed };
  };
  const working = (vault, sealed) => ({ workingVault: vault.working, recorded: sealed.head, copyId: COPY_ID });

  const swapped = fresh();
  renameSync(segmentDir(swapped.vault.drive, 1), join(swapped.vault.drive, 'segments', 'swap'));
  renameSync(segmentDir(swapped.vault.drive, 2), segmentDir(swapped.vault.drive, 1));
  renameSync(join(swapped.vault.drive, 'segments', 'swap'), segmentDir(swapped.vault.drive, 2));
  assert.throws(() => inspectSecondCopyRead(swapped.vault.drive, { anchor: swapped.sealed.anchor }),
    { code: 'COPY_VERIFY_FAILED', reason: 'CHAIN' });

  const stream = fresh();
  const streamPath = join(segmentDir(stream.vault.drive, 1), 'pack-0001.fvr');
  const streamBytes = readFileSync(streamPath);
  streamBytes[streamBytes.length - 1] ^= 1;
  writeFileSync(streamPath, streamBytes);
  for (const trust of [{ anchor: stream.sealed.anchor }, working(stream.vault, stream.sealed)]) {
    assert.throws(() => inspectSecondCopyRead(stream.vault.drive, trust),
      error => error.code === 'COPY_VERIFY_FAILED' && ['FILE_HASH', 'LENGTH', 'VERSION', 'SCHEMA'].includes(error.reason));
  }

  const manifest = fresh();
  const manifestPath = join(segmentDir(manifest.vault.drive, 2), 'MANIFEST.json');
  const text = readFileSync(manifestPath, 'utf8');
  const at = text.indexOf('"prev_manifest_sha256":"') + '"prev_manifest_sha256":"'.length;
  writeFileSync(manifestPath, text.slice(0, at) + (text[at] === '0' ? '1' : '0') + text.slice(at + 1));
  assert.throws(() => inspectSecondCopyRead(manifest.vault.drive, { anchor: manifest.sealed.anchor }),
    { code: 'COPY_VERIFY_FAILED', reason: 'SIGNATURE' });

  const mine = fresh();
  const other = setup(t, OTHER_VAULT_ID);
  other.append([event('TEST ONLY other')], true);
  const otherSealed = other.seal();
  assert.throws(() => inspectSecondCopyRead(other.drive, working(mine.vault, mine.sealed)), { code: 'VAULT_MISMATCH' });
  assert.throws(() => inspectSecondCopyRead(other.drive, { anchor: mine.sealed.anchor }), { code: 'ANCHOR' });
  assert.throws(() => inspectSecondCopyRead(mine.vault.drive, { anchor: otherSealed.anchor }), { code: 'ANCHOR' });

  const lost = fresh();
  rmSync(segmentDir(lost.vault.drive, 2), { recursive: true });
  assert.throws(() => inspectSecondCopyRead(lost.vault.drive, { anchor: lost.sealed.anchor }), { code: 'ANCHOR' });
  assert.throws(() => inspectSecondCopyRead(lost.vault.drive, working(lost.vault, lost.sealed)),
    { code: 'ROLLBACK_DETECTED', reason: 'drive-older-than-recorded' });
});

test('A2: a collection rekey sealed between begin and finish: the old generation is destroyed here, still wrapped there', t => {
  const signingOnly = encodeKeyring({ vaultId: VAULT_ID, version: 1, masterKey: key(6),
    entries: [active(ids.signing, 'signing', 'master', 5)] }, PASSPHRASE, RECOVERY);
  const vault = setup(t, VAULT_ID, signingOnly);
  const made = ensureCollectionKeys(vault.keyring, VAULT_ID, credential, 'test', ['test/mail']);
  const g0 = made.keyIds.get('test/mail');
  vault.append([event('TEST ONLY under g0', g0), blob('TEST ONLY blob under g0', g0)], true);
  const begun = beginCollectionRekey(vault.keyring, VAULT_ID, credential, 'test', 'test/mail');
  assert.deepEqual([begun.oldKeyIds, begun.resumed], [[g0], false]);
  const g1 = begun.newKeyId;
  vault.append([event('TEST ONLY copied forward', g1), blob('TEST ONLY blob copied forward', g1)]);
  const sealed = vault.seal();
  const finished = finishCollectionRekey(vault.keyring, VAULT_ID, credential, 'test', 'test/mail');
  assert.equal(finished.destroyed, 1);
  const copyKeyring = readFileSync(join(vault.drive, 'keyring', 'keyring.json'));
  const compared = compareKeyrings(copyKeyring, readFileSync(vault.keyring), VAULT_ID);
  assert.deepEqual(compared.destroyedHereStillWrapped, [g0]);
  assert.deepEqual([compared.passphraseSlotSame, compared.recoverySlotSame], [true, true]);
  assert.ok(compared.workingVersion > compared.copyVersion);
  // The copy still reads in place: records under the old and the new generation are both checked, none skipped.
  const before = tree(vault.drive);
  const { copy } = readAll(vault.drive, inspectSecondCopyRead(vault.drive, { anchor: sealed.anchor }).read);
  // The one active key without records is the profile's marker collection (ensureCollectionKeys creates it).
  assert.deepEqual([copy.recordsChecked, copy.recordsSkipped, copy.activeKeysWithoutRecords], [4, 0, 1]);
  assert.deepEqual(tree(vault.drive), before);
});

test('fix r1 B9: verifySecondCopy keeps its exact old shape; the read bounds come from inspectSecondCopyRead', t => {
  const vault = setup(t);
  const sealed = twoSegments(vault);
  const old = verifySecondCopy(vault.drive, { anchor: sealed.anchor });
  assert.deepStrictEqual(old, { segment: 2, hash: sealed.head.hash, uncommitted: 0 });
  assert.deepStrictEqual(Object.keys(old), ['segment', 'hash', 'uncommitted']);
  const read = inspectSecondCopyRead(vault.drive, { anchor: sealed.anchor });
  assert.deepStrictEqual(read, { ...old, lastEventSequence: 4, read: { head: sealed.head } });
});

test('fix r1 B1, B2: the throwaway keyring is refused inside the copy, also through a junction, before any write', t => {
  const vault = setup(t);
  twoSegments(vault);
  const before = tree(vault.drive);
  const own = join(vault.drive, 'keyring', 'keyring.json');
  for (const path of [own, join(vault.drive, 'keyring', 'index-keyring.json'), join(vault.drive, 'staging', 'k.json')]) {
    assert.throws(() => writeIndexKeyring(vault.drive, path, VAULT_ID, key(9)), { code: 'INSIDE_COPY' });
  }
  assert.deepEqual(tree(vault.drive), before, 'no lock, pending file or write on the copy');
  const link = join(vault.root, 'link-into-copy');
  try {
    symlinkSync(vault.drive, link, process.platform === 'win32' ? 'junction' : 'dir');
  } catch (error) {
    t.diagnostic(`link not created (${error.code}); the junction case is skipped on this platform`);
    return;
  }
  for (const path of [join(link, 'keyring', 'index-keyring.json'), join(link, 'new', 'deeper', 'k.json')]) {
    assert.throws(() => writeIndexKeyring(vault.drive, path, VAULT_ID, key(9)), { code: 'INSIDE_COPY' });
  }
  assert.deepEqual(tree(vault.drive), before);
});

test('fix r1 B6: one keyring snapshot; swapping the copy keyring file after it has no effect on the read', t => {
  const vault = setup(t);
  const sealed = twoSegments(vault);
  const snapshot = readSecondCopyKeyring(vault.drive);
  // A keyring without the `erase` entry would fail KEY_MISSING if the read used the file.
  vault.driveKeyring(keyringBytes({ omit: [ids.erase] }));
  const { copy } = readAll(vault.drive, { head: sealed.head }, snapshot);
  assert.equal(copy.recordsChecked, 6);
  assert.equal(copy.keyringSha256, sha(snapshot));
  assert.throws(() => readAll(vault.drive, { head: sealed.head }), { code: 'KEY_MISSING' });
  // The snapshot is copied on entry: a caller changing its buffer later changes nothing.
  const source = capture(vault.drive, { head: sealed.head }, snapshot);
  try {
    snapshot.fill(0);
    assert.equal([...source.replay()].length, 6);
  } finally {
    source.close();
  }
});

test('fix r1 B8: a malformed keyring snapshot fails with a fixed message that echoes no input bytes', t => {
  const vault = setup(t);
  const sealed = twoSegments(vault);
  const marker = 'TEST ONLY echo-marker-b8';
  for (const bytes of [Buffer.from(`{"${marker}`), Buffer.from(`{"format":"${marker}"}`), Buffer.from([0xff, 0xfe])]) {
    assert.throws(() => capture(vault.drive, { head: sealed.head }, bytes), error => {
      assert.equal(error.message, error.code);
      assert.equal(String(error.stack).includes(marker), false);
      return true;
    });
  }
});

test('fix r1 B7: a read fault in a pass after the capture is CHANGED; a closed source stays KEY', t => {
  const cases = [
    ['segment removed', drive => rmSync(segmentDir(drive, 1), { recursive: true })],
    ['stream truncated', drive => truncateSync(join(segmentDir(drive, 2), 'events-0001.fvr'), 10)],
    ['pack removed', drive => rmSync(join(segmentDir(drive, 1), 'pack-0001.fvr'))],
  ];
  for (const [name, damage] of cases) {
    const vault = setup(t);
    const sealed = twoSegments(vault);
    const source = capture(vault.drive, { head: sealed.head });
    try {
      const blobs = [...source.replay()].filter(item => item.type === 'blob');
      makeWritable(vault.drive);
      damage(vault.drive);
      assert.throws(() => [...source.replay()], { code: 'CHANGED' }, name);
      if (name !== 'stream truncated') assert.throws(() => [...source.streamBlob(blobs[0].location)], { code: 'CHANGED' }, name);
      // The caller's own argument errors are not read faults.
      assert.throws(() => [...source.streamBlob({ ...blobs[0].location, offset: -1 })], { code: 'SCHEMA' }, name);
    } finally {
      source.close();
    }
    assert.throws(() => [...source.replay()], { code: 'KEY' }, name);
  }
});

test('fix r1 M11: a signed uncommitted segment folder is left out; the read ends at the verified head', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one'), blob('TEST ONLY blob one')], true);
  const first = vault.seal();
  vault.append([event('TEST ONLY two'), event('TEST ONLY three')], true);
  const stop = new Error('TEST ONLY drive pulled');
  assert.throws(() => vault.seal({ recorded: first.head, checkpoint: (name, segment) => {
    if (name === 'after-keyring' && segment >= 2) throw stop;
  } }), error => error === stop);
  assert.ok(existsSync(join(segmentDir(vault.drive, 2), 'MANIFEST.json')), 'segment 2 has a signed manifest');
  assert.ok(existsSync(join(segmentDir(vault.drive, 2), 'MANIFEST.sig')));
  assert.ok(existsSync(join(vault.drive, 'SESSION.json')));
  const before = tree(vault.drive);
  for (const trust of [{ anchor: first.anchor }, { workingVault: vault.working, recorded: first.head, copyId: COPY_ID }]) {
    const checked = inspectSecondCopyRead(vault.drive, trust);
    assert.deepEqual([checked.segment, checked.uncommitted, checked.lastEventSequence], [1, 1, 1]);
    assert.deepEqual(checked.read, { head: first.head, exclude: 2 });
    const { items, copy } = readAll(vault.drive, checked.read);
    assert.deepEqual(items.map(item => item.type), ['event', 'blob']);
    assert.deepEqual([copy.segment, copy.lastEventSequence, copy.recordsChecked], [1, 1, 2]);
  }
  assert.deepEqual(tree(vault.drive), before);
});

test('fix r1 M11: a HEAD.json behind the verified chain is accepted; the verified sequence is the chain end', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one')], true);
  const first = vault.seal();
  vault.append([event('TEST ONLY two'), event('TEST ONLY three')], true);
  const second = vault.seal();
  makeWritable(vault.drive);
  writeFileSync(join(vault.drive, 'HEAD.json'), `{"manifest_sha256":"${first.head.hash}","segment":1}`);
  const before = tree(vault.drive);
  // The trusted seal is the first one (a behind HEAD.json must be at or after it); the verified chain runs on to 2.
  for (const trust of [{ anchor: first.anchor }, { workingVault: vault.working, recorded: first.head, copyId: COPY_ID }]) {
    const checked = inspectSecondCopyRead(vault.drive, trust);
    assert.deepEqual([checked.segment, checked.lastEventSequence], [2, 3]);
    assert.deepEqual(checked.read, { head: second.head });
    assert.deepEqual([readAll(vault.drive, checked.read).copy.lastEventSequence], [3]);
  }
  assert.deepEqual(tree(vault.drive), before, 'HEAD.json is never rewritten by a read');
});

test('fix r1 M11: a collection rekey with key.destroyed recorded and sealed while the old key is wrapped in the copy', t => {
  const base = encodeKeyring({ vaultId: VAULT_ID, version: 1, masterKey: key(6), entries: [
    active(ids.profile, 'profile', 'master', 1, { label: 'TEST ONLY profile' }),
    active(ids.system, 'collection', ids.profile, 4, { label: 'system' }),
    active(ids.signing, 'signing', 'master', 5),
  ] }, PASSPHRASE, RECOVERY);
  const vault = setup(t, VAULT_ID, base);
  const g0 = ensureCollectionKeys(vault.keyring, VAULT_ID, credential, 'test', ['test/mail']).keyIds.get('test/mail');
  vault.append([event('TEST ONLY under g0', g0), blob('TEST ONLY blob under g0', g0)], true);
  const { newKeyId: g1 } = beginCollectionRekey(vault.keyring, VAULT_ID, credential, 'test', 'test/mail');
  vault.append([event('TEST ONLY copied forward', g1), blob('TEST ONLY blob copied forward', g1)]);
  // A-48 order: the system `key.destroyed` event first, then (after the seal here) the keyring step.
  vault.append([{ type: 'event', keyId: ids.system, event: { ts: DATE, kind: 'key.destroyed', profile: 'test',
    collection: 'system', sensitivity: 'personal', body: { key_id: g0 } } }]);
  const sealed = vault.seal();
  assert.equal(finishCollectionRekey(vault.keyring, VAULT_ID, credential, 'test', 'test/mail').destroyed, 1);
  const snapshot = readSecondCopyKeyring(vault.drive);
  assert.deepEqual(compareKeyrings(snapshot, readFileSync(vault.keyring), VAULT_ID).destroyedHereStillWrapped, [g0]);
  const before = tree(vault.drive);
  const { items, copy } = readAll(vault.drive, inspectSecondCopyRead(vault.drive, { anchor: sealed.anchor }).read, snapshot);
  // The old generation is still wrapped in the copy: its records are read, not skipped, and the event is there.
  assert.deepEqual([copy.recordsChecked, copy.recordsSkipped, copy.lastEventSequence], [5, 0, 3]);
  assert.ok(items.some(item => item.type === 'event' && item.event.kind === 'key.destroyed' && item.event.body.key_id === g0));
  assert.deepEqual(tree(vault.drive), before);
});

test('fix r2 M1: another name of the copy folder (other case, device path) is inside the copy by (dev, ino)', t => {
  const vault = setup(t);
  twoSegments(vault);
  const before = tree(vault.drive);
  const flipped = vault.drive.replace(/[a-z]/giu, c => (c === c.toLowerCase() ? c.toUpperCase() : c.toLowerCase()));
  if (!existsSync(flipped)) {
    t.diagnostic('the volume is case-sensitive; the differently cased path case is skipped here');
  } else {
    for (const path of [join(flipped, 'keyring', 'index-keyring.json'), join(flipped, 'new', 'k.json')]) {
      assert.throws(() => writeIndexKeyring(vault.drive, path, VAULT_ID, key(9)), { code: 'INSIDE_COPY' });
    }
  }
  if (process.platform === 'win32') {
    // A device path names the same folder; neither the names nor realpath relate it to the copy root.
    const device = `\\\\?\\${vault.drive}`;
    if (existsSync(device)) {
      assert.throws(() => writeIndexKeyring(vault.drive, join(device, 'keyring', 'k.json'), VAULT_ID, key(9)),
        { code: 'INSIDE_COPY' });
    } else {
      t.diagnostic('device paths are not available here; that case is skipped');
    }
  }
  assert.deepEqual(tree(vault.drive), before);
});

test('folder identity checks the copy root, keyring, segments and each segment even under another path', () => {
  const root = 'copy';
  const segments = join(root, 'segments');
  const names = ['00000001', '00000002'];
  const folders = [root, join(root, 'keyring'), segments, ...names.map(name => join(segments, name))];
  const ids = new Map(folders.map((folder, index) => [folder, { dev: 5n, ino: BigInt(index + 1) }]));
  const match = identity => sameFolderAbove(root, join('alias', 'new', 'output'),
    path => path === 'alias' ? identity : ids.get(path), path => {
      assert.equal(path, segments);
      return names;
    });
  for (const folder of folders) assert.equal(match(ids.get(folder)), true, folder);
  assert.equal(match({ dev: 6n, ino: 1n }), false, 'same inode on a different device');
  assert.equal(match({ dev: 5n, ino: 999n }), false, 'same device, different inode');
  ids.set(root, { dev: 5n, ino: 0n });
  assert.equal(match(ids.get(root)), false, 'unknown inode does not match');
});

test('fix r2 m3: ERASED, the caller\'s header hash, a bad offset and a blobFilter error keep their own codes', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one'), blob('TEST ONLY blob one')], true);
  vault.append([blob('TEST ONLY erased blob', ids.erase)]);
  vault.destroy(ids.erase);
  const sealed = vault.seal();
  const working = openVaultReplay(vault.working, credential);
  const source = capture(vault.drive, { head: sealed.head });
  try {
    const items = [...source.replay()];
    const live = items.find(item => item.type === 'blob').location;
    const erased = items.find(item => item.type === 'skipped' && item.recordType === 'blob').location;
    assert.throws(() => [...source.streamBlob(erased)], { code: 'ERASED' });
    assert.throws(() => [...source.streamBlob({ ...live, headerSha256: 'ab'.repeat(32) })], { code: 'FILE_HASH' });
    const badOffset = { ...live, offset: live.offset + 1, encodedLength: live.encodedLength - 1 };
    let expected;
    try { [...working.streamBlob(badOffset)]; } catch (error) { expected = error.code; }
    assert.ok(expected !== undefined && expected !== 'CHANGED');
    assert.throws(() => [...source.streamBlob(badOffset)], { code: expected });
    const thrown = new Error('TEST ONLY caller filter');
    assert.throws(() => [...source.replay({ blobFilter: () => { throw thrown; } })], error => error === thrown);
    const coded = Object.assign(new Error('TEST ONLY coded'), { code: 'AUTH', syscall: 'read' });
    assert.throws(() => [...source.replay({ blobFilter: () => { throw coded; } })], error => error === coded);
  } finally {
    source.close();
    working.close();
  }
});

test('fix r2 m4: after the snapshot the copy keyring file is not looked at (removed, the read still works)', t => {
  const vault = setup(t);
  const sealed = twoSegments(vault);
  const snapshot = readSecondCopyKeyring(vault.drive);
  makeWritable(vault.drive);
  rmSync(join(vault.drive, 'keyring', 'keyring.json'));
  assert.equal(readAll(vault.drive, { head: sealed.head }, snapshot).copy.recordsChecked, 6);
});

test('fix r2 m5: a manifest larger than the inspection allows on the capture read is CHANGED, without reading it', t => {
  const vault = setup(t);
  const sealed = twoSegments(vault);
  const read = inspectSecondCopyRead(vault.drive, { anchor: sealed.anchor }).read;
  const snapshot = readSecondCopyKeyring(vault.drive);
  makeWritable(vault.drive);
  const manifest = join(segmentDir(vault.drive, 1), 'MANIFEST.json');
  truncateSync(manifest, 64 * MAX_MANIFEST_BYTES);
  const before = process.memoryUsage().arrayBuffers;
  assert.throws(() => capture(vault.drive, read, snapshot), { code: 'CHANGED' });
  assert.ok(process.memoryUsage().arrayBuffers - before < 8 * MAX_MANIFEST_BYTES, 'no allocation of the manifest size');
});

test('a changed record header at a replay-issued location reports CHANGED', t => {
  const vault = setup(t);
  const sealed = twoSegments(vault);
  const source = capture(vault.drive, { head: sealed.head });
  try {
    const { location } = [...source.replay()].find(item => item.type === 'blob');
    makeWritable(vault.drive);
    const path = join(segmentDir(vault.drive, location.segment), location.stream);
    const original = readFileSync(path);
    for (const [field, change, callerCode] of [
      ['key id', bytes => { bytes[location.offset + 5] ^= 1; }, 'FILE_HASH'],
      ['length', bytes => {
        const pos = location.offset + HEADER_BYTES - 8;
        bytes.writeBigUInt64BE(bytes.readBigUInt64BE(pos) + 1n, pos);
      }, 'LENGTH'],
      ['magic', bytes => { bytes[location.offset] ^= 1; }, 'VERSION'],
    ]) {
      const changed = Buffer.from(original);
      change(changed);
      writeFileSync(path, changed);
      assert.throws(() => [...source.streamBlob(location)], { code: 'CHANGED' }, field);
      assert.throws(() => [...source.streamBlob({ ...location })], { code: callerCode }, field);
    }
  } finally {
    source.close();
  }
});

test('fix r2 m6c: a byte flipped inside a blob body after the capture: streamBlob fails CHANGED', t => {
  const vault = setup(t);
  const sealed = twoSegments(vault);
  const source = capture(vault.drive, { head: sealed.head });
  try {
    const blob = [...source.replay()].find(item => item.type === 'blob').location;
    makeWritable(vault.drive);
    const path = join(segmentDir(vault.drive, blob.segment), blob.stream);
    const bytes = readFileSync(path);
    bytes[blob.offset + blob.encodedLength - 3] ^= 1;
    writeFileSync(path, bytes);
    assert.throws(() => [...source.streamBlob(blob)], { code: 'CHANGED' });
  } finally {
    source.close();
  }
});
