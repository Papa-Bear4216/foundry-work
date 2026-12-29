// TEST ONLY: Mode B second-copy session (P-3, Architecture 8.1 steps 1 to 7). Every vault, key and text is synthetic.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  chmodSync, cpSync, existsSync, lstatSync, mkdirSync, mkdtempDisposableSync, readdirSync, readFileSync, realpathSync, renameSync, rmdirSync,
  rmSync, statSync, symlinkSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, parse } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { verifyVault, VaultWriter, ensureCollectionKeys, decodeKeyring } from '../src/index.ts';
import {
  addCopyRecord, assertSealFitsRegister, beginCopySeal, checkSecondCopySession, COPY_REGISTERED, COPY_SEALED,
  COPY_UNCONFIRMED, copyInitRefusal, copyRegisteredBody, copyRegisterStatus, copySealedBody, copyUnconfirmedBody,
  diskRelation, emptyRegister, fsutilType, initSecondCopy, inspectCopyTarget, loadCopyRegister, MAX_REGISTER_BYTES,
  mountInfoType, newSealId, openSecondCopySession, pathInside, probeFileSystem, prospectiveSealBounds, readCopyIdentity,
  readCopyRegister, recordSeal, registerFromEvents, MAX_ROOT_ENTRIES, MAX_SEGMENT_ENTRIES, replayCopyRegister,
  SecondCopyError, selectCopy, setLockErrorHookForTest, setSegmentEntryCapForTest, verifySecondCopy, writeCopyRegister,
} from '../src/second-copy.ts';
import { blob, cases, event, fixture, identity, keyId, keyringPath } from './vault-fixture.mjs';
import { inContenderThread } from './vault-fixture.mjs';
// A-51 (AR-2): the global lock order (tested at the end of this file).
import { heldLockNames } from '../src/index.ts';

const ntfs = () => ({ type: 'ntfs', method: 'injected' });
const ID = 'a1'.repeat(16);
const OTHER = 'b2'.repeat(16);
const asCopy = { secondCopy: true };
/** The drive lock file (`LOCK` in the codec). */
const LOCK = '.writer.lock.sqlite';

function makeWritable(path) {
  if (!existsSync(path)) return;
  chmodSync(path, 0o700);
  for (const entry of readdirSync(path, { withFileTypes: true })) {
    const full = join(path, entry.name);
    if (entry.isDirectory()) {
      makeWritable(full);
    } else if (entry.isFile()) {
      chmodSync(full, 0o600);
    }
  }
}

function setup(t) {
  const temp = mkdtempDisposableSync(join(tmpdir(), 'foundry-copy-'));
  t.after(() => { makeWritable(temp.path); temp.remove(); });
  const working = join(temp.path, 'working');
  mkdirSync(working);
  const unlocked = fixture(working);
  const drive = join(temp.path, 'drive');
  return {
    root: temp.path, working, drive, unlocked,
    append(items, close = false) {
      const writer = VaultWriter.open(working, unlocked);
      try {
        const result = writer.appendBatch(items);
        if (close) writer.closeSegment();
        return result;
      } finally {
        writer.release();
      }
    },
    init(target = drive, options = {}) {
      return initSecondCopy(working, target, { probe: ntfs, copyId: ID, ...options });
    },
    session(options = {}, target = drive) {
      const session = openSecondCopySession(working, target, { probe: ntfs, copyId: ID, ...options });
      try {
        return { report: session.report, result: session.seal(unlocked) };
      } finally {
        session.release();
      }
    },
  };
}

/** Every entry below `root` with its type and, for files, the hash of its bytes (lock files included). */
function tree(root) {
  const out = [];
  const walk = relative => {
    for (const entry of readdirSync(join(root, relative), { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const path = join(relative, entry.name);
      if (entry.isDirectory()) {
        out.push(`${path}/`);
        walk(path);
      } else if (entry.isFile()) {
        out.push(`${path} ${createHash('sha256').update(readFileSync(join(root, path))).digest('hex')}`);
      } else {
        out.push(`${path} (link)`);
      }
    }
  };
  walk('');
  return out;
}

const segmentDir = (root, n) => join(root, 'segments', String(n).padStart(6, '0'));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const linkKind = process.platform === 'win32' ? 'junction' : 'dir';

test('init and one session copy every closed segment, close the open one, and leave a verifiable sealed copy', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one'), blob('TEST ONLY blob one')], true);
  vault.append([event('TEST ONLY two'), blob('TEST ONLY blob two'.repeat(4000))]);
  const init = vault.init();
  assert.deepEqual([init.created, init.resumed, init.adoptedFrom], [true, false, undefined]);
  assert.equal(init.disk, 'same-volume');
  assert.equal(readCopyIdentity(vault.drive, identity.vaultId), ID);
  assert.equal(verifyVault(vault.drive, asCopy).position.segment, 0);
  // A working vault never accepts a copy identity file: the opt-in is for second copies only.
  assert.throws(() => verifyVault(vault.drive), { code: 'INVENTORY' });
  const { report, result } = vault.session();
  assert.deepEqual(report.driveHead.segment, 0);
  assert.equal(result.previous.segment, 0);
  assert.equal(result.head.segment, 2);
  assert.equal(result.segmentsCopied, 2);
  assert.equal(result.filesCopied, 8);
  assert.equal(result.keyringWritten, true);
  assert.ok(result.bytesCopied > 18 * 4000);
  const verified = verifyVault(vault.drive, asCopy);
  assert.equal(verified.position.segment, 2);
  assert.equal(verified.position.hash, result.head.hash);
  assert.deepEqual(verifyVault(vault.working).position, verified.position);
  assert.deepEqual(readFileSync(keyringPath(vault.drive)), readFileSync(keyringPath(vault.working)));
  assert.equal(result.keyringVersion, JSON.parse(readFileSync(keyringPath(vault.working))).version);
  assert.deepEqual(JSON.parse(readFileSync(join(vault.drive, 'HEAD.json'))), { manifest_sha256: result.head.hash, segment: 2 });
  for (const n of [1, 2]) {
    for (const name of readdirSync(segmentDir(vault.drive, n))) {
      assert.equal(statSync(join(segmentDir(vault.drive, n), name)).mode & 0o222, 0, `${n}/${name} read-only`);
    }
  }
  assert.equal(result.anchor.segment, 2);
  assert.equal(result.anchor.manifestHash, result.head.hash);
  assert.equal(result.anchor.signingKeyFingerprint, createHash('sha256').update(identity.signingPublicKey).digest('hex'));
  assert.doesNotThrow(() => verifyVault(vault.drive, { anchor: result.anchor, secondCopy: true }));
  // A second session with nothing new copies nothing, keeps the head and does not rewrite the keyring.
  const again = vault.session({ recorded: result.head });
  assert.deepEqual([again.result.segmentsCopied, again.result.keyringWritten], [0, false]);
  assert.deepEqual(again.result.head, result.head);
  // New records are closed into segment 3 and copied.
  vault.append([event('TEST ONLY three')]);
  const third = vault.session({ recorded: result.head });
  assert.deepEqual([third.result.previous.segment, third.result.head.segment, third.result.segmentsCopied], [2, 3, 1]);
  // Init again with the same record: nothing changes.
  const before = tree(vault.drive);
  assert.deepEqual([vault.init().created, vault.init().resumed], [false, true]);
  assert.deepEqual(tree(vault.drive), before);
});

test('a copy has an identity: another record needs --adopt, and a session refuses a mismatched or missing id', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY id')], true);
  vault.init();
  const first = vault.session().result;
  const before = tree(vault.drive);
  assert.equal(inspectCopyTarget(vault.working, vault.drive, { probe: ntfs }).copyId, ID);
  assert.throws(() => vault.init(vault.drive, { copyId: OTHER }), { code: 'COPY_MISMATCH', reason: 'adopt-required' });
  assert.throws(() => vault.session({ copyId: OTHER, recorded: first.head }), { code: 'COPY_MISMATCH', reason: 'different' });
  assert.deepEqual(tree(vault.drive), before);
  // A second valid drive of the same vault cannot stand in for the first.
  const second = join(vault.root, 'second');
  initSecondCopy(vault.working, second, { probe: ntfs, copyId: OTHER });
  assert.throws(() => vault.session({ recorded: null }, second), { code: 'COPY_MISMATCH', reason: 'different' });
  // Adoption is explicit: the folder gets the new id and names the old one.
  const adopted = vault.init(vault.drive, { copyId: OTHER, adopt: true });
  assert.equal(adopted.adoptedFrom, ID);
  assert.equal(readCopyIdentity(vault.drive, identity.vaultId), OTHER);
  assert.throws(() => vault.session({ recorded: first.head }), { code: 'COPY_MISMATCH' });
  assert.equal(vault.session({ copyId: OTHER, recorded: first.head }).result.head.segment, 1);
  // A copy without COPY.json is refused by a session and can only be adopted.
  makeWritable(vault.drive);
  unlinkSync(join(vault.drive, 'COPY.json'));
  assert.throws(() => vault.session({ copyId: OTHER, recorded: first.head }), { code: 'COPY_MISMATCH', reason: 'missing' });
  assert.equal(vault.init(vault.drive, { copyId: ID, adopt: true }).adoptedFrom, null);
});

test('an interrupted copy init is recognised and completed; a foreign or other-record folder is not', t => {
  const vault = setup(t);
  const stop = new Error('TEST ONLY pulled');
  const at = point => name => { if (name === point) throw stop; };
  assert.throws(() => vault.init(vault.drive, { checkpoint: at('init-after-identity') }), error => error === stop);
  // A-45: the drive lock's own file stays behind too.
  assert.deepEqual(readdirSync(vault.drive).sort(), ['.writer.lock.sqlite', 'COPY.json']);
  assert.equal(inspectCopyTarget(vault.working, vault.drive, { probe: ntfs }).state, 'interrupted');
  assert.throws(() => vault.init(vault.drive, { copyId: OTHER }), { code: 'COPY_MISMATCH', reason: 'interrupted-init' });
  const resumed = vault.init();
  assert.deepEqual([resumed.created, resumed.resumed], [false, true]);
  assert.equal(verifyVault(vault.drive, asCopy).position.segment, 0);
  // The layout half-written by initializeVault (no VAULT.json yet) is completed too.
  const half = join(vault.root, 'half');
  mkdirSync(join(half, 'segments'), { recursive: true });
  writeFileSync(join(half, 'COPY.json'), readFileSync(join(vault.drive, 'COPY.json')));
  writeFileSync(join(half, 'HEAD.json.pending'), '{');
  assert.equal(vault.init(half).resumed, true);
  assert.equal(verifyVault(half, asCopy).position.segment, 0);
  // R21-3a (37): only a pending identity file: the folder counts as empty only for the live intent's own record, when
  // the file holds its identity or a prefix of it (empty included).
  const own = Buffer.from(`{"copy_id":"${ID}","format":"foundry-copy/1","vault_id":"${identity.vaultId}"}`);
  for (const [name, bytes] of [['empty', own.subarray(0, 0)], ['prefix', own.subarray(0, 20)], ['complete', own]]) {
    const folder = join(vault.root, `pending-own-${name}`);
    mkdirSync(folder);
    writeFileSync(join(folder, 'COPY.json.pending'), bytes);
    assert.equal(inspectCopyTarget(vault.working, folder, { probe: ntfs, ownPendingCopyId: ID }).state, 'empty', name);
    assert.equal(vault.init(folder, { ownPendingCopyId: ID, removablePendingCopyId: ID }).created, true, name);
    assert.equal(readCopyIdentity(folder, identity.vaultId), ID, name);
    assert.equal(existsSync(join(folder, 'COPY.json.pending')), false, name);
  }
  // Any other pending identity is refused and left in place: no live intent, another copy id, another vault, other
  // bytes, over the size cap.
  const refusedPending = { code: 'TARGET_NOT_EMPTY', reason: 'pending-identity' };
  const otherVault = Buffer.from(`{"copy_id":"${ID}","format":"foundry-copy/1","vault_id":"${'e5'.repeat(16)}"}`);
  for (const [name, bytes, expected] of [
    ['no-intent', own, undefined], ['torn-no-intent', own.subarray(0, 20), undefined], ['other-id', own, OTHER],
    ['other-vault', otherVault, ID], ['other-bytes', Buffer.from('{'.padEnd(10, ' ')), ID], ['over-cap', Buffer.alloc(257, 0x7b), ID],
  ]) {
    const folder = join(vault.root, `pending-${name}`);
    mkdirSync(folder);
    writeFileSync(join(folder, 'COPY.json.pending'), bytes);
    const options = expected === undefined ? {} : { ownPendingCopyId: expected, removablePendingCopyId: expected };
    assert.throws(() => inspectCopyTarget(vault.working, folder, { probe: ntfs, ...options }), refusedPending, name);
    assert.throws(() => vault.init(folder, options), refusedPending, name);
    assert.deepEqual(readdirSync(folder), ['COPY.json.pending'], name);
    assert.deepEqual(readFileSync(join(folder, 'COPY.json.pending')), bytes, name);
  }
  // A pending file replaced after the first inspection stays: A-45, the inspection under the drive lock sees it and
  // stops with CHANGED before anything is written (the check right before the removal stays as a second guard).
  const changed = { code: 'COPY_VERIFY_FAILED', reason: 'CHANGED' };
  const swapped = join(vault.root, 'pending-swapped');
  mkdirSync(swapped);
  writeFileSync(join(swapped, 'COPY.json.pending'), own);
  const foreignPending = Buffer.from(own.toString().replace(ID, OTHER));
  assert.throws(() => vault.init(swapped, {
    ownPendingCopyId: ID, removablePendingCopyId: ID,
    afterInspection: () => writeFileSync(join(swapped, 'COPY.json.pending'), foreignPending),
  }), changed);
  assert.deepEqual(readFileSync(join(swapped, 'COPY.json.pending')), foreignPending);
  assert.deepEqual(readdirSync(swapped).sort(), ['.writer.lock.sqlite', 'COPY.json.pending']);
  // A-45 (37): the classify id alone never authorizes a removal: the folder counts as empty, but the live record's
  // own pending file is refused and left when no removal id is given.
  const unauthorized = join(vault.root, 'pending-unauthorized');
  mkdirSync(unauthorized);
  writeFileSync(join(unauthorized, 'COPY.json.pending'), own);
  assert.throws(() => vault.init(unauthorized, { ownPendingCopyId: ID }), refusedPending);
  assert.deepEqual(readFileSync(join(unauthorized, 'COPY.json.pending')), own);
  assert.equal(existsSync(join(unauthorized, 'COPY.json')), false);
  // Two initializers both saw an empty folder (A-45): the second one runs to completion in the first one's gap
  // before the lock and keeps its COPY.json; the first one inspects again under the lock and writes nothing.
  const raced = join(vault.root, 'raced');
  let inner;
  let afterInner;
  assert.throws(() => vault.init(raced, {
    copyId: OTHER, afterInspection: () => { inner = vault.init(raced); afterInner = tree(raced); },
  }), changed);
  assert.equal(inner.created, true);
  const racedTree = tree(raced);
  assert.deepEqual(racedTree, afterInner, 'the first initializer wrote nothing');
  assert.equal(readCopyIdentity(raced, identity.vaultId), ID);
  assert.equal(existsSync(join(raced, 'COPY.json.pending')), false);
  assert.equal(verifyVault(raced, asCopy).position.segment, 0);
  assert.throws(() => vault.init(raced, { copyId: OTHER, afterInspection: () => {} }), { code: 'COPY_MISMATCH', reason: 'adopt-required' });
  assert.deepEqual(tree(raced), racedTree);
  // --adopt never removes a pending identity it does not own.
  const adoptFolder = join(vault.root, 'adopt-stale');
  cpSync(vault.drive, adoptFolder, { recursive: true });
  writeFileSync(join(adoptFolder, 'COPY.json.pending'), foreignPending);
  assert.throws(() => vault.init(adoptFolder, { copyId: OTHER, adopt: true }), refusedPending);
  assert.deepEqual(readFileSync(join(adoptFolder, 'COPY.json.pending')), foreignPending);
  assert.equal(readCopyIdentity(adoptFolder, identity.vaultId), ID);
  // A head without COPY.json is not Foundry's own unfinished init.
  const foreign = join(vault.root, 'foreign-head');
  mkdirSync(foreign);
  writeFileSync(join(foreign, 'HEAD.json'), '{}');
  assert.throws(() => vault.init(foreign), { code: 'TARGET_NOT_EMPTY' });
});

test('copy init holds the drive lock: a second init is COPY_BUSY, and lock files left by a crash still count as empty (A-45)', t => {
  const vault = setup(t);
  const stop = new Error('TEST ONLY pulled');
  const at = point => name => { if (name === point) throw stop; };
  const own = Buffer.from(`{"copy_id":"${ID}","format":"foundry-copy/1","vault_id":"${identity.vaultId}"}`);
  const authorized = { ownPendingCopyId: ID, removablePendingCopyId: ID };
  // A second init started while the first one holds the lock waits for it and stops with COPY_BUSY; the first finishes.
  const busy = join(vault.root, 'busy');
  let second;
  const first = vault.init(busy, {
    checkpoint: point => {
      if (point !== 'init-after-lock') return;
      try {
        // A-51 / AR2-F1: the second init is a real contender in another thread (the same thread is refused LOCK_ORDER).
        inContenderThread(`async ({ moduleUrl, working, target, copyId }) => {
          const secondCopy = await import(moduleUrl);
          secondCopy.initSecondCopy(working, target, { probe: () => ({ type: 'ntfs', method: 'injected' }), copyId });
        }`, { moduleUrl: new URL('../src/second-copy.ts', import.meta.url).href, working: vault.working, target: busy, copyId: OTHER });
        second = 'finished';
      } catch (error) {
        second = error;
      }
    },
  });
  assert.equal(second.code, 'COPY_BUSY');
  assert.equal(first.created, true);
  assert.equal(readCopyIdentity(busy, identity.vaultId), ID);
  assert.equal(verifyVault(busy, asCopy).position.segment, 0);
  // A crash right after the lock was taken leaves only the lock file: a retry classifies the folder empty and finishes.
  const crashed = join(vault.root, 'crashed');
  assert.throws(() => vault.init(crashed, { checkpoint: at('init-after-lock') }), error => error === stop);
  assert.deepEqual(readdirSync(crashed), [LOCK]);
  assert.equal(inspectCopyTarget(vault.working, crashed, { probe: ntfs }).state, 'empty');
  assert.equal(vault.init(crashed).created, true);
  assert.equal(verifyVault(crashed, asCopy).position.segment, 0);
  // Every lock file name counts (regular files only).
  const allLockFiles = join(vault.root, 'all-lock-files');
  mkdirSync(allLockFiles);
  for (const name of [LOCK, `${LOCK}-journal`, `${LOCK}-wal`, `${LOCK}-shm`]) writeFileSync(join(allLockFiles, name), '');
  assert.equal(inspectCopyTarget(vault.working, allLockFiles, { probe: ntfs }).state, 'empty');
  const lockFolder = join(vault.root, 'lock-folder');
  mkdirSync(join(lockFolder, LOCK), { recursive: true });
  assert.throws(() => inspectCopyTarget(vault.working, lockFolder, { probe: ntfs }), { code: 'TARGET_NOT_EMPTY' });
  // Lock files plus this record's own pending identity: the retry resumes and removes it.
  const ownLocked = join(vault.root, 'own-locked');
  assert.throws(() => vault.init(ownLocked, { checkpoint: at('init-after-lock') }), error => error === stop);
  writeFileSync(join(ownLocked, 'COPY.json.pending'), own);
  assert.equal(inspectCopyTarget(vault.working, ownLocked, { probe: ntfs, ownPendingCopyId: ID }).state, 'empty');
  assert.equal(vault.init(ownLocked, authorized).created, true);
  assert.equal(existsSync(join(ownLocked, 'COPY.json.pending')), false);
  assert.equal(readCopyIdentity(ownLocked, identity.vaultId), ID);
  // Lock files plus a foreign pending identity: refused before the lock, the file is left.
  const foreignLocked = join(vault.root, 'foreign-locked');
  assert.throws(() => vault.init(foreignLocked, { checkpoint: at('init-after-lock') }), error => error === stop);
  const foreignPending = Buffer.from(own.toString().replace(ID, OTHER));
  writeFileSync(join(foreignLocked, 'COPY.json.pending'), foreignPending);
  const before = tree(foreignLocked);
  assert.throws(() => vault.init(foreignLocked, authorized), { code: 'TARGET_NOT_EMPTY', reason: 'pending-identity' });
  assert.deepEqual(tree(foreignLocked), before);
  // Lock files plus anything else keep today's result.
  const lockAndHead = join(vault.root, 'lock-and-head');
  assert.throws(() => vault.init(lockAndHead, { checkpoint: at('init-after-lock') }), error => error === stop);
  writeFileSync(join(lockAndHead, 'HEAD.json'), '{}');
  assert.throws(() => vault.init(lockAndHead), { code: 'TARGET_NOT_EMPTY' });
});

/** TEST ONLY: hold the drive lock of `folder` as another initializer would (released by the returned function). */
function holdLock(folder) {
  const held = new DatabaseSync(join(folder, LOCK));
  held.exec('BEGIN IMMEDIATE');
  return () => held.close();
}

test('a copy init refusal is decided again under the drive lock: COPY_BUSY first, then CHANGED, then the refusal (R23-1)', t => {
  const vault = setup(t);
  const changed = { code: 'COPY_VERIFY_FAILED', reason: 'CHANGED' };
  const refuse = (target, expected, reason, extra = {}) => copyInitRefusal(vault.working, target, {
    probe: ntfs, expected, refusal: new SecondCopyError('COPY_MISMATCH', reason), ...extra,
  });
  // A complete copy of this vault with another record's id (`adopt-required`).
  vault.init();
  const complete = { state: 'copy', copyId: ID, present: true };
  let before = tree(vault.drive);
  assert.deepEqual([refuse(vault.drive, complete, 'adopt-required').code, refuse(vault.drive, complete, 'adopt-required').reason],
    ['COPY_MISMATCH', 'adopt-required']);
  assert.deepEqual(tree(vault.drive), before);
  // Another initializer holds the lock: COPY_BUSY wins over the refusal; nothing is written.
  // (The holder's own journal file exists only while it holds the lock, so the folder is compared after release.)
  let release = holdLock(vault.drive);
  try {
    assert.throws(() => refuse(vault.drive, complete, 'adopt-required'), { code: 'COPY_BUSY' });
  } finally {
    release();
  }
  assert.deepEqual(tree(vault.drive), before);
  // Another record's interrupted init (`interrupted-init`): the same order.
  const interrupted = join(vault.root, 'interrupted');
  const stop = new Error('TEST ONLY pulled');
  assert.throws(() => vault.init(interrupted, { copyId: OTHER, checkpoint: name => { if (name === 'init-after-identity') throw stop; } }),
    error => error === stop);
  const half = { state: 'interrupted', copyId: OTHER, present: true };
  before = tree(interrupted);
  release = holdLock(interrupted);
  try {
    assert.throws(() => refuse(interrupted, half, 'interrupted-init'), { code: 'COPY_BUSY' });
  } finally {
    release();
  }
  assert.deepEqual(tree(interrupted), before);
  assert.equal(refuse(interrupted, half, 'interrupted-init').reason, 'interrupted-init');
  assert.deepEqual(tree(interrupted), before);
  // Under the lock the folder is not what the caller decided on: CHANGED, nothing written.
  before = tree(vault.drive);
  assert.throws(() => refuse(vault.drive, { state: 'copy', copyId: OTHER, present: true }, 'adopt-required'), changed);
  assert.throws(() => refuse(vault.drive, complete, 'adopt-required', {
    checkpoint: () => writeFileSync(join(vault.drive, 'TEST-ONLY-new.txt'), 'TEST ONLY'),
  }), changed);
  rmSync(join(vault.drive, 'TEST-ONLY-new.txt'));
  assert.deepEqual(tree(vault.drive), before);
  // R23-2: VAULT_MISMATCH in the locked inspection keeps its own code.
  const otherVault = join(vault.root, 'other-vault');
  cpSync(vault.drive, otherVault, { recursive: true });
  assert.throws(() => refuse(otherVault, complete, 'adopt-required', {
    checkpoint: () => writeFileSync(join(otherVault, 'COPY.json'), `{"copy_id":"${ID}","format":"foundry-copy/1","vault_id":"${'e5'.repeat(16)}"}`),
  }), { code: 'VAULT_MISMATCH' });
  // R23-3: a folder that is gone is CHANGED and is not created again (no folder, no lock file).
  const gone = join(vault.root, 'gone');
  assert.throws(() => refuse(gone, complete, 'adopt-required'), changed);
  assert.throws(() => refuse(gone, half, 'interrupted-init'), changed);
  assert.equal(existsSync(gone), false);
  // The caller found no folder either (a resumable plain intent with another label): the refusal, no folder created.
  assert.equal(refuse(gone, { state: 'empty', copyId: undefined, present: false }, 'label').reason, 'label');
  assert.equal(existsSync(gone), false);
});

test('folder presence from the caller\'s inspection is compared once, before the lock and before any folder is created (P-3c B1)', t => {
  const vault = setup(t);
  const changed = { code: 'COPY_VERIFY_FAILED', reason: 'CHANGED' };
  const emptyFolder = { state: 'empty', copyId: undefined, present: true };
  const absent = { state: 'empty', copyId: undefined, present: false };
  const refuse = (target, expected) => copyInitRefusal(vault.working, target, {
    probe: ntfs, expected, refusal: new SecondCopyError('COPY_MISMATCH', 'label'),
  });
  // The caller saw an existing empty folder; it is gone now: CHANGED, not the label refusal, and nothing is created.
  const vanished = join(vault.root, 'vanished');
  assert.throws(() => refuse(vanished, emptyFolder), changed);
  assert.equal(existsSync(vanished), false);
  // Absent at both checks: the refusal, without a lock (no folder, no lock file).
  assert.equal(refuse(vanished, absent).reason, 'label');
  assert.equal(existsSync(vanished), false);
  // The caller saw no folder and one is there now (another initializer created it): the earlier path, the drive lock
  // first. While that initializer holds the lock it is COPY_BUSY; then the refusal under the lock.
  const appeared = join(vault.root, 'appeared');
  mkdirSync(appeared);
  const release = holdLock(appeared);
  try {
    assert.throws(() => refuse(appeared, absent), { code: 'COPY_BUSY' });
  } finally {
    release();
  }
  assert.equal(refuse(appeared, absent).reason, 'label');
  assert.deepEqual(readdirSync(appeared), [LOCK], 'only the lock\'s own file');
  // Still there as seen: the refusal under the drive lock.
  assert.equal(refuse(appeared, emptyFolder).reason, 'label');
  // initSecondCopy: an existing empty folder removed after the inspection is CHANGED and is not created again,
  // with and without the caller's inspection.
  for (const expected of [emptyFolder, undefined]) {
    const pulled = join(vault.root, 'pulled');
    mkdirSync(pulled);
    assert.throws(() => vault.init(pulled, {
      ...(expected ? { expected } : {}), afterInspection: () => rmdirSync(pulled),
    }), changed);
    assert.equal(existsSync(pulled), false);
  }
  // The caller saw no folder and an empty one is there at the codec's check: the earlier path (no folder is created,
  // the locked re-inspection finds it empty, the copy is written).
  const late = join(vault.root, 'late');
  assert.equal(vault.init(late, { expected: absent, afterInspection: () => mkdirSync(late) }).created, true);
  assert.equal(readCopyIdentity(late, identity.vaultId), ID);
  // Absent at both checks: the empty path creates the folder (unchanged).
  const created = join(vault.root, 'created');
  assert.equal(vault.init(created, { expected: absent }).created, true);
  assert.equal(readCopyIdentity(created, identity.vaultId), ID);
});

test('a folder that appeared after the caller\'s check takes the lock path before any state or copy id is compared (P-3c R24-1)', t => {
  const vault = setup(t);
  const changed = { code: 'COPY_VERIFY_FAILED', reason: 'CHANGED' };
  const absent = { state: 'empty', copyId: undefined, present: false };
  const stop = new Error('TEST ONLY pulled');
  // A second initializer created the folder, wrote its COPY.json and still holds the drive lock (its run stopped
  // after the identity write; the lock is then held as that initializer would hold it).
  for (const copyId of [OTHER, ID]) {
    const appeared = join(vault.root, `appeared-${copyId.slice(0, 2)}`);
    assert.throws(() => vault.init(appeared, { copyId, checkpoint: name => { if (name === 'init-after-identity') throw stop; } }),
      error => error === stop);
    assert.equal(inspectCopyTarget(vault.working, appeared, { probe: ntfs }).state, 'interrupted');
    const before = tree(appeared);
    const release = holdLock(appeared);
    try {
      // The CLI saw no folder: COPY_BUSY from the lock, not CHANGED from a comparison before it.
      assert.throws(() => vault.init(appeared, { expected: absent }), { code: 'COPY_BUSY' }, copyId);
      assert.throws(() => copyInitRefusal(vault.working, appeared, {
        probe: ntfs, expected: absent, refusal: new SecondCopyError('COPY_MISMATCH', 'label'),
      }), { code: 'COPY_BUSY' }, copyId);
    } finally {
      release();
    }
    assert.deepEqual(tree(appeared), before, `${copyId}: nothing written by the first initializer`);
    // Once the lock is free, the locked re-inspection decides: the folder is not the empty one the CLI decided on.
    assert.throws(() => vault.init(appeared, { expected: absent }), changed, copyId);
    assert.deepEqual(tree(appeared), before, `${copyId}: nothing written`);
  }
  // A complete copy of this record that appeared: the lock path too (no no-op before the lock), CHANGED under it.
  const complete = join(vault.root, 'complete');
  vault.init(complete);
  const before = tree(complete);
  const release = holdLock(complete);
  try {
    assert.throws(() => vault.init(complete, { expected: absent }), { code: 'COPY_BUSY' });
  } finally {
    release();
  }
  assert.throws(() => vault.init(complete, { expected: absent }), changed);
  assert.deepEqual(tree(complete), before);
  // An empty folder that appeared while the other initializer holds its lock: COPY_BUSY as before.
  const emptyHeld = join(vault.root, 'empty-held');
  mkdirSync(emptyHeld);
  const releaseEmpty = holdLock(emptyHeld);
  try {
    assert.throws(() => vault.init(emptyHeld, { expected: absent }), { code: 'COPY_BUSY' });
  } finally {
    releaseEmpty();
  }
});

test('a folder seen by any check before mkdirSync and gone at the last one is CHANGED and is not created (P-3c R24-2)', t => {
  const vault = setup(t);
  const changed = { code: 'COPY_VERIFY_FAILED', reason: 'CHANGED' };
  const absent = { state: 'empty', copyId: undefined, present: false };
  // The CLI saw no folder, the codec's own inspection saw an empty one, and it is removed before the last look.
  for (const remove of ['afterInspection', 'init-before-create']) {
    const flicker = join(vault.root, `flicker-${remove}`);
    mkdirSync(flicker);
    const gone = () => rmdirSync(flicker);
    assert.throws(() => vault.init(flicker, {
      expected: absent,
      ...(remove === 'afterInspection' ? { afterInspection: gone } : { checkpoint: point => { if (point === remove) gone(); } }),
    }), changed, remove);
    assert.equal(existsSync(flicker), false, `${remove}: nothing created`);
  }
  // The CLI saw an empty folder that is gone at the codec's inspection: CHANGED, nothing created (B1, unchanged).
  const vanished = join(vault.root, 'vanished');
  assert.throws(() => vault.init(vanished, { expected: { state: 'empty', copyId: undefined, present: true } }), changed);
  assert.equal(existsSync(vanished), false);
  // No check saw a folder: the empty path creates it.
  const fresh = join(vault.root, 'fresh');
  let seenAtCheckpoint;
  assert.equal(vault.init(fresh, {
    expected: absent, checkpoint: point => { if (point === 'init-before-create') seenAtCheckpoint = existsSync(fresh); },
  }).created, true);
  assert.equal(seenAtCheckpoint, false);
  assert.equal(readCopyIdentity(fresh, identity.vaultId), ID);
});

test('a COPY_BUSY lock error stays COPY_BUSY when the folder is gone by the time it is handled (P-3c B2)', t => {
  const vault = setup(t);
  vault.init();
  const complete = { state: 'copy', copyId: ID, present: true };
  const refuse = target => copyInitRefusal(vault.working, target, {
    probe: ntfs, expected: complete, refusal: new SecondCopyError('COPY_MISMATCH', 'adopt-required'),
  });
  for (const run of [refuse, target => vault.init(target, { copyId: OTHER, adopt: true })]) {
    const busy = join(vault.root, 'busy');
    cpSync(vault.drive, busy, { recursive: true });
    const close = holdLock(busy);
    let held = true;
    const release = () => { if (held) close(); held = false; };
    // TEST ONLY: inside the lock-error path, the other initializer lets go and the folder disappears (a pulled drive).
    setLockErrorHookForTest(() => {
      release();
      makeWritable(busy);
      rmSync(busy, { recursive: true });
    });
    try {
      assert.throws(() => run(busy), { code: 'COPY_BUSY' });
    } finally {
      setLockErrorHookForTest(undefined);
      release();
    }
    assert.equal(existsSync(busy), false, 'nothing created');
  }
});

test('with the caller\'s inspection given, a folder changed before the lock is CHANGED and a vanished one is not created (R23-2, R23-3)', t => {
  const vault = setup(t);
  const changed = { code: 'COPY_VERIFY_FAILED', reason: 'CHANGED' };
  const empty = { state: 'empty', copyId: undefined, present: true };
  const absent = { state: 'empty', copyId: undefined, present: false };
  // R23-2: an unrelated file appeared in the empty folder after the caller's inspection: CHANGED before the lock.
  const filled = join(vault.root, 'filled');
  mkdirSync(filled);
  writeFileSync(join(filled, 'TEST-ONLY-unrelated.txt'), 'TEST ONLY');
  assert.throws(() => vault.init(filled, { expected: empty }), changed);
  assert.deepEqual(readdirSync(filled), ['TEST-ONLY-unrelated.txt'], 'no lock file, nothing written');
  // Without the caller's inspection the code is the folder's own, as before.
  assert.throws(() => vault.init(filled), { code: 'TARGET_NOT_EMPTY' });
  // A foreign pending identity is a change since the caller's inspection too.
  const pending = join(vault.root, 'pending');
  mkdirSync(pending);
  writeFileSync(join(pending, 'COPY.json.pending'), 'TEST ONLY');
  assert.throws(() => vault.init(pending, { expected: empty }), changed);
  assert.deepEqual(readdirSync(pending), ['COPY.json.pending']);
  // Codes that name the vault or the medium pass through: a copy of another vault is VAULT_MISMATCH.
  vault.init();
  const otherVault = join(vault.root, 'other-vault');
  cpSync(vault.drive, otherVault, { recursive: true });
  writeFileSync(join(otherVault, 'COPY.json'), `{"copy_id":"${ID}","format":"foundry-copy/1","vault_id":"${'e5'.repeat(16)}"}`);
  assert.throws(() => vault.init(otherVault, { copyId: OTHER, adopt: true, expected: { state: 'copy', copyId: ID, present: true } }),
    { code: 'VAULT_MISMATCH' });
  // R23-3: the adopt path's folder is removed after the inspection (a pulled drive): CHANGED, and it stays absent.
  const adoptGone = join(vault.root, 'adopt-gone');
  for (const expected of [{ state: 'copy', copyId: ID, present: true }, undefined]) {
    cpSync(vault.drive, adoptGone, { recursive: true });
    assert.throws(() => vault.init(adoptGone, {
      copyId: OTHER, adopt: true, ...(expected ? { expected } : {}), afterInspection: () => rmSync(adoptGone, { recursive: true }),
    }), changed);
    assert.equal(existsSync(adoptGone), false);
  }
  // The same for an interrupted init that is resumed.
  const halfGone = join(vault.root, 'half-gone');
  const stop = new Error('TEST ONLY pulled');
  assert.throws(() => vault.init(halfGone, { checkpoint: name => { if (name === 'init-after-identity') throw stop; } }), error => error === stop);
  assert.throws(() => vault.init(halfGone, {
    expected: { state: 'interrupted', copyId: ID, present: true }, afterInspection: () => rmSync(halfGone, { recursive: true }),
  }), changed);
  assert.equal(existsSync(halfGone), false);
  // The empty path still creates a missing folder.
  const fresh = join(vault.root, 'fresh', 'nested');
  assert.equal(vault.init(fresh, { expected: absent }).created, true);
});

test('a no-op rerun on a writable complete copy takes no lock: LOCK stays absent (A-45, R23-4)', t => {
  const vault = setup(t);
  vault.init();
  for (const name of [LOCK, `${LOCK}-journal`, `${LOCK}-wal`, `${LOCK}-shm`]) rmSync(join(vault.drive, name), { force: true });
  const before = tree(vault.drive);
  const again = vault.init();
  assert.deepEqual([again.created, again.resumed], [false, true]);
  assert.equal(existsSync(join(vault.drive, LOCK)), false);
  assert.deepEqual(tree(vault.drive), before);
});

test('copy init on a read-only folder is WRITE_PROTECTED and writes nothing; a no-op rerun takes no lock (A-45)',
  { skip: process.platform === 'win32' || process.getuid?.() === 0 }, t => {
    const vault = setup(t);
    const readOnly = join(vault.root, 'read-only');
    mkdirSync(readOnly);
    chmodSync(readOnly, 0o500);
    assert.throws(() => vault.init(readOnly), { code: 'WRITE_PROTECTED' });
    assert.deepEqual(readdirSync(readOnly), []);
    // This record's complete copy on a write-protected drive: the harmless rerun still succeeds and writes nothing.
    vault.init();
    makeWritable(vault.drive);
    rmSync(join(vault.drive, LOCK));
    chmodSync(vault.drive, 0o500);
    const before = tree(vault.drive);
    const again = vault.init();
    assert.deepEqual([again.created, again.resumed], [false, true]);
    assert.deepEqual(tree(vault.drive), before);
    // Any path that writes is refused there.
    assert.throws(() => vault.init(vault.drive, { copyId: OTHER, adopt: true }), { code: 'WRITE_PROTECTED' });
    assert.deepEqual(tree(vault.drive), before);
  });

test('FAT file systems are refused at init and at session start, before anything is written', t => {
  const vault = setup(t);
  for (const type of ['vfat', 'msdos', 'fat32', 'fat']) {
    assert.throws(() => vault.init(vault.drive, { probe: () => ({ type, method: 'injected' }) }),
      { name: 'SecondCopyError', code: 'FILESYSTEM_UNSUPPORTED' });
  }
  assert.throws(() => lstatSync(vault.drive), { code: 'ENOENT' });
  vault.init();
  const before = tree(vault.drive);
  assert.throws(() => vault.session({ probe: () => ({ type: 'vfat', method: 'injected' }) }), { code: 'FILESYSTEM_UNSUPPORTED' });
  assert.deepEqual(tree(vault.drive), before);
  for (const type of ['exfat', 'ntfs', 'ntfs3', 'ext4', 'btrfs', undefined]) {
    assert.doesNotThrow(() => vault.session({ probe: () => ({ type, method: 'injected' }) }), String(type));
  }
});

test('the real file-system probe names the temporary folder\'s file system on this OS', () => {
  const report = probeFileSystem(tmpdir());
  if (process.platform === 'win32' || process.platform === 'linux') {
    assert.equal(typeof report.type, 'string', JSON.stringify(report));
    assert.ok(['storage-cim', 'statfs', 'mountinfo'].includes(report.method));
  }
  assert.ok(!['vfat', 'fat32'].includes(report.type));
});

test('probe parsers: fsutil by the exact key only, and Linux mountinfo with escaped mount points', () => {
  assert.equal(fsutilType('Volume Name : \r\nFile System Name : FAT32\r\nIs ReadWrite\r\n'), 'fat32');
  // A volume label that reads like a file-system name never masks the real type (finding 13).
  assert.equal(fsutilType('Volume Name : NTFS\r\nVolume Serial Number : 0x1234\r\nFile System Name : FAT32\r\n'), 'fat32');
  assert.equal(fsutilType('Volume Name : NTFS\r\n'), undefined);
  // Localized output has another key: the type is unknown (the caller warns; A-44 limit).
  assert.equal(fsutilType('Volumename : \nDateisystemname : exFAT\n'), undefined);
  assert.equal(fsutilType('Nom du système de fichiers : NTFS\n'), undefined);
  assert.equal(fsutilType('File System Name : \r\n'), undefined);
  assert.equal(fsutilType('nothing useful'), undefined);
  const mountinfo = [
    '22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw',
    '40 22 8:17 / /media/usb\\040stick rw,nosuid shared:20 - vfat /dev/sdb1 rw,fmask=0022',
    '41 22 8:33 / /media/usb rw shared:21 - exfat /dev/sdc1 rw',
  ].join('\n');
  assert.equal(mountInfoType('/media/usb stick/foundry', mountinfo), 'vfat');
  assert.equal(mountInfoType('/media/usb/foundry', mountinfo), 'exfat');
  assert.equal(mountInfoType('/media/usbx', mountinfo), 'ext4');
});

test('Windows probe uses shared CIM snapshot without interpolating paths, and UNC paths stay undetected', () => {
  const calls = [];
  const guid = '\\\\?\\Volume{33333333-3333-3333-3333-333333333333}\\';
  const cimOutput = [
    JSON.stringify({ partitions: [{ disk: 1, paths: ['E:\\', guid], mbr: 11, gpt: null }] }),
    JSON.stringify({ volumes: [{ path: guid, fs: 'FAT32', free: 4096 }] }),
    JSON.stringify({ disks: [{ number: 1, health: 0, bus: 7 }] }),
  ].join('\n');
  const run = (command, args) => {
    calls.push([command, ...args]);
    return { status: 0, stdout: cimOutput, stderr: '' };
  };
  const winEnv = { SystemRoot: 'C:\\Windows' };
  assert.deepEqual(probeFileSystem('E:\\copies\\foundry', { platform: 'win32', run, env: winEnv }), { type: 'fat32', method: 'storage-cim' });
  assert.equal(calls.length, 1);
  assert.match(calls[0][0], /^C:\\Windows\\System32\\WindowsPowerShell\\v1\.0\\powershell\.exe$/iu);
  assert.deepEqual(calls[0].slice(1, 4), ['-NoProfile', '-NonInteractive', '-Command']);
  assert.ok(!calls[0][4].includes('E:\\copies'), 'user path must never enter PowerShell');
  assert.deepEqual(probeFileSystem('\\\\server\\share\\x', { platform: 'win32', run, env: winEnv }), { type: undefined, method: 'none' });
  assert.equal(calls.length, 1, 'UNC paths must be refused before spawning PowerShell');
  assert.deepEqual(probeFileSystem('E:\\x', { platform: 'win32', run: () => ({ status: null, stdout: '', stderr: '' }), env: winEnv }),
    { type: undefined, method: 'none' });
});

test('the FAT check probes the resolved volume: a junction to a folder on another drive is followed (R19-1)', t => {
  const vault = setup(t);
  // `fat-volume` stands for a folder on another drive letter; the link lives on the "NTFS" side.
  const fatVolume = join(vault.root, 'fat-volume');
  mkdirSync(fatVolume);
  const real = realpathSync.native(fatVolume).toLowerCase();
  const link = join(vault.root, 'ntfs-side-link');
  symlinkSync(fatVolume, link, linkKind);
  const seen = [];
  // Lexical comparison only: the probe answers FAT for a path on the other volume exactly as it is passed.
  const probe = path => {
    seen.push(path);
    return { type: path.toLowerCase().startsWith(real) ? 'fat32' : 'ntfs', method: 'injected' };
  };
  assert.throws(() => vault.init(join(link, 'copy'), { probe }), { code: 'FILESYSTEM_UNSUPPORTED' });
  assert.equal(existsSync(join(fatVolume, 'copy')), false);
  assert.ok(seen.length > 0 && seen.every(path => path.toLowerCase().startsWith(real)), JSON.stringify(seen));
  // A session through the link probes the resolved target too (the copy itself was made on the real path).
  vault.init(join(fatVolume, 'copy'));
  const before = tree(fatVolume);
  assert.throws(() => vault.session({ probe }, join(link, 'copy')), { code: 'FILESYSTEM_UNSUPPORTED' });
  assert.deepEqual(tree(fatVolume), before);
});

test('step 3 stops on a rolled-back drive before anything on either side changes (no lock, no keyring folder)', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY a')], true);
  vault.init();
  const first = vault.session().result;
  const saved = join(vault.root, 'saved');
  cpSync(vault.drive, saved, { recursive: true });
  vault.append([event('TEST ONLY b')]);
  const second = vault.session({ recorded: first.head }).result;
  assert.equal(second.head.segment, 2);
  // Swap the drive for its older state, without its lock file and keyring folder.
  const restored = join(vault.root, 'restored');
  cpSync(saved, restored, { recursive: true });
  makeWritable(restored);
  rmSync(join(restored, 'keyring'), { recursive: true });
  for (const name of readdirSync(restored)) if (name.startsWith('.writer.lock')) unlinkSync(join(restored, name));
  vault.append([event('TEST ONLY open record')]);
  const drive = tree(restored);
  const working = tree(vault.working);
  assert.throws(() => vault.session({ recorded: second.head }, restored), { code: 'ROLLBACK_DETECTED', reason: 'drive-older-than-recorded' });
  assert.deepEqual(tree(restored), drive, 'no lock file, no keyring folder, no probe');
  assert.deepEqual(tree(vault.working), working);
});

test('a lost newest segment with a surviving HEAD.json is a rollback, not head damage', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one')], true);
  vault.append([event('TEST ONLY two')], true);
  vault.init();
  const { result } = vault.session();
  makeWritable(vault.drive);
  rmSync(segmentDir(vault.drive, 2), { recursive: true });
  const drive = tree(vault.drive);
  assert.throws(() => vault.session({ recorded: result.head }), { code: 'ROLLBACK_DETECTED', reason: 'drive-older-than-recorded' });
  assert.deepEqual(tree(vault.drive), drive);
  // Without a recorded head the same drive is head damage.
  assert.throws(() => vault.session({ recorded: null }), { code: 'COPY_VERIFY_FAILED', reason: 'HEAD' });
});

test('an unreadable HEAD.json never hides a rollback; without one it is head damage, nothing written (R22-1, 57)',
  { skip: process.platform === 'win32' || process.getuid?.() === 0 }, t => {
    /** Run `work` with the drive's HEAD.json unreadable (mode 000); the mode is restored whatever happens. */
    const unreadableHead = (drive, work) => {
      const head = join(drive, 'HEAD.json');
      chmodSync(head, 0o000);
      try {
        work();
      } finally {
        chmodSync(head, 0o600);
      }
    };
    // A copy recorded at segment 2 that lost segment 2, with no SESSION.json.
    const vault = setup(t);
    vault.append([event('TEST ONLY one')], true);
    vault.append([event('TEST ONLY two')], true);
    vault.init();
    const { result } = vault.session();
    assert.equal(result.head.segment, 2);
    makeWritable(vault.drive);
    rmSync(segmentDir(vault.drive, 2), { recursive: true });
    const truncated = tree(vault.drive);
    unreadableHead(vault.drive, () => {
      assert.throws(() => vault.session({ recorded: result.head }), { code: 'ROLLBACK_DETECTED', reason: 'drive-older-than-recorded' });
    });
    assert.deepEqual(tree(vault.drive), truncated, 'nothing written');
    // The same unreadable HEAD.json on a copy that is not truncated is head damage, before the lock.
    const whole = setup(t);
    whole.append([event('TEST ONLY three')], true);
    whole.append([event('TEST ONLY four')], true);
    whole.init();
    const sealed = whole.session().result;
    const before = tree(whole.drive);
    makeWritable(whole.drive);
    unreadableHead(whole.drive, () => {
      assert.throws(() => whole.session({ recorded: sealed.head }), { code: 'COPY_VERIFY_FAILED', reason: 'HEAD' });
    });
    assert.deepEqual(tree(whole.drive), before, 'nothing written');
  });

/** TEST ONLY: a copy sealed at segment 2 (two closed segments), and its seal. */
function sealedAtTwo(t) {
  const vault = setup(t);
  vault.append([event('TEST ONLY one')], true);
  vault.append([event('TEST ONLY two')], true);
  vault.init();
  const { result } = vault.session();
  assert.equal(result.head.segment, 2);
  makeWritable(vault.drive);
  return { vault, sealed: result };
}

/** TEST ONLY: segment folder `segment` holding a MANIFEST.json one byte over its size bound (never valid). */
function oversizedManifest(drive, segment) {
  mkdirSync(segmentDir(drive, segment), { recursive: true });
  writeFileSync(join(segmentDir(drive, segment), 'MANIFEST.json'), Buffer.alloc(1024 * 1024 + 1, 0x20));
}

/** TEST ONLY: run `work` with `path` unreadable (mode 000); the mode is restored whatever happens. */
function withUnreadable(path, work) {
  chmodSync(path, 0o000);
  try {
    work();
  } finally {
    chmodSync(path, 0o600);
  }
}

/** TEST ONLY: a well-formed SESSION.json that names `segment` with a hash no segment has. */
const wrongSession = segment => `{"format":"foundry-copy-session/1","manifest_sha256":"${'d'.repeat(64)}","segment":${segment}}`;

test('a HEAD.json read fault comes before the session check: HEAD, not INVENTORY; a truncated copy is still a rollback (P-3c A1)', t => {
  // Platform-independent: a regular HEAD.json over its 128-byte bound gives the same fault marker as an OS read error
  // (`readHeadOnce` turns every failure of the bounded read into it). There is no TEST ONLY read-fault hook.
  const oversizedHead = drive => writeFileSync(join(drive, 'HEAD.json'), `{"manifest_sha256":"${'0'.repeat(64)}","segment":2${' '.repeat(80)}}`);
  const { vault, sealed } = sealedAtTwo(t);
  oversizedHead(vault.drive);
  writeFileSync(join(vault.drive, 'SESSION.json'), wrongSession(2));
  let before = tree(vault.drive);
  assert.throws(() => vault.session({ recorded: sealed.head }), { code: 'COPY_VERIFY_FAILED', reason: 'HEAD' });
  assert.throws(() => verifySecondCopy(vault.drive, { workingVault: vault.working, recorded: sealed.head, copyId: ID }),
    { code: 'COPY_VERIFY_FAILED', reason: 'HEAD' });
  assert.throws(() => verifySecondCopy(vault.drive, { anchor: sealed.anchor }), { code: 'COPY_VERIFY_FAILED', reason: 'HEAD' });
  assert.deepEqual(tree(vault.drive), before, 'nothing written');
  // Unchanged by P-3c (R19-2): a SESSION.json at segment 1 makes segment 2 uncommitted, and an unreadable HEAD.json
  // cannot name a published head after it, so the committed chain ends before the recorded seal: a rollback.
  writeFileSync(join(vault.drive, 'SESSION.json'), wrongSession(1));
  assert.throws(() => vault.session({ recorded: sealed.head }), { code: 'ROLLBACK_DETECTED', reason: 'drive-older-than-recorded' });
  writeFileSync(join(vault.drive, 'SESSION.json'), wrongSession(2));
  // The same drive with its newest segment lost (SESSION.json now names segment 1, wrongly): the rollback comes first.
  rmSync(segmentDir(vault.drive, 2), { recursive: true });
  writeFileSync(join(vault.drive, 'SESSION.json'), wrongSession(1));
  before = tree(vault.drive);
  assert.throws(() => vault.session({ recorded: sealed.head }), { code: 'ROLLBACK_DETECTED', reason: 'drive-older-than-recorded' });
  assert.deepEqual(tree(vault.drive), before, 'nothing written');
});

test('an unreadable HEAD.json comes before the session check: HEAD, not INVENTORY; truncated, a rollback (P-3c A1, POSIX)',
  { skip: process.platform === 'win32' || process.getuid?.() === 0 }, t => {
    const { vault, sealed } = sealedAtTwo(t);
    const head = join(vault.drive, 'HEAD.json');
    writeFileSync(join(vault.drive, 'SESSION.json'), wrongSession(2));
    let before = tree(vault.drive);
    chmodSync(head, 0o000);
    try {
      assert.throws(() => vault.session({ recorded: sealed.head }), { code: 'COPY_VERIFY_FAILED', reason: 'HEAD' });
    } finally {
      chmodSync(head, 0o600);
    }
    assert.deepEqual(tree(vault.drive), before, 'nothing written');
    rmSync(segmentDir(vault.drive, 2), { recursive: true });
    writeFileSync(join(vault.drive, 'SESSION.json'), wrongSession(1));
    before = tree(vault.drive);
    chmodSync(head, 0o000);
    try {
      assert.throws(() => vault.session({ recorded: sealed.head }), { code: 'ROLLBACK_DETECTED', reason: 'drive-older-than-recorded' });
    } finally {
      chmodSync(head, 0o600);
    }
    assert.deepEqual(tree(vault.drive), before, 'nothing written');
  });

test('an unreadable COPY.json or SESSION.json never hides a rollback; without one it is the same OS error as before (P-3c A2)',
  { skip: process.platform === 'win32' || process.getuid?.() === 0 }, t => {
    /** Run `work` with `path` unreadable (mode 000); the mode is restored whatever happens. */
    const unreadable = (path, work) => {
      chmodSync(path, 0o000);
      try {
        work();
      } finally {
        chmodSync(path, 0o600);
      }
    };
    for (const name of ['COPY.json', 'SESSION.json']) {
      // Truncated: the newest recorded segment is gone. The rollback is reported, not the read fault.
      const lost = sealedAtTwo(t);
      if (name === 'SESSION.json') writeFileSync(join(lost.vault.drive, 'SESSION.json'), wrongSession(1));
      rmSync(segmentDir(lost.vault.drive, 2), { recursive: true });
      let before = tree(lost.vault.drive);
      unreadable(join(lost.vault.drive, name), () => {
        assert.throws(() => lost.vault.session({ recorded: lost.sealed.head }),
          { code: 'ROLLBACK_DETECTED', reason: 'drive-older-than-recorded' }, name);
        assert.throws(() => verifySecondCopy(lost.vault.drive, { workingVault: lost.vault.working, recorded: lost.sealed.head, copyId: ID }),
          { code: 'ROLLBACK_DETECTED', reason: 'drive-older-than-recorded' }, name);
      });
      assert.deepEqual(tree(lost.vault.drive), before, `${name}: nothing written`);
      // Not truncated: the same OS error as before P-3c (the CLI's [IO] text), before the lock. With SESSION.json
      // unreadable, a folder above the seal is not read (the scan stops at the recorded seal): R24-3, its manifest is
      // over the size bound, so any look at it (the size check, the partial classification, the scan) would refuse the
      // drive with INVENTORY instead of the OS error.
      const whole = sealedAtTwo(t);
      if (name === 'SESSION.json') {
        writeFileSync(join(whole.vault.drive, 'SESSION.json'), wrongSession(2));
        oversizedManifest(whole.vault.drive, 3);
      }
      before = tree(whole.vault.drive);
      unreadable(join(whole.vault.drive, name), () => {
        assert.throws(() => whole.vault.session({ recorded: whole.sealed.head }), { code: 'EACCES' }, name);
        // A copy id that does not match is not decided from a COPY.json that could not be read (a readable one keeps
        // COPY_MISMATCH in its place).
        assert.throws(() => whole.vault.session({ recorded: whole.sealed.head, copyId: OTHER }),
          name === 'COPY.json' ? { code: 'EACCES' } : { code: 'COPY_MISMATCH', reason: 'different' }, name);
        assert.throws(() => verifySecondCopy(whole.vault.drive, { anchor: whole.sealed.anchor }), { code: 'EACCES' }, name);
      });
      assert.deepEqual(tree(whole.vault.drive), before, `${name}: nothing written`);
    }
  });

test('with SESSION.json unreadable the scan stops at the recorded seal, also at genesis and without a register (P-3c R24-3, A2)',
  { skip: process.platform === 'win32' || process.getuid?.() === 0 }, t => {
    // Genesis (recorded seal 0): a copy that was never sealed, an interrupted first session's SESSION.json and a
    // segment 1 folder whose manifest is over its bound. The bound is segment 1, so nothing above the seal is read.
    const fresh = setup(t);
    fresh.append([event('TEST ONLY one')], true);
    fresh.init();
    writeFileSync(join(fresh.drive, 'SESSION.json'), wrongSession(0));
    oversizedManifest(fresh.drive, 1);
    let before = tree(fresh.drive);
    withUnreadable(join(fresh.drive, 'SESSION.json'), () => {
      assert.throws(() => fresh.session({ recorded: null }), { code: 'EACCES' }, 'genesis');
    });
    assert.deepEqual(tree(fresh.drive), before, 'genesis: nothing written');
    // No register (the CLI's pre-lock check with no register passes no recorded seal and no copy id): the bound is
    // genesis too, so the sealed folders and segment 1's oversized manifest are not read. The oversized manifest is
    // at segment 1 (not above the published head), so a regression that bounded the scan at the drive's published
    // HEAD (segment 2) instead of the recorded seal would read it and give INVENTORY instead of the OS error (R24-3).
    const { vault } = sealedAtTwo(t);
    writeFileSync(join(vault.drive, 'SESSION.json'), wrongSession(2));
    oversizedManifest(vault.drive, 1);
    before = tree(vault.drive);
    withUnreadable(join(vault.drive, 'SESSION.json'), () => {
      assert.throws(() => checkSecondCopySession(vault.working, vault.drive, { probe: ntfs, recorded: null }), { code: 'EACCES' }, 'no register');
    });
    assert.deepEqual(tree(vault.drive), before, 'no register: nothing written');
  });

test('a deferred COPY.json or SESSION.json read fault comes before a HEAD.json read fault (P-3c R24-3, A4)',
  { skip: process.platform === 'win32' || process.getuid?.() === 0 }, t => {
    for (const name of ['COPY.json', 'SESSION.json']) {
      const { vault, sealed } = sealedAtTwo(t);
      // The HEAD.json fault marker (a regular file over its 128-byte bound), as in the A1 test.
      writeFileSync(join(vault.drive, 'HEAD.json'), `{"manifest_sha256":"${'0'.repeat(64)}","segment":2${' '.repeat(80)}}`);
      if (name === 'SESSION.json') writeFileSync(join(vault.drive, 'SESSION.json'), wrongSession(2));
      const before = tree(vault.drive);
      withUnreadable(join(vault.drive, name), () => {
        assert.throws(() => vault.session({ recorded: sealed.head }), { code: 'EACCES' }, name);
        assert.throws(() => verifySecondCopy(vault.drive, { workingVault: vault.working, recorded: sealed.head, copyId: ID }),
          { code: 'EACCES' }, name);
      });
      assert.deepEqual(tree(vault.drive), before, `${name}: nothing written`);
      // With the deferred fault gone, the HEAD read fault is what remains.
      assert.throws(() => vault.session({ recorded: sealed.head }), { code: 'COPY_VERIFY_FAILED', reason: 'HEAD' }, name);
    }
  });

test('a lost recorded segment under a surviving head and an older SESSION.json is still a rollback (R21-2, 56)', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one')], true);
  vault.init();
  const first = vault.session().result;
  vault.append([event('TEST ONLY two')], true);
  const second = vault.session({ recorded: first.head }).result;
  assert.equal(second.head.segment, 2);
  // The drive keeps HEAD=2 and an older SESSION=1, and segment 2 is gone.
  makeWritable(vault.drive);
  writeFileSync(join(vault.drive, 'SESSION.json'), `{"format":"foundry-copy-session/1","manifest_sha256":"${first.head.hash}","segment":1}`);
  rmSync(segmentDir(vault.drive, 2), { recursive: true });
  const drive = tree(vault.drive);
  assert.throws(() => vault.session({ recorded: second.head }), { code: 'ROLLBACK_DETECTED', reason: 'drive-older-than-recorded' });
  assert.throws(() => verifySecondCopy(vault.drive, { workingVault: vault.working, recorded: second.head, copyId: ID }),
    { code: 'ROLLBACK_DETECTED', reason: 'drive-older-than-recorded' });
  assert.deepEqual(tree(vault.drive), drive, 'nothing changed');
  // Recorded at segment 1, the same drive is a published head the chain does not end at.
  assert.throws(() => vault.session({ recorded: first.head }), { code: 'COPY_VERIFY_FAILED', reason: 'HEAD' });
  // Checked against the anchor alone (no recorded head, no rollback check), it is head damage too.
  assert.throws(() => verifySecondCopy(vault.drive, { anchor: first.anchor }), { code: 'COPY_VERIFY_FAILED', reason: 'HEAD' });
  assert.deepEqual(tree(vault.drive), drive);
  // A forged published head (no rollback: recorded at segment 1) is head damage, with or without the anchor.
  writeFileSync(join(vault.drive, 'HEAD.json'), `{"manifest_sha256":"${'c'.repeat(64)}","segment":2}`);
  const forged = tree(vault.drive);
  assert.throws(() => vault.session({ recorded: first.head }), { code: 'COPY_VERIFY_FAILED', reason: 'HEAD' });
  assert.throws(() => verifySecondCopy(vault.drive, { anchor: first.anchor }), { code: 'COPY_VERIFY_FAILED', reason: 'HEAD' });
  assert.deepEqual(tree(vault.drive), forged);
});

test('step 3 stops on a forked chain and on a recorded hash that differs at the same segment number', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY shared')], true);
  vault.init();
  const shared = vault.session().result;
  // A real fork: a clone of the working vault seals different events into segment 2 and is copied to the drive.
  const clone = join(vault.root, 'clone');
  cpSync(vault.working, clone, { recursive: true });
  makeWritable(clone);
  const writer = VaultWriter.open(clone, vault.unlocked);
  try {
    writer.appendBatch([event('TEST ONLY fork side')]);
  } finally {
    writer.release();
  }
  const forkSession = openSecondCopySession(clone, vault.drive, { probe: ntfs, copyId: ID, recorded: shared.head });
  try {
    forkSession.seal(vault.unlocked);
  } finally {
    forkSession.release();
  }
  vault.append([event('TEST ONLY working side')], true);
  const drive = tree(vault.drive);
  const working = tree(vault.working);
  assert.throws(() => vault.session({ recorded: shared.head }), { code: 'TAMPER_DETECTED', reason: 'chains-differ' });
  assert.throws(() => vault.session({ recorded: { segment: 1, hash: 'f'.repeat(64) } }),
    { code: 'TAMPER_DETECTED', reason: 'recorded-segment-differs' });
  assert.deepEqual(tree(vault.drive), drive);
  assert.deepEqual(tree(vault.working), working);
  // A drive that is ahead of the working vault (here: a fresh working vault with the same identity) is refused too.
  const other = setup(t);
  assert.throws(() => openSecondCopySession(other.working, vault.drive, { probe: ntfs, copyId: ID }),
    { code: 'ROLLBACK_DETECTED', reason: 'working-older-than-drive' });
  assert.deepEqual(tree(vault.drive), drive);
});

test('a drive with a stream hand-edited fails the keyless check (step 2) and nothing changes', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY x'), blob('TEST ONLY y')], true);
  vault.init();
  const { result } = vault.session();
  makeWritable(vault.drive);
  const pack = readdirSync(segmentDir(vault.drive, 1)).find(name => name.startsWith('pack-'));
  const path = join(segmentDir(vault.drive, 1), pack);
  const bytes = readFileSync(path);
  bytes[bytes.length - 1] ^= 1;
  writeFileSync(path, bytes);
  const drive = tree(vault.drive);
  assert.throws(() => vault.session({ recorded: result.head }), { code: 'COPY_VERIFY_FAILED', reason: 'FILE_HASH' });
  assert.deepEqual(tree(vault.drive), drive);
});

test('a drive from another vault or with changed metadata is refused', t => {
  const vault = setup(t);
  vault.init();
  const metadataPath = join(vault.drive, 'VAULT.json');
  const original = readFileSync(metadataPath, 'utf8');
  writeFileSync(metadataPath, original.replace(/"created_at":"[^"]+"/u, '"created_at":"2001-01-01T00:00:00Z"'));
  assert.throws(() => vault.session(), { code: 'VAULT_MISMATCH' });
  writeFileSync(metadataPath, 'TEST ONLY not json');
  assert.throws(() => vault.session(), { code: 'NOT_A_COPY' });
});

test('a write-protected drive is reported and left unchanged', { skip: process.platform === 'win32' || process.getuid?.() === 0 }, t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY protected')], true);
  vault.init();
  t.after(() => makeWritable(vault.drive));
  // The drive root is read-only (no keyring folder yet).
  chmodSync(vault.drive, 0o500);
  let before = tree(vault.drive);
  assert.throws(() => vault.session(), { code: 'WRITE_PROTECTED' });
  assert.deepEqual(tree(vault.drive), before);
  // The keyring folder exists and is read-only too.
  chmodSync(vault.drive, 0o700);
  mkdirSync(join(vault.drive, 'keyring'), { mode: 0o500 });
  chmodSync(vault.drive, 0o500);
  before = tree(vault.drive);
  assert.throws(() => vault.session(), { code: 'WRITE_PROTECTED' });
  assert.deepEqual(tree(vault.drive), before);
  // Only the keyring folder is read-only.
  chmodSync(vault.drive, 0o700);
  before = tree(vault.drive);
  assert.throws(() => vault.session(), { code: 'WRITE_PROTECTED' });
  assert.deepEqual(tree(vault.drive), before);
});

test('an interrupted session at any step is finished or rolled back by the next one', t => {
  const points = ['after-stream-files', 'after-signature', 'after-manifest-pending', 'after-manifest-rename',
    'after-read-back', 'after-chmod', 'after-read-only', 'after-keyring', 'after-session-end', 'after-head-update'];
  for (const point of points) {
    const vault = setup(t);
    vault.append([event('TEST ONLY first'), blob('TEST ONLY first blob')], true);
    vault.init();
    const first = vault.session().result;
    vault.append([event('TEST ONLY second'), blob('TEST ONLY second blob')]);
    const stop = new Error('TEST ONLY drive pulled');
    assert.throws(() => vault.session({
      recorded: first.head,
      checkpoint: (name, segment) => { if (name === point && segment >= 2) throw stop; },
    }), error => error === stop, point);
    // Segment 1 on the drive is untouched by the interrupted session.
    assert.equal(sha(readFileSync(join(segmentDir(vault.drive, 1), 'MANIFEST.json'))), first.head.hash);
    // R19-2, R20-1 (54): until HEAD.json names segment 2, segment 2 is uncommitted; SESSION.json is removed only
    // after that, so a stop between the two leaves both and the verified published head decides.
    const committed = ['after-head-update', 'after-session-end'].includes(point);
    assert.equal(existsSync(join(vault.drive, 'SESSION.json')), point !== 'after-session-end', point);
    assert.equal(JSON.parse(readFileSync(join(vault.drive, 'HEAD.json'))).segment, committed ? 2 : 1, point);
    const next = vault.session({ recorded: first.head });
    assert.equal(next.report.removedPartialSegment, committed ? undefined : 2, point);
    assert.equal(next.report.completedHead, false, point);
    assert.equal(next.report.protectedSegments, 0, point);
    assert.equal(next.result.segmentsCopied, committed ? 0 : 1, point);
    assert.equal(existsSync(join(vault.drive, 'SESSION.json')), false, point);
    assert.equal(next.result.head.segment, 2, point);
    assert.equal(verifyVault(vault.drive, { anchor: next.result.anchor, secondCopy: true }).position.segment, 2, point);
    assert.deepEqual(readFileSync(keyringPath(vault.drive)), readFileSync(keyringPath(vault.working)), point);
    for (const name of readdirSync(segmentDir(vault.drive, 2))) {
      assert.equal(statSync(join(segmentDir(vault.drive, 2), name)).mode & 0o222, 0, `${point}: ${name} read-only`);
    }
  }
});

test('the session state outlives the head: every sync, then HEAD.json, then SESSION.json is removed (R20-1, 54)', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one'), blob('TEST ONLY blob one')], true);
  vault.init();
  const first = vault.session().result;
  vault.append([event('TEST ONLY two'), blob('TEST ONLY blob two')]);
  const events = [];
  const stop = new Error('TEST ONLY pulled after the head');
  assert.throws(() => vault.session({
    recorded: first.head, onSync: name => events.push(name),
    checkpoint: name => { if (name === 'after-head-update') throw stop; },
  }), error => error === stop);
  const head = events.indexOf('head-published');
  assert.ok(head > 0 && !events.includes('session-removed'), events.join(' '));
  assert.ok(events.slice(0, head).includes('keyring-dir') && events.slice(0, head).includes('segment-dir'));
  // The published head is verified and ends the committed chain: the retry recopies nothing and keeps the seal.
  const segmentTwo = tree(segmentDir(vault.drive, 2));
  assert.equal(existsSync(join(vault.drive, 'SESSION.json')), true);
  assert.deepEqual(verifySecondCopy(vault.drive, { workingVault: vault.working, recorded: first.head, copyId: ID }).segment, 2);
  const retryEvents = [];
  const retry = vault.session({ recorded: first.head, onSync: name => retryEvents.push(name) });
  assert.deepEqual([retry.report.removedPartialSegment, retry.result.segmentsCopied, retry.result.head.segment], [undefined, 0, 2]);
  assert.deepEqual(tree(segmentDir(vault.drive, 2)), segmentTwo);
  assert.equal(existsSync(join(vault.drive, 'SESSION.json')), false);
  assert.deepEqual(retryEvents.slice(-1), ['session-removed']);
  // A published head after the session's base that the chain does not end at is refused.
  makeWritable(vault.drive);
  writeFileSync(join(vault.drive, 'SESSION.json'), `{"format":"foundry-copy-session/1","manifest_sha256":"${first.head.hash}","segment":1}`);
  writeFileSync(join(vault.drive, 'HEAD.json'), `{"manifest_sha256":"${'c'.repeat(64)}","segment":2}`);
  assert.throws(() => vault.session({ recorded: first.head }), { code: 'COPY_VERIFY_FAILED', reason: 'HEAD' });
});

test('a head published by another session between inspection and the drive lock stops the session with CHANGED (R21-1, 55)', t => {
  /** Session B runs on the same drive inside A's gap; A then continues to the lock and its re-check. */
  const race = (vault, first, bSession) => {
    let segmentTwo;
    let head;
    assert.throws(() => vault.session({
      recorded: first.head,
      afterInspection: () => {
        bSession();
        segmentTwo = tree(segmentDir(vault.drive, 2));
        head = readFileSync(join(vault.drive, 'HEAD.json'));
      },
    }), { code: 'COPY_VERIFY_FAILED', reason: 'CHANGED' });
    assert.equal(JSON.parse(head).segment, 2);
    assert.deepEqual(tree(segmentDir(vault.drive, 2)), segmentTwo, "B's segment is untouched");
    assert.deepEqual(readFileSync(join(vault.drive, 'HEAD.json')), head, "B's head is untouched");
  };
  const interrupted = () => {
    const vault = setup(t);
    vault.append([event('TEST ONLY one'), blob('TEST ONLY blob one')], true);
    vault.init();
    const first = vault.session().result;
    vault.append([event('TEST ONLY two'), blob('TEST ONLY blob two')]);
    const stop = new Error('TEST ONLY pulled');
    assert.throws(() => vault.session({ recorded: first.head, checkpoint: name => { if (name === 'after-stream-files') throw stop; } }),
      error => error === stop);
    return { vault, first };
  };
  // (i) SESSION=1, HEAD=1, uncommitted segment 2: B recopies it, publishes HEAD=2 and stops before SESSION.json goes.
  {
    const { vault, first } = interrupted();
    const stop = new Error('TEST ONLY B pulled after the head');
    race(vault, first, () => {
      assert.throws(() => vault.session({ recorded: first.head, checkpoint: name => { if (name === 'after-head-update') throw stop; } }),
        error => error === stop);
      assert.equal(existsSync(join(vault.drive, 'SESSION.json')), true);
    });
    // The drive is consistent: the next session keeps B's committed segment 2.
    const next = vault.session({ recorded: first.head });
    assert.deepEqual([next.report.removedPartialSegment, next.result.segmentsCopied, next.result.head.segment], [undefined, 0, 2]);
  }
  // (ii) No SESSION.json: a legacy partial folder 2 and HEAD=1; B runs to completion in A's gap.
  {
    const { vault, first } = interrupted();
    makeWritable(vault.drive);
    unlinkSync(join(vault.drive, 'SESSION.json'));
    race(vault, first, () => {
      const b = vault.session({ recorded: first.head });
      assert.deepEqual([b.report.removedPartialSegment, b.result.head.segment], [2, 2]);
      assert.equal(existsSync(join(vault.drive, 'SESSION.json')), false);
    });
    assert.equal(verifySecondCopy(vault.drive, { workingVault: vault.working, recorded: first.head, copyId: ID }).segment, 2);
  }
});

test('a removal folder that grows past its entry cap before the drive lock stops with CHANGED, nothing removed (R22-2, 55)', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one'), blob('TEST ONLY blob one')], true);
  vault.init();
  const first = vault.session().result;
  const cap = readdirSync(segmentDir(vault.drive, 1)).length + 2;
  setSegmentEntryCapForTest(cap);
  t.after(() => setSegmentEntryCapForTest(undefined));
  vault.append([event('TEST ONLY two'), blob('TEST ONLY blob two')]);
  const stop = new Error('TEST ONLY pulled');
  assert.throws(() => vault.session({ recorded: first.head, checkpoint: name => { if (name === 'after-stream-files') throw stop; } }),
    error => error === stop);
  // Phase 1 accepts the uncommitted folder 2; in the gap before the lock it grows one entry past the cap.
  const folder = segmentDir(vault.drive, 2);
  let segmentTwo;
  let session;
  let head;
  assert.throws(() => vault.session({
    recorded: first.head,
    afterInspection: () => {
      for (let n = readdirSync(folder).length; n < cap + 1; n++) writeFileSync(join(folder, `events-${String(9000 + n)}.fvr`), 'TEST ONLY');
      segmentTwo = tree(folder);
      session = readFileSync(join(vault.drive, 'SESSION.json'));
      head = readFileSync(join(vault.drive, 'HEAD.json'));
    },
  }), { code: 'COPY_VERIFY_FAILED', reason: 'CHANGED' });
  assert.deepEqual(tree(folder), segmentTwo, 'nothing removed');
  assert.deepEqual(readFileSync(join(vault.drive, 'SESSION.json')), session);
  assert.deepEqual(readFileSync(join(vault.drive, 'HEAD.json')), head);
});

test('an OS read error in the re-check under the drive lock is CHANGED, nothing written (R22-2, 55)',
  { skip: process.platform === 'win32' || process.getuid?.() === 0 }, t => {
    const vault = setup(t);
    vault.append([event('TEST ONLY one')], true);
    vault.init();
    const first = vault.session().result;
    vault.append([event('TEST ONLY two')], true);
    const headPath = join(vault.drive, 'HEAD.json');
    const head = readFileSync(headPath);
    try {
      // HEAD.json becomes unreadable after inspection: the re-check reads it again and gets EACCES.
      assert.throws(() => vault.session({ recorded: first.head, afterInspection: () => chmodSync(headPath, 0o000) }),
        { code: 'COPY_VERIFY_FAILED', reason: 'CHANGED' });
    } finally {
      chmodSync(headPath, 0o600);
    }
    assert.deepEqual(readFileSync(headPath), head);
    assert.equal(existsSync(segmentDir(vault.drive, 2)), false, 'nothing copied');
  });

test('a drive folder with more entries than a valid one can hold stops with a fixed error before it is listed whole (R20-4, 39)', t => {
  assert.equal(MAX_SEGMENT_ENTRIES, 9365);
  assert.equal(MAX_ROOT_ENTRIES, 14);
  const tooMany = { code: 'COPY_VERIFY_FAILED', reason: 'TOO_MANY_ENTRIES' };
  const fill = (folder, count, name) => {
    for (let n = readdirSync(folder).length; n < count; n++) writeFileSync(join(folder, name(n)), 'TEST ONLY');
  };
  // An uncommitted segment folder of an interrupted session, one entry over the (lowered) cap.
  const vault = setup(t);
  vault.append([event('TEST ONLY one'), blob('TEST ONLY blob')], true);
  vault.init();
  const first = vault.session().result;
  const cap = readdirSync(segmentDir(vault.drive, 1)).length + 2;
  setSegmentEntryCapForTest(cap);
  t.after(() => setSegmentEntryCapForTest(undefined));
  vault.append([event('TEST ONLY two'), blob('TEST ONLY blob two')]);
  const stop = new Error('TEST ONLY pulled');
  assert.throws(() => vault.session({ recorded: first.head, checkpoint: name => { if (name === 'after-stream-files') throw stop; } }),
    error => error === stop);
  fill(segmentDir(vault.drive, 2), cap + 1, n => `events-${String(9000 + n)}.fvr`);
  let before = tree(vault.drive);
  assert.throws(() => vault.session({ recorded: first.head }), tooMany);
  assert.throws(() => verifySecondCopy(vault.drive, { anchor: first.anchor }), tooMany);
  assert.deepEqual(tree(vault.drive), before, 'nothing changed');
  // Exactly at the cap the folder is accepted (and removed and copied again).
  setSegmentEntryCapForTest(cap + 1);
  assert.equal(vault.session({ recorded: first.head }).result.head.segment, 2);
  setSegmentEntryCapForTest(cap);
  // A committed segment folder: its count is checked before the chain scan lists it (not INVENTORY from the scan).
  const committed = setup(t);
  committed.append([event('TEST ONLY three'), blob('TEST ONLY blob three')], true);
  committed.init();
  const sealed = committed.session().result;
  makeWritable(committed.drive);
  fill(segmentDir(committed.drive, 1), cap + 1, n => `TEST-ONLY-${n}`);
  assert.throws(() => verifySecondCopy(committed.drive, { anchor: sealed.anchor }), tooMany);
  // A copy root with more entries than its inventory allows.
  rmSync(segmentDir(committed.drive, 1), { recursive: true });
  fill(committed.drive, MAX_ROOT_ENTRIES + 1, n => `TEST-ONLY-${n}`);
  before = tree(committed.drive);
  assert.throws(() => committed.session(), tooMany);
  assert.deepEqual(tree(committed.drive), before);
});

test('an over-cap keyring, partial or uncommitted folder is TOO_MANY_ENTRIES before any entry is validated (39)', t => {
  const tooMany = { code: 'COPY_VERIFY_FAILED', reason: 'TOO_MANY_ENTRIES' };
  const fill = (folder, count, name) => {
    for (let n = readdirSync(folder).length; n < count; n++) writeFileSync(join(folder, name(n)), 'TEST ONLY');
  };
  // A cap one above every folder that is already there, so only the folder under test is over it.
  const overCap = (...folders) => {
    const cap = Math.max(...folders.map(folder => readdirSync(folder).length)) + 1;
    setSegmentEntryCapForTest(cap);
    return cap;
  };
  t.after(() => setSegmentEntryCapForTest(undefined));
  // (1) The drive's keyring folder: its valid file stays, and enough malformed ones are added to pass the cap. A
  // malformed entry comes before the cap however the file system orders the entries (only one name is valid).
  const keyring = sealedAtTwo(t);
  let cap = overCap(join(keyring.vault.drive, 'keyring'), segmentDir(keyring.vault.drive, 1), segmentDir(keyring.vault.drive, 2));
  fill(join(keyring.vault.drive, 'keyring'), cap + 1, n => `000-TEST-ONLY-${n}`);
  assert.throws(() => verifySecondCopy(keyring.vault.drive, { anchor: keyring.sealed.anchor }), tooMany, 'keyring');
  // (2) A legacy partial segment (the highest folder, no manifest): every entry is malformed.
  const partial = sealedAtTwo(t);
  cap = overCap(join(partial.vault.drive, 'keyring'), segmentDir(partial.vault.drive, 1), segmentDir(partial.vault.drive, 2));
  mkdirSync(segmentDir(partial.vault.drive, 3));
  fill(segmentDir(partial.vault.drive, 3), cap + 1, n => `TEST-ONLY-${n}`);
  assert.throws(() => verifySecondCopy(partial.vault.drive, { anchor: partial.sealed.anchor }), tooMany, 'partial');
  // (3) An uncommitted segment folder after the session's verified base: every entry is malformed.
  const uncommitted = sealedAtTwo(t);
  cap = overCap(join(uncommitted.vault.drive, 'keyring'), segmentDir(uncommitted.vault.drive, 1), segmentDir(uncommitted.vault.drive, 2));
  writeFileSync(join(uncommitted.vault.drive, 'SESSION.json'),
    `{"format":"foundry-copy-session/1","manifest_sha256":"${uncommitted.sealed.head.hash}","segment":2}`);
  mkdirSync(segmentDir(uncommitted.vault.drive, 3));
  fill(segmentDir(uncommitted.vault.drive, 3), cap + 1, n => `TEST-ONLY-${n}`);
  assert.throws(() => verifySecondCopy(uncommitted.vault.drive, { anchor: uncommitted.sealed.anchor }), tooMany, 'uncommitted');
});

test('a short or stale pending head is discarded and HEAD.json is rebuilt from the verified chain', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one')], true);
  vault.init();
  const first = vault.session().result;
  // A durable pending head that names a segment whose folder entry was lost.
  writeFileSync(join(vault.drive, 'HEAD.json.pending'), JSON.stringify({ manifest_sha256: 'c'.repeat(64), segment: 2 }));
  assert.equal(vault.session({ recorded: first.head }).result.head.segment, 1);
  assert.equal(existsSync(join(vault.drive, 'HEAD.json.pending')), false);
  // A crash after the manifest rename, then a short pending head.
  vault.append([event('TEST ONLY two')]);
  const stop = new Error('TEST ONLY pulled');
  assert.throws(() => vault.session({ recorded: first.head, checkpoint: name => { if (name === 'after-manifest-rename') throw stop; } }),
    error => error === stop);
  writeFileSync(join(vault.drive, 'HEAD.json.pending'), '{');
  const next = vault.session({ recorded: first.head });
  // The interrupted session's segment 2 was uncommitted (R19-2): removed and copied again.
  assert.deepEqual([next.report.removedPartialSegment, next.result.segmentsCopied, next.result.head.segment], [2, 1, 2]);
  assert.deepEqual(JSON.parse(readFileSync(join(vault.drive, 'HEAD.json'))).segment, 2);
  // A HEAD.json older than the recorded head is damage, not an interrupted session.
  makeWritable(vault.drive);
  writeFileSync(join(vault.drive, 'HEAD.json'), JSON.stringify({ manifest_sha256: first.head.hash, segment: 1 }));
  assert.throws(() => vault.session({ recorded: next.result.head }), { code: 'COPY_VERIFY_FAILED', reason: 'HEAD' });
});

test('read-back checks exact file names and publishes HEAD.json only after it', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one'), blob('TEST ONLY blob')], true);
  vault.init();
  const first = vault.session().result;
  vault.append([event('TEST ONLY two'), blob('TEST ONLY second blob')]);
  const head = readFileSync(join(vault.drive, 'HEAD.json'));
  assert.throws(() => vault.session({
    recorded: first.head,
    checkpoint: (name, segment) => {
      if (name !== 'after-manifest-rename') return;
      // An extra, validly framed stream in the copied folder (same file count after the pack is renamed).
      const folder = segmentDir(vault.drive, segment);
      renameSync(join(folder, 'pack-0001.fvr'), join(folder, 'pack-0002.fvr'));
    },
  }), { code: 'COPY_VERIFY_FAILED', reason: 'INVENTORY' });
  assert.deepEqual(readFileSync(join(vault.drive, 'HEAD.json')), head, 'HEAD.json is not published before read-back');
  // R19-2 (36): the failed segment is uncommitted, so the retry removes it and copies it again.
  const retry = vault.session({ recorded: first.head });
  assert.deepEqual([retry.report.removedPartialSegment, retry.result.segmentsCopied, retry.result.head.segment], [2, 1, 2]);
  assert.equal(verifyVault(vault.drive, { anchor: retry.result.anchor, secondCopy: true }).position.segment, 2);
});

test('a stream corrupted on the drive after the manifest rename is copied again by the retry; earlier seals stay (R19-2)', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one'), blob('TEST ONLY blob one')], true);
  vault.init();
  const first = vault.session().result;
  const segmentOne = tree(segmentDir(vault.drive, 1));
  vault.append([event('TEST ONLY two'), blob('TEST ONLY blob two')]);
  assert.throws(() => vault.session({
    recorded: first.head,
    checkpoint: (name, segment) => {
      if (name !== 'after-manifest-rename') return;
      // A media fault: one byte of a copied stream changes after the final manifest landed.
      const path = join(segmentDir(vault.drive, segment), 'pack-0001.fvr');
      const bytes = readFileSync(path);
      bytes[bytes.length - 1] ^= 1;
      writeFileSync(path, bytes);
    },
  }), { code: 'COPY_VERIFY_FAILED', reason: 'FILE_HASH' });
  assert.equal(JSON.parse(readFileSync(join(vault.drive, 'HEAD.json'))).segment, 1);
  assert.equal(existsSync(join(vault.drive, 'SESSION.json')), true);
  const retry = vault.session({ recorded: first.head });
  assert.deepEqual([retry.report.removedPartialSegment, retry.result.segmentsCopied, retry.result.head.segment], [2, 1, 2]);
  assert.deepEqual(tree(segmentDir(vault.drive, 1)), segmentOne, 'the earlier seal is untouched');
  assert.equal(verifyVault(vault.drive, { anchor: retry.result.anchor, secondCopy: true }).position.segment, 2);
  assert.deepEqual(readFileSync(keyringPath(vault.drive)), readFileSync(keyringPath(vault.working)));
});

test('interrupted between the manifest and the keyring: no head names the new segment until the keyring is back (R19-2)', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one')], true);
  vault.init();
  const first = vault.session().result;
  const headBefore = readFileSync(join(vault.drive, 'HEAD.json'));
  const keyringBefore = readFileSync(keyringPath(vault.drive));
  vault.append([event('TEST ONLY two')]);
  const stop = new Error('TEST ONLY pulled');
  assert.throws(() => vault.session({ recorded: first.head, checkpoint: name => { if (name === 'after-read-only') throw stop; } }),
    error => error === stop);
  // The next session opens (recovery) and stops before its seal, like a failing working writer.
  const opened = openSecondCopySession(vault.working, vault.drive, { probe: ntfs, copyId: ID, recorded: first.head });
  opened.release();
  assert.equal(opened.report.removedPartialSegment, 2);
  assert.deepEqual(readFileSync(join(vault.drive, 'HEAD.json')), headBefore, 'HEAD.json still names segment 1');
  assert.deepEqual(readFileSync(keyringPath(vault.drive)), keyringBefore);
  assert.equal(existsSync(segmentDir(vault.drive, 2)), false);
  const done = vault.session({ recorded: first.head });
  assert.equal(done.result.head.segment, 2);
  assert.deepEqual(JSON.parse(readFileSync(join(vault.drive, 'HEAD.json'))).segment, 2);
  assert.deepEqual(readFileSync(keyringPath(vault.drive)), readFileSync(keyringPath(vault.working)));
  assert.equal(existsSync(join(vault.drive, 'SESSION.json')), false);
});

test('exFAT: only segment files carry the read-only state; folder write bits are left alone and not checked (R20-5, 53)', t => {
  const exfat = () => ({ type: 'exfat', method: 'injected' });
  const vault = setup(t);
  vault.append([event('TEST ONLY one'), blob('TEST ONLY blob')], true);
  vault.init(vault.drive, { probe: exfat });
  const first = vault.session({ probe: exfat }).result;
  const folder = segmentDir(vault.drive, 1);
  for (const name of readdirSync(folder)) assert.equal(statSync(join(folder, name)).mode & 0o222, 0, `${name} read-only`);
  // Like Linux exFAT, the folder keeps its write bits: no chmod of the folder, and no failed check.
  if (process.platform !== 'win32') assert.notEqual(statSync(folder).mode & 0o222, 0, 'the folder mode is not changed');
  const events = [];
  const again = vault.session({ probe: exfat, recorded: first.head, onSync: name => events.push(name) });
  assert.equal(again.report.protectedSegments, 0);
  assert.ok(events.includes('segment-file') && events.includes('segment-dir'), 'files and folder are still synced');
  // A writable file is still repaired and checked.
  chmodSync(join(folder, 'pack-0001.fvr'), 0o644);
  assert.equal(vault.session({ probe: exfat, recorded: first.head }).report.protectedSegments, 1);
  assert.equal(statSync(join(folder, 'pack-0001.fvr')).mode & 0o222, 0);
  // On every other file system a writable folder is a repair too (the folder check is kept).
  if (process.platform !== 'win32') {
    assert.equal(vault.session({ recorded: first.head }).report.protectedSegments, 1);
    assert.equal(statSync(folder).mode & 0o222, 0);
  }
});

test('a keyring rename that was never synced is synced by the retry although the bytes match (R20-1, 35)', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one')], true);
  vault.init();
  const stop = new Error('TEST ONLY pulled between the keyring rename and its folder sync');
  assert.throws(() => vault.session({ checkpoint: name => { if (name === 'after-keyring-rename') throw stop; } }),
    error => error === stop);
  assert.deepEqual(readFileSync(keyringPath(vault.drive)), readFileSync(keyringPath(vault.working)), 'the rename landed');
  const events = [];
  const retry = vault.session({ onSync: name => events.push(name) });
  assert.equal(retry.result.keyringWritten, false, 'the drive already holds these bytes');
  assert.deepEqual(events.filter(name => name.startsWith('keyring-')), ['keyring-file', 'keyring-dir']);
  // A later session with nothing new syncs the matching keyring again.
  const again = [];
  vault.session({ recorded: retry.result.head, onSync: name => again.push(name) });
  assert.deepEqual(again.filter(name => name.startsWith('keyring-')), ['keyring-file', 'keyring-dir']);
});

test('a recorded segment left writable (a lost mode change) is made read-only again by the next session (R19-2, 46)', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one'), blob('TEST ONLY blob')], true);
  vault.init();
  const first = vault.session().result;
  const pack = join(segmentDir(vault.drive, 1), 'pack-0001.fvr');
  chmodSync(pack, 0o644);
  assert.notEqual(statSync(pack).mode & 0o222, 0);
  const next = vault.session({ recorded: first.head });
  assert.equal(next.report.protectedSegments, 1);
  assert.equal(statSync(pack).mode & 0o222, 0);
});

test('a repair stopped between chmod and its sync is synced by the retry although the modes look right (R20-1, 46)', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one'), blob('TEST ONLY blob')], true);
  vault.init();
  const first = vault.session().result;
  const folder = segmentDir(vault.drive, 1);
  const files = readdirSync(folder).length;
  chmodSync(join(folder, 'pack-0001.fvr'), 0o644);
  const stop = new Error('TEST ONLY pulled between chmod and fsync');
  assert.throws(() => vault.session({
    recorded: first.head, checkpoint: (name, segment) => { if (name === 'after-chmod' && segment === 1) throw stop; },
  }), error => error === stop);
  assert.equal(statSync(join(folder, 'pack-0001.fvr')).mode & 0o222, 0, 'the mode change landed, its sync did not');
  const events = [];
  const retry = vault.session({ recorded: first.head, onSync: (name, segment) => events.push(`${name}:${segment}`) });
  assert.equal(retry.report.protectedSegments, 0, 'nothing looked writable');
  assert.deepEqual(events.filter(name => name.startsWith('segment-') && name.endsWith(':1')),
    [...Array(files).fill('segment-file:1'), 'segment-dir:1']);
});

test('drive entries are type-checked before use: a linked keyring folder or keyring file is refused', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY link')], true);
  vault.init();
  const first = vault.session().result;
  const outside = join(vault.root, 'outside');
  mkdirSync(outside);
  writeFileSync(join(outside, 'keep.txt'), 'TEST ONLY');
  const keyring = join(vault.drive, 'keyring');
  renameSync(keyring, join(vault.root, 'old-keyring'));
  symlinkSync(outside, keyring, linkKind);
  const before = tree(outside);
  assert.throws(() => vault.session({ recorded: first.head }), { code: 'COPY_VERIFY_FAILED', reason: 'INVENTORY' });
  assert.deepEqual(tree(outside), before, 'nothing written through the link');
  // Remove only the link itself (a junction is removed like an empty folder; never a recursive delete).
  if (process.platform === 'win32') rmdirSync(keyring); else unlinkSync(keyring);
  renameSync(join(vault.root, 'old-keyring'), keyring);
  // A folder planted at the keyring file's name, and an unknown entry, are refused too.
  unlinkSync(join(keyring, 'keyring.json'));
  mkdirSync(join(keyring, 'keyring.json'));
  assert.throws(() => vault.session({ recorded: first.head }), { code: 'COPY_VERIFY_FAILED', reason: 'INVENTORY' });
  rmSync(join(keyring, 'keyring.json'), { recursive: true });
  writeFileSync(join(keyring, 'notes.txt'), 'TEST ONLY');
  assert.throws(() => vault.session({ recorded: first.head }), { code: 'COPY_VERIFY_FAILED', reason: 'INVENTORY' });
  unlinkSync(join(keyring, 'notes.txt'));
  assert.equal(vault.session({ recorded: first.head }).result.keyringWritten, true);
});

test('a large planted keyring file on the drive is replaced without being read whole', t => {
  const vault = setup(t);
  vault.init();
  vault.session();
  const planted = keyringPath(vault.drive);
  writeFileSync(planted, Buffer.alloc(4 * 1024 * 1024, 0x20));
  assert.equal(vault.session().result.keyringWritten, true);
  assert.deepEqual(readFileSync(planted), readFileSync(keyringPath(vault.working)));
  // Same size, different bytes: compared and replaced.
  const working = readFileSync(keyringPath(vault.working));
  writeFileSync(planted, Buffer.alloc(working.length, 0x20));
  assert.equal(vault.session().result.keyringWritten, true);
  assert.deepEqual(readFileSync(planted), working);
});

test('an unfinished folder at a recorded segment number is never removed (rollback STOP instead)', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY one')], true);
  vault.append([event('TEST ONLY two')], true);
  vault.init();
  const { result } = vault.session();
  makeWritable(vault.drive);
  unlinkSync(join(segmentDir(vault.drive, 2), 'MANIFEST.json'));
  const drive = tree(vault.drive);
  assert.throws(() => vault.session({ recorded: result.head }), { code: 'ROLLBACK_DETECTED' });
  assert.deepEqual(tree(vault.drive), drive);
});

test('damage in the working vault stops the copy and leaves the earlier drive segments untouched', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY good')], true);
  vault.init();
  const { result } = vault.session();
  vault.append([event('TEST ONLY will be damaged'), blob('TEST ONLY damaged blob')], true);
  makeWritable(vault.working);
  const folder = segmentDir(vault.working, 2);
  const events = readdirSync(folder).find(name => name.startsWith('events-'));
  const bytes = readFileSync(join(folder, events));
  bytes[bytes.length - 2] ^= 1;
  writeFileSync(join(folder, events), bytes);
  const segmentOne = tree(segmentDir(vault.drive, 1));
  assert.throws(() => vault.session({ recorded: result.head }), { code: 'WORKING_VAULT_DAMAGED', reason: 'FILE_HASH' });
  assert.deepEqual(tree(segmentDir(vault.drive, 1)), segmentOne);
  assert.equal(JSON.parse(readFileSync(join(vault.drive, 'HEAD.json'))).manifest_sha256, result.head.hash);
});

test('the copy must be its own folder: not a volume root, not around or inside the vault, not a foreign folder', t => {
  const vault = setup(t);
  assert.throws(() => vault.init(parse(vault.root).root), { code: 'TARGET_UNSUITABLE', reason: 'volume-root' });
  assert.throws(() => vault.init(join(vault.working, 'segments', 'copy')), { code: 'TARGET_UNSUITABLE' });
  assert.throws(() => vault.init(vault.root), { code: 'TARGET_UNSUITABLE' });
  const foreign = join(vault.root, 'foreign');
  mkdirSync(foreign);
  writeFileSync(join(foreign, 'notes.txt'), 'TEST ONLY');
  assert.throws(() => vault.init(foreign), { code: 'TARGET_NOT_EMPTY' });
  assert.throws(() => vault.session({}, foreign), { code: 'NOT_A_COPY' });
  assert.throws(() => vault.session({}, join(vault.root, 'missing')), { code: 'NOT_A_COPY' });
  assert.equal(diskRelation(vault.working, vault.root), 'same-volume');
});

test('placement is checked on canonical paths: a link to the vault and a child named ..x are both inside it', t => {
  const vault = setup(t);
  // A directory junction on Windows, a symbolic link elsewhere: the same bug class as a Windows short (8.3) name.
  const link = join(vault.root, 'link-to-working');
  symlinkSync(vault.working, link, linkKind);
  for (const target of [join(link, 'new-copy'), join(link, 'segments', 'deep', 'copy'), join(vault.working, '..copy'),
    join(vault.working, '..', 'working', 'x')]) {
    assert.throws(() => vault.init(target), { code: 'TARGET_UNSUITABLE', reason: 'overlaps-vault' }, target);
    assert.throws(() => openSecondCopySession(vault.working, target, { probe: ntfs }), { code: 'TARGET_UNSUITABLE' }, target);
  }
  // The vault reached through the link is the same vault: a folder around it is refused too.
  assert.throws(() => initSecondCopy(link, vault.root, { probe: ntfs, copyId: ID }), { code: 'TARGET_UNSUITABLE' });
  // A sibling whose name only starts with the vault's name is outside it.
  assert.equal(vault.init(join(vault.root, 'working-copy')).created, true);
  assert.equal(pathInside(vault.working, join(link, 'x')), true);
  assert.equal(pathInside(vault.working, join(vault.root, 'working-copy')), false);
  assert.equal(pathInside('C:\\vault', 'c:\\VAULT\\..x', 'win32'), true);
  assert.equal(pathInside('C:\\vault', 'D:\\vault', 'win32'), false);
  assert.equal(pathInside('/srv/vault', '/srv/vault2', 'linux'), false);
});

test('the working-device register: strict format, labels, selection, seal record, size limit and the 14-day banner', t => {
  const vault = setup(t);
  const path = join(vault.root, 'second-copies.json');
  const id = identity.vaultId;
  const missing = readCopyRegister(path, id);
  assert.deepEqual(missing, emptyRegister(id, true), 'a missing register is flagged for a keyed rebuild');
  assert.match(copyRegisterStatus(missing, new Date()).banner, /No second copy is recorded on this device/u);
  assert.deepEqual(loadCopyRegister(path, id), { register: emptyRegister(id, true), readable: false, rebuild: true });
  const empty = emptyRegister(id);
  assert.match(copyRegisterStatus(empty, new Date()).banner, /No second copy is set up/u);
  assert.throws(() => selectCopy(empty), { code: 'COPY_UNKNOWN' });
  const created = new Date('2026-01-01T00:00:00Z');
  let { register, copy } = addCopyRecord(empty, undefined, created);
  assert.equal(copy.label, 'copy-1');
  assert.throws(() => addCopyRecord(register, 'copy-1', created), { code: 'INVALID_LABEL' });
  for (const bad of ['', 'has space', '../x', 'x'.repeat(33), 'é']) assert.throws(() => addCopyRecord(register, bad, created), { code: 'INVALID_LABEL' });
  writeCopyRegister(path, register);
  assert.deepEqual(readCopyRegister(path, id), register);
  assert.deepEqual(loadCopyRegister(path, id), { register, readable: true, rebuild: false });
  assert.throws(() => readCopyRegister(path, 'f'.repeat(32)), { code: 'REGISTER' });
  assert.equal(selectCopy(register).copy_id, copy.copy_id);
  const second = addCopyRecord(register, 'offsite', created).register;
  assert.throws(() => selectCopy(second), { code: 'COPY_AMBIGUOUS' });
  assert.equal(selectCopy(second, 'offsite').label, 'offsite');
  assert.throws(() => selectCopy(second, 'other'), { code: 'COPY_UNKNOWN' });
  const sealed = recordSeal(register, copy.copy_id, {
    head: { segment: 4, hash: 'a'.repeat(64) }, sealedAt: '2026-01-02T00:00:00Z', keyringVersion: 3,
  });
  writeCopyRegister(path, sealed);
  const status = at => copyRegisterStatus(readCopyRegister(path, id), new Date(at), 3);
  assert.deepEqual([status('2026-01-05T00:00:00Z').due, status('2026-01-05T00:00:00Z').overdue], [false, false]);
  assert.deepEqual([status('2026-01-09T00:00:00Z').due, status('2026-01-09T00:00:00Z').overdue], [true, false]);
  const late = status('2026-01-16T00:00:00Z');
  assert.equal(late.overdue, true);
  assert.match(late.banner, /SECOND COPY OVERDUE: copy "copy-1" was last sealed 14 day\(s\) ago/u);
  assert.equal(late.copies[0].keyringCurrent, true);
  assert.equal(copyRegisterStatus(sealed, new Date('2026-01-03T00:00:00Z'), 4).copies[0].keyringCurrent, false);
  const manual = { ...sealed, cadence: 'manual' };
  assert.equal(copyRegisterStatus(manual, new Date('2026-01-12T00:00:00Z')).due, false);
  assert.equal(copyRegisterStatus(manual, new Date('2026-01-17T00:00:00Z')).overdue, true);
  // The writer refuses a register larger than the reader's limit, and the last readable one stays.
  const before = readFileSync(path);
  const bulk = Array.from({ length: 9000 }, (_, n) => ({
    copy_id: n.toString(16).padStart(32, '0'), label: `bulk-${n}`, created_at: '2026-01-01T00:00:00Z', head: null, keyring: null,
  }));
  const big = { ...sealed, copies: [...sealed.copies, ...bulk] };
  assert.ok(Buffer.byteLength(JSON.stringify(big)) > MAX_REGISTER_BYTES);
  assert.throws(() => writeCopyRegister(path, big), { code: 'REGISTER', reason: 'too-large' });
  assert.deepEqual(readFileSync(path), before);
  assert.deepEqual(readdirSync(vault.root).filter(name => name.startsWith('second-copies')), ['second-copies.json']);
  writeFileSync(path, readFileSync(path, 'utf8').replace('"weekly"', '"hourly"'));
  assert.throws(() => readCopyRegister(path, id), { code: 'REGISTER' });
  assert.deepEqual(loadCopyRegister(path, id).rebuild, true, 'a damaged register is rebuilt by a keyed command');
  writeFileSync(path, ' {}');
  assert.throws(() => readCopyRegister(path, id), { code: 'REGISTER' });
});

test('the register is rebuilt from copy.registered and copy.sealed events, idempotently', t => {
  const vault = setup(t);
  const id = identity.vaultId;
  const copy = { copy_id: ID, label: 'offsite', created_at: '2026-01-01T00:00:00Z', head: null, keyring: null };
  const seal = {
    previous: { segment: 0, hash: '0'.repeat(64) }, head: { segment: 3, hash: 'd'.repeat(64) }, sealedAt: '2026-01-02T00:00:00Z',
    segmentsCopied: 3, filesCopied: 9, bytesCopied: 900, keyringVersion: 2,
  };
  const events = [
    { kind: COPY_REGISTERED, ts: '2026-01-01T00:00:00Z', body: copyRegisteredBody(copy, 'monthly', undefined) },
    { kind: COPY_SEALED, ts: '2026-01-02T00:00:00Z', body: copySealedBody(copy, 'monthly', seal) },
    { kind: COPY_SEALED, ts: '2026-01-02T00:00:00Z', body: copySealedBody(copy, 'monthly', seal) },
    { kind: COPY_REGISTERED, ts: 'not a time', body: {} },
    { kind: 'vault.created', ts: '2026-01-03T00:00:00Z', body: { marker: 'TEST ONLY' } },
  ];
  const rebuilt = registerFromEvents(id, events);
  assert.equal(rebuilt.cadence, 'monthly');
  assert.equal(rebuilt.needs_replay, false);
  assert.deepEqual(rebuilt.copies, [{
    ...copy, head: { segment: 3, manifest_sha256: 'd'.repeat(64), sealed_at: '2026-01-02T00:00:00Z' },
    keyring: { version: 2, written_at: '2026-01-02T00:00:00Z' },
  }]);
  assert.deepEqual(registerFromEvents(id, [...events, ...events]), rebuilt, 'the same events twice give the same register');
  // A readable register keeps its cadence and last check (they are set by keyless commands).
  const base = { ...emptyRegister(id, true), cadence: 'daily', last_check: { checked_at: '2026-01-04T00:00:00Z', verify: 'ok' } };
  assert.deepEqual([registerFromEvents(id, events, base).cadence, registerFromEvents(id, events, base).last_check], ['daily', base.last_check]);
  // Adoption: a new record whose event names the old id.
  assert.deepEqual(copyRegisteredBody({ ...copy, copy_id: OTHER }, 'weekly', ID),
    { copy_id: OTHER, label: 'offsite', cadence: 'weekly', adopted: true, previous_copy_id: ID });
  // The real thing: events in the working vault, replayed with a credential (read-only).
  vault.append(events.slice(0, 2).map(item => ({
    type: 'event', keyId, event: { ts: item.ts, kind: item.kind, profile: 'me', collection: 'system', sensitivity: 'personal', body: item.body },
  })), true);
  vault.append([{ type: 'event', keyId, event: { kind: COPY_SEALED, profile: 'partner', collection: 'system', ts: '2026-01-05T00:00:00Z', body: copySealedBody({ ...copy, copy_id: OTHER, label: 'other' }, 'daily', seal) } }]);
  const before = tree(vault.working);
  const replayed = replayCopyRegister(vault.working, { recoveryKey: Buffer.from(cases.recovery_key, 'hex') });
  assert.deepEqual(replayed, rebuilt, 'only me/system copy events count');
  assert.deepEqual(tree(vault.working), before, 'the replay writes nothing');
});

test('(P-2a r2 #1) the seal records the SHA-256 of the exact keyring bytes on the drive: SealResult, copy.sealed body and register', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY r2 digest')], true);
  vault.init();
  const { result } = vault.session();
  const onDrive = sha(readFileSync(keyringPath(vault.drive)));
  assert.match(result.keyringSha256, /^[0-9a-f]{64}$/u);
  assert.equal(result.keyringSha256, onDrive, 'the digest of the drive keyring file after seal');
  assert.equal(result.keyringSha256, sha(readFileSync(keyringPath(vault.working))));
  // A second seal finds the same bytes on the drive (nothing written) and records the same digest.
  const again = vault.session().result;
  assert.equal(again.keyringWritten, false);
  assert.equal(again.keyringSha256, onDrive);
  const copy = { copy_id: ID, label: 'offsite', created_at: '2026-01-01T00:00:00Z', head: null, keyring: null };
  const body = copySealedBody(copy, 'weekly', result);
  assert.equal(body.keyring_sha256, onDrive);
  const register = recordSeal({ ...emptyRegister(identity.vaultId), copies: [copy] }, ID, result);
  assert.deepEqual(register.copies[0].keyring, { version: result.keyringVersion, written_at: result.sealedAt, sha256: onDrive });
  const path = join(vault.root, 'second-copies.json');
  writeCopyRegister(path, register);
  assert.deepEqual(readCopyRegister(path, identity.vaultId), register);
  const events = [
    { kind: COPY_REGISTERED, ts: '2026-01-01T00:00:00Z', body: copyRegisteredBody(copy, 'weekly', undefined) },
    { kind: COPY_SEALED, ts: result.sealedAt, body },
  ];
  assert.equal(registerFromEvents(identity.vaultId, events).copies[0].keyring.sha256, onDrive);
});

test('(P-2a r2 #1) an old register and an old copy.sealed event without the digest still read; a malformed digest is refused or skipped', t => {
  const vault = setup(t);
  const id = identity.vaultId;
  const path = join(vault.root, 'second-copies.json');
  const copy = { copy_id: ID, label: 'offsite', created_at: '2026-01-01T00:00:00Z', head: null, keyring: null };
  const old = {
    ...emptyRegister(id), copies: [{
      ...copy, head: { segment: 1, manifest_sha256: 'a'.repeat(64), sealed_at: '2026-01-02T00:00:00Z' },
      keyring: { version: 2, written_at: '2026-01-02T00:00:00Z' },
    }],
  };
  writeCopyRegister(path, old);
  assert.deepEqual(readCopyRegister(path, id), old, 'a register without sha256 reads');
  const withDigest = structuredClone(old);
  withDigest.copies[0].keyring.sha256 = 'b'.repeat(64);
  writeCopyRegister(path, withDigest);
  assert.deepEqual(readCopyRegister(path, id), withDigest);
  for (const bad of ['B'.repeat(64), 'b'.repeat(63), 7, null]) {
    const damaged = structuredClone(old);
    damaged.copies[0].keyring.sha256 = bad;
    assert.throws(() => writeCopyRegister(path, damaged), { code: 'REGISTER' }, String(bad));
  }
  const extra = structuredClone(withDigest);
  extra.copies[0].keyring.other = 1;
  assert.throws(() => writeCopyRegister(path, extra), { code: 'REGISTER' }, 'no other keyring field');
  // Events: absent = no digest; present and malformed = the event is skipped like any malformed event.
  const seal = {
    previous: { segment: 0, hash: '0'.repeat(64) }, head: { segment: 3, hash: 'd'.repeat(64) }, sealedAt: '2026-01-02T00:00:00Z',
    segmentsCopied: 3, filesCopied: 9, bytesCopied: 900, keyringVersion: 2,
  };
  const oldBody = copySealedBody(copy, 'weekly', seal);
  assert.equal(Object.hasOwn(oldBody, 'keyring_sha256'), false, 'no digest field without a digest');
  const registered = { kind: COPY_REGISTERED, ts: '2026-01-01T00:00:00Z', body: copyRegisteredBody(copy, 'weekly', undefined) };
  const fromOld = registerFromEvents(id, [registered, { kind: COPY_SEALED, ts: '2026-01-02T00:00:00Z', body: oldBody }]);
  assert.deepEqual(fromOld.copies[0].keyring, { version: 2, written_at: '2026-01-02T00:00:00Z' });
  const good = { kind: COPY_SEALED, ts: '2026-01-02T00:00:00Z', body: { ...oldBody, keyring_sha256: 'c'.repeat(64) } };
  const malformed = {
    kind: COPY_SEALED, ts: '2026-01-03T00:00:00Z',
    body: { ...oldBody, segment: 4, manifest_sha256: 'e'.repeat(64), sealed_at: '2026-01-03T00:00:00Z', keyring_sha256: 'C'.repeat(64) },
  };
  const rebuilt = registerFromEvents(id, [registered, good, malformed]);
  assert.deepEqual(rebuilt.copies[0].keyring, { version: 2, written_at: '2026-01-02T00:00:00Z', sha256: 'c'.repeat(64) },
    'the malformed later event is skipped');
  assert.equal(rebuilt.copies[0].head.segment, 3);
});

test('(P-2a r3 #1) beginCopySeal, copy.unconfirmed, seal_id binding and base.pending_seals veto across restores', t => {
  const vault = setup(t);
  const id = identity.vaultId;
  const path = join(vault.root, 'second-copies.json');
  const digest = 'a'.repeat(64);
  const s0 = '10'.repeat(16);
  const s1 = '11'.repeat(16);
  const s2 = '12'.repeat(16);
  const copy = {
    copy_id: ID, label: 'offsite', created_at: '2026-01-01T00:00:00Z',
    head: { segment: 1, manifest_sha256: 'd'.repeat(64), sealed_at: '2026-01-02T00:00:00Z' },
    keyring: { version: 2, written_at: '2026-01-02T00:00:00Z', sha256: digest },
  };
  const baseReg = { ...emptyRegister(id), copies: [copy] };
  const pendingReg = beginCopySeal(baseReg, ID, s1);
  assert.deepEqual(pendingReg.pending_seals, { [ID]: s1 });
  assert.deepEqual(pendingReg.copies[0].head, copy.head);
  assert.deepEqual(pendingReg.copies[0].keyring, { version: 2, written_at: '2026-01-02T00:00:00Z' });
  writeCopyRegister(path, { ...pendingReg, needs_replay: true });
  assert.deepEqual(readCopyRegister(path, id).pending_seals, { [ID]: s1 });

  // Validation rejects empty pending_seals, unknown copy_id, malformed hex, or a copy that still carries sha256.
  assert.throws(() => writeCopyRegister(path, { ...baseReg, pending_seals: {} }), { code: 'REGISTER' });
  assert.throws(() => writeCopyRegister(path, { ...pendingReg, pending_seals: { [OTHER]: s1 } }), { code: 'REGISTER' });
  assert.throws(() => writeCopyRegister(path, { ...pendingReg, pending_seals: { [ID]: 'bad' } }), { code: 'REGISTER' });
  assert.throws(() => writeCopyRegister(path, { ...baseReg, pending_seals: { [ID]: s1 } }), { code: 'REGISTER' });

  // recordSeal clears pending_seals completely when empty.
  const sealResult = {
    previous: { segment: 1, hash: 'd'.repeat(64) }, head: { segment: 2, hash: 'e'.repeat(64) },
    sealedAt: '2026-01-03T00:00:00Z', segmentsCopied: 1, filesCopied: 3, bytesCopied: 300, keyringVersion: 3,
    keyringSha256: 'b'.repeat(64),
  };
  const completedReg = recordSeal(pendingReg, ID, sealResult);
  assert.equal(Object.hasOwn(completedReg, 'pending_seals'), false);
  assert.equal(completedReg.copies[0].keyring.sha256, 'b'.repeat(64));

  // Event-only replay: copy.unconfirmed vetoes prior receipts and rejects mismatched/legacy receipts (even at the same ts).
  const fixedTs = '2026-01-02T00:00:00Z';
  const regEv = { kind: COPY_REGISTERED, ts: '2026-01-01T00:00:00Z', body: copyRegisteredBody(copy, 'weekly', undefined) };
  const seal0Ev = {
    kind: COPY_SEALED, ts: fixedTs,
    body: copySealedBody(copy, 'weekly', { ...sealResult, head: { segment: 1, hash: 'd'.repeat(64) }, sealedAt: fixedTs, keyringVersion: 2, keyringSha256: digest, sealId: s0 }),
  };
  const unconf1Ev = { kind: COPY_UNCONFIRMED, ts: fixedTs, body: copyUnconfirmedBody(copy, 'weekly', s1) };
  const unconf2Ev = { kind: COPY_UNCONFIRMED, ts: fixedTs, body: copyUnconfirmedBody(copy, 'weekly', s2) };
  const sealLegacyEv = {
    kind: COPY_SEALED, ts: fixedTs,
    body: copySealedBody(copy, 'weekly', { ...sealResult, sealedAt: fixedTs, keyringSha256: digest }),
  };
  const seal1Ev = {
    kind: COPY_SEALED, ts: fixedTs,
    body: copySealedBody(copy, 'weekly', { ...sealResult, sealedAt: fixedTs, keyringSha256: digest, sealId: s1 }),
  };
  const seal2Ev = {
    kind: COPY_SEALED, ts: fixedTs,
    body: copySealedBody(copy, 'weekly', { ...sealResult, sealedAt: fixedTs, keyringSha256: digest, sealId: s2 }),
  };

  const afterUnconf = registerFromEvents(id, [regEv, seal0Ev, unconf1Ev]);
  assert.equal(afterUnconf.copies[0].keyring.sha256, undefined);
  assert.deepEqual(afterUnconf.pending_seals, { [ID]: s1 });

  // A legacy receipt without seal_id or a receipt from an earlier attempt (s1 after unconf2) cannot clear s2.
  const mismatched = registerFromEvents(id, [regEv, seal0Ev, unconf1Ev, sealLegacyEv, unconf2Ev, seal1Ev]);
  assert.equal(mismatched.copies[0].keyring.sha256, undefined);
  assert.deepEqual(mismatched.pending_seals, { [ID]: s2 });

  // Matching seal_id restores sha256 and clears pending_seals; idempotent across duplicate replay.
  const matchedEvents = [regEv, seal0Ev, unconf1Ev, unconf2Ev, seal2Ev];
  const matched = registerFromEvents(id, matchedEvents);
  assert.equal(matched.copies[0].keyring.sha256, digest);
  assert.equal(Object.hasOwn(matched, 'pending_seals'), false);
  assert.deepEqual(registerFromEvents(id, [...matchedEvents, ...matchedEvents]), matched);

  // Base-merge replay: base.pending_seals survives when events come from an older restored vault lacking s2.
  const mergedRestored = registerFromEvents(id, [regEv, seal0Ev], beginCopySeal(baseReg, ID, s2));
  assert.equal(mergedRestored.copies[0].keyring.sha256, undefined);
  assert.deepEqual(mergedRestored.pending_seals, { [ID]: s2 });

  // Label reassignment removes both the old copy and its pending_seals entry so validateRegister passes.
  const reassigned = registerFromEvents(id, [
    regEv, unconf1Ev,
    { kind: COPY_REGISTERED, ts: '2026-01-04T00:00:00Z', body: copyRegisteredBody({ ...copy, copy_id: OTHER }, 'weekly', undefined) },
  ]);
  assert.equal(reassigned.copies.length, 1);
  assert.equal(reassigned.copies[0].copy_id, OTHER);
  assert.equal(Object.hasOwn(reassigned, 'pending_seals'), false);
});

test('(P-2a r3 #2) assertSealFitsRegister rejects a legacy register near MAX_REGISTER_BYTES before any drive write', () => {
  const id = identity.vaultId;
  let reg = emptyRegister(id);
  const sealId = newSealId();
  // Fill with copies until one more legacy seal fits, but adding sha256/pending_seals exceeds MAX_REGISTER_BYTES.
  const targetCopy = {
    copy_id: ID, label: 'offsite', created_at: '2026-01-01T00:00:00Z',
    head: { segment: 1, manifest_sha256: 'd'.repeat(64), sealed_at: '2026-01-02T00:00:00Z' },
    keyring: { version: 2, written_at: '2026-01-02T00:00:00Z' },
  };
  const extraCopies = [];
  for (let i = 1; i <= 5000; i++) {
    const hexId = i.toString(16).padStart(32, '0');
    extraCopies.push({
      copy_id: hexId, label: `c-${i}`, created_at: '2026-01-01T00:00:00Z',
      head: { segment: 1, manifest_sha256: 'a'.repeat(64), sealed_at: '2026-01-02T00:00:00Z' },
      keyring: null,
    });
    if (i % 100 === 0) {
      const candidate = { ...reg, copies: [targetCopy, ...extraCopies] };
      const size = Buffer.from(JSON.stringify(candidate)).length;
      if (size > MAX_REGISTER_BYTES - 250) break;
    }
  }
  reg = { ...reg, copies: [targetCopy, ...extraCopies] };
  // Trim extraCopies one by one until the canonical size is within [MAX_REGISTER_BYTES - 70, MAX_REGISTER_BYTES].
  while (Buffer.from(JSON.stringify(reg)).length > MAX_REGISTER_BYTES) {
    reg.copies.pop();
  }
  // Adjust the last few padding entries' labels (up to 32 chars each) so canonical JSON sits within 20 bytes of 1 MiB.
  for (let idx = reg.copies.length - 1; idx >= Math.max(1, reg.copies.length - 10); idx--) {
    const entry = reg.copies[idx];
    for (let len = entry.label.length + 1; len <= 32; len++) {
      const prevLabel = entry.label;
      entry.label = `p${idx}-${'x'.repeat(len - String(idx).length - 2)}`;
      if (Buffer.from(JSON.stringify(reg)).length > MAX_REGISTER_BYTES) {
        entry.label = prevLabel;
        break;
      }
    }
  }
  // Ensure reg itself is a valid readable register <= MAX_REGISTER_BYTES.
  assert.ok(Buffer.from(JSON.stringify(reg)).length <= MAX_REGISTER_BYTES);
  assert.ok(Buffer.from(JSON.stringify(reg)).length > MAX_REGISTER_BYTES - 60);
  assert.throws(() => assertSealFitsRegister(reg, ID, sealId), { code: 'REGISTER', reason: 'too-large' });
});

test('(P-2a r4 #1) registerFromEvents preserves an unwitnessed pending seal across pre-registration vault restores and fails closed on label conflict', () => {
  const id = identity.vaultId;
  const s1 = '11'.repeat(16);
  const copy = {
    copy_id: ID, label: 'offsite', created_at: '2026-01-01T00:00:00Z',
    head: { segment: 1, manifest_sha256: 'd'.repeat(64), sealed_at: '2026-01-02T00:00:00Z' },
    keyring: { version: 2, written_at: '2026-01-02T00:00:00Z', sha256: 'a'.repeat(64) },
  };
  const pendingReg = beginCopySeal({ ...emptyRegister(id), copies: [copy] }, ID, s1);

  // Restored vault predating copy registration (no copy.* events): copy is preserved without sha256 and pending_seals stays set.
  const preserved = registerFromEvents(id, [], pendingReg);
  assert.deepEqual(preserved.copies, [{
    ...copy,
    keyring: { version: 2, written_at: '2026-01-02T00:00:00Z' },
  }]);
  assert.deepEqual(preserved.pending_seals, { [ID]: s1 });

  // If another copy_id in the restored vault already holds the same label, fail closed rather than dropping the pending copy.
  const otherRegistered = {
    kind: COPY_REGISTERED, ts: '2026-01-01T00:00:00Z',
    body: copyRegisteredBody({ ...copy, copy_id: OTHER }, 'weekly', undefined),
  };
  assert.throws(() => registerFromEvents(id, [otherRegistered], pendingReg), { code: 'REGISTER', reason: 'pending-conflict' });

  // When the pending attempt WAS witnessed before label reassignment, reassignment removes it cleanly without conflict.
  const witnessedReassign = registerFromEvents(id, [
    { kind: COPY_REGISTERED, ts: '2026-01-01T00:00:00Z', body: copyRegisteredBody(copy, 'weekly', undefined) },
    { kind: COPY_UNCONFIRMED, ts: '2026-01-02T00:00:00Z', body: copyUnconfirmedBody(copy, 'weekly', s1) },
    { kind: COPY_REGISTERED, ts: '2026-01-04T00:00:00Z', body: copyRegisteredBody({ ...copy, copy_id: OTHER }, 'weekly', undefined) },
  ], pendingReg);
  assert.equal(witnessedReassign.copies.length, 1);
  assert.equal(witnessedReassign.copies[0].copy_id, OTHER);
  assert.equal(Object.hasOwn(witnessedReassign, 'pending_seals'), false);
});

test('(P-2a r4 #2) prospectiveSealBounds computes exact prospective segment and keyringVersion read-only and assertSealFitsRegister accepts exact-fit version 9', t => {
  const vault = setup(t);
  const id = identity.vaultId;
  const recovery = { recoveryKey: Buffer.from(cases.recovery_key, 'hex') };

  // Genesis vault without me/system: segment 0, keyringVersion = version + 1.
  assert.deepEqual(prospectiveSealBounds(vault.working, vault.unlocked), {
    segment: 0, keyringVersion: vault.unlocked.keyring.version + 1,
  });

  // Unclosed event in open/: prospective segment becomes 1.
  vault.append([event('TEST ONLY r4 open')], false);
  assert.deepEqual(prospectiveSealBounds(vault.working, vault.unlocked), {
    segment: 1, keyringVersion: vault.unlocked.keyring.version + 1,
  });

  // Closed segment 1: prospective segment remains 1.
  vault.append([event('TEST ONLY r4 closed')], true);
  assert.deepEqual(prospectiveSealBounds(vault.working, vault.unlocked), {
    segment: 1, keyringVersion: vault.unlocked.keyring.version + 1,
  });

  // Once me/system exists, prospective keyringVersion equals current keyring.version (no +1 inflation).
  ensureCollectionKeys(keyringPath(vault.working), id, recovery, 'me', ['system']);
  const decoded = decodeKeyring(readFileSync(keyringPath(vault.working)), recovery, id);
  try {
    assert.deepEqual(prospectiveSealBounds(vault.working, decoded), {
      segment: 1, keyringVersion: decoded.keyring.version,
    });
    // Damaged HEAD.json is rejected rather than silently swallowed.
    writeFileSync(join(vault.working, 'HEAD.json'), Buffer.from('{"manifest_sha256":"' + 'f'.repeat(64) + '","segment":1}'));
    assert.throws(() => prospectiveSealBounds(vault.working, decoded), { code: 'WORKING_VAULT_DAMAGED', reason: 'HEAD' });
  } finally {
    decoded.masterKey.fill(0);
    for (const key of decoded.keys.values()) key.fill(0);
  }

  // Exact-fit completed register at version 9 fits MAX_REGISTER_BYTES while version 10 overflows by 1 byte.
  const targetCopy = {
    copy_id: ID, label: 'offsite', created_at: '2026-01-01T00:00:00Z',
    head: null, keyring: null,
  };
  const extraCopies = [];
  for (let i = 1; i <= 5000; i++) {
    extraCopies.push({
      copy_id: i.toString(16).padStart(32, '0'), label: `c-${i}`, created_at: '2026-01-01T00:00:00Z',
      head: { segment: 1, manifest_sha256: 'a'.repeat(64), sealed_at: '2026-01-02T00:00:00Z' },
      keyring: null,
    });
    if (i % 100 === 0) {
      const preview = recordSeal({ ...emptyRegister(id), copies: [targetCopy, ...extraCopies] }, ID, {
        head: { segment: 1, hash: '0'.repeat(64) }, sealedAt: '9999-12-31T23:59:59Z', keyringVersion: 9,
        keyringSha256: '0'.repeat(64),
      });
      if (Buffer.from(JSON.stringify(preview)).length > MAX_REGISTER_BYTES - 250) break;
    }
  }
  let reg = { ...emptyRegister(id), copies: [targetCopy, ...extraCopies] };
  const completedSize = (r, keyringVersion) => {
    const c = {
      ...recordSeal(r, ID, {
        head: { segment: 1, hash: '0'.repeat(64) }, sealedAt: '9999-12-31T23:59:59Z', keyringVersion,
        keyringSha256: '0'.repeat(64),
      }),
      needs_replay: false,
    };
    return Buffer.from(JSON.stringify(c)).length;
  };
  while (completedSize(reg, 9) > MAX_REGISTER_BYTES) reg.copies.pop();
  for (let idx = reg.copies.length - 1; idx >= Math.max(1, reg.copies.length - 10); idx--) {
    const entry = reg.copies[idx];
    for (let len = entry.label.length + 1; len <= 32; len++) {
      const prev = entry.label;
      entry.label = `p${idx}-${'x'.repeat(len - String(idx).length - 2)}`;
      if (completedSize(reg, 9) > MAX_REGISTER_BYTES) {
        entry.label = prev;
        break;
      }
    }
  }
  assert.equal(completedSize(reg, 9), MAX_REGISTER_BYTES);
  assert.equal(completedSize(reg, 10), MAX_REGISTER_BYTES + 1);
  const sealId = newSealId();
  assert.doesNotThrow(() => assertSealFitsRegister(reg, ID, sealId, { segment: 1, keyringVersion: 9 }));
  assert.throws(() => assertSealFitsRegister(reg, ID, sealId, { segment: 1, keyringVersion: 10 }), { code: 'REGISTER', reason: 'too-large' });
});

// A-51 (AR-2). TEST ONLY: synthetic vaults in temporary folders.
test('A-51: vault seal order passes: the drive lock, then the working vault writer under it; all released after', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY lock order one')], true);
  vault.init();
  assert.deepEqual(heldLockNames(), []);
  const seen = [];
  const { result } = vault.session({
    checkpoint: name => { if (name === 'after-read-back' || name === 'after-keyring') seen.push([name, heldLockNames()]); },
  });
  assert.equal(result.head.segment, 1);
  // The working vault writer (step 4) was taken and released under the drive lock; the drive lock stays until release.
  assert.deepEqual(seen, [['after-read-back', ['drive']], ['after-keyring', ['drive']]]);
  assert.deepEqual(heldLockNames(), []);
});

test('A-51: the working vault writer then a drive lock throws the internal error and leaves the drive unlocked', t => {
  const vault = setup(t);
  vault.append([event('TEST ONLY lock order two')], true);
  vault.init();
  const writer = VaultWriter.open(vault.working, vault.unlocked);
  try {
    assert.throws(() => openSecondCopySession(vault.working, vault.drive, { probe: ntfs, copyId: ID }),
      { code: 'LOCK_ORDER', name: 'LockOrderError' });
    assert.deepEqual(heldLockNames(), ['vault writer']);
  } finally {
    writer.release();
  }
  assert.deepEqual(heldLockNames(), []);
  // No drive lock was taken: a session in the right order opens and seals at once.
  assert.equal(vault.session().result.head.segment, 1);
  assert.deepEqual(heldLockNames(), []);
});