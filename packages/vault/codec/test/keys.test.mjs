import assert from 'node:assert/strict';
import { fork, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import { once } from 'node:events';
import fs, { mkdtempDisposableSync, readFileSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative, resolve, sep } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { canonical, derive, seal } from '../src/bytes.ts';
import { publishKeyring } from '../src/keyring-file.ts';
import { getKdfCallCountForTest, resetKdfCallCountForTest } from '../src/keyring.ts';
import { formatRecoveryKey } from '../src/recovery.ts';
// A-50: the one tombstone-key derivation (tested below).
import { tombstoneKey } from '../src/index.ts';
// AR1-F1: the tombstone source gate parses the sources with the TypeScript compiler API (a root dev dependency).
import ts from 'typescript';
import {
  changePassphrase, create, decodeKeyring, decodeRecord, decodeRecoveryKey, rekeyAll, resetPassphrase,
  guardSecretInput, readSecretFromFd, signingPublicKey, unlockByPassphrase, unlockByRecovery, unlockVault,
} from '../src/index.ts';

// TEST ONLY: these credentials and all generated keyrings are synthetic.
const first = 'TEST ONLY cafe\u0301 \u{1f512}\n';
const second = 'TEST ONLY replacement';
const third = 'TEST ONLY rekey';
const vector = name => readFileSync(new URL('./vectors/' + name, import.meta.url));
const cases = JSON.parse(vector('cases.json'));
const vectorId = cases.metadata.vault_id;
const vectorRecovery = Buffer.from(cases.recovery_key, 'hex');
const vectorText = formatRecoveryKey(vectorRecovery);
// A-53: a synthetic new recovery key for rekeyAll (the caller supplies it).
const NEW_RECOVERY = formatRecoveryKey(Buffer.alloc(32, 0x6e));

function testPath(t, initial) {
  const directory = mkdtempDisposableSync(join(tmpdir(), 'vault-keys-'));
  t.after(() => directory.remove());
  const path = join(directory.path, 'KEYRING.json');
  if (initial) writeFileSync(path, initial);
  return path;
}

function pythonUnlock(keyring, vaultId, passphrase, recoveryKey, collectionIds = []) {
  const script = fileURLToPath(new URL('../../reference/check_keyring.py', import.meta.url));
  const result = spawnSync(process.env.VAULT_TEST_PYTHON || 'python', ['-B', script], {
    input: JSON.stringify({
      keyring: keyring.toString('base64'), vaultId, passphrase,
      recovery: decodeRecoveryKey(recoveryKey).toString('hex'), collectionIds,
    }),
    encoding: 'utf8', timeout: 30_000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

test('create, unlock with either credential, and change the passphrase using frozen bytes', t => {
  const path = testPath(t);
  const { vaultId, recoveryKey, signingPublicKey: publicKey } = create(path, { passphrase: first });
  const created = readFileSync(path);
  const original = unlockByPassphrase(path, vaultId, first);
  assert.deepEqual(unlockByRecovery(path, vaultId, recoveryKey).masterKey, original.masterKey);
  assert.equal(original.keyring.version, 1);
  assert.deepEqual({ ...original.keyring.kdf, salt: undefined }, {
    name: 'scrypt', N: 131072, r: 8, p: 1, salt: undefined,
  });
  assert.equal(original.keyring.keys.length, 1);
  const signing = original.keyring.keys[0];
  assert.equal(signing.kind, 'signing');
  assert.deepEqual(signingPublicKey(original.keys.get(signing.key_id)), publicKey);
  assert.throws(() => unlockByPassphrase(path, vaultId, first.trimEnd()), { code: 'AUTH' });
  assert.deepEqual(pythonUnlock(created, vaultId, first, recoveryKey), []);
  assert.throws(() => create(path, { passphrase: second }), /already exists/u);
  assert.deepEqual(readFileSync(path), created);

  changePassphrase(path, vaultId, first, { passphrase: second, parallelism: 2 });
  const changed = readFileSync(path);
  const updated = unlockByPassphrase(path, vaultId, second);
  assert.equal(updated.keyring.version, 2);
  assert.equal(updated.keyring.kdf.p, 2);
  assert.notEqual(updated.keyring.kdf.salt, original.keyring.kdf.salt);
  assert.notEqual(updated.keyring.master.by_passphrase, original.keyring.master.by_passphrase);
  assert.equal(updated.keyring.master.by_recovery, original.keyring.master.by_recovery);
  assert.notEqual(updated.keyring.mac, original.keyring.mac);
  assert.deepEqual(updated.keyring.keys, original.keyring.keys);
  assert.deepEqual(updated.masterKey, original.masterKey);
  assert.deepEqual(unlockByRecovery(path, vaultId, recoveryKey).masterKey, original.masterKey);
  assert.throws(() => unlockByPassphrase(path, vaultId, first), { code: 'AUTH' });
  assert.deepEqual(pythonUnlock(changed, vaultId, second, recoveryKey), []);
});

test('rekey rotates future write keys, keeps history readable and preserves erasure and signing', t => {
  const path = testPath(t, vector(cases.keyring));
  const before = unlockByRecovery(path, vectorId, vectorText);
  // The frozen vector starts one below the version ceiling. Leave room for two rotations.
  const { mac: _vectorMac, ...body } = before.keyring;
  body.version = 1;
  const mac = crypto.createHmac('sha256', derive(before.masterKey, 'keyring-mac', Buffer.from(vectorId, 'hex')))
    .update(canonical(body)).digest('base64');
  const initial = Buffer.from(canonical({ ...body, mac }));
  writeFileSync(path, initial);
  const { collection, profile, index, signing, erased } = cases.ids;
  // A-53: the new recovery key comes from the caller (TEST ONLY synthetic bytes).
  const newRecovery = formatRecoveryKey(Buffer.alloc(32, 0x61));
  const options = { passphrase: third, recoveryKey: newRecovery, erased: {} };
  assert.throws(() => rekeyAll(path, vectorId, { recoveryKey: vectorText }, { ...options, recoveryKey: 'TEST ONLY' }),
    /format/u);
  assert.throws(() => rekeyAll(path, vectorId, { recoveryKey: vectorText }, {
    ...options, recoveryKey: Buffer.alloc(31),
  }), { code: 'KEY' });
  assert.deepEqual(readFileSync(path), initial);

  let handoff;
  const { collectionIds, indexKeyId } = rekeyAll(path, vectorId, { recoveryKey: vectorText }, {
    ...options,
    beforePublish(value) {
      handoff = value;
      assert.deepEqual(readFileSync(path), initial);
    },
  });
  // A-53 (meaning change): the vector's collection ID is not the A-41 ID of its label and the vector has no rule
  // marker, so the collection has no current entry. It is retained as historical WITH its label; nothing new is made.
  // The rotation of current collections is tested in rekey-lineage.test.mjs.
  assert.equal(collectionIds.size, 0);
  const after = unlockByPassphrase(path, vectorId, third);
  assert.deepEqual(unlockByRecovery(path, vectorId, newRecovery).masterKey, after.masterKey);
  assert.throws(() => unlockByRecovery(path, vectorId, vectorText), { code: 'AUTH' });
  assert.throws(() => unlockByPassphrase(path, vectorId, cases.passphrase), { code: 'AUTH' });
  assert.equal(after.keyring.version, body.version + 1);
  assert.notEqual(after.keyring.kdf.salt, before.keyring.kdf.salt);
  assert.notDeepEqual(after.masterKey, before.masterKey);
  assert.notDeepEqual(after.keys.get(profile), before.keys.get(profile));
  assert.notEqual(indexKeyId, index);
  assert.notDeepEqual(after.keys.get(indexKeyId), before.keys.get(index));
  assert.equal(after.keys.has(index), false);
  assert.deepEqual(handoff, { collectionIds, indexKeyId }, 'the handoff carries only the new IDs');
  assert.deepEqual(after.labels, before.labels);
  assert.deepEqual(after.collectionLabels, before.collectionLabels);
  assert.equal(after.collectionLabels.get(collection), 'fixture \u{1f512}/mail');
  assert.deepEqual(after.keys.get(signing), before.keys.get(signing));
  const entry = (ring, id) => ring.keyring.keys.find(key => key.key_id === id);
  assert.notEqual(entry(after, signing).wrapped, entry(before, signing).wrapped);
  assert.deepEqual(after.erased, new Map([...before.erased, [index, entry(after, index).destroyed_at]]));
  assert.deepEqual(entry(after, index), {
    key_id: index, kind: 'index', parent: 'master', state: 'destroyed', wrapped: null,
    destroyed_at: entry(after, indexKeyId).created_at,
  });
  assert.deepEqual(entry(after, erased), entry(before, erased));
  assert.throws(() => after.collectionEncryptionKey(erased), { code: 'ERASED' });
  assert.equal(after.keyring.keys.length, before.keyring.keys.length + 1, 'only the new index key is added');
  const oldKey = before.collectionEncryptionKey(collection);
  assert.deepEqual(after.collectionEncryptionKey(collection), oldKey);
  assert.equal(decodeRecord(vector('event.fvr'), vectorId, after.collectionEncryptionKey(collection)).type, 1);
  assert.deepEqual(pythonUnlock(readFileSync(path), vectorId, third, newRecovery, [collection]),
    [oldKey.toString('hex')]);

  const latestRecovery = formatRecoveryKey(Buffer.alloc(32, 0x62));
  const again = rekeyAll(path, vectorId, { recoveryKey: newRecovery }, { passphrase: third, recoveryKey: latestRecovery, erased: {} });
  assert.equal(again.collectionIds.size, 0);
  const latest = unlockByRecovery(path, vectorId, latestRecovery);
  assert.equal(latest.keyring.keys.length, after.keyring.keys.length + 1);
  assert.deepEqual(entry(latest, index), entry(after, index));
  assert.equal(entry(latest, indexKeyId).state, 'destroyed');
  assert.notEqual(again.indexKeyId, indexKeyId);
  assert.deepEqual(latest.collectionEncryptionKey(collection), oldKey);
  assert.deepEqual(latest.collectionLabels, before.collectionLabels, 'the label survives a second rekey');
});

test('out-of-bounds headers and upgrades fail before scrypt', t => {
  const path = testPath(t, vector(cases.keyring));
  const mockKdf = t.mock.method(crypto, 'scryptSync', () => assert.fail('scrypt must not run'));
  syncBuiltinESMExports();
  try {
    for (const [parameter, value] of [['name', 'other'], ['N', 65536], ['N', 262144], ['r', 1], ['p', 0], ['p', 3]]) {
      const invalid = JSON.parse(vector(cases.keyring));
      invalid.kdf[parameter] = value;
      writeFileSync(path, canonical(invalid));
      assert.throws(() => unlockByPassphrase(path, vectorId, first), { code: 'KDF' });
      assert.throws(() => unlockByRecovery(path, vectorId, vectorText), { code: 'KDF' });
      assert.throws(() => changePassphrase(path, vectorId, first, { passphrase: second }), { code: 'KDF' });
      assert.throws(() => rekeyAll(path, vectorId, { passphrase: first }, {
        passphrase: second, recoveryKey: NEW_RECOVERY, erased: {},
      }), { code: 'KDF' });
    }
    writeFileSync(path, vector('ring-p2.json'));
    for (const parallelism of [0, 1, 3]) {
      assert.throws(() => changePassphrase(path, vectorId, first, { passphrase: second, parallelism }), { code: 'KDF' });
      assert.throws(() => rekeyAll(path, vectorId, { passphrase: first }, {
        passphrase: second, parallelism, recoveryKey: NEW_RECOVERY, erased: {},
      }), { code: 'KDF' });
    }
    assert.throws(() => create(path, { passphrase: first, parallelism: 3 }), { code: 'KDF' });
    writeFileSync(path, vector(cases.changed_keyring));
    assert.throws(() => changePassphrase(path, vectorId, first, { passphrase: second }), { code: 'SCHEMA' });
    assert.throws(() => rekeyAll(path, vectorId, { passphrase: first }, {
      passphrase: second, recoveryKey: NEW_RECOVERY, erased: {},
    }), { code: 'SCHEMA' });
    assert.equal(mockKdf.mock.callCount(), 0);
  } finally {
    mockKdf.mock.restore();
    syncBuiltinESMExports();
  }
});

test('slot and vault transplantation fail authentication before the MAC check', () => {
  const original = JSON.parse(vector(cases.keyring));
  const swapped = structuredClone(original);
  [swapped.master.by_passphrase, swapped.master.by_recovery] =
    [swapped.master.by_recovery, swapped.master.by_passphrase];
  const moved = { ...original, vault_id: 'a1'.repeat(16) };
  for (const credential of [{ passphrase: cases.passphrase }, { recoveryKey: vectorRecovery }]) {
    assert.throws(() => decodeKeyring(Buffer.from(canonical(swapped)), credential, vectorId), { code: 'AUTH' });
    assert.throws(() => decodeKeyring(Buffer.from(canonical(moved)), credential, moved.vault_id), { code: 'AUTH' });
  }
  assert.throws(() => decodeKeyring(vector('entry-slot-swap.json'), { recoveryKey: vectorRecovery }, vectorId), { code: 'AUTH' });
});

// A-53 (meaning change): the caller no longer passes a current/historical partition (rekeyAll derives it). This test
// now checks the caller's new recovery key and the single-credential rule, both before scrypt.
test('rekey requires a valid new recovery key and exactly one credential before scrypt', t => {
  const initial = vector(cases.keyring);
  const path = testPath(t, initial);
  const mockKdf = t.mock.method(crypto, 'scryptSync', () => assert.fail('scrypt must not run'));
  syncBuiltinESMExports();
  try {
    const credential = { passphrase: first };
    for (const recoveryKey of [undefined, null, 42, Buffer.alloc(31), Buffer.alloc(33), new Uint16Array(16)]) {
      assert.throws(() => rekeyAll(path, vectorId, credential, { passphrase: second, recoveryKey, erased: {} }), { code: 'KEY' });
    }
    assert.throws(() => rekeyAll(path, vectorId, credential, { passphrase: second, recoveryKey: 'TEST ONLY', erased: {} }), /format/u);
    const badChecksum = NEW_RECOVERY.slice(0, -1) + (NEW_RECOVERY.endsWith('A') ? 'B' : 'A');
    assert.throws(() => rekeyAll(path, vectorId, credential, { passphrase: second, recoveryKey: badChecksum, erased: {} }),
      /checksum/u);
    assert.throws(() => rekeyAll(path, vectorId, { ...credential, recoveryKey: vectorText }, {
      passphrase: second, recoveryKey: NEW_RECOVERY, erased: {},
    }), { code: 'KEY' });
    assert.throws(() => decodeKeyring(initial, { ...credential, recoveryKey: vectorRecovery }, vectorId), { code: 'KEY' });
    assert.equal(mockKdf.mock.callCount(), 0);
    assert.deepEqual(readFileSync(path), initial);
  } finally {
    mockKdf.mock.restore();
    syncBuiltinESMExports();
  }
});

test('a throwing rekey handoff leaves the original bytes and no pending file', t => {
  const initial = vector(cases.keyring);
  const path = testPath(t, initial);
  const failure = new Error('TEST ONLY staging failure');
  let handoff;
  const mockKdf = t.mock.method(crypto, 'scryptSync');
  syncBuiltinESMExports();
  try {
    assert.throws(() => rekeyAll(path, vectorId, { passphrase: cases.passphrase }, {
      passphrase: second, recoveryKey: NEW_RECOVERY, erased: {},
      beforePublish(value) {
        handoff = value;
        throw failure;
      },
    }), error => error === failure);
    assert.equal(mockKdf.mock.callCount(), 2);
    // A-53: the handoff no longer lends tombstone keys (the tombstone key does not rotate).
    assert.deepEqual(Object.keys(handoff).sort(), ['collectionIds', 'indexKeyId']);
    assert.deepEqual(readFileSync(path), initial);
    assert.deepEqual(pendingFiles(path), []);
  } finally {
    mockKdf.mock.restore();
    syncBuiltinESMExports();
  }
});

test('a decoded invalid profile label clears the master, unwrapped keys and temporary buffers', t => {
  const initial = vector(cases.keyring);
  const original = decodeKeyring(initial, { recoveryKey: vectorRecovery }, vectorId);
  const { mac: _mac, ...body } = original.keyring;
  const profile = body.keys.find(key => key.kind === 'profile');
  const salt = Buffer.from(vectorId, 'hex');
  const invalidText = Buffer.from([0xff]);
  const nonce = Buffer.alloc(12, 0xd1);
  profile.label_enc = Buffer.concat([nonce, seal(derive(original.masterKey, 'profile-label', salt), nonce,
    Buffer.from(canonical([body.format, vectorId, profile.key_id, 'profile-label', profile.parent, null])),
    invalidText)]).toString('base64');
  const mac = crypto.createHmac('sha256', derive(original.masterKey, 'keyring-mac', salt))
    .update(canonical(body)).digest('base64');
  const tampered = Buffer.from(canonical({ ...body, mac }));
  const decryptions = t.mock.method(Buffer, 'concat');
  const derivations = t.mock.method(crypto, 'hkdfSync');
  syncBuiltinESMExports();
  try {
    assert.throws(() => decodeKeyring(tampered, { recoveryKey: vectorRecovery }, vectorId), { code: 'SCHEMA' });
    const plaintext = decryptions.mock.calls.map(call => call.result);
    assert.ok(plaintext.filter(bytes => bytes.length === 32).length >= 2);
    assert.equal(plaintext.at(-1).length, invalidText.length);
    for (const bytes of plaintext) assert.deepEqual(bytes, Buffer.alloc(bytes.length));
    assert.deepEqual(derivations.mock.calls.map(call => call.arguments[3].toString()), [
      'foundry/recovery-wrap/v1', 'foundry/keyring-mac/v1', 'foundry/profile-label/v1',
    ]);
    for (const call of derivations.mock.calls) assert.deepEqual(Buffer.from(call.result), Buffer.alloc(32));
  } finally {
    decryptions.mock.restore();
    derivations.mock.restore();
    syncBuiltinESMExports();
  }
});

test('printed recovery text rejects version, grouping, and checksum mistakes', () => {
  assert.deepEqual(decodeRecoveryKey(vectorText), vectorRecovery);
  assert.throws(() => decodeRecoveryKey('2' + vectorText.slice(1)), /format/u);
  assert.throws(() => decodeRecoveryKey(vectorText.replace('-', '')), /format/u);
  const wrong = vectorText.slice(0, -1) + (vectorText.endsWith('A') ? 'B' : 'A');
  assert.throws(() => decodeRecoveryKey(wrong), /checksum/u);
  assert.throws(() => formatRecoveryKey(Buffer.alloc(31)), { code: 'KEY' });
  assert.throws(() => formatRecoveryKey(Buffer.alloc(33)), { code: 'KEY' });

  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const payload = vectorText.replaceAll('-', '').slice(1, 53);
  const withPadding = payload.slice(0, -1) + alphabet[alphabet.indexOf(payload.at(-1)) | 1];
  const hash = crypto.createHash('sha256').update('1' + withPadding).digest();
  const top20 = (hash[0] << 12) | (hash[1] << 4) | (hash[2] >> 4);
  const checksum = [15, 10, 5, 0].map(shift => alphabet[(top20 >> shift) & 31]).join('');
  const nonCanonical = '1-' + (withPadding + checksum).match(/.{4}/gu).join('-');
  assert.throws(() => decodeRecoveryKey(nonCanonical), /padding/u);
});

function pendingFiles(path) {
  return fs.readdirSync(dirname(path)).filter(name => name.startsWith(basename(path) + '.pending-'));
}

function startWriter(t, path, mode, ready) {
  const child = fork(fileURLToPath(new URL('./keyring-writer.mjs', import.meta.url)), [path, mode], {
    execArgv: [], windowsHide: true,
  });
  const messages = [];
  child.on('message', message => messages.push(message));
  const exited = once(child, 'exit');
  const waiting = new Promise((resolve, reject) => {
    function onMessage(message) {
      if (message === ready) {
        child.off('message', onMessage);
        resolve();
      }
    }
    child.on('message', onMessage);
    exited.then(([code, signal]) => reject(new Error('Writer exited before readiness (' + (signal ?? code) + ').')), reject);
  });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    await exited;
  });
  return { child, messages, exited, waiting };
}

test('a killed lock holder leaves the old keyring readable and the next writer recovers', { timeout: 15_000 }, async t => {
  const initial = vector(cases.keyring);
  const next = vector(cases.changed_keyring);
  const path = testPath(t, initial);
  const writer = startWriter(t, path, 'hold', 'temp-synced');
  await writer.waiting;
  assert.equal(pendingFiles(path).length, 1);
  if (process.platform === 'win32') {
    const killed = spawnSync('taskkill.exe', ['/F', '/PID', String(writer.child.pid)], { windowsHide: true, timeout: 5000 });
    assert.ifError(killed.error);
    // Restricted runners may forbid taskkill from opening the PID. The parent already holds its process handle.
    if (killed.status !== 0) assert.ok(writer.child.kill('SIGKILL'), killed.stderr.toString());
  } else {
    assert.ok(writer.child.kill('SIGKILL'));
  }
  assert.notDeepEqual(await writer.exited, [0, null]);
  assert.equal(pendingFiles(path).length, 1);
  assert.deepEqual(readFileSync(path), initial);
  assert.equal(unlockByRecovery(path, vectorId, vectorText).keyring.version, JSON.parse(initial).version);
  const unrelated = join(dirname(path), 'different.json.pending-' + 'ab'.repeat(16));
  const similar = path + '.pending-keep';
  writeFileSync(unrelated, '');
  writeFileSync(similar, '');
  publishKeyring(path, next, initial);
  assert.deepEqual(readFileSync(path), next);
  assert.deepEqual(pendingFiles(path), [basename(similar)]);
  assert.ok(fs.existsSync(unrelated));
});

test('concurrent writers serialize and the loser rejects its stale input', { timeout: 15_000 }, async t => {
  const initial = vector(cases.keyring);
  const next = vector(cases.changed_keyring);
  const path = testPath(t, initial);
  const firstWriter = startWriter(t, path, 'hold', 'temp-synced');
  await firstWriter.waiting;
  const laterWriter = startWriter(t, path, 'compete', 'attempting');
  await laterWriter.waiting;
  writeFileSync(path + '.release', '');
  assert.deepEqual(await firstWriter.exited, [0, null]);
  assert.deepEqual(await laterWriter.exited, [0, null]);
  assert.deepEqual(firstWriter.messages, ['attempting', 'temp-synced', 'published']);
  assert.deepEqual(laterWriter.messages, ['attempting', 'stale']);
  assert.deepEqual(readFileSync(path), next);
  assert.deepEqual(pendingFiles(path), []);
});

test('POSIX syncs and closes the temp file, then renames and syncs its parent directory',
  { skip: process.platform === 'win32' }, t => {
    const initial = vector(cases.keyring);
    const path = testPath(t, initial);
    const event = [];
    const mocks = ['openSync', 'writeFileSync', 'fsyncSync', 'closeSync', 'renameSync'].map(name => {
      const real = fs[name];
      return t.mock.method(fs, name, (...args) => {
        const result = real(...args);
        event.push({ name, args, result });
        return result;
      });
    });
    syncBuiltinESMExports();
    try {
      publishKeyring(path, vector(cases.changed_keyring), initial);
    } finally {
      mocks.forEach(mock => mock.mock.restore());
      syncBuiltinESMExports();
    }
    const start = event.findIndex(call => call.name === 'openSync' && call.args[1] === 'wx');
    const calls = event.slice(start);
    assert.deepEqual(calls.map(call => call.name), [
      'openSync', 'writeFileSync', 'fsyncSync', 'closeSync', 'renameSync', 'openSync', 'fsyncSync', 'closeSync',
    ]);
    const temp = calls[0];
    const directory = calls[5];
    for (const call of calls.slice(1, 4)) assert.equal(call.args[0], temp.result);
    assert.deepEqual(calls[4].args, [temp.args[0], path]);
    assert.deepEqual(directory.args, [dirname(path), 'r']);
    for (const call of calls.slice(6)) assert.equal(call.args[0], directory.result);
  });

test('temp cleanup preserves the primary write error', t => {
  const initial = vector(cases.keyring);
  const path = testPath(t, initial);
  const failure = new Error('TEST ONLY write failure');
  const write = t.mock.method(fs, 'writeFileSync', () => { throw failure; });
  const closeSync = fs.closeSync;
  const close = t.mock.method(fs, 'closeSync', fd => {
    const isTemp = fs.fstatSync(fd).size === 0;
    closeSync(fd);
    if (isTemp) throw new Error('TEST ONLY close failure');
  });
  const unlink = t.mock.method(fs, 'unlinkSync', () => { throw new Error('TEST ONLY cleanup failure'); });
  syncBuiltinESMExports();
  try {
    assert.throws(() => publishKeyring(path, vector(cases.changed_keyring), initial), error => error === failure);
    assert.equal(unlink.mock.callCount(), 1);
    assert.deepEqual(readFileSync(path), initial);
  } finally {
    write.mock.restore();
    close.mock.restore();
    unlink.mock.restore();
    syncBuiltinESMExports();
  }
});

test('Windows retries a transient sharing violation', { skip: process.platform !== 'win32' }, t => {
  const initial = vector(cases.keyring);
  const next = vector(cases.changed_keyring);
  const path = testPath(t, initial);
  const rename = fs.renameSync;
  let attempts = 0;
  const wait = t.mock.method(Atomics, 'wait', () => 'timed-out');
  const mockRename = t.mock.method(fs, 'renameSync', (from, to) => {
    if (++attempts <= 9) throw Object.assign(new Error('TEST ONLY sharing violation'), { code: 'EPERM' });
    return rename(from, to);
  });
  syncBuiltinESMExports();
  try {
    publishKeyring(path, next, initial);
    assert.equal(attempts, 10);
    const delays = wait.mock.calls.map(call => call.arguments[3]);
    assert.ok(delays.slice(1).every((delay, index) => delay >= delays[index]));
    const retryBudget = delays.reduce((total, delay) => total + delay, 0);
    assert.ok(retryBudget >= 1750 && retryBudget <= 2250);
    assert.deepEqual(readFileSync(path), next);
  } finally {
    mockRename.mock.restore();
    syncBuiltinESMExports();
  }
});

test('the input guard inspects parsed options, declared positionals and scoped environment names', () => {
  const parsed = args => parseArgs({
    args, strict: false, tokens: true, options: { all: { type: 'boolean' }, vault: { type: 'string' } },
  });
  const cliError = /Unexpected command-line arguments/u;
  for (const name of ['passphrase', 'password', 'recovery-key', 'secret']) {
    for (const args of [['--' + name], ['--' + name, first], ['--' + name + '=' + first]]) {
      assert.throws(() => guardSecretInput(parsed(args), {}, 1), cliError);
    }
  }
  assert.throws(() => guardSecretInput(parsed([first]), {}), cliError);
  assert.throws(() => guardSecretInput(parsed(['target', '--', first]), {}, 1), cliError);
  assert.doesNotThrow(() => guardSecretInput(parsed(['--all', '--vault', 'target']), {}));
  assert.doesNotThrow(() => guardSecretInput(parsed(['--all', 'target']), {}, 1));

  for (const name of [
    'BACKTHOUGHT_PASS', 'BACKTHOUGHT_PASSPHRASE', 'BACKTHOUGHT_MASTER_KEY', 'BACKTHOUGHT_RECOVERY_KEY', 'BACKTHOUGHT_TOKEN',
    'FOUNDRY_PASS', 'FOUNDRY_PASSWD', 'FOUNDRY_PASSWORD', 'FOUNDRY_VAULT_PASSPHRASE', 'FOUNDRY_VAULT_SECRET',
    'FOUNDRY_MASTER_KEY', 'FOUNDRY_RECOVERY_KEY', 'FOUNDRY_TOKEN', 'VAULT_PASSWORD',
  ]) {
    assert.throws(() => guardSecretInput(parsed([]), { [name]: '' }), /Secret environment variables are refused/u);
  }
  assert.doesNotThrow(() => guardSecretInput(parsed([]), {
    BACKTHOUGHT_PASSPHRASE: undefined, FOUNDRY_PASSPHRASE: undefined, RESTIC_PASSWORD: first, BUILD_PASS: first, RECOVERY_MODE: first,
  }));
});

test('descriptor reads preserve UTF-8 across chunks, enforce the byte cap and clear all read buffers', t => {
  const path = testPath(t);
  const read = t.mock.method(fs, 'readSync');
  syncBuiltinESMExports();
  const boundary = 'x'.repeat(4095) + '\u{1f512}' + '\n' + 'y'.repeat(65536 - 4100);
  assert.equal(Buffer.byteLength(boundary), 65536);
  for (const [input, expected] of [
    [boundary, undefined],
    [boundary + 'z', /exceeds 64 KiB/u],
    [Buffer.from([0xff]), /valid UTF-8/u],
  ]) {
    writeFileSync(path, input);
    const fd = fs.openSync(path, 'r');
    read.mock.resetCalls();
    try {
      if (expected) assert.throws(() => readSecretFromFd(fd), expected);
      else assert.equal(readSecretFromFd(fd), boundary);
      const buffers = read.mock.calls.filter(call => call.arguments[0] === fd)
        .map(call => call.arguments[1]);
      assert.ok(buffers.length > 0);
      for (const buffer of buffers) assert.deepEqual(buffer, Buffer.alloc(buffer.length));
    } finally {
      fs.closeSync(fd);
    }
  }
  read.mock.restore();
  syncBuiltinESMExports();
});

function outcome(action) {
  try {
    action();
    return 'ok';
  } catch (error) {
    return error.code ?? `${error.constructor.name}: ${error.message}`;
  }
}

test('resetPassphrase with the recovery key re-wraps the same master key under a new passphrase and rotates nothing', t => {
  const path = testPath(t, vector(cases.keyring));
  const before = unlockByRecovery(path, vectorId, vectorText);
  assert.deepEqual(unlockByPassphrase(path, vectorId, cases.passphrase).masterKey, before.masterKey);

  resetPassphrase(path, vectorId, vectorText, { passphrase: second });
  const after = unlockByPassphrase(path, vectorId, second);
  assert.deepEqual(after.masterKey, before.masterKey);
  assert.throws(() => unlockByPassphrase(path, vectorId, cases.passphrase), { code: 'AUTH' });
  assert.deepEqual(unlockByRecovery(path, vectorId, vectorText).masterKey, before.masterKey);
  assert.ok(before.keys.size > 0);
  assert.deepEqual(after.keys, before.keys);
  assert.deepEqual(after.labels, before.labels);
  assert.deepEqual(after.erased, before.erased);
  assert.deepEqual(after.keyring.keys, before.keyring.keys);
  assert.equal(after.keyring.version, before.keyring.version + 1);
  assert.equal(after.keyring.master.by_recovery, before.keyring.master.by_recovery);
  assert.notEqual(after.keyring.master.by_passphrase, before.keyring.master.by_passphrase);
  assert.notEqual(after.keyring.kdf.salt, before.keyring.kdf.salt);
  assert.equal(after.keyring.kdf.p, before.keyring.kdf.p);
  assert.notEqual(after.keyring.mac, before.keyring.mac);
  assert.deepEqual(pendingFiles(path), []);
  const { collection } = cases.ids;
  assert.deepEqual(pythonUnlock(readFileSync(path), vectorId, second, vectorText, [collection]),
    [before.collectionEncryptionKey(collection).toString('hex')]);
});

test('resetPassphrase failures give the same error as unlockByRecovery or changePassphrase and leave the file byte-identical', t => {
  const initial = vector(cases.keyring);
  const ringP2 = vector('ring-p2.json');
  const otherId = 'a1'.repeat(16);
  const wrongKey = formatRecoveryKey(Buffer.alloc(32, 0x5a));
  const checksumTypo = vectorText.slice(0, -1) + (vectorText.endsWith('A') ? 'B' : 'A');
  const tamper = edit => {
    const ring = JSON.parse(initial);
    edit(ring);
    return Buffer.from(canonical(ring));
  };
  const tamperedMac = tamper(ring => {
    const mac = Buffer.from(ring.mac, 'base64');
    mac[0] ^= 1;
    ring.mac = mac.toString('base64');
  });
  const tamperedEntry = tamper(ring => {
    ring.keys.find(key => key.state === 'active').created_at = '2001-01-01T00:00:00Z';
  });
  const reset = (id, key, options = {}) => path => resetPassphrase(path, id, key, { passphrase: second, ...options });
  const byRecovery = (id, key) => path => unlockByRecovery(path, id, key);
  const change = parallelism => path => changePassphrase(path, vectorId, cases.passphrase, { passphrase: second, parallelism });
  for (const [label, bytes, resetCall, referenceCall, expected] of [
    ['wrong recovery key', initial, reset(vectorId, wrongKey), byRecovery(vectorId, wrongKey), 'AUTH'],
    ['wrong vault ID', initial, reset(otherId, vectorText), byRecovery(otherId, vectorText), 'KEY'],
    ['malformed recovery text', initial, reset(vectorId, '1-ABCD'), byRecovery(vectorId, '1-ABCD'),
      'Error: Invalid recovery key format.'],
    ['recovery checksum typo', initial, reset(vectorId, checksumTypo), byRecovery(vectorId, checksumTypo),
      'Error: Recovery key checksum mismatch.'],
    ['parallelism 0', initial, reset(vectorId, vectorText, { parallelism: 0 }), change(0), 'KDF'],
    ['parallelism 3', initial, reset(vectorId, vectorText, { parallelism: 3 }), change(3), 'KDF'],
    ['parallelism as text', initial, reset(vectorId, vectorText, { parallelism: '2' }), change('2'), 'KDF'],
    ['parallelism below the current value', ringP2, reset(vectorId, vectorText, { parallelism: 1 }), change(1), 'KDF'],
    ['tampered MAC', tamperedMac, reset(vectorId, vectorText), byRecovery(vectorId, vectorText), 'MAC'],
    ['tampered key entry', tamperedEntry, reset(vectorId, vectorText), byRecovery(vectorId, vectorText), 'MAC'],
  ]) {
    const resetPath = testPath(t, bytes);
    const referencePath = testPath(t, bytes);
    resetKdfCallCountForTest();
    const resetOutcome = outcome(() => resetCall(resetPath));
    assert.equal(getKdfCallCountForTest(), 0, label);
    assert.equal(resetOutcome, outcome(() => referenceCall(referencePath)), label);
    assert.equal(resetOutcome, expected, label);
    assert.deepEqual(readFileSync(resetPath), bytes, label);
    assert.deepEqual(pendingFiles(resetPath), [], label);
  }
});

test('resetPassphrase runs scrypt exactly once and unlocking with the recovery key runs it zero times', t => {
  const path = testPath(t, vector(cases.keyring));
  resetKdfCallCountForTest();
  unlockByRecovery(path, vectorId, vectorText);
  assert.equal(getKdfCallCountForTest(), 0);
  resetKdfCallCountForTest();
  resetPassphrase(path, vectorId, vectorText, { passphrase: second });
  assert.equal(getKdfCallCountForTest(), 1);
  resetKdfCallCountForTest();
  unlockByRecovery(path, vectorId, vectorText);
  assert.equal(getKdfCallCountForTest(), 0);
});

test('an UnlockSession opened before resetPassphrase still decodes the keyring after it', t => {
  const path = testPath(t, vector(cases.keyring));
  const session = unlockVault(path, vectorId, { recoveryKey: Buffer.from(vectorRecovery) });
  try {
    const before = decodeKeyring(readFileSync(path), { session }, vectorId);
    resetPassphrase(path, vectorId, vectorText, { passphrase: second });
    const after = decodeKeyring(readFileSync(path), { session }, vectorId);
    assert.equal(after.keyring.version, before.keyring.version + 1);
    assert.equal(after.keyring.mac, unlockByRecovery(path, vectorId, vectorText).keyring.mac);
    assert.notEqual(after.keyring.mac, before.keyring.mac);
    assert.deepEqual(after.masterKey, before.masterKey);
    assert.deepEqual(after.keys, before.keys);
  } finally {
    session.dispose();
  }
});

test('resetPassphrase validates the replacement passphrase exactly as changePassphrase does', t => {
  const initial = vector(cases.keyring);
  // The empty string is accepted by changePassphrase today, so parity means resetPassphrase accepts it too.
  for (const [value, expected] of [['', 'ok'], ['TEST ONLY \ud800', 'KEY'], [42, 'KEY'], [undefined, 'KEY'], [null, 'KEY']]) {
    const resetPath = testPath(t, initial);
    const changePath = testPath(t, initial);
    const resetOutcome = outcome(() => resetPassphrase(resetPath, vectorId, vectorText, { passphrase: value }));
    const changeOutcome = outcome(() => changePassphrase(changePath, vectorId, cases.passphrase, { passphrase: value }));
    assert.equal(resetOutcome, changeOutcome, String(value));
    assert.equal(resetOutcome, expected, String(value));
    if (expected === 'ok') {
      assert.deepEqual(unlockByPassphrase(resetPath, vectorId, value).masterKey,
        unlockByRecovery(changePath, vectorId, vectorText).masterKey);
    } else {
      assert.deepEqual(readFileSync(resetPath), initial, String(value));
      assert.deepEqual(pendingFiles(resetPath), [], String(value));
    }
  }
});

// A-50: `tombstoneKey` is the only derivation of the tombstone key. TEST ONLY: synthetic seed, keys and vault ID.
// A-53 (meaning change): the input key is now the keyring's signing seed, not the master key. The bytes 0..31 that
// were the master key here are now the signing seed, so the fixed vector is unchanged.
test('A-50, A-53: tombstoneKey equals HKDF-SHA256(signing seed, raw vault ID, foundry/tombstone/v1) and a fixed vector',
  () => {
    const seed = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
    const vaultId = '00112233445566778899aabbccddeeff';
    const signingId = '04'.repeat(16);
    const signing = { key_id: signingId, kind: 'signing', parent: 'master', state: 'active' };
    const unlocked = { keyring: { vault_id: vaultId, keys: [signing] }, keys: new Map([[signingId, seed]]) };
    const expected = Buffer.from(crypto.hkdfSync('sha256', seed, Buffer.from(vaultId, 'hex'),
      Buffer.from('foundry/tombstone/v1'), 32));
    const key = tombstoneKey(unlocked);
    assert.equal(key.length, 32);
    assert.deepEqual(key, expected);
    assert.equal(key.toString('hex'), '744342df5613cf9ccbb79377f220ca64d73d43e66726c3f4e3b8a16e3e210a32');
    assert.deepEqual(seed, Buffer.from(Array.from({ length: 32 }, (_, i) => i)), 'the caller keeps its seed');
    // No active signing entry, two of them, or a missing seed: KEY.
    const other = { ...signing, key_id: '05'.repeat(16) };
    for (const [keys, map] of [
      [[], new Map()],
      [[{ ...signing, state: 'destroyed', wrapped: null }], new Map()],
      [[signing, other], new Map([[signingId, seed], [other.key_id, seed]])],
      [[signing], new Map()],
    ]) {
      assert.throws(() => tombstoneKey({ keyring: { vault_id: vaultId, keys }, keys: map }), { code: 'KEY' });
    }
  });

/**
 * AR1-F1: every call whose callee is `vaultKey`, `derive` or `hkdfSync` (any qualified form) that passes the label
 * 'tombstone' or a string containing `foundry/tombstone/v1`. Each finding names the enclosing named function.
 */
const DERIVERS = new Set(['vaultKey', 'derive', 'hkdfSync']);
const TOMBSTONE_INFO = 'foundry/tombstone/v1';

/** The repository root and the one file allowed to derive the tombstone key (AR1-F3: by full repo-relative path). */
const REPO_ROOT = fileURLToPath(new URL('../../../../', import.meta.url));
const CANONICAL_FILE = 'packages/vault/codec/src/keyring.ts';
const repoPath = file => relative(REPO_ROOT, resolve(REPO_ROOT, file)).split(sep).join('/');

/** AR1-F3: parentheses, `as`, `satisfies`, `<T>` type assertions and `!` removed. */
function unwrap(node) {
  while (ts.isParenthesizedExpression(node) || ts.isNonNullExpression(node) || ts.isAsExpression(node)
    || ts.isSatisfiesExpression(node) || ts.isTypeAssertionExpression(node)) node = node.expression;
  return node;
}

/** AR1-F3: local names imported as one of the derivers (`import { vaultKey as k }`) mapped to the original name. */
function importAliases(source) {
  const aliases = new Map();
  for (const statement of source.statements) {
    const bindings = ts.isImportDeclaration(statement) ? statement.importClause?.namedBindings : undefined;
    if (bindings === undefined || !ts.isNamedImports(bindings)) continue;
    for (const element of bindings.elements) {
      const original = (element.propertyName ?? element.name).text;
      if (DERIVERS.has(original)) aliases.set(element.name.text, original);
    }
  }
  return aliases;
}

function calleeName(expression, aliases = new Map()) {
  expression = unwrap(expression);
  // A namespace import (`ns.vaultKey`, `ns['vaultKey']`) keeps the original name as the property.
  if (ts.isIdentifier(expression)) return aliases.get(expression.text) ?? expression.text;
  if (ts.isPropertyAccessExpression(expression)) return expression.name.text;
  if (ts.isElementAccessExpression(expression) && ts.isStringLiteralLike(expression.argumentExpression)) {
    return expression.argumentExpression.text;
  }
  // `(0, codec.derive)(...)`: the last operand of a comma expression is the callee.
  if (ts.isBinaryExpression(expression) && expression.operatorToken.kind === ts.SyntaxKind.CommaToken) {
    return calleeName(expression.right, aliases);
  }
  return undefined;
}

function mentionsTombstone(argument) {
  const bare = unwrap(argument);
  if (ts.isStringLiteralLike(bare) && bare.text === 'tombstone') return true;
  let found = false;
  const visit = node => {
    if ((ts.isStringLiteralLike(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node))
      && node.text.includes(TOMBSTONE_INFO)) found = true;
    if (!found) ts.forEachChild(node, visit);
  };
  visit(argument);
  return found;
}

function tombstoneDerivations(fileName, text) {
  const source = ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const aliases = importAliases(source);
  const found = [];
  const visit = (node, enclosing) => {
    let inside = enclosing;
    if ((ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node)) && node.name && ts.isIdentifier(node.name)) {
      inside = node.name.text;
    }
    const callee = ts.isCallExpression(node) ? calleeName(node.expression, aliases) : undefined;
    if (DERIVERS.has(callee ?? '') && node.arguments.some(mentionsTombstone)) {
      const { line } = source.getLineAndCharacterOfPosition(node.getStart(source));
      found.push({ file: fileName, line: line + 1, callee, inside });
    }
    ts.forEachChild(node, child => visit(child, inside));
  };
  visit(source, undefined);
  return found;
}

/** The one allowed derivation: inside `tombstoneKey` in `packages/vault/codec/src/keyring.ts` (full path). */
function forbiddenDerivations(fileName, text) {
  return tombstoneDerivations(fileName, text)
    .filter(found => !(repoPath(fileName) === CANONICAL_FILE && found.inside === 'tombstoneKey'));
}

test('A-50, AR1-F1: the tombstone source gate flags every tombstone derivation form and passes the canonical call', () => {
  const flagged = text => forbiddenDerivations('other.ts', text).length;
  assert.equal(flagged("const k = vaultKey(mk, getVaultId(), 'tombstone');"), 1, 'a nested call in an argument');
  assert.equal(flagged("const k = vaultKey (mk, id, 'tombstone');"), 1, 'whitespace before (');
  assert.equal(flagged("const k = derive(mk, 'tombstone', salt);"), 1, 'a direct derive call');
  assert.equal(flagged("const k = vaultKey(\n  mk,\n  id,\n  'tombstone',\n);"), 1, 'a multi-line call');
  assert.equal(flagged("const k = hkdfSync('sha256', mk, salt, new TextEncoder().encode('foundry/tombstone/v1'), 32);"), 1,
    'the old inline HKDF (info nested in an argument)');
  assert.equal(flagged("const k = crypto.hkdfSync('sha256', mk, salt, Buffer.from('foundry/tombstone/v1'), 32);"), 1,
    'a qualified hkdfSync');
  assert.equal(flagged("const k = codec['vaultKey'](mk, id, 'tombstone');"), 1, 'an element-access callee');
  assert.equal(flagged("const k = (0, codec.derive)(mk, 'tombstone', salt);"), 1, 'a comma-expression callee');
  assert.equal(flagged("const k = vaultKey(mk, id, 'collection-id');"), 0, 'another label is not flagged');
  // A-53: the canonical call now derives from the signing seed (same callee and label, so the gate is unchanged).
  const canonical = 'export function tombstoneKey(unlocked: Unlocked): Buffer {\n'
    + '  const seed = unlocked.keys.get(signingId)!;\n'
    + "  return vaultKey(seed, unlocked.keyring.vault_id, 'tombstone');\n"
    + '}\n';
  const keyringFile = join(REPO_ROOT, 'packages', 'vault', 'codec', 'src', 'keyring.ts');
  assert.deepEqual(forbiddenDerivations(keyringFile, canonical), [], 'the canonical keyring.ts call passes');
  assert.equal(tombstoneDerivations(keyringFile, canonical).length, 1, 'and it is seen');
  assert.equal(forbiddenDerivations(keyringFile, canonical.replace('tombstoneKey', 'otherKey')).length, 1,
    'the same call in another keyring.ts function is flagged');
  assert.equal(forbiddenDerivations('store.ts', canonical).length, 1, 'the same function in another file is flagged');
  // AR1-F3: only the full repo-relative path is exempt, not any file named keyring.ts.
  assert.equal(forbiddenDerivations(join(REPO_ROOT, 'packages', 'index', 'src', 'keyring.ts'), canonical).length, 1,
    'a second keyring.ts elsewhere with the same function is flagged');
  assert.equal(forbiddenDerivations(join('src', 'keyring.ts'), canonical).length, 1, 'a relative src/keyring.ts is flagged');
  // AR1-F3: wrapped arguments.
  assert.equal(flagged("const k = vaultKey(mk, id, ('tombstone'));"), 1, 'a parenthesised label');
  assert.equal(flagged("const k = vaultKey(mk, id, 'tombstone' as const);"), 1, 'a label with as const');
  assert.equal(flagged("const k = vaultKey(mk, id, 'tombstone' satisfies string);"), 1, 'a label with satisfies');
  assert.equal(flagged("const k = vaultKey(mk, id, <const>'tombstone');"), 1, 'a type-asserted label');
  // AR1-F3: import aliases.
  assert.equal(flagged("import { vaultKey as k } from './keyring.ts';\nconst key = k(mk, id, 'tombstone');"), 1,
    'a renamed named import');
  assert.equal(flagged("import { derive as d } from './bytes.ts';\nconst key = d(mk, 'tombstone', salt);"), 1,
    'a renamed derive import');
  assert.equal(flagged("import * as codec from './keyring.ts';\nconst key = codec.vaultKey(mk, id, 'tombstone');"), 1,
    'a namespace import');
  assert.equal(flagged("import { vaultKey as k } from './keyring.ts';\nconst key = k(mk, id, 'collection-id');"), 0,
    'a renamed import with another label is not flagged');
});

test('A-50: no source file other than keyring.ts derives the tombstone key itself', () => {
  const packages = fileURLToPath(new URL('../../../', import.meta.url));
  const roots = [];
  for (const name of fs.readdirSync(packages)) roots.push(join(packages, name, 'src'));
  for (const name of fs.readdirSync(join(packages, 'vault'))) roots.push(join(packages, 'vault', name, 'src'));
  const files = [];
  const walk = dir => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.isFile()) files.push(path);
    }
  };
  for (const root of roots) if (fs.existsSync(root)) walk(root);
  const keyring = fileURLToPath(new URL('../src/keyring.ts', import.meta.url));
  assert.ok(files.includes(keyring), 'the walk reaches keyring.ts');
  assert.ok(files.some(file => file.endsWith(join('index', 'src', 'store.ts'))), 'the walk reaches the index store');
  // Plain text: only keyring.ts may contain the HKDF info string.
  const textOffenders = files.filter(file => file !== keyring && fs.readFileSync(file, 'utf8').includes(TOMBSTONE_INFO));
  assert.deepEqual(textOffenders, []);
  // Parsed: no tombstone derivation call anywhere except the one inside `tombstoneKey` in keyring.ts.
  const sources = files.filter(file => file.endsWith('.ts'));
  assert.deepEqual(sources.flatMap(file => forbiddenDerivations(file, fs.readFileSync(file, 'utf8'))), []);
  const allowed = tombstoneDerivations(keyring, fs.readFileSync(keyring, 'utf8'));
  assert.deepEqual(allowed.map(found => found.inside), ['tombstoneKey'], 'exactly one derivation, inside tombstoneKey');
});