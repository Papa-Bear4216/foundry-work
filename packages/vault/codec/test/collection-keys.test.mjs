// V-7a (A-41): collection keys on demand. ensureCollectionKeys and collectionKeyId.
// TEST ONLY: every credential, key, vault ID and collection name in this file is synthetic.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import { mkdtempDisposableSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { getKdfCallCountForTest, resetKdfCallCountForTest } from '../src/keyring.ts';
import { setErasureKeysObserverForTest } from '../src/collection-keys.ts';
import { formatRecoveryKey } from '../src/recovery.ts';
import {
  beginCollectionRekey, collectionGenerations, collectionKeyId, create, decodeKeyring, decodeRecord, decodeRecoveryKey,
  destroyErasureKeys, encodeKeyring, encodeRecord, ensureCollectionKeys, erasureKeyIds, finishCollectionRekey, rekeyAll,
  unlockVault,
} from '../src/index.ts';

const PASSPHRASE = 'TEST ONLY collection keys passphrase';
const UNUSED_PASSPHRASE = 'TEST ONLY unused passphrase (scrypt is mocked)';
const MARKER = 'foundry:collection-key-id-rule/v1';
const CREATED = '2026-11-22T00:00:00Z';

function testPath(t, initial) {
  const directory = mkdtempDisposableSync(join(tmpdir(), 'vault-collection-keys-'));
  t.after(() => directory.remove());
  const path = join(directory.path, 'KEYRING.json');
  if (initial) writeFileSync(path, initial);
  return path;
}

/** Run `action` with scrypt replaced by a constant (TEST ONLY), so building fixtures runs no real KDF. */
function withFakeKdf(t, action) {
  const mock = t.mock.method(crypto, 'scryptSync', () => Buffer.alloc(32, 0x5a));
  syncBuiltinESMExports();
  try {
    return action();
  } finally {
    mock.mock.restore();
    syncBuiltinESMExports();
  }
}

const newId = () => crypto.randomBytes(16).toString('hex');
const signing = () => ({ key_id: newId(), kind: 'signing', parent: 'master', state: 'active' });
const profile = (key_id, label) => ({ key_id, kind: 'profile', parent: 'master', state: 'active', label });
// A-53 (format 2): every active collection entry carries a label (its collection name).
const collection = (key_id, parent, label = `TEST ONLY/${key_id}`) =>
  ({ key_id, kind: 'collection', parent, state: 'active', label });
const destroyed = (key_id, kind, parent) => ({ key_id, kind, parent, state: 'destroyed', destroyed_at: CREATED });

/** A keyring built with encodeKeyring (scrypt mocked). Unlock it with the recovery key or a session. */
function buildRing(t, entries, keys = {}) {
  const vaultId = keys.vaultId ?? newId();
  const masterKey = keys.masterKey ?? crypto.randomBytes(32);
  const recovery = crypto.randomBytes(32);
  const input = entries.map(entry => entry.state === 'destroyed' ? entry
    : { created_at: CREATED, key: crypto.randomBytes(32), ...entry });
  const bytes = withFakeKdf(t, () => encodeKeyring({ vaultId, version: 1, masterKey, entries: input }, UNUSED_PASSPHRASE,
    recovery));
  return { path: testPath(t, bytes), vaultId, masterKey, recovery, credential: { recoveryKey: recovery } };
}

/** The pinned A-41 rule, written out independently of the code under test. */
function expectedId(masterKey, vaultId, profileKeyId, name) {
  const nk = Buffer.from(crypto.hkdfSync('sha256', masterKey, Buffer.from(vaultId, 'hex'),
    Buffer.from('foundry/collection-key-id/v1', 'ascii'), 32));
  const message = Buffer.concat([Buffer.from(profileKeyId, 'ascii'), Buffer.from([0x0a]), Buffer.from(name, 'utf8')]);
  return crypto.createHmac('sha256', nk).update(message).digest().subarray(0, 16).toString('hex');
}

const unlock = ({ path, vaultId, recovery }) => decodeKeyring(readFileSync(path), { recoveryKey: recovery }, vaultId);
const parse = path => JSON.parse(readFileSync(path, 'utf8'));
const entryOf = (unlocked, id) => unlocked.keyring.keys.find(entry => entry.key_id === id);

/** The call fails with `code` and the keyring file stays byte-identical. */
function assertFailsUnchanged(path, action, code, message) {
  const before = readFileSync(path);
  assert.throws(action, { code }, message);
  assert.deepEqual(readFileSync(path), before, message);
}

/** Same helper as keys.test.mjs; returns undefined when no Python interpreter can be started. */
function pythonUnlock(keyring, vaultId, passphrase, recoveryKey, collectionIds) {
  const script = fileURLToPath(new URL('../../reference/check_keyring.py', import.meta.url));
  const result = spawnSync(process.env.VAULT_TEST_PYTHON || 'python', ['-B', script], {
    input: JSON.stringify({
      keyring: keyring.toString('base64'), vaultId, passphrase,
      recovery: decodeRecoveryKey(recoveryKey).toString('hex'), collectionIds,
    }),
    encoding: 'utf8', timeout: 30_000,
  });
  if (result.error?.code === 'ENOENT') return undefined;
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

test('on a keyring made by create(): one profile "me", the marker and three collection keys in one publish', t => {
  const path = testPath(t);
  const { vaultId, recoveryKey } = create(path, { passphrase: PASSPHRASE });
  const names = ['google-takeout/mail/2024', 'google-takeout/contacts/undated', 'café/2023'];

  resetKdfCallCountForTest();
  const result = ensureCollectionKeys(path, vaultId, { passphrase: PASSPHRASE }, 'me', names);
  assert.equal(getKdfCallCountForTest(), 1, 'a passphrase credential runs the KDF once');
  assert.equal(result.created, 3, 'created counts requested names only');
  assert.deepEqual([...result.keyIds.keys()], names);

  const recovery = decodeRecoveryKey(recoveryKey);
  const unlocked = decodeKeyring(readFileSync(path), { recoveryKey: recovery }, vaultId);
  const P = result.profileKeyId;
  assert.deepEqual([...unlocked.labels], [[P, 'me']]);
  assert.equal(unlocked.keyring.version, 2, 'one version step');
  assert.equal(unlocked.keyring.keys.length, 6, 'signing + profile + marker + 3 collections');
  const markerId = expectedId(unlocked.masterKey, vaultId, P, MARKER);
  assert.deepEqual({ ...entryOf(unlocked, markerId), created_at: undefined, wrapped: undefined, label_enc: undefined },
    { key_id: markerId, kind: 'collection', parent: P, state: 'active', created_at: undefined, wrapped: undefined,
      label_enc: undefined });
  // A-53: the marker's label is its reserved marker name, in collectionLabels and never in the profile labels map.
  assert.equal(unlocked.collectionLabels.get(markerId), MARKER);
  assert.equal(unlocked.collectionLabels.size, 4);
  for (const name of names) {
    const id = result.keyIds.get(name);
    assert.equal(id, expectedId(unlocked.masterKey, vaultId, P, name), name);
    assert.equal(unlocked.collectionLabels.get(id), name, 'A-53: the label decodes to the collection name');
    assert.equal(entryOf(unlocked, id).parent, P);
    assert.equal(collectionKeyId(unlocked, 'me', name), id);
    const key = unlocked.collectionEncryptionKey(id);
    const plaintext = Buffer.from('TEST ONLY record for ' + name);
    const record = encodeRecord({ type: 2, keyId: id, context: 0n }, plaintext, vaultId, key);
    assert.deepEqual(decodeRecord(record, vaultId, key).plaintext, plaintext);
  }
  // No Unicode normalisation: the decomposed spelling is a different name with a different ID.
  assert.notEqual(expectedId(unlocked.masterKey, vaultId, P, 'café/2023'), result.keyIds.get('café/2023'));
  assert.equal(collectionKeyId(unlocked, 'me', 'café/2023'), undefined);

  const ids = names.map(name => result.keyIds.get(name));
  const python = pythonUnlock(readFileSync(path), vaultId, PASSPHRASE, recoveryKey, ids);
  if (python === undefined) {
    t.diagnostic('Python is not available; the reference-reader check was skipped.');
  } else {
    assert.deepEqual(python, ids.map(id => unlocked.collectionEncryptionKey(id).toString('hex')));
  }
});

test('marker rule: collections without the marker fail KEY; a profile without collections gets its marker', t => {
  const P = newId();
  const legacy = buildRing(t, [signing(), profile(P, 'me'), collection(newId(), P)]);
  assertFailsUnchanged(legacy.path, () => ensureCollectionKeys(legacy.path, legacy.vaultId, legacy.credential, 'me',
    ['google-takeout/mail/2024']), 'KEY');
  assert.throws(() => collectionKeyId(unlock(legacy), 'me', 'google-takeout/mail/2024'), { code: 'KEY' });

  const fresh = buildRing(t, [signing(), profile(P, 'me')]);
  const result = ensureCollectionKeys(fresh.path, fresh.vaultId, fresh.credential, 'me', ['google-takeout/mail/2024']);
  assert.equal(result.profileKeyId, P, 'the existing profile is used');
  assert.equal(result.created, 1);
  const unlocked = unlock(fresh);
  assert.equal(unlocked.keyring.keys.length, 4);
  assert.equal(entryOf(unlocked, expectedId(fresh.masterKey, fresh.vaultId, P, MARKER)).state, 'active');
});

// A-53 (meaning change, R-C1): before P-2c1a this test asserted that both functions failed KEY after a rekey (the
// new collection IDs were random and no marker existed under the new MK). Now rekeyAll derives the new IDs with the
// A-41 rule under the new MK and makes the new marker in the same publish, so both functions keep working.
// Two rekeys and the full set of checks: rekey-lineage.test.mjs.
test('marker rule after rekeyAll: both functions find the new A-41 IDs and a new name still works', t => {
  const ring = buildRing(t, [signing()]);
  const first = ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'me', ['google-takeout/mail/2024']);
  const active = unlock(ring).keyring.keys.filter(entry => entry.kind === 'collection' && entry.state === 'active')
    .map(entry => entry.key_id);
  assert.equal(active.length, 2, 'the collection key and the marker');
  const recovery = crypto.randomBytes(32);
  const { collectionIds } = withFakeKdf(t, () => rekeyAll(ring.path, ring.vaultId,
    { recoveryKey: formatRecoveryKey(ring.recovery) }, { passphrase: UNUSED_PASSPHRASE, recoveryKey: recovery, erased: {} }));
  assert.deepEqual([...collectionIds.keys()].sort(), [...active].sort(), 'both current entries rotate');
  const credential = { recoveryKey: recovery };
  const after = decodeKeyring(readFileSync(ring.path), credential, ring.vaultId);
  assert.equal(entryOf(after, first.profileKeyId).kind, 'profile', 'rekeyAll keeps the profile key ID');
  const current = expectedId(after.masterKey, ring.vaultId, first.profileKeyId, 'google-takeout/mail/2024');
  assert.equal(collectionIds.get(first.keyIds.get('google-takeout/mail/2024')), current);
  assert.equal(collectionKeyId(after, 'me', 'google-takeout/mail/2024'), current);
  const existing = ensureCollectionKeys(ring.path, ring.vaultId, credential, 'me', ['google-takeout/mail/2024']);
  assert.equal(existing.created, 0);
  assert.equal(existing.keyIds.get('google-takeout/mail/2024'), current);
  const added = ensureCollectionKeys(ring.path, ring.vaultId, credential, 'me', ['google-takeout/mail/2025']);
  assert.equal(added.created, 1);
  assert.equal(added.keyIds.get('google-takeout/mail/2025'),
    expectedId(after.masterKey, ring.vaultId, first.profileKeyId, 'google-takeout/mail/2025'));
});

test('erased-profile rule: a destroyed profile and no active "me" fail ERASED; an active "me" beside it works', t => {
  const D = newId();
  const erased = buildRing(t, [signing(), destroyed(D, 'profile', 'master')]);
  assertFailsUnchanged(erased.path, () => ensureCollectionKeys(erased.path, erased.vaultId, erased.credential, 'me',
    ['google-takeout/mail/2024']), 'ERASED');
  assert.throws(() => collectionKeyId(unlock(erased), 'me', 'google-takeout/mail/2024'), { code: 'ERASED' });

  const P = newId();
  const mixed = buildRing(t, [signing(), destroyed(D, 'profile', 'master'), profile(P, 'me')]);
  const result = ensureCollectionKeys(mixed.path, mixed.vaultId, mixed.credential, 'me', ['google-takeout/mail/2024']);
  assert.equal(result.profileKeyId, P);
  assert.equal(collectionKeyId(unlock(mixed), 'me', 'google-takeout/mail/2024'), result.keyIds.get('google-takeout/mail/2024'));
});

test('names with the reserved foundry: prefix fail KEY in both functions', t => {
  const ring = buildRing(t, [signing()]);
  const unlocked = unlock(ring);
  for (const name of ['foundry:x', MARKER]) {
    assertFailsUnchanged(ring.path, () => ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'me', [name]), 'KEY');
    assert.throws(() => collectionKeyId(unlocked, 'me', name), { code: 'KEY' });
  }
});

test('a repeated call writes nothing; one new name adds exactly one entry; unrelated parts stay byte-identical', t => {
  const Q = newId();
  const ring = buildRing(t, [
    signing(), profile(Q, 'other'), collection(newId(), Q), destroyed(newId(), 'collection', Q),
    { key_id: newId(), kind: 'index', parent: 'master', state: 'active' },
  ]);
  const original = parse(ring.path);
  const first = ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'me', ['a/2024', 'b/2024', 'a/2024']);
  assert.equal(first.created, 2, 'duplicates count once');
  assert.equal(first.keyIds.size, 2);
  const afterFirst = readFileSync(ring.path);

  const again = ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'me', ['b/2024', 'a/2024']);
  assert.deepEqual(readFileSync(ring.path), afterFirst, 'nothing to change: no write');
  assert.equal(again.created, 0);
  assert.equal(again.profileKeyId, first.profileKeyId);
  assert.deepEqual(new Map([...again.keyIds].sort()), new Map([...first.keyIds].sort()));

  const third = ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'me', ['a/2024', 'c/2024']);
  assert.equal(third.created, 1);
  assert.equal(third.keyIds.get('a/2024'), first.keyIds.get('a/2024'));
  const before = JSON.parse(afterFirst.toString());
  const after = parse(ring.path);
  assert.equal(after.version, before.version + 1);
  assert.equal(after.keys.length, before.keys.length + 1);
  for (const ring2 of [before, after]) {
    assert.deepEqual(ring2.kdf, original.kdf);
    assert.deepEqual(ring2.master, original.master);
    for (const entry of original.keys) {
      assert.equal(JSON.stringify(ring2.keys.find(key => key.key_id === entry.key_id)), JSON.stringify(entry));
    }
  }
  for (const entry of before.keys) {
    assert.equal(JSON.stringify(after.keys.find(key => key.key_id === entry.key_id)), JSON.stringify(entry));
  }
});

test('KDF count: a session credential runs 0, a recovery credential runs 0', t => {
  const ring = buildRing(t, [signing()]);
  resetKdfCallCountForTest();
  ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'me', ['a/2024']);
  assert.equal(getKdfCallCountForTest(), 0, 'recovery');
  const session = unlockVault(ring.path, ring.vaultId, { recoveryKey: ring.recovery });
  try {
    const result = ensureCollectionKeys(ring.path, ring.vaultId, { session }, 'me', ['a/2024', 'b/2024']);
    assert.equal(result.created, 1);
    assert.equal(getKdfCallCountForTest(), 0, 'session');
  } finally {
    session.dispose();
  }
});

test('failures leave the keyring byte-identical', t => {
  const vaultId = newId();
  const masterKey = crypto.randomBytes(32);
  const P = newId();
  const Q = newId();
  const derived = name => expectedId(masterKey, vaultId, P, name);
  const ring = buildRing(t, [
    signing(), profile(P, 'me'), profile(Q, 'other'), collection(derived(MARKER), P),
    destroyed(derived('erased/2020'), 'collection', P),
    { key_id: derived('index/2021'), kind: 'index', parent: 'master', state: 'active' },
    collection(derived('elsewhere/2022'), Q),
  ], { vaultId, masterKey });
  const ensure = (names, credential = ring.credential, id = vaultId, label = 'me') =>
    () => ensureCollectionKeys(ring.path, id, credential, label, names);

  assertFailsUnchanged(ring.path, ensure(['a/2024'], ring.credential, newId()), 'KEY', 'wrong vault ID');
  assertFailsUnchanged(ring.path, ensure(['erased/2020']), 'ERASED', 'destroyed entry under a derived ID');
  assertFailsUnchanged(ring.path, ensure(['a/2024', 'erased/2020']), 'ERASED', 'one bad name stops the whole call');
  assertFailsUnchanged(ring.path, ensure(['index/2021']), 'KEY', 'another kind under a derived ID');
  assertFailsUnchanged(ring.path, ensure(['elsewhere/2022']), 'KEY', 'another parent under a derived ID');
  assertFailsUnchanged(ring.path, ensure(['index/2021', 'erased/2020']), 'KEY', 'per name in the order given');

  const session = unlockVault(ring.path, vaultId, { recoveryKey: ring.recovery });
  session.dispose();
  assertFailsUnchanged(ring.path, ensure(['a/2024'], { session }), 'KEY', 'disposed session');

  const invalid = ['', 'x'.repeat(513), 'é'.repeat(256) + 'x', '\ud800', 42, null, undefined];
  for (const value of invalid) {
    assertFailsUnchanged(ring.path, ensure([value]), 'KEY', `name ${JSON.stringify(value)}`);
    assertFailsUnchanged(ring.path, () => ensureCollectionKeys(ring.path, vaultId, ring.credential, value, ['a/2024']),
      'KEY', `label ${JSON.stringify(value)}`);
  }
  assertFailsUnchanged(ring.path, ensure('a/2024'), 'KEY', 'names must be an array');
  assertFailsUnchanged(ring.path, ensure([]), 'KEY', 'empty names');
  const many = Array.from({ length: 4097 }, (_, index) => `many/${index}`);
  assertFailsUnchanged(ring.path, ensure(many), 'KEY', 'more than 4,096 distinct names');
  // Accepted at the limits: 512 bytes of name.
  const longest = 'é'.repeat(256);
  assert.equal(ensureCollectionKeys(ring.path, vaultId, ring.credential, 'me', [longest]).created, 1);

  // Validation runs before any file read.
  assert.throws(() => ensureCollectionKeys(join(ring.path, '..', 'missing.json'), vaultId, ring.credential, 'me', ['']),
    { code: 'KEY' });

  const tampered = parse(ring.path);
  tampered.mac = Buffer.alloc(32, 1).toString('base64');
  writeFileSync(ring.path, JSON.stringify(tampered));
  assertFailsUnchanged(ring.path, ensure(['a/2024']), 'MAC', 'tampered MAC');

  const P2 = newId();
  const twice = buildRing(t, [signing(), profile(P, 'me'), profile(P2, 'me')]);
  assertFailsUnchanged(twice.path, () => ensureCollectionKeys(twice.path, twice.vaultId, twice.credential, 'me', ['a/2024']),
    'KEY', 'two active profiles with the same label');
  assert.throws(() => collectionKeyId(unlock(twice), 'me', 'a/2024'), { code: 'KEY' });
});

test('4,096 distinct names plus duplicates are within the limit and go into one publish', t => {
  const ring = buildRing(t, [signing()]);
  const names = Array.from({ length: 4096 }, (_, index) => `limit/${index}`);
  const result = ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'me', [...names, ...names.slice(0, 10)]);
  assert.equal(result.created, 4096);
  assert.equal(result.keyIds.size, 4096);
  const after = parse(ring.path);
  assert.equal(after.version, 2);
  assert.equal(after.keys.length, 1 + 1 + 1 + 4096);
});

test('collectionKeyId: known ID, undefined for unknown name or profile, ERASED for a destroyed entry, no file read', t => {
  const vaultId = newId();
  const masterKey = crypto.randomBytes(32);
  const P = newId();
  const derived = name => expectedId(masterKey, vaultId, P, name);
  const ring = buildRing(t, [
    signing(), profile(P, 'me'), collection(derived(MARKER), P), collection(derived('known/2024'), P),
    destroyed(derived('erased/2020'), 'collection', P),
  ], { vaultId, masterKey });
  const unlocked = unlock(ring);
  rmSync(ring.path);
  assert.equal(collectionKeyId(unlocked, 'me', 'known/2024'), derived('known/2024'));
  assert.equal(collectionKeyId(unlocked, 'me', 'unknown/2024'), undefined);
  assert.equal(collectionKeyId(unlocked, 'nobody', 'known/2024'), undefined);
  assert.throws(() => collectionKeyId(unlocked, 'me', 'erased/2020'), { code: 'ERASED' });
  for (const value of ['', 'x'.repeat(513), '\ud800', 7]) {
    assert.throws(() => collectionKeyId(unlocked, 'me', value), { code: 'KEY' });
    assert.throws(() => collectionKeyId(unlocked, value, 'known/2024'), { code: 'KEY' });
  }
  assert.ok(unlocked.masterKey.some(byte => byte !== 0), 'the caller keeps its master key');
});

test('the same name under two profiles gives two IDs, and two names give two IDs', t => {
  const ring = buildRing(t, [signing()]);
  const me = ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'me', ['x/2024', 'y/2024']);
  const work = ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'work', ['x/2024']);
  assert.notEqual(me.profileKeyId, work.profileKeyId);
  assert.notEqual(me.keyIds.get('x/2024'), work.keyIds.get('x/2024'));
  assert.notEqual(me.keyIds.get('x/2024'), me.keyIds.get('y/2024'));
  const unlocked = unlock(ring);
  assert.deepEqual([...unlocked.labels.values()].sort(), ['me', 'work']);
  assert.equal(collectionKeyId(unlocked, 'work', 'x/2024'), work.keyIds.get('x/2024'));
  assert.equal(collectionKeyId(unlocked, 'work', 'y/2024'), undefined);
});

// ---------------------------------------------------------------------------------------------------------------
// P-2a (A-48): erasureKeyIds, destroyErasureKeys and the erased-label rule. TEST ONLY synthetic labels and names.

/** A keyring with `me` (one data collection) and `partner` (system, two data collections), built without a real KDF. */
function erasureRing(t) {
  const ring = buildRing(t, [signing()]);
  const me = ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'me', ['system', 'me/test-source/2024']);
  const partner = ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'partner',
    ['system', 'partner/test-source/2023', 'partner/test-source/2024']);
  return { ...ring, me, partner };
}

const stateOf = (ring, id) => parse(ring.path).keys.find(entry => entry.key_id === id)?.state;

test('P-2a erasureKeyIds: a profile target is the profile key and every collection key under it (marker included)', t => {
  const ring = erasureRing(t);
  const unlocked = unlock(ring);
  const P = ring.partner.profileKeyId;
  const ids = erasureKeyIds(unlocked, { profile: 'partner' });
  const expected = [P, ...unlocked.keyring.keys.filter(entry => entry.kind === 'collection' && entry.parent === P)
    .map(entry => entry.key_id)].sort();
  assert.deepEqual(ids, expected);
  assert.equal(ids.length, 1 + 1 + 3, 'profile + marker + system + two data collections');
  assert.ok(ids.includes(expectedId(unlocked.masterKey, ring.vaultId, P, MARKER)));
  assert.deepEqual(erasureKeyIds(unlocked, { profile: 'partner', collection: 'partner/test-source/2023' }),
    [ring.partner.keyIds.get('partner/test-source/2023')]);
  assert.ok(unlocked.masterKey.some(byte => byte !== 0), 'pure: the caller keeps its keys');
});

test('P-2a destroyErasureKeys (profile): exactly the right entries in one publish; idempotent; the keyring verifies and unlocks', t => {
  const ring = erasureRing(t);
  const before = parse(ring.path);
  const ids = erasureKeyIds(unlock(ring), { profile: 'partner' });
  const result = destroyErasureKeys(ring.path, ring.vaultId, ring.credential, { profile: 'partner' });
  assert.deepEqual(result.keyIds, ids);
  assert.equal(result.destroyed, ids.length);
  const after = parse(ring.path);
  assert.equal(after.version, before.version + 1, 'one version step');
  assert.equal(result.version, after.version);
  assert.equal(after.keys.length, before.keys.length, 'destroyed entries keep their identity');
  for (const entry of before.keys) {
    const now = after.keys.find(key => key.key_id === entry.key_id);
    if (ids.includes(entry.key_id)) {
      assert.deepEqual(Object.keys(now).sort(), ['destroyed_at', 'key_id', 'kind', 'parent', 'state', 'wrapped']);
      assert.deepEqual([now.kind, now.parent, now.state, now.wrapped], [entry.kind, entry.parent, 'destroyed', null]);
      assert.match(now.destroyed_at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/u);
    } else {
      assert.equal(JSON.stringify(now), JSON.stringify(entry), 'every other entry is byte-identical');
    }
  }
  assert.deepEqual(after.kdf, before.kdf);
  assert.deepEqual(after.master, before.master);
  // The keyring still verifies (MAC) and unlocks; the owner's keys still decrypt.
  const unlocked = unlock(ring);
  assert.deepEqual([...unlocked.labels.values()], ['me']);
  const meId = ring.me.keyIds.get('me/test-source/2024');
  const plaintext = Buffer.from('TEST ONLY owner record');
  const record = encodeRecord({ type: 2, keyId: meId, context: 0n }, plaintext, ring.vaultId, unlocked.collectionEncryptionKey(meId));
  assert.deepEqual(decodeRecord(record, ring.vaultId, unlocked.collectionEncryptionKey(meId)).plaintext, plaintext);
  assert.throws(() => unlocked.collectionEncryptionKey(ring.partner.keyIds.get('partner/test-source/2024')), { code: 'ERASED' });
  // A second call finds nothing to destroy and writes nothing.
  const bytes = readFileSync(ring.path);
  const again = destroyErasureKeys(ring.path, ring.vaultId, ring.credential, { profile: 'partner' });
  assert.deepEqual([again.destroyed, again.version, again.keyIds], [0, after.version, []]);
  assert.deepEqual(readFileSync(ring.path), bytes, 'idempotent: no write');
  // After the profile key is gone its label is unreadable: the keyring alone returns [] (the caller uses the events).
  assert.deepEqual(erasureKeyIds(unlock(ring), { profile: 'partner' }), []);
});

test('P-2a destroyErasureKeys (collection): only that collection key; the profile and its other collections stay active', t => {
  const ring = erasureRing(t);
  const target = { profile: 'partner', collection: 'partner/test-source/2023' };
  const id = ring.partner.keyIds.get('partner/test-source/2023');
  const result = destroyErasureKeys(ring.path, ring.vaultId, ring.credential, target);
  assert.deepEqual([result.keyIds, result.destroyed], [[id], 1]);
  assert.equal(stateOf(ring, id), 'destroyed');
  assert.equal(stateOf(ring, ring.partner.profileKeyId), 'active');
  for (const name of ['system', 'partner/test-source/2024']) assert.equal(stateOf(ring, ring.partner.keyIds.get(name)), 'active');
  const unlocked = unlock(ring);
  assert.equal(collectionKeyId(unlocked, 'partner', 'partner/test-source/2024'), ring.partner.keyIds.get('partner/test-source/2024'));
  assert.throws(() => collectionKeyId(unlocked, 'partner', 'partner/test-source/2023'), { code: 'ERASED' });
  const bytes = readFileSync(ring.path);
  assert.equal(destroyErasureKeys(ring.path, ring.vaultId, ring.credential, target).destroyed, 0);
  assert.deepEqual(readFileSync(ring.path), bytes, 'idempotent');
  assert.deepEqual(erasureKeyIds(unlocked, target), [id], 'a destroyed collection key is still listed');
});

test('P-2a refusals: me and unknown targets fail ERASE_NOT_ALLOWED; nothing is written', t => {
  const ring = erasureRing(t);
  // R26-6: `<profile>/system` is an ordinary data collection name now; without such a collection it is unknown.
  const refusals = [
    [{ profile: 'me' }, 'owner-profile'],
    [{ profile: 'me', collection: 'me/system' }, 'unknown-target'],
    [{ profile: 'partner', collection: 'partner/system' }, 'unknown-target'],
    [{ profile: 'child' }, 'unknown-target'],
    [{ profile: 'partner', collection: 'partner/test-source/1999' }, 'unknown-target'],
  ];
  for (const [target, reason] of refusals) {
    assertFailsUnchanged(ring.path, () => destroyErasureKeys(ring.path, ring.vaultId, ring.credential, target),
      'ERASE_NOT_ALLOWED', JSON.stringify(target));
    assert.throws(() => destroyErasureKeys(ring.path, ring.vaultId, ring.credential, target), { reason });
  }
  // The me refusal runs before any file read.
  const missing = join(ring.path, '..', 'missing.json');
  assert.throws(() => destroyErasureKeys(missing, ring.vaultId, ring.credential, { profile: 'me' }), { code: 'ERASE_NOT_ALLOWED' });
  // A collection outside its profile or a malformed target is KEY, also before any file read. The structural name
  // (bare `system`) is not `<profile>/...`, so it is never a target.
  for (const target of [{ profile: 'partner', collection: 'me/test-source/2024' }, { profile: 'partner', collection: 'partner/' },
    { profile: 'partner', collection: 'system' },
    { profile: '' }, null, { profile: 'partner', collection: 'foundry:x' }]) {
    assert.throws(() => destroyErasureKeys(missing, ring.vaultId, ring.credential, target), { code: 'KEY' }, JSON.stringify(target));
  }
});

test('(P-2a r1 #11) a data collection named <profile>/system is erasable and has its own key; the structural system key stays', t => {
  const ring = erasureRing(t);
  const data = ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'partner', ['partner/system']).keyIds.get('partner/system');
  const structural = ring.partner.keyIds.get('system');
  assert.notEqual(data, structural, 'separate keys');
  const result = destroyErasureKeys(ring.path, ring.vaultId, ring.credential, { profile: 'partner', collection: 'partner/system' });
  assert.equal(result.destroyed, 1);
  assert.equal(stateOf(ring, data), 'destroyed');
  assert.equal(stateOf(ring, structural), 'active', 'the structural system key is untouched');
});

test('P-2a destroyErasureKeys zeroes every unlocked key buffer (test hook), on success and on refusal', t => {
  const ring = erasureRing(t);
  for (const target of [{ profile: 'partner', collection: 'partner/test-source/2023' }, { profile: 'child' }]) {
    let seen;
    setErasureKeysObserverForTest(keys => { seen = keys; });
    try {
      try {
        destroyErasureKeys(ring.path, ring.vaultId, ring.credential, target);
      } catch (error) {
        assert.equal(error.code, 'ERASE_NOT_ALLOWED');
      }
    } finally {
      setErasureKeysObserverForTest(undefined);
    }
    assert.ok(seen && seen.keys.length > 0, 'the hook saw the unlocked keys');
    assert.ok(seen.masterKey.every(byte => byte === 0), 'master key zeroed');
    for (const key of seen.keys) assert.ok(key.every(byte => byte === 0), 'every unwrapped key zeroed');
  }
});

test('P-2a erased-label rule: after erasing partner, a new label works with the erased set and partner stays ERASED', t => {
  const ring = erasureRing(t);
  destroyErasureKeys(ring.path, ring.vaultId, ring.credential, { profile: 'partner' });
  const erased = { profiles: new Set(['partner']), collections: new Set() };
  // Without the set: the conservative rule (any destroyed profile makes an unknown label ERASED).
  assertFailsUnchanged(ring.path, () => ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'child', ['system']),
    'ERASED', 'no set given');
  assert.throws(() => collectionKeyId(unlock(ring), 'child', 'child/test-source/2024'), { code: 'ERASED' });
  // With the set: `child` is created as today; `partner` is refused.
  const child = ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'child', ['system'], erased);
  assert.equal(child.created, 1);
  assert.equal(collectionKeyId(unlock(ring), 'child', 'system', erased), child.keyIds.get('system'));
  assert.equal(collectionKeyId(unlock(ring), 'other', 'other/x/2024', erased), undefined);
  assertFailsUnchanged(ring.path, () => ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'partner', ['system'], erased),
    'ERASED', 'an erased label stays refused');
  assert.throws(() => collectionKeyId(unlock(ring), 'partner', 'partner/test-source/2024', erased), { code: 'ERASED' });
});

test('P-2a step-1 window: an erased profile or collection whose keys are still active is ERASED and gets no key', t => {
  const ring = erasureRing(t);
  const profileGone = { profiles: new Set(['partner']) };
  assertFailsUnchanged(ring.path, () => ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'partner',
    ['partner/test-source/2025'], profileGone), 'ERASED', 'erased profile, active key');
  assert.throws(() => collectionKeyId(unlock(ring), 'partner', 'partner/test-source/2024', profileGone), { code: 'ERASED' });
  const collectionGone = { profiles: new Set(), collections: new Set(['partner/test-source/2023']) };
  assertFailsUnchanged(ring.path, () => ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'partner',
    ['partner/test-source/2025', 'partner/test-source/2023'], collectionGone), 'ERASED', 'erased collection in the request');
  assert.throws(() => collectionKeyId(unlock(ring), 'partner', 'partner/test-source/2023', collectionGone), { code: 'ERASED' });
  // The refusal runs before any file read; other names of the profile still work.
  assert.throws(() => ensureCollectionKeys(join(ring.path, '..', 'missing.json'), ring.vaultId, ring.credential, 'partner',
    ['partner/test-source/2023'], collectionGone), { code: 'ERASED' });
  assert.equal(collectionKeyId(unlock(ring), 'partner', 'partner/test-source/2024', collectionGone),
    ring.partner.keyIds.get('partner/test-source/2024'));
  assert.equal(ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'partner', ['partner/test-source/2025'],
    collectionGone).created, 1);
});

// ---------------------------------------------------------------------------------------------------------------
// P-2c2a (A-55): collection key generations.

/** The A-55 generation rule, written out independently of the code under test (g = 0 is the pinned A-41 input). */
function expectedGenerationId(masterKey, vaultId, profileKeyId, name, generation) {
  return expectedId(masterKey, vaultId, profileKeyId, generation === 0 ? name : `${name}\n${generation}`);
}

test('A-55 vectors: generation 0 is the A-41 ID byte for byte; generation 1 appends "\\n1" (fixed vectors)', t => {
  const masterKey = Buffer.alloc(32, 0x11);
  const vaultId = '22'.repeat(16);
  const P = '33'.repeat(16);
  const name = 'TEST ONLY/mail';
  const g0 = '25ae91f2ad48fb73f31ff8a38522f2dc';
  const g1 = '5d45f16b5ec58b5851eccebcb4777dc8';
  assert.equal(expectedId(masterKey, vaultId, P, name), g0, 'the fixed vector is the A-41 rule');
  assert.equal(expectedGenerationId(masterKey, vaultId, P, name, 1), g1);
  const markerId = expectedId(masterKey, vaultId, P, MARKER);
  const ring = buildRing(t, [signing(), profile(P, 'me'), collection(markerId, P, MARKER), collection(g0, P, name)],
    { vaultId, masterKey });
  assert.equal(collectionKeyId(unlock(ring), 'me', name), g0, 'generation 0 resolves to today\'s ID');
  assert.deepEqual(collectionGenerations(unlock(ring), 'me', name), { current: 0, currentKeyId: g0, activeBelow: [] });
  const rotated = buildRing(t, [signing(), profile(P, 'me'), collection(markerId, P, MARKER),
    destroyed(g0, 'collection', P), collection(g1, P, name)], { vaultId, masterKey });
  assert.equal(collectionKeyId(unlock(rotated), 'me', name), g1, 'a destroyed g0 below an active g1 is not erased');
  assert.deepEqual(collectionGenerations(unlock(rotated), 'me', name), { current: 1, currentKeyId: g1, activeBelow: [] });
});

/** A keyring with "me", its marker, `me/mail` and `me/notes` (the latter must never change). */
function rotationRing(t) {
  const ring = buildRing(t, [signing()]);
  const made = ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'me', ['me/mail', 'me/notes']);
  return { ...ring, P: made.profileKeyId, g0: made.keyIds.get('me/mail'), notes: made.keyIds.get('me/notes') };
}

test('A-55 begin: generation 1 is published active beside generation 0; new writes resolve to it; resume writes nothing',
  t => {
    const ring = rotationRing(t);
    const before = parse(ring.path);
    const begun = beginCollectionRekey(ring.path, ring.vaultId, ring.credential, 'me', 'me/mail');
    const unlocked = unlock(ring);
    const g1 = expectedGenerationId(unlocked.masterKey, ring.vaultId, ring.P, 'me/mail', 1);
    assert.deepEqual(begun, { oldKeyIds: [ring.g0], newKeyId: g1, resumed: false });
    assert.equal(unlocked.keyring.version, before.version + 1, 'one publish');
    assert.equal(unlocked.keyring.keys.length, before.keys.length + 1, 'exactly one new entry');
    assert.deepEqual([entryOf(unlocked, ring.g0).state, entryOf(unlocked, g1).state], ['active', 'active']);
    assert.equal(entryOf(unlocked, g1).parent, ring.P);
    assert.equal(unlocked.collectionLabels.get(g1), 'me/mail', 'the new generation carries the name as its label');
    assert.deepEqual(collectionGenerations(unlocked, 'me', 'me/mail'),
      { current: 1, currentKeyId: g1, activeBelow: [ring.g0] }, 'in progress is reported');
    assert.equal(collectionKeyId(unlocked, 'me', 'me/mail'), g1, 'new writes go to generation 1');
    assert.equal(collectionKeyId(unlocked, 'me', 'me/notes'), ring.notes, 'another collection is untouched');

    const bytes = readFileSync(ring.path);
    const ensured = ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'me', ['me/mail']);
    assert.equal(ensured.created, 0, 'ensureCollectionKeys creates nothing for the name');
    assert.equal(ensured.keyIds.get('me/mail'), g1);
    assert.deepEqual(readFileSync(ring.path), bytes);

    const again = beginCollectionRekey(ring.path, ring.vaultId, ring.credential, 'me', 'me/mail');
    assert.deepEqual(again, { oldKeyIds: [ring.g0], newKeyId: g1, resumed: true }, 'resume: same IDs');
    assert.deepEqual(readFileSync(ring.path), bytes, 'resume: keyring bytes unchanged (no publish)');
  });

test('A-55 finish: generation 0 destroyed in one publish, generation 1 active, the name is not erased; repeat is a no-op',
  t => {
    const ring = rotationRing(t);
    const { newKeyId: g1 } = beginCollectionRekey(ring.path, ring.vaultId, ring.credential, 'me', 'me/mail');
    const version = parse(ring.path).version;
    const finished = finishCollectionRekey(ring.path, ring.vaultId, ring.credential, 'me', 'me/mail');
    assert.deepEqual(finished, { keyIds: [ring.g0], destroyed: 1, version: version + 1 });
    const unlocked = unlock(ring);
    assert.equal(entryOf(unlocked, ring.g0).state, 'destroyed');
    assert.equal(entryOf(unlocked, g1).state, 'active');
    assert.equal(entryOf(unlocked, ring.notes).state, 'active', 'another collection is untouched');
    assert.equal(collectionKeyId(unlocked, 'me', 'me/mail'), g1, 'not ERASED: the current generation is active');
    assert.deepEqual(collectionGenerations(unlocked, 'me', 'me/mail'), { current: 1, currentKeyId: g1, activeBelow: [] });
    const ensured = ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'me', ['me/mail', 'me/new']);
    assert.equal(ensured.keyIds.get('me/mail'), g1);
    assert.equal(ensured.created, 1, 'only the new name gets a key');

    const bytes = readFileSync(ring.path);
    const again = finishCollectionRekey(ring.path, ring.vaultId, ring.credential, 'me', 'me/mail');
    assert.deepEqual(again, { keyIds: [], destroyed: 0, version: parse(ring.path).version });
    assert.deepEqual(readFileSync(ring.path), bytes, 'a repeated finish writes nothing');

    // The next rotation starts from generation 1.
    const next = beginCollectionRekey(ring.path, ring.vaultId, ring.credential, 'me', 'me/mail');
    assert.deepEqual(next, { oldKeyIds: [g1], resumed: false,
      newKeyId: expectedGenerationId(unlocked.masterKey, ring.vaultId, ring.P, 'me/mail', 2) });
  });

test('A-55 refusals: unknown, reserved, marker, system and erased targets fail before any keyring change', t => {
  const ring = rotationRing(t);
  ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'me', ['system', 'me/gone']);
  const begin = (profileLabel, name, erased) => () =>
    beginCollectionRekey(ring.path, ring.vaultId, ring.credential, profileLabel, name, erased);
  const finish = (profileLabel, name) => () =>
    finishCollectionRekey(ring.path, ring.vaultId, ring.credential, profileLabel, name);
  for (const [label, action, code] of [
    ['unknown name (begin)', begin('me', 'me/unknown'), 'KEY'],
    ['unknown name (finish)', finish('me', 'me/unknown'), 'KEY'],
    ['unknown profile (begin)', begin('nobody', 'nobody/x'), 'KEY'],
    ['unknown profile (finish)', finish('nobody', 'nobody/x'), 'KEY'],
    ['reserved name', begin('me', 'foundry:anything'), 'KEY'],
    ['marker (begin)', begin('me', MARKER), 'KEY'],
    ['marker (finish)', finish('me', MARKER), 'KEY'],
    ['system (begin)', begin('me', 'system'), 'KEY'],
    ['system (finish)', finish('me', 'system'), 'KEY'],
    ['erased profile set', begin('me', 'me/mail', { profiles: new Set(['me']) }), 'ERASED'],
    ['erased collection set', begin('me', 'me/mail', { collections: new Set(['me/mail']) }), 'ERASED'],
  ]) assertFailsUnchanged(ring.path, action, code, label);

  destroyErasureKeys(ring.path, ring.vaultId, ring.credential, { profile: 'me', collection: 'me/gone' });
  assertFailsUnchanged(ring.path, begin('me', 'me/gone'), 'ERASED', 'erased collection (destroyed current) begin');
  assertFailsUnchanged(ring.path, finish('me', 'me/gone'), 'ERASED', 'erased collection (destroyed current) finish');
  assert.throws(() => collectionGenerations(unlock(ring), 'me', 'me/gone'), { code: 'ERASED' });
});

test('A-55 fix r1: a profile label or collection name with LF is refused KEY before any file read, in every entry point',
  t => {
    const ring = rotationRing(t);
    ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'me', ['me/x']);
    const unlocked = unlock(ring);
    const missing = join(ring.path, '..', 'MISSING-KEYRING.json');
    // `me/x\n1` would have the generation 1 input of `me/x`; `me\n` is a label with LF.
    for (const [profileLabel, name] of [['me', 'me/x\n1'], ['me', 'me/\n'], ['me\n', 'me\n/x'], ['me\nx', 'me/x']]) {
      const label = JSON.stringify([profileLabel, name]);
      for (const path of [ring.path, missing]) {
        // The missing keyring path proves the refusal comes before any file read (a read would fail ENOENT).
        assertFailsUnchanged(ring.path, () => ensureCollectionKeys(path, ring.vaultId, ring.credential, profileLabel,
          [name]), 'KEY', `ensure ${label}`);
        assertFailsUnchanged(ring.path, () => beginCollectionRekey(path, ring.vaultId, ring.credential, profileLabel,
          name), 'KEY', `begin ${label}`);
        assertFailsUnchanged(ring.path, () => finishCollectionRekey(path, ring.vaultId, ring.credential, profileLabel,
          name), 'KEY', `finish ${label}`);
        assertFailsUnchanged(ring.path, () => destroyErasureKeys(path, ring.vaultId, ring.credential,
          { profile: profileLabel, collection: name }), 'KEY', `destroyErasureKeys ${label}`);
      }
      assert.throws(() => collectionKeyId(unlocked, profileLabel, name), { code: 'KEY' }, label);
      assert.throws(() => collectionGenerations(unlocked, profileLabel, name), { code: 'KEY' }, label);
      assert.throws(() => erasureKeyIds(unlocked, { profile: profileLabel, collection: name }), { code: 'KEY' }, label);
    }
    assertFailsUnchanged(ring.path, () => destroyErasureKeys(ring.path, ring.vaultId, ring.credential, { profile: 'a\nb' }),
      'KEY', 'a profile erasure target with LF');
    assert.equal(collectionKeyId(unlocked, 'me', 'me/x'), expectedId(unlocked.masterKey, ring.vaultId, ring.P, 'me/x'),
      'the name without LF still resolves');
  });

test('A-55 fix r1 (R1-4a): an existing collection whose name is not an erasable target is refused KEY, nothing written',
  t => {
    const ring = rotationRing(t);
    // TEST ONLY: a name without the `me/` prefix, created through the codec, which does not require the prefix.
    const made = ensureCollectionKeys(ring.path, ring.vaultId, ring.credential, 'me', ['TEST ONLY/no-prefix']);
    assert.equal(made.created, 1);
    assertFailsUnchanged(ring.path, () => beginCollectionRekey(ring.path, ring.vaultId, ring.credential, 'me',
      'TEST ONLY/no-prefix'), 'KEY', 'begin');
    assertFailsUnchanged(ring.path, () => finishCollectionRekey(ring.path, ring.vaultId, ring.credential, 'me',
      'TEST ONLY/no-prefix'), 'KEY', 'finish');
    assert.equal(collectionKeyId(unlock(ring), 'me', 'TEST ONLY/no-prefix'), made.keyIds.get('TEST ONLY/no-prefix'));
  });

test('A-55 fix r1 (R1-4b): an ACTIVE non-adjacent lower generation is in the source set and finish destroys it', t => {
  const masterKey = crypto.randomBytes(32);
  const vaultId = newId();
  const P = newId();
  const name = 'me/gap';
  const [g0, g1, g2] = [0, 1, 2].map(g => expectedGenerationId(masterKey, vaultId, P, name, g));
  // TEST ONLY: g0 active, g1 destroyed, g2 active and current.
  const ring = buildRing(t, [signing(), profile(P, 'me'), collection(expectedId(masterKey, vaultId, P, MARKER), P, MARKER),
    collection(g0, P, name), destroyed(g1, 'collection', P), collection(g2, P, name)], { vaultId, masterKey });
  const unlocked = unlock(ring);
  assert.deepEqual(collectionGenerations(unlocked, 'me', name), { current: 2, currentKeyId: g2, activeBelow: [g0] });
  assert.equal(collectionKeyId(unlocked, 'me', name), g2);
  const bytes = readFileSync(ring.path);
  const begun = beginCollectionRekey(ring.path, ring.vaultId, ring.credential, 'me', name);
  assert.deepEqual(begun, { oldKeyIds: [g0], newKeyId: g2, resumed: true }, 'in progress: resume with g0 in the set');
  assert.deepEqual(readFileSync(ring.path), bytes, 'resume writes nothing');
  const finished = finishCollectionRekey(ring.path, ring.vaultId, ring.credential, 'me', name);
  assert.deepEqual([finished.keyIds, finished.destroyed], [[g0], 1]);
  const after = unlock(ring);
  assert.deepEqual([g0, g1, g2].map(id => entryOf(after, id).state), ['destroyed', 'destroyed', 'active']);
  assert.deepEqual(collectionGenerations(after, 'me', name), { current: 2, currentKeyId: g2, activeBelow: [] });
});
