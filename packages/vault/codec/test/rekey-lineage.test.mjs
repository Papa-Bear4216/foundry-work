// P-2c1a (A-53): keyring format 2 (collection labels), rekeyAll with the derived current/historical split, and the
// recovery key from the caller. Listed in the package `test` script (R36-8).
// TEST ONLY: every credential, key, vault ID and collection name in this file is synthetic.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import { mkdtempDisposableSync, readFileSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { formatRecoveryKey } from '../src/recovery.ts';
import {
  beginCollectionRekey, changePassphrase, collectionGenerations, collectionKeyId, create, createVault, decodeKeyring,
  decodeRecoveryKey, destroyErasureKeys, encodeKeyring, ensureCollectionKeys, erasureEventKeyId, erasureKeyIds,
  finishCollectionRekey, readVaultRecord, rekeyAll, resetPassphrase, retireIndexKey, stageIndexKey, unlockByPassphrase,
  tombstoneKey, unlockByRecovery, VaultWriter,
} from '../src/index.ts';
import { writable } from './vault-fixture.mjs';

const MARKER = 'foundry:collection-key-id-rule/v1';
const PASSPHRASE = 'TEST ONLY rekey lineage passphrase';
const CREATED = '2026-12-05T00:00:00Z';

function tempDir(t) {
  const directory = mkdtempDisposableSync(join(tmpdir(), 'vault-rekey-lineage-'));
  t.after(() => directory.remove());
  return directory.path;
}

/** Run `action` with scrypt replaced by a constant (TEST ONLY), so these fixtures run no real KDF. */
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

/** A keyring with only a signing entry (scrypt mocked). Unlock it with the recovery key. */
function buildRing(t) {
  const vaultId = crypto.randomBytes(16).toString('hex');
  const recovery = crypto.randomBytes(32);
  const entries = [{ key_id: crypto.randomBytes(16).toString('hex'), kind: 'signing', parent: 'master', state: 'active',
    created_at: CREATED, key: crypto.randomBytes(32) }];
  const bytes = withFakeKdf(t, () => encodeKeyring({ vaultId, version: 1, masterKey: crypto.randomBytes(32), entries },
    PASSPHRASE, recovery));
  const path = join(tempDir(t), 'KEYRING.json');
  writeFileSync(path, bytes);
  return { path, vaultId, recovery };
}

/** The pinned A-41 rule, written out independently of the code under test. */
function expectedId(masterKey, vaultId, profileKeyId, name) {
  const nk = Buffer.from(crypto.hkdfSync('sha256', masterKey, Buffer.from(vaultId, 'hex'),
    Buffer.from('foundry/collection-key-id/v1', 'ascii'), 32));
  const message = Buffer.concat([Buffer.from(profileKeyId, 'ascii'), Buffer.from([0x0a]), Buffer.from(name, 'utf8')]);
  return crypto.createHmac('sha256', nk).update(message).digest().subarray(0, 16).toString('hex');
}

/** Same helper as collection-keys.test.mjs; returns undefined when no Python interpreter can be started. */
function pythonUnlock(keyring, vaultId, passphrase, recoveryKey, collectionIds) {
  const script = fileURLToPath(new URL('../../reference/check_keyring.py', import.meta.url));
  const result = spawnSync(process.env.VAULT_TEST_PYTHON || 'python', ['-B', script], {
    input: JSON.stringify({
      keyring: keyring.toString('base64'), vaultId, passphrase,
      recovery: decodeRecoveryKey(recoveryKey).toString('hex'), collectionIds,
    }),
    encoding: 'utf8', timeout: 60_000,
  });
  if (result.error?.code === 'ENOENT') return undefined;
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

const decode = (path, vaultId, recovery) => decodeKeyring(readFileSync(path), { recoveryKey: recovery }, vaultId);
const entryOf = (unlocked, id) => unlocked.keyring.keys.find(entry => entry.key_id === id);
const activeCollections = unlocked => unlocked.keyring.keys
  .filter(entry => entry.kind === 'collection' && entry.state === 'active');

/** Every active collection entry has a label that decodes to `names.get(key_id)`, only in `collectionLabels`. */
function assertLabels(unlocked, names, message) {
  const active = activeCollections(unlocked);
  assert.deepEqual(new Set(active.map(entry => entry.key_id)), new Set(names.keys()), message);
  for (const entry of active) {
    assert.equal(unlocked.collectionLabels.get(entry.key_id), names.get(entry.key_id), message);
    assert.equal(unlocked.labels.has(entry.key_id), false, message);
  }
  assert.equal(unlocked.collectionLabels.size, active.length, message);
}

/**
 * One rekey unlocked with the 32-byte `oldRecovery`, with a fresh caller-supplied recovery key (scrypt mocked) and the
 * vault's erased targets (R36-3; none by default). Returns the result and the new 32-byte recovery key.
 */
function rekey(t, ring, oldRecovery, erased = {}) {
  const recovery = crypto.randomBytes(32);
  const result = withFakeKdf(t, () => rekeyAll(ring.path, ring.vaultId, { recoveryKey: formatRecoveryKey(oldRecovery) },
    { passphrase: PASSPHRASE, recoveryKey: recovery, erased }));
  return { ...result, recovery };
}

test('A-53 format: ensureCollectionKeys labels every collection entry; a missing label or format 1 is refused', t => {
  const ring = buildRing(t);
  const credential = { recoveryKey: ring.recovery };
  // A collection named like the profile: a profile lookup by label must never match it.
  const me = ensureCollectionKeys(ring.path, ring.vaultId, credential, 'me', ['me', 'system', 'me/mail']);
  const unlocked = decode(ring.path, ring.vaultId, ring.recovery);
  const P = me.profileKeyId;
  const markerId = expectedId(unlocked.masterKey, ring.vaultId, P, MARKER);
  assertLabels(unlocked, new Map([[markerId, MARKER], ...[...me.keyIds].map(([name, id]) => [id, name])]));
  assert.deepEqual([...unlocked.labels], [[P, 'me']], 'the profile labels map holds the profile only');
  const again = ensureCollectionKeys(ring.path, ring.vaultId, credential, 'me', ['me']);
  assert.equal(again.profileKeyId, P, 'the profile "me" is found, not the collection named "me"');
  assert.equal(again.created, 0);

  // An active collection entry without a label: KEY when encoding.
  const signing = { key_id: '01'.repeat(16), kind: 'signing', parent: 'master', state: 'active', created_at: CREATED,
    key: Buffer.alloc(32, 1) };
  const profile = { key_id: '02'.repeat(16), kind: 'profile', parent: 'master', state: 'active', created_at: CREATED,
    key: Buffer.alloc(32, 2), label: 'me' };
  const unlabelled = { key_id: '03'.repeat(16), kind: 'collection', parent: profile.key_id, state: 'active',
    created_at: CREATED, key: Buffer.alloc(32, 3) };
  for (const label of [undefined, '', '\ud800', 7]) {
    assert.throws(() => withFakeKdf(t, () => encodeKeyring({ vaultId: ring.vaultId, version: 1,
      masterKey: Buffer.alloc(32, 4), entries: [signing, profile, { ...unlabelled, label }] }, PASSPHRASE, ring.recovery)),
    { code: 'KEY' }, String(label));
  }
  // A stored active collection entry without `label_enc` fails the shape check, as a profile without one does.
  const stored = JSON.parse(readFileSync(ring.path, 'utf8'));
  const withoutLabel = structuredClone(stored);
  delete withoutLabel.keys.find(entry => entry.key_id === markerId).label_enc;
  assert.throws(() => decodeKeyring(Buffer.from(JSON.stringify(withoutLabel)), credential, ring.vaultId),
    { code: 'SCHEMA' });
  // Format 1 is refused before any KDF call (no migration, no reading of `foundry-keyring/1`).
  const formatOne = { ...stored, format: 'foundry-keyring/1' };
  const before = readFileSync(ring.path);
  writeFileSync(ring.path, JSON.stringify(formatOne));
  assert.throws(() => decodeKeyring(readFileSync(ring.path), credential, ring.vaultId), { code: 'VERSION' });
  assert.throws(() => ensureCollectionKeys(ring.path, ring.vaultId, credential, 'me', ['me/new']), { code: 'VERSION' });
  assert.throws(() => rekeyAll(ring.path, ring.vaultId, { recoveryKey: formatRecoveryKey(ring.recovery) },
    { passphrase: PASSPHRASE, recoveryKey: crypto.randomBytes(32), erased: {} }), { code: 'VERSION' });
  writeFileSync(ring.path, before);
});

test('A-53 label survival: every keyring writer in turn keeps every active collection label', t => {
  const ring = buildRing(t);
  let recovery = ring.recovery;
  const credential = () => ({ recoveryKey: recovery });
  const names = new Map();
  const remember = (result, profileLabel) => {
    const unlocked = decode(ring.path, ring.vaultId, recovery);
    names.set(expectedId(unlocked.masterKey, ring.vaultId, result.profileKeyId, MARKER), MARKER);
    for (const [name, id] of result.keyIds) names.set(id, name);
    return profileLabel;
  };
  const check = step => assertLabels(decode(ring.path, ring.vaultId, recovery), names, step);

  remember(ensureCollectionKeys(ring.path, ring.vaultId, credential(), 'me', ['me/a', 'me/b', 'system']), 'me');
  remember(ensureCollectionKeys(ring.path, ring.vaultId, credential(), 'work', ['work/x']), 'work');
  check('ensureCollectionKeys');

  const erased = destroyErasureKeys(ring.path, ring.vaultId, credential(), { profile: 'me', collection: 'me/b' });
  assert.equal(erased.destroyed, 1);
  for (const id of erased.keyIds) names.delete(id);
  check('destroyErasureKeys');
  assert.equal(entryOf(decode(ring.path, ring.vaultId, recovery), erased.keyIds[0]).label_enc, undefined,
    'a destroyed entry keeps no label');

  const indexKeyId = 'ab'.repeat(16);
  stageIndexKey(ring.path, ring.vaultId, credential(), indexKeyId).fill(0);
  check('stageIndexKey');
  retireIndexKey(ring.path, ring.vaultId, credential(), indexKeyId);
  check('retireIndexKey');

  withFakeKdf(t, () => resetPassphrase(ring.path, ring.vaultId, formatRecoveryKey(recovery),
    { passphrase: 'TEST ONLY reset passphrase' }));
  check('resetPassphrase');
  withFakeKdf(t, () => changePassphrase(ring.path, ring.vaultId, 'TEST ONLY reset passphrase',
    { passphrase: 'TEST ONLY changed passphrase' }));
  check('changePassphrase');

  for (const round of [1, 2]) {
    const result = rekey(t, ring, recovery);
    recovery = result.recovery;
    for (const [oldId, newId] of result.collectionIds) names.set(newId, names.get(oldId));
    check(`rekeyAll ${round}`);
  }
  remember(ensureCollectionKeys(ring.path, ring.vaultId, credential(), 'me', ['me/c']), 'me');
  check('ensureCollectionKeys after two rekeys');
});

test('A-53 / A-41 after rekey: after one and after two rekeys existing names resolve to the new IDs and new names work',
  t => {
    const ring = buildRing(t);
    let credential = { recoveryKey: ring.recovery };
    const first = ensureCollectionKeys(ring.path, ring.vaultId, credential, 'me', ['me/mail', 'me/photos']);
    const P = first.profileKeyId;
    let current = new Map(first.keyIds);
    for (const round of [1, 2]) {
      const result = rekey(t, ring, credential.recoveryKey);
      credential = { recoveryKey: result.recovery };
      const after = decode(ring.path, ring.vaultId, result.recovery);
      assert.equal(entryOf(after, P).kind, 'profile', 'the profile key ID stays');
      const marker = entryOf(after, expectedId(after.masterKey, ring.vaultId, P, MARKER));
      assert.equal(marker?.state, 'active', `round ${round}: the marker exists under the new MK`);
      assert.equal(after.collectionLabels.get(marker.key_id), MARKER);
      for (const [name, oldId] of current) {
        const id = expectedId(after.masterKey, ring.vaultId, P, name);
        assert.equal(result.collectionIds.get(oldId), id, `round ${round}: ${name}`);
        assert.equal(collectionKeyId(after, 'me', name), id);
        current.set(name, id);
      }
      const existing = ensureCollectionKeys(ring.path, ring.vaultId, credential, 'me', [...current.keys()]);
      assert.equal(existing.created, 0, `round ${round}: no new key for an existing name`);
      assert.deepEqual(existing.keyIds, current);
      const name = `me/new-${round}`;
      const added = ensureCollectionKeys(ring.path, ring.vaultId, credential, 'me', [name]);
      assert.equal(added.created, 1);
      const latest = decode(ring.path, ring.vaultId, result.recovery);
      assert.equal(added.keyIds.get(name), expectedId(latest.masterKey, ring.vaultId, P, name));
      assert.equal(collectionKeyId(latest, 'me', name), added.keyIds.get(name));
      current.set(name, added.keyIds.get(name));
    }
  });

test('A-53: a pair whose derived ID is absent or destroyed has no current entry and is retained, never revived', t => {
  const ring = buildRing(t);
  const kept = ensureCollectionKeys(ring.path, ring.vaultId, { recoveryKey: ring.recovery }, 'me', ['me/kept', 'me/gone']);
  const before = decode(ring.path, ring.vaultId, ring.recovery);
  const P = kept.profileKeyId;
  const goneId = kept.keyIds.get('me/gone');
  // TEST ONLY, built directly: `odd` is labelled `me/kept` but is not the A-41 ID of that name (an extra historical
  // entry beside a real current one); `orphan` is labelled `me/gone`, whose A-41 entry is destroyed (no current entry).
  const odd = 'fe'.repeat(16);
  const orphan = 'fd'.repeat(16);
  const entries = before.keyring.keys.map(entry => entry.key_id === goneId
    ? { key_id: goneId, kind: 'collection', parent: P, state: 'destroyed', destroyed_at: CREATED }
    : { key_id: entry.key_id, kind: entry.kind, parent: entry.parent, state: 'active', created_at: entry.created_at,
      key: before.keys.get(entry.key_id),
      label: entry.kind === 'profile' ? before.labels.get(entry.key_id) : before.collectionLabels.get(entry.key_id) });
  entries.push(
    { key_id: odd, kind: 'collection', parent: P, state: 'active', created_at: CREATED, key: Buffer.alloc(32, 9),
      label: 'me/kept' },
    { key_id: orphan, kind: 'collection', parent: P, state: 'active', created_at: CREATED, key: Buffer.alloc(32, 8),
      label: 'me/gone' },
  );
  writeFileSync(ring.path, withFakeKdf(t, () => encodeKeyring({ vaultId: ring.vaultId, version: 2,
    masterKey: before.masterKey, entries }, PASSPHRASE, ring.recovery)));

  const result = rekey(t, ring, ring.recovery);
  const after = decode(ring.path, ring.vaultId, result.recovery);
  const markerId = expectedId(before.masterKey, ring.vaultId, P, MARKER);
  assert.deepEqual(new Set(result.collectionIds.keys()), new Set([kept.keyIds.get('me/kept'), markerId]),
    'only the real current entries rotate');
  for (const [id, label, key] of [[odd, 'me/kept', 9], [orphan, 'me/gone', 8]]) {
    assert.equal(entryOf(after, id).state, 'active', label);
    assert.equal(after.collectionLabels.get(id), label, 'retained with its label');
    assert.deepEqual(after.keys.get(id), Buffer.alloc(32, key), 'and with its old key');
  }
  assert.equal(entryOf(after, goneId).state, 'destroyed', 'the erased current entry stays destroyed');
  const goneEntries = activeCollections(after).filter(entry => after.collectionLabels.get(entry.key_id) === 'me/gone');
  assert.deepEqual(goneEntries.map(entry => entry.key_id), [orphan], 'no new entry revives the erased name');
  assert.equal(entryOf(after, expectedId(after.masterKey, ring.vaultId, P, 'me/gone')), undefined);

  // R36-1 (a): a collection with only historical keys is found by its label and erased: every key of it is destroyed.
  const target = { profile: 'me', collection: 'me/gone' };
  assert.deepEqual(erasureKeyIds(after, target), [orphan]);
  assert.equal(erasureEventKeyId(after, target), orphan, 'no current entry: the event names the lowest matching ID');
  const erased = destroyErasureKeys(ring.path, ring.vaultId, { recoveryKey: result.recovery }, target);
  assert.deepEqual([erased.keyIds, erased.destroyed], [[orphan], 1]);
  const latest = decode(ring.path, ring.vaultId, result.recovery);
  for (const id of [orphan, goneId]) assert.equal(entryOf(latest, id).state, 'destroyed');
  assert.deepEqual(activeCollections(latest).filter(entry => latest.collectionLabels.get(entry.key_id) === 'me/gone'), [],
    'no key of me/gone is left');
  assert.equal(entryOf(latest, odd).state, 'active', 'another name is untouched');
  assert.equal(destroyErasureKeys(ring.path, ring.vaultId, { recoveryKey: result.recovery }, target, orphan).destroyed, 0,
    'with the recorded ID a repeat finds the target and writes nothing');
});

test('R36-1 (b): an entry with another label at the A-41 ID of the target is never destroyed or named', t => {
  const ring = buildRing(t);
  const credential = { recoveryKey: ring.recovery };
  const made = ensureCollectionKeys(ring.path, ring.vaultId, credential, 'me', ['me/victim', 'me/other']);
  const P = made.profileKeyId;
  const victimId = made.keyIds.get('me/victim');
  const before = decode(ring.path, ring.vaultId, ring.recovery);
  // TEST ONLY, built through the public encoder: the entry at me/victim's A-41 ID is labelled me/other.
  const relabel = extra => before.keyring.keys.map(entry => ({ key_id: entry.key_id, kind: entry.kind, parent: entry.parent,
    state: 'active', created_at: entry.created_at, key: before.keys.get(entry.key_id),
    label: entry.kind === 'profile' ? before.labels.get(entry.key_id)
      : entry.key_id === victimId ? 'me/other' : before.collectionLabels.get(entry.key_id) })).concat(extra);
  const write = (version, extra) => writeFileSync(ring.path, withFakeKdf(t, () => encodeKeyring({ vaultId: ring.vaultId,
    version, masterKey: before.masterKey, entries: relabel(extra) }, PASSPHRASE, ring.recovery)));
  const target = { profile: 'me', collection: 'me/victim' };

  // No entry is labelled me/victim: unknown target, nothing written, the foreign entry stays active.
  write(2, []);
  const foreign = decode(ring.path, ring.vaultId, ring.recovery);
  assert.equal(foreign.collectionLabels.get(victimId), 'me/other');
  assert.throws(() => erasureKeyIds(foreign, target), { code: 'ERASE_NOT_ALLOWED', reason: 'unknown-target' });
  assert.equal(erasureEventKeyId(foreign, target), undefined);
  const bytes = readFileSync(ring.path);
  assert.throws(() => destroyErasureKeys(ring.path, ring.vaultId, credential, target), { reason: 'unknown-target' });
  assert.deepEqual(readFileSync(ring.path), bytes, 'nothing written');

  // A historical me/victim entry exists: only it is erased; the foreign entry is neither destroyed nor named.
  const historical = 'fc'.repeat(16);
  write(3, [{ key_id: historical, kind: 'collection', parent: P, state: 'active', created_at: CREATED,
    key: Buffer.alloc(32, 7), label: 'me/victim' }]);
  const mixed = decode(ring.path, ring.vaultId, ring.recovery);
  assert.deepEqual(erasureKeyIds(mixed, target), [historical]);
  assert.equal(erasureEventKeyId(mixed, target), historical, 'the event never names the foreign entry');
  const erased = destroyErasureKeys(ring.path, ring.vaultId, credential, target);
  assert.deepEqual([erased.keyIds, erased.destroyed], [[historical], 1]);
  const after = decode(ring.path, ring.vaultId, ring.recovery);
  assert.equal(entryOf(after, historical).state, 'destroyed');
  assert.equal(entryOf(after, victimId).state, 'active', 'the foreign entry is never destroyed');
  assert.equal(after.collectionLabels.get(victimId), 'me/other');
  assert.deepEqual(after.keys.get(victimId), before.keys.get(victimId), 'and keeps its key');
});

test('R36-2 (codec): a finished collection erasure stays known after a rekey through its recorded key ID', t => {
  const ring = buildRing(t);
  const made = ensureCollectionKeys(ring.path, ring.vaultId, { recoveryKey: ring.recovery }, 'me', ['me/a', 'me/b']);
  const target = { profile: 'me', collection: 'me/b' };
  const recorded = erasureEventKeyId(decode(ring.path, ring.vaultId, ring.recovery), target);
  assert.equal(recorded, made.keyIds.get('me/b'), 'the event names the current ID');
  destroyErasureKeys(ring.path, ring.vaultId, { recoveryKey: ring.recovery }, target);
  const destroyed = decode(ring.path, ring.vaultId, ring.recovery);
  assert.deepEqual(erasureKeyIds(destroyed, target), [recorded], 'before a rekey the destroyed entry at the derived ID is listed');
  const rotated = rekey(t, ring, ring.recovery, { collections: new Set(['me/b']) });
  const after = decode(ring.path, ring.vaultId, rotated.recovery);
  assert.equal(entryOf(after, recorded).state, 'destroyed');
  assert.deepEqual(erasureKeyIds(after, target, recorded), [recorded], 'the recorded ID is honoured with the profile active');
  const bytes = readFileSync(ring.path);
  const again = destroyErasureKeys(ring.path, ring.vaultId, { recoveryKey: rotated.recovery }, target, recorded);
  assert.deepEqual([again.keyIds, again.destroyed], [[recorded], 0], 'a retry with the recorded ID is a no-op');
  assert.deepEqual(readFileSync(ring.path), bytes, 'nothing written');
});

test('R36-3: rekey refuses ERASED while an erasure is recorded but not finished; afterwards it creates no entry', t => {
  const ring = buildRing(t);
  const made = ensureCollectionKeys(ring.path, ring.vaultId, { recoveryKey: ring.recovery }, 'me', ['me/a', 'me/b']);
  ensureCollectionKeys(ring.path, ring.vaultId, { recoveryKey: ring.recovery }, 'partner', ['partner/x']);
  const bytes = readFileSync(ring.path);
  // The `key.destroyed` event is recorded (the erased set names the target) but the keys are still active.
  for (const erased of [{ collections: new Set(['me/b']) }, { profiles: new Set(['partner']) }]) {
    assert.throws(() => rekey(t, ring, ring.recovery, erased), { code: 'ERASED' }, JSON.stringify([...Object.keys(erased)]));
    assert.deepEqual(readFileSync(ring.path), bytes, 'keyring bytes unchanged');
  }
  // The required option: missing or not an object is KEY, before any file read.
  for (const erased of [undefined, null, 'me/b']) {
    assert.throws(() => rekeyAll(ring.path, ring.vaultId, { recoveryKey: formatRecoveryKey(ring.recovery) },
      { passphrase: PASSPHRASE, recoveryKey: crypto.randomBytes(32), erased }), { code: 'KEY' });
  }
  // After the erasure finishes, the rekey works and creates no entry for the erased name.
  destroyErasureKeys(ring.path, ring.vaultId, { recoveryKey: ring.recovery }, { profile: 'me', collection: 'me/b' });
  const rotated = rekey(t, ring, ring.recovery, { collections: new Set(['me/b']) });
  const after = decode(ring.path, ring.vaultId, rotated.recovery);
  assert.equal(entryOf(after, made.keyIds.get('me/b')).state, 'destroyed');
  assert.deepEqual(activeCollections(after).filter(entry => after.collectionLabels.get(entry.key_id) === 'me/b'), [],
    'no entry for the erased name');
  assert.equal(entryOf(after, expectedId(after.masterKey, ring.vaultId, made.profileKeyId, 'me/b')), undefined);
  assert.ok(entryOf(after, expectedId(after.masterKey, ring.vaultId, made.profileKeyId, 'me/a')), 'me/a rotates');
});

test('R36-4: the current recovery key is refused as the new one (KEY), nothing written', t => {
  const ring = buildRing(t);
  ensureCollectionKeys(ring.path, ring.vaultId, { recoveryKey: ring.recovery }, 'me', ['me/a']);
  const bytes = readFileSync(ring.path);
  for (const supplied of [ring.recovery, formatRecoveryKey(ring.recovery)]) {
    assert.throws(() => withFakeKdf(t, () => rekeyAll(ring.path, ring.vaultId, { recoveryKey: formatRecoveryKey(ring.recovery) },
      { passphrase: PASSPHRASE, recoveryKey: supplied, erased: {} })), { code: 'KEY' });
    assert.deepEqual(readFileSync(ring.path), bytes, 'keyring unchanged');
  }
  const rotated = rekey(t, ring, ring.recovery);
  assert.throws(() => decode(ring.path, ring.vaultId, ring.recovery), Error, 'the old recovery key no longer unlocks');
  assert.ok(decode(ring.path, ring.vaultId, rotated.recovery));
});

test('A-53: records written under historical keys stay readable after two rekeys (vault read path)', t => {
  // R36-9: the vault leaves read-only segment folders on POSIX; restore write access before removal (iso.test.mjs).
  const temp = mkdtempDisposableSync(join(tmpdir(), 'vault-rekey-lineage-'));
  const directory = join(temp.path, 'vault');
  t.after(() => { writable(directory); temp.remove(); });
  const created = withFakeKdf(t, () => createVault(directory, { passphrase: PASSPHRASE }));
  const keyring = join(directory, 'keyring', 'keyring.json');
  let recovery = decodeRecoveryKey(created.recoveryKey);
  const unlock = () => unlockByRecovery(keyring, created.vaultId, formatRecoveryKey(recovery));
  const { keyIds } = ensureCollectionKeys(keyring, created.vaultId, { recoveryKey: recovery }, 'me', ['me/notes']);
  const write = (unlocked, keyId, text) => {
    const writer = VaultWriter.open(directory, unlocked);
    try {
      const [stored] = writer.appendBatch([{ type: 'blob', keyId, plaintext: Buffer.from(text) }]);
      writer.closeSegment();
      return stored.location;
    } finally {
      writer.release();
    }
  };
  const written = [[write(unlock(), keyIds.get('me/notes'), 'TEST ONLY generation 0'), 'TEST ONLY generation 0']];
  let keyId = keyIds.get('me/notes');
  for (const round of [1, 2]) {
    const result = rekey(t, { path: keyring, vaultId: created.vaultId }, recovery);
    recovery = result.recovery;
    keyId = result.collectionIds.get(keyId);
    assert.ok(keyId, `round ${round}: the collection rotates`);
    const text = `TEST ONLY generation ${round}`;
    written.push([write(unlock(), keyId, text), text]);
  }
  const latest = unlock();
  for (const [location, text] of written) {
    assert.equal(readVaultRecord(directory, location, latest).plaintext.toString(), text);
  }
});

test('A-53: the caller\'s recovery key unlocks the rekeyed keyring; the old recovery key and old passphrase do not',
  t => {
    const path = join(tempDir(t), 'KEYRING.json');
    const { vaultId, recoveryKey: oldRecovery } = create(path, { passphrase: PASSPHRASE });
    // A collection and its marker, so the rekeyed keyring holds rotated current entries and labelled historical ones.
    ensureCollectionKeys(path, vaultId, { recoveryKey: decodeRecoveryKey(oldRecovery) }, 'me', ['me/notes']);
    const replacement = 'TEST ONLY rekeyed passphrase';
    const supplied = crypto.randomBytes(32);
    const copy = Buffer.from(supplied);
    const result = rekeyAll(path, vaultId, { passphrase: PASSPHRASE }, { passphrase: replacement, recoveryKey: supplied, erased: {} });
    assert.deepEqual(supplied, copy, 'the caller keeps its own buffer unchanged');
    assert.deepEqual(Object.keys(result).sort(), ['collectionIds', 'indexKeyId'], 'no recovery key in the result');
    const byRecovery = unlockByRecovery(path, vaultId, formatRecoveryKey(supplied));
    assert.deepEqual(unlockByPassphrase(path, vaultId, replacement).masterKey, byRecovery.masterKey);
    assert.throws(() => unlockByRecovery(path, vaultId, oldRecovery), { code: 'AUTH' });
    assert.throws(() => unlockByPassphrase(path, vaultId, PASSPHRASE), { code: 'AUTH' });

    // The Python reference reader opens the rekeyed format-2 keyring with both new credentials and derives the same
    // keys for the historical entries (old IDs) and the rotated current entries (new IDs).
    assert.equal(result.collectionIds.size, 2, 'the collection and the marker rotate');
    const ids = [...result.collectionIds.keys(), ...result.collectionIds.values()];
    const python = pythonUnlock(readFileSync(path), vaultId, replacement, formatRecoveryKey(supplied), ids);
    if (python === undefined) {
      t.diagnostic('Python is not available; the reference-reader check was skipped.');
    } else {
      assert.deepEqual(python, ids.map(id => byRecovery.collectionEncryptionKey(id).toString('hex')));
    }
  });

test('A-53 tombstone stability: the tombstone key is equal before and after two rekeys; an old tombstone still matches',
  t => {
    const ring = buildRing(t);
    ensureCollectionKeys(ring.path, ring.vaultId, { recoveryKey: ring.recovery }, 'me', ['me/notes']);
    const original = Buffer.from('TEST ONLY redacted original bytes');
    const before = decode(ring.path, ring.vaultId, ring.recovery);
    const keyBefore = tombstoneKey(before);
    const tombstone = crypto.createHmac('sha256', keyBefore).update(original).digest('hex');
    let recovery = ring.recovery;
    for (const round of [1, 2]) {
      recovery = rekey(t, ring, recovery).recovery;
      const after = decode(ring.path, ring.vaultId, recovery);
      assert.notDeepEqual(after.masterKey, before.masterKey, `round ${round}: the master key rotated`);
      const keyAfter = tombstoneKey(after);
      assert.deepEqual(keyAfter, keyBefore, `round ${round}: the tombstone key did not rotate`);
      assert.equal(crypto.createHmac('sha256', keyAfter).update(original).digest('hex'), tombstone,
        `round ${round}: a tombstone made before the rekeys matches`);
      keyAfter.fill(0);
    }
    keyBefore.fill(0);
  });

test('A-53 / A-48 lineage: after two rekeys erasureKeyIds returns all 3 IDs and one publish destroys them all', t => {
  const ring = buildRing(t);
  // Several collections, so a bug that relies on the sort order of the IDs cannot pass by luck.
  const names = ['me/a', 'me/b', 'me/c', 'me/d'];
  const first = ensureCollectionKeys(ring.path, ring.vaultId, { recoveryKey: ring.recovery }, 'me', names);
  const lineage = new Map(names.map(name => [name, [first.keyIds.get(name)]]));
  let recovery = ring.recovery;
  for (const round of [1, 2]) {
    const result = rekey(t, ring, recovery);
    recovery = result.recovery;
    for (const ids of lineage.values()) ids.push(result.collectionIds.get(ids.at(-1)));
    assert.ok([...lineage.values()].every(ids => ids.at(-1)), `round ${round}: every collection rotates`);
  }
  const unlocked = decode(ring.path, ring.vaultId, recovery);
  for (const [name, ids] of lineage) {
    assert.equal(new Set(ids).size, 3, `${name}: three distinct IDs`);
    for (const id of ids) assert.equal(unlocked.collectionLabels.get(id), name, `${name}: one label on every entry`);
    assert.deepEqual(erasureKeyIds(unlocked, { profile: 'me', collection: name }), [...ids].sort(), name);
    assert.equal(erasureEventKeyId(unlocked, { profile: 'me', collection: name }), ids.at(-1),
      `${name}: the event names the current ID`);
    assert.equal(collectionKeyId(unlocked, 'me', name), ids.at(-1));
  }

  const before = JSON.parse(readFileSync(ring.path, 'utf8'));
  const erased = destroyErasureKeys(ring.path, ring.vaultId, { recoveryKey: recovery }, { profile: 'me', collection: 'me/b' });
  assert.deepEqual(erased.keyIds, [...lineage.get('me/b')].sort());
  assert.equal(erased.destroyed, 3, 'all three in one call');
  assert.equal(erased.version, before.version + 1, 'one publish');
  const after = decode(ring.path, ring.vaultId, recovery);
  for (const id of lineage.get('me/b')) {
    assert.equal(entryOf(after, id).state, 'destroyed');
    assert.throws(() => after.collectionEncryptionKey(id), { code: 'ERASED' });
  }
  for (const name of ['me/a', 'me/c', 'me/d']) {
    for (const id of lineage.get(name)) {
      assert.deepEqual(entryOf(after, id), before.keys.find(entry => entry.key_id === id),
        `${name}: another collection of the same profile is untouched`);
    }
  }
  const again = destroyErasureKeys(ring.path, ring.vaultId, { recoveryKey: recovery }, { profile: 'me', collection: 'me/b' });
  assert.equal(again.destroyed, 0, 'a repeated erasure writes nothing');
  assert.throws(() => ensureCollectionKeys(ring.path, ring.vaultId, { recoveryKey: recovery }, 'me', ['me/b']),
    { code: 'ERASED' }, 'the erased name gets no new key');

  // After a further rekey the erased lineage stays destroyed and gets no new entry. The erased set from the vault's
  // `key.destroyed` events (A-48 `erased`) still refuses the name. (Without `erased`, the keyring alone no longer
  // refuses it, because the name's A-41 ID under the new MK is absent: reported for P-2c1b, not asserted here.)
  const rotated = rekey(t, ring, recovery);
  const latest = decode(ring.path, ring.vaultId, rotated.recovery);
  for (const id of lineage.get('me/b')) assert.equal(entryOf(latest, id).state, 'destroyed');
  assert.equal(entryOf(latest, expectedId(latest.masterKey, ring.vaultId, first.profileKeyId, 'me/b')), undefined);
  assert.throws(() => ensureCollectionKeys(ring.path, ring.vaultId, { recoveryKey: rotated.recovery }, 'me', ['me/b'],
    { collections: new Set(['me/b']) }), { code: 'ERASED' });
  assert.throws(() => collectionKeyId(latest, 'me', 'me/b', { collections: new Set(['me/b']) }), { code: 'ERASED' });
});

test('R36-2 (r2 blocker 1): recordedKeyId never destroys another active collection in the same profile', t => {
  const ring = buildRing(t);
  const credential = { recoveryKey: ring.recovery };
  const made = ensureCollectionKeys(ring.path, ring.vaultId, credential, 'me', ['me/victim', 'me/other']);
  const P = made.profileKeyId;
  const otherId = made.keyIds.get('me/other');
  const target = { profile: 'me', collection: 'me/victim' };

  // Remove me/victim so only me/other is active; passing otherId as recordedKeyId must still refuse unknown-target.
  const before = decode(ring.path, ring.vaultId, ring.recovery);
  const withoutVictim = before.keyring.keys
    .filter(entry => entry.key_id !== made.keyIds.get('me/victim'))
    .map(entry => ({
      key_id: entry.key_id, kind: entry.kind, parent: entry.parent, state: entry.state, created_at: entry.created_at,
      key: before.keys.get(entry.key_id),
      label: entry.kind === 'profile' ? before.labels.get(entry.key_id) : before.collectionLabels.get(entry.key_id),
    }));
  writeFileSync(ring.path, withFakeKdf(t, () => encodeKeyring({
    vaultId: ring.vaultId, version: 2, masterKey: before.masterKey, entries: withoutVictim,
  }, PASSPHRASE, ring.recovery)));

  const u = decode(ring.path, ring.vaultId, ring.recovery);
  assert.throws(() => erasureKeyIds(u, target, otherId), { code: 'ERASE_NOT_ALLOWED', reason: 'unknown-target' });
  const bytes = readFileSync(ring.path);
  assert.throws(() => destroyErasureKeys(ring.path, ring.vaultId, credential, target, otherId), { reason: 'unknown-target' });
  assert.deepEqual(readFileSync(ring.path), bytes, 'keyring unchanged');
  assert.equal(entryOf(decode(ring.path, ring.vaultId, ring.recovery), otherId).state, 'active');

  // With a historical me/victim key, only that historical key is destroyed; me/other stays active.
  const historical = 'fd'.repeat(16);
  writeFileSync(ring.path, withFakeKdf(t, () => encodeKeyring({
    vaultId: ring.vaultId, version: 3, masterKey: before.masterKey,
    entries: [...withoutVictim, {
      key_id: historical, kind: 'collection', parent: P, state: 'active', created_at: CREATED,
      key: Buffer.alloc(32, 6), label: 'me/victim',
    }],
  }, PASSPHRASE, ring.recovery)));
  assert.deepEqual(erasureKeyIds(decode(ring.path, ring.vaultId, ring.recovery), target, otherId), [historical]);
  const erased = destroyErasureKeys(ring.path, ring.vaultId, credential, target, otherId);
  assert.deepEqual([erased.keyIds, erased.destroyed], [[historical], 1]);
  const after = decode(ring.path, ring.vaultId, ring.recovery);
  assert.equal(entryOf(after, historical).state, 'destroyed');
  assert.equal(entryOf(after, otherId).state, 'active');
  assert.deepEqual(after.keys.get(otherId), before.keys.get(otherId));
});

test('R36-2 (r2 blocker 2): recordedKeyId never destroys active keys in another profile', t => {
  const ring = buildRing(t);
  const credential = { recoveryKey: ring.recovery };
  const made = ensureCollectionKeys(ring.path, ring.vaultId, credential, 'me', ['me/other']);
  const meProfileId = made.profileKeyId;
  const otherId = made.keyIds.get('me/other');
  const bytes = readFileSync(ring.path);
  const u = decode(ring.path, ring.vaultId, ring.recovery);

  assert.throws(() => erasureKeyIds(u, { profile: 'gone' }, meProfileId), { reason: 'unknown-target' });
  assert.throws(() => destroyErasureKeys(ring.path, ring.vaultId, credential, { profile: 'gone' }, meProfileId),
    { reason: 'unknown-target' });
  assert.throws(() => erasureKeyIds(u, { profile: 'gone', collection: 'gone/x' }, otherId), { reason: 'unknown-target' });
  assert.throws(() => destroyErasureKeys(ring.path, ring.vaultId, credential, { profile: 'gone', collection: 'gone/x' }, otherId),
    { reason: 'unknown-target' });
  assert.deepEqual(readFileSync(ring.path), bytes, 'no active key in me was touched');
});

// ---------------------------------------------------------------------------------------------------------------
// P-2c2a (A-55): collection key generations across erasure lineage and rekeyAll.

/** The A-55 generation rule, written out independently (g = 0 is the pinned A-41 input). */
const expectedGenerationId = (masterKey, vaultId, profileKeyId, name, generation) =>
  expectedId(masterKey, vaultId, profileKeyId, generation === 0 ? name : `${name}\n${generation}`);

/** One full collection rekey (begin, finish) of `name`; returns the new generation's ID. */
function rotate(path, vaultId, credential, name) {
  const begun = beginCollectionRekey(path, vaultId, credential, 'me', name);
  assert.equal(begun.resumed, false);
  assert.equal(finishCollectionRekey(path, vaultId, credential, 'me', name).destroyed, begun.oldKeyIds.length);
  return begun.newKeyId;
}

test('A-55 erase after two rotations destroys generations 0..2; historical lineage of a later rekey as today', t => {
  const ring = buildRing(t);
  const credential = { recoveryKey: ring.recovery };
  const first = ensureCollectionKeys(ring.path, ring.vaultId, credential, 'me', ['me/a', 'me/b']);
  const P = first.profileKeyId;
  const g0 = first.keyIds.get('me/b');
  const g1 = rotate(ring.path, ring.vaultId, credential, 'me/b');
  const g2 = rotate(ring.path, ring.vaultId, credential, 'me/b');
  const unlocked = decode(ring.path, ring.vaultId, ring.recovery);
  assert.deepEqual([g0, g1, g2], [0, 1, 2].map(g => expectedGenerationId(unlocked.masterKey, ring.vaultId, P, 'me/b', g)));
  assert.deepEqual(collectionGenerations(unlocked, 'me', 'me/b'), { current: 2, currentKeyId: g2, activeBelow: [] });
  assert.deepEqual([g0, g1, g2].map(id => entryOf(unlocked, id).state), ['destroyed', 'destroyed', 'active']);
  const target = { profile: 'me', collection: 'me/b' };
  const lineage = [g0, g1, g2].sort();
  assert.deepEqual(erasureKeyIds(unlocked, target), lineage, 'every generation');
  assert.equal(erasureEventKeyId(unlocked, target), g2, 'the event names the current generation');

  // A later `rekey --all` keeps g2 as an active historical key; the erase destroys it and the new generation 0.
  const rekeyed = rekey(t, ring, ring.recovery);
  const fresh = rekeyed.collectionIds.get(g2);
  const after = decode(ring.path, ring.vaultId, rekeyed.recovery);
  assert.deepEqual(erasureKeyIds(after, target), [g2, fresh].sort(), 'historical lineage as today (A-53)');
  const erased = destroyErasureKeys(ring.path, ring.vaultId, { recoveryKey: rekeyed.recovery }, target, fresh);
  assert.deepEqual([erased.keyIds, erased.destroyed], [[g2, fresh].sort(), 2], 'one publish');
  const latest = decode(ring.path, ring.vaultId, rekeyed.recovery);
  for (const id of [g0, g1, g2, fresh]) assert.equal(entryOf(latest, id).state, 'destroyed');
  assert.equal(entryOf(latest, rekeyed.collectionIds.get(first.keyIds.get('me/a'))).state, 'active', 'me/a untouched');
  assert.throws(() => ensureCollectionKeys(ring.path, ring.vaultId, { recoveryKey: rekeyed.recovery }, 'me', ['me/b']),
    { code: 'ERASED' });
  assert.throws(() => beginCollectionRekey(ring.path, ring.vaultId, { recoveryKey: rekeyed.recovery }, 'me', 'me/b'),
    { code: 'ERASED' });
});

test('A-55 fix r2 (R2-2): a direct erase after two collection rotations destroys generations 0..2', t => {
  const ring = buildRing(t);
  const credential = { recoveryKey: ring.recovery };
  const made = ensureCollectionKeys(ring.path, ring.vaultId, credential, 'me', ['me/a', 'me/b']);
  const g0 = made.keyIds.get('me/b');
  const g1 = rotate(ring.path, ring.vaultId, credential, 'me/b');
  const g2 = rotate(ring.path, ring.vaultId, credential, 'me/b');
  const target = { profile: 'me', collection: 'me/b' };
  const before = decode(ring.path, ring.vaultId, ring.recovery);
  assert.equal(erasureEventKeyId(before, target), g2, 'the event names the current generation');
  const erased = destroyErasureKeys(ring.path, ring.vaultId, credential, target, g2);
  assert.deepEqual(erased.keyIds, [g0, g1, g2].sort(), 'every generation is listed');
  assert.equal(erased.destroyed, 1, 'only g2 was still active');
  assert.equal(erased.version, before.keyring.version + 1, 'one publish');
  const after = decode(ring.path, ring.vaultId, ring.recovery);
  for (const id of [g0, g1, g2]) {
    assert.equal(entryOf(after, id).state, 'destroyed');
    assert.equal(after.keys.has(id), false, 'no key of any generation is left in the unlocked key map');
  }
  assert.equal(after.keys.has(made.keyIds.get('me/a')), true, 'me/a untouched');
  assert.throws(() => collectionKeyId(after, 'me', 'me/b'), { code: 'ERASED' });
});

test('A-55 erase while a collection rekey is in progress destroys both generations', t => {
  const ring = buildRing(t);
  const credential = { recoveryKey: ring.recovery };
  const { keyIds } = ensureCollectionKeys(ring.path, ring.vaultId, credential, 'me', ['me/b']);
  const { newKeyId: g1 } = beginCollectionRekey(ring.path, ring.vaultId, credential, 'me', 'me/b');
  const target = { profile: 'me', collection: 'me/b' };
  assert.equal(erasureEventKeyId(decode(ring.path, ring.vaultId, ring.recovery), target), g1);
  const erased = destroyErasureKeys(ring.path, ring.vaultId, credential, target, g1);
  assert.deepEqual([erased.keyIds, erased.destroyed], [[keyIds.get('me/b'), g1].sort(), 2]);
  assert.throws(() => finishCollectionRekey(ring.path, ring.vaultId, credential, 'me', 'me/b'), { code: 'ERASED' });
});

test('A-55 rekeyAll after a rotation: the name maps to one new generation 0; old entries stay historical', t => {
  const ring = buildRing(t);
  const made = ensureCollectionKeys(ring.path, ring.vaultId, { recoveryKey: ring.recovery }, 'me', ['me/a', 'me/b']);
  const P = made.profileKeyId;
  const g0 = made.keyIds.get('me/b');
  const g1 = rotate(ring.path, ring.vaultId, { recoveryKey: ring.recovery }, 'me/b');
  const rekeyed = rekey(t, ring, ring.recovery);
  const credential = { recoveryKey: rekeyed.recovery };
  const after = decode(ring.path, ring.vaultId, rekeyed.recovery);
  const fresh = expectedId(after.masterKey, ring.vaultId, P, 'me/b');
  assert.equal(rekeyed.collectionIds.get(g1), fresh, 'the current generation rotates to generation 0 under the new MK');
  assert.equal(rekeyed.collectionIds.has(g0), false, 'the destroyed generation is not rotated');
  assert.deepEqual(activeCollections(after).filter(entry => after.collectionLabels.get(entry.key_id) === 'me/b')
    .map(entry => entry.key_id).sort(), [g1, fresh].sort(), 'ONE new entry; generation 1 retained with its label');
  assert.equal(entryOf(after, g0).state, 'destroyed', 'the destroyed generation stays destroyed');
  assert.deepEqual(collectionGenerations(after, 'me', 'me/b'), { current: 0, currentKeyId: fresh, activeBelow: [] });
  // Import-style resolve (the CLI's lineageKeyIdsOf): the current key first, then the active historical lineage.
  assert.equal(collectionKeyId(after, 'me', 'me/b'), fresh);
  assert.deepEqual(erasureKeyIds(after, { profile: 'me', collection: 'me/b' }).filter(id => after.keys.has(id)).sort(),
    [g1, fresh].sort());
  const ensured = ensureCollectionKeys(ring.path, ring.vaultId, credential, 'me', ['me/a', 'me/b']);
  assert.equal(ensured.created, 0);
  assert.equal(ensured.keyIds.get('me/b'), fresh);
  // A new collection rekey starts again from generation 0 under the new MK; its source set includes generation 1.
  const next = beginCollectionRekey(ring.path, ring.vaultId, credential, 'me', 'me/b');
  assert.deepEqual(next, { oldKeyIds: [g1, fresh].sort(), resumed: false,
    newKeyId: expectedGenerationId(after.masterKey, ring.vaultId, P, 'me/b', 1) });
});

test('A-55 amendment: after rekeyAll, begin returns the whole active lineage and finish destroys it; others untouched',
  t => {
    const ring = buildRing(t);
    const made = ensureCollectionKeys(ring.path, ring.vaultId, { recoveryKey: ring.recovery }, 'me', ['me/a', 'me/b']);
    const P = made.profileKeyId;
    const historicalB = made.keyIds.get('me/b');
    const rekeyed = rekey(t, ring, ring.recovery);
    const credential = { recoveryKey: rekeyed.recovery };
    const g0 = rekeyed.collectionIds.get(historicalB);
    const before = decode(ring.path, ring.vaultId, rekeyed.recovery);
    const othersBefore = before.keyring.keys.filter(entry => before.collectionLabels.get(entry.key_id) !== 'me/b');

    const begun = beginCollectionRekey(ring.path, ring.vaultId, credential, 'me', 'me/b');
    const g1 = expectedGenerationId(before.masterKey, ring.vaultId, P, 'me/b', 1);
    assert.deepEqual(begun, { oldKeyIds: [historicalB, g0].sort(), newKeyId: g1, resumed: false },
      'the source set: generation 0 and the historical key of the earlier rekey --all');
    const resumed = beginCollectionRekey(ring.path, ring.vaultId, credential, 'me', 'me/b');
    assert.deepEqual(resumed, { ...begun, resumed: true }, 'resume returns the same source set');

    const version = JSON.parse(readFileSync(ring.path, 'utf8')).version;
    const finished = finishCollectionRekey(ring.path, ring.vaultId, credential, 'me', 'me/b');
    assert.deepEqual(finished, { keyIds: begun.oldKeyIds, destroyed: 2, version: version + 1 }, 'one publish');
    const after = decode(ring.path, ring.vaultId, rekeyed.recovery);
    for (const id of [historicalB, g0]) assert.equal(entryOf(after, id).state, 'destroyed');
    assert.deepEqual(activeCollections(after).filter(entry => after.collectionLabels.get(entry.key_id) === 'me/b')
      .map(entry => entry.key_id), [g1], 'exactly one active key: the current generation');
    assert.equal(collectionKeyId(after, 'me', 'me/b'), g1, 'not erased');
    assert.deepEqual(collectionGenerations(after, 'me', 'me/b'), { current: 1, currentKeyId: g1, activeBelow: [] });
    assert.equal(ensureCollectionKeys(ring.path, ring.vaultId, credential, 'me', ['me/b']).created, 0);

    // Every other collection (me/a current and historical, the marker current and historical) is untouched.
    for (const entry of othersBefore.filter(candidate => candidate.kind === 'collection')) {
      assert.deepEqual(entryOf(after, entry.key_id), entry, `${before.collectionLabels.get(entry.key_id)} untouched`);
    }
    assert.ok(othersBefore.some(entry => entry.key_id === made.keyIds.get('me/a') && entry.state === 'active'),
      'the fixture holds an active historical key of me/a');

    const bytes = readFileSync(ring.path);
    assert.deepEqual(finishCollectionRekey(ring.path, ring.vaultId, credential, 'me', 'me/b'),
      { keyIds: [], destroyed: 0, version: version + 1 });
    assert.deepEqual(readFileSync(ring.path), bytes, 'a repeated finish writes nothing');
  });

test('A-55 amendment: finish without begin never destroys a historical key (not in progress: no write)', t => {
  const ring = buildRing(t);
  const made = ensureCollectionKeys(ring.path, ring.vaultId, { recoveryKey: ring.recovery }, 'me', ['me/b']);
  const rekeyed = rekey(t, ring, ring.recovery);
  const bytes = readFileSync(ring.path);
  const result = finishCollectionRekey(ring.path, ring.vaultId, { recoveryKey: rekeyed.recovery }, 'me', 'me/b');
  assert.deepEqual([result.keyIds, result.destroyed], [[], 0]);
  assert.deepEqual(readFileSync(ring.path), bytes);
  assert.equal(entryOf(decode(ring.path, ring.vaultId, rekeyed.recovery), made.keyIds.get('me/b')).state, 'active');
});

test('A-55 rekeyAll refuses (KEY, nothing written) while a collection rekey is in progress; after finish it runs', t => {
  const ring = buildRing(t);
  ensureCollectionKeys(ring.path, ring.vaultId, { recoveryKey: ring.recovery }, 'me', ['me/a']);
  beginCollectionRekey(ring.path, ring.vaultId, { recoveryKey: ring.recovery }, 'me', 'me/a');
  const bytes = readFileSync(ring.path);
  assert.throws(() => rekey(t, ring, ring.recovery), { code: 'KEY' });
  assert.deepEqual(readFileSync(ring.path), bytes, 'nothing written');
  finishCollectionRekey(ring.path, ring.vaultId, { recoveryKey: ring.recovery }, 'me', 'me/a');
  const rekeyed = rekey(t, ring, ring.recovery);
  const after = decode(ring.path, ring.vaultId, rekeyed.recovery);
  assert.equal(collectionGenerations(after, 'me', 'me/a').current, 0);
});
