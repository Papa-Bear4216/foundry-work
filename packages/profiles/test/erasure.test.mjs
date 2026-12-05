// TEST ONLY: P-2a (A-48) erasure tests for `foundry-profiles`. Imported from `profiles.test.mjs` (the package test
// script lists its files explicitly). Every label, name and passphrase here is synthetic.
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempDisposableSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  createVault, decodeKeyring, decodeRecoveryKey, ensureCollectionKeys, erasureKeyIds, openVaultReplay, rekeyAll, verifyVault,
} from 'vault';
import {
  addProfile,
  addSensitivityRule,
  erasedTargetsOf,
  eraseTarget,
  erasureStatus,
  listProfiles,
  loadVaultProfileState,
  recordConsent,
} from '../dist/index.js';

const PASSPHRASE = 'TEST ONLY erasure suite passphrase';
const DATA_A = 'partner/test-source/2023';
const DATA_B = 'partner/test-source/2024';

function erasureVault(t) {
  const temp = mkdtempDisposableSync(join(tmpdir(), 'foundry-erasure-'));
  t.after(() => temp.remove());
  const vaultDir = join(temp.path, 'vault');
  const created = createVault(vaultDir, { passphrase: PASSPHRASE });
  const credential = { recoveryKey: decodeRecoveryKey(created.recoveryKey) };
  const keyringPath = join(vaultDir, 'keyring', 'keyring.json');
  addProfile(vaultDir, credential, { profile: 'me', displayName: 'TEST ONLY Owner' });
  addProfile(vaultDir, credential, {
    profile: 'partner',
    displayName: 'TEST ONLY Partner Label',
    sensitivityRules: [{ id: 'partner-rule', tier: 'private', keyword: 'test-only-partner-keyword' }],
  });
  recordConsent(vaultDir, credential, { profile: 'partner', basis: 'exported-by-them' });
  ensureCollectionKeys(keyringPath, created.vaultId, credential, 'partner', [DATA_A, DATA_B]);
  return { vaultDir, vaultId: created.vaultId, credential, keyringPath };
}

/** A stand-in for the index package's rebuild path: it records a generation that covers every event so far. */
function fakeIndex(vault, { failBeforePublish = false } = {}) {
  let generation;
  const calls = { rebuild: 0 };
  return {
    calls,
    generation: () => generation,
    rebuild() {
      calls.rebuild++;
      if (failBeforePublish) throw new Error('TEST ONLY crash before the index publish');
      generation = { active: null, staged: null, retiring: null, lastSeq: loadVaultProfileState(vault.vaultDir, vault.credential).lastEventSeq };
      generation.active = 'a'.repeat(32);
      // R26-3: like the index, the stand-in records the keys destroyed when its build started.
      generation.destroyedKeys = keyStates(vault).filter(line => line.endsWith(':destroyed')).map(line => line.split(':')[0]).sort();
    },
    // R26-2: the step-3 port decides under the index writer lock; this stand-in has no lock to take.
    ensure(isCurrent) {
      if (isCurrent(generation)) return false;
      this.rebuild();
      return true;
    },
  };
}

function keyStates(vault) {
  const unlocked = decodeKeyring(readFileSync(vault.keyringPath), vault.credential, vault.vaultId);
  try {
    return unlocked.keyring.keys.filter(entry => entry.kind !== 'index')
      .map(entry => `${entry.key_id}:${entry.kind}:${entry.state}`).sort();
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
}

function keyIdsFor(vault, profile) {
  const unlocked = decodeKeyring(readFileSync(vault.keyringPath), vault.credential, vault.vaultId);
  try {
    const p = unlocked.keyring.keys.find(entry => entry.kind === 'profile' && unlocked.labels.get(entry.key_id) === profile);
    return p ? [p.key_id, ...unlocked.keyring.keys.filter(entry => entry.parent === p.key_id).map(entry => entry.key_id)] : [];
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
}

function destroyedEvents(vault) {
  const source = openVaultReplay(vault.vaultDir, vault.credential);
  try {
    return [...source.replay({ withdrawalsOnly: true })]
      .filter(entry => entry.type === 'event' && entry.event.kind === 'key.destroyed')
      .map(entry => ({ profile: entry.event.profile, collection: entry.event.collection, body: entry.event.body }));
  } finally {
    source.close();
  }
}

test('P-2a eraseTarget (collection): event body { collection } only, that key destroyed, index rebuilt; a rerun is a no-op', t => {
  const vault = erasureVault(t);
  const index = fakeIndex(vault);
  const [dataA] = (() => {
    const unlocked = decodeKeyring(readFileSync(vault.keyringPath), vault.credential, vault.vaultId);
    try {
      return [unlocked.keyring.keys.filter(entry => entry.kind === 'collection' && entry.state === 'active').length];
    } finally {
      unlocked.masterKey.fill(0);
    }
  })();
  assert.ok(dataA > 0);
  const [dataAKey] = (() => {
    const unlocked = decodeKeyring(readFileSync(vault.keyringPath), vault.credential, vault.vaultId);
    try {
      return erasureKeyIds(unlocked, { profile: 'partner', collection: DATA_A });
    } finally {
      unlocked.masterKey.fill(0);
    }
  })();
  const result = eraseTarget(vault.vaultDir, vault.credential, { profile: 'partner', collection: DATA_A }, { index });
  assert.deepEqual([result.appendedEvent, result.keysDestroyed, result.rebuiltIndex], [true, 1, true]);
  assert.deepEqual([result.hidden, result.removedFromIndex], [true, true]);
  assert.deepEqual(result.keyDestroyed, { onCopies: 1, ofCopies: 1, stillHolding: [] });
  // R26-5: the body also names the destroyed collection key.
  assert.deepEqual(destroyedEvents(vault), [{ profile: 'me', collection: 'system', body: { collection: DATA_A, key_id: dataAKey } }]);
  const state = loadVaultProfileState(vault.vaultDir, vault.credential);
  assert.deepEqual([...state.erasedCollections], [DATA_A]);
  assert.deepEqual([...state.erasedProfiles], []);
  assert.equal(state.profiles.get('partner')?.displayName, 'TEST ONLY Partner Label', 'the profile survives');
  assert.ok(state.sensitivityRules.some(rule => rule.id === 'partner-rule'), 'scoped rules survive');
  // A rerun: no second event, nothing destroyed, no rebuild.
  const keys = keyStates(vault);
  const again = eraseTarget(vault.vaultDir, vault.credential, { profile: 'partner', collection: DATA_A }, { index });
  assert.deepEqual([again.appendedEvent, again.keysDestroyed, again.rebuiltIndex], [false, 0, false]);
  assert.equal(destroyedEvents(vault).length, 1, 'no duplicate event');
  assert.deepEqual(keyStates(vault), keys);
  assert.equal(index.calls.rebuild, 1);
  // The erased collection is refused; another collection of the profile still gets a key.
  const erased = erasedTargetsOf(loadVaultProfileState(vault.vaultDir, vault.credential));
  assert.throws(() => ensureCollectionKeys(vault.keyringPath, vault.vaultId, vault.credential, 'partner', [DATA_A], erased), { code: 'ERASED' });
  assert.equal(ensureCollectionKeys(vault.keyringPath, vault.vaultId, vault.credential, 'partner', ['partner/test-source/2025'], erased).created, 1);
  verifyVault(vault.vaultDir);
});

test('P-2a eraseTarget (profile): body { profile }; profile key and all its collection keys destroyed; child can be added, partner cannot', t => {
  const vault = erasureVault(t);
  const index = fakeIndex(vault);
  const ids = keyIdsFor(vault, 'partner');
  assert.ok(ids.length >= 4, 'profile + marker + system + two data collections');
  const result = eraseTarget(vault.vaultDir, vault.credential, { profile: 'partner' }, { index });
  assert.equal(result.keysDestroyed, ids.length);
  // R26-5: the body also names the destroyed profile key (keyIdsFor lists the profile key first).
  assert.deepEqual(destroyedEvents(vault), [{ profile: 'me', collection: 'system', body: { profile: 'partner', key_id: ids[0] } }]);
  const states = keyStates(vault);
  for (const id of ids) assert.ok(states.some(line => line.startsWith(`${id}:`) && line.endsWith(':destroyed')));
  const listed = listProfiles(vault.vaultDir, vault.credential);
  assert.equal(listed.profiles.some(profile => profile.profile === 'partner'), false, 'the display name is gone');
  const state = loadVaultProfileState(vault.vaultDir, vault.credential);
  assert.equal(state.sensitivityRules.some(rule => rule.id === 'partner-rule'), false, 'scoped rules are gone');
  assert.equal(state.profiles.get('me')?.displayName, 'TEST ONLY Owner');
  // Erased-label rule: a new label works, the erased one stays refused.
  addProfile(vault.vaultDir, vault.credential, { profile: 'child', displayName: 'TEST ONLY Child' });
  assert.throws(() => addProfile(vault.vaultDir, vault.credential, { profile: 'partner', displayName: 'TEST ONLY Again' }),
    { name: 'VaultFormatError', code: 'ERASED' });
  assert.throws(() => addSensitivityRule(vault.vaultDir, vault.credential, { id: 'again', tier: 'private', profile: 'partner', keyword: 'test-only' }),
    { code: 'ERASED' });
  const again = eraseTarget(vault.vaultDir, vault.credential, { profile: 'partner' }, { index });
  assert.deepEqual([again.appendedEvent, again.keysDestroyed, again.rebuiltIndex, again.hidden, again.removedFromIndex],
    [false, 0, false, true, true]);
  verifyVault(vault.vaultDir);
});

test('P-2a refusals: me, a foreign collection and an unknown target write nothing', t => {
  const vault = erasureVault(t);
  const index = fakeIndex(vault);
  const before = loadVaultProfileState(vault.vaultDir, vault.credential).lastEventSeq;
  const keys = keyStates(vault);
  for (const [target, code] of [
    [{ profile: 'me' }, 'ERASE_NOT_ALLOWED'],
    // R26-6: `partner/system` is an ordinary data collection name; this vault has none, so it is an unknown target.
    [{ profile: 'partner', collection: 'partner/system' }, 'ERASE_NOT_ALLOWED'],
    [{ profile: 'child' }, 'ERASE_NOT_ALLOWED'],
    [{ profile: 'partner', collection: 'partner/test-source/1999' }, 'ERASE_NOT_ALLOWED'],
    [{ profile: 'partner', collection: 'me/test-source/2024' }, 'INVALID_COLLECTION'],
    [{ profile: 'nobody' }, 'INVALID_PROFILE'],
  ]) {
    assert.throws(() => eraseTarget(vault.vaultDir, vault.credential, target, { index }), { code }, JSON.stringify(target));
  }
  assert.throws(() => eraseTarget(vault.vaultDir, vault.credential, { profile: 'me' }, { index }), { reason: 'owner-profile' });
  assert.throws(() => eraseTarget(vault.vaultDir, vault.credential, { profile: 'child' }, { index }), { reason: 'unknown-target' });
  assert.throws(() => eraseTarget(vault.vaultDir, vault.credential, { profile: 'partner', collection: 'partner/system' }, { index }),
    { reason: 'unknown-target' });
  assert.throws(() => erasureStatus(vault.vaultDir, vault.credential, { profile: 'child' }, { index }), { reason: 'unknown-target' });
  assert.equal(loadVaultProfileState(vault.vaultDir, vault.credential).lastEventSeq, before, 'no event appended');
  assert.deepEqual(keyStates(vault), keys, 'no key changed');
  assert.equal(index.calls.rebuild, 0);
});

for (const target of [{ profile: 'partner' }, { profile: 'partner', collection: DATA_A }]) {
  const label = target.collection ? 'collection' : 'profile';

  test(`P-2a crash after step 1 (${label}): hidden, refused ERASED with no new key, status 0 of M; the rerun equals an uninterrupted run`, t => {
    const vault = erasureVault(t);
    const index = fakeIndex(vault);
    const crash = point => { if (point === 'after-event') throw new Error('TEST ONLY crash after step 1'); };
    assert.throws(() => eraseTarget(vault.vaultDir, vault.credential, target, { index, checkpoint: crash }), /after step 1/u);
    const copies = [{ label: 'TEST ONLY copy', keyringVersion: null }];
    const status = erasureStatus(vault.vaultDir, vault.credential, target, { index, copies });
    assert.deepEqual([status.hidden, status.removedFromIndex], [true, false]);
    assert.deepEqual(status.keyDestroyed, { onCopies: 0, ofCopies: 2, stillHolding: ['TEST ONLY copy'] });
    // The keys are still active, but the importer path refuses the target and creates no key.
    const keysInWindow = keyStates(vault);
    assert.ok(keyIdsFor(vault, 'partner').length > 0, 'keys still active in the window');
    const erased = erasedTargetsOf(loadVaultProfileState(vault.vaultDir, vault.credential));
    const name = target.collection ?? 'partner/test-source/2025';
    assert.throws(() => ensureCollectionKeys(vault.keyringPath, vault.vaultId, vault.credential, 'partner', [name], erased), { code: 'ERASED' });
    assert.deepEqual(keyStates(vault), keysInWindow, 'no key created');
    // Resume.
    const resumed = eraseTarget(vault.vaultDir, vault.credential, target, { index, copies });
    assert.deepEqual([resumed.appendedEvent, resumed.rebuiltIndex, resumed.hidden, resumed.removedFromIndex], [false, true, true, true]);
    assert.ok(resumed.keysDestroyed > 0);
    // Compare the derived state with an uninterrupted run on a second vault.
    const other = erasureVault(t);
    eraseTarget(other.vaultDir, other.credential, target, { index: fakeIndex(other) });
    // R26-5: the key IDs differ between the two vaults; each event names a key that its own vault destroyed.
    const shape = vault_ => destroyedEvents(vault_).map(event => ({ ...event, body: { ...event.body, key_id: 'KEY' } }));
    assert.deepEqual(shape(vault), shape(other));
    for (const vault_ of [vault, other]) {
      for (const event of destroyedEvents(vault_)) {
        assert.ok(keyStates(vault_).includes(`${event.body.key_id}:${target.collection ? 'collection' : 'profile'}:destroyed`));
      }
    }
    const destroyedCount = vault_ => keyStates(vault_).filter(line => line.endsWith(':destroyed')).length;
    assert.equal(destroyedCount(vault), destroyedCount(other));
  });
}

test('P-2a crash after step 2 and during step 3: the rerun only rebuilds the index', t => {
  const vault = erasureVault(t);
  const crash = point => { if (point === 'after-keys') throw new Error('TEST ONLY crash after step 2'); };
  const index = fakeIndex(vault);
  assert.throws(() => eraseTarget(vault.vaultDir, vault.credential, { profile: 'partner' }, { index, checkpoint: crash }), /after step 2/u);
  let status = erasureStatus(vault.vaultDir, vault.credential, { profile: 'partner' }, { index });
  assert.deepEqual([status.hidden, status.removedFromIndex, status.keyDestroyed.onCopies], [true, false, 1]);
  // Step 3 started, crashed before its publish.
  const failing = fakeIndex(vault, { failBeforePublish: true });
  assert.throws(() => eraseTarget(vault.vaultDir, vault.credential, { profile: 'partner' }, { index: failing }), /before the index publish/u);
  status = erasureStatus(vault.vaultDir, vault.credential, { profile: 'partner' }, { index: failing });
  assert.equal(status.removedFromIndex, false);
  const keys = keyStates(vault);
  const resumed = eraseTarget(vault.vaultDir, vault.credential, { profile: 'partner' }, { index });
  assert.deepEqual([resumed.appendedEvent, resumed.keysDestroyed, resumed.rebuiltIndex, resumed.removedFromIndex], [false, 0, true, true]);
  assert.deepEqual(keyStates(vault), keys);
  assert.equal(destroyedEvents(vault).length, 1);
});

test('P-2a erasureStatus: M = 1 + copies; a copy counts only with the digest of the current working keyring', t => {
  const vault = erasureVault(t);
  const index = fakeIndex(vault);
  eraseTarget(vault.vaultDir, vault.credential, { profile: 'partner', collection: DATA_B }, { index });
  // R27-1 (replaces the R26-4 version and seal-time rule): the copy's recorded keyring digest must equal the digest of
  // the working keyring bytes.
  const digest = createHash('sha256').update(readFileSync(vault.keyringPath)).digest('hex');
  const copies = [
    { label: 'TEST ONLY current', keyringSha256: digest },
    { label: 'TEST ONLY older', keyringSha256: 'f'.repeat(64) },
    { label: 'TEST ONLY unknown', keyringSha256: null },
  ];
  const status = erasureStatus(vault.vaultDir, vault.credential, { profile: 'partner', collection: DATA_B }, { index, copies });
  assert.deepEqual(status.keyDestroyed, { onCopies: 2, ofCopies: 4, stillHolding: ['TEST ONLY older', 'TEST ONLY unknown'] });
});

/**
 * R36-2: erase DATA_A (the partner profile stays active), then rekey with the vault's erased targets. Returns the
 * vault with the new credential, the key ID the event recorded and a generation rebuilt after the rekey that records
 * that destroyed key (as the index records the keys destroyed when its build starts, R26-3).
 */
function erasedThenRekeyed(t) {
  const vault = erasureVault(t);
  const target = { profile: 'partner', collection: DATA_A };
  eraseTarget(vault.vaultDir, vault.credential, target, { index: fakeIndex(vault) });
  const [{ body }] = destroyedEvents(vault);
  const erased = erasedTargetsOf(loadVaultProfileState(vault.vaultDir, vault.credential));
  const recoveryKey = randomBytes(32); // TEST ONLY
  const { indexKeyId } = rekeyAll(vault.keyringPath, vault.vaultId, { passphrase: PASSPHRASE },
    { passphrase: 'TEST ONLY rekeyed erasure passphrase', recoveryKey, erased });
  const rekeyed = { ...vault, credential: { recoveryKey } };
  const generation = {
    active: indexKeyId, staged: null, retiring: null,
    lastSeq: loadVaultProfileState(rekeyed.vaultDir, rekeyed.credential).lastEventSeq, destroyedKeys: [body.key_id],
  };
  return { vault: rekeyed, target, recorded: body.key_id, generation };
}

test('R36-2: a finished collection erasure stays finished after a rekey (key destroyed, removed from the index)', t => {
  const { vault, target, recorded, generation } = erasedThenRekeyed(t);
  assert.ok(keyStates(vault).includes(`${recorded}:collection:destroyed`), 'the destroyed entry keeps its old ID');
  // erasure.ts keysDestroyed (lines 295-297) and indexCurrent (lines 323-326) pass the event's key_id to listedKeys.
  const status = erasureStatus(vault.vaultDir, vault.credential, target, { index: { generation: () => generation }, copies: [] });
  assert.equal(status.hidden, true);
  assert.equal(status.removedFromIndex, true, 'the rebuilt generation records the destroyed key');
  assert.deepEqual(status.keyDestroyed, { onCopies: 1, ofCopies: 1, stillHolding: [] });
});

test('R36-2: a retry of the erasure after a rekey is a no-op', {
  todo: 'erasure.ts:430 calls destroyErasureKeys without the event key_id (outside the R36-8 edits); see the report',
}, t => {
  const { vault, target, generation } = erasedThenRekeyed(t);
  const keys = keyStates(vault);
  const index = { generation: () => generation, ensure: isCurrent => (isCurrent(generation) ? false : assert.fail('rebuild')) };
  const again = eraseTarget(vault.vaultDir, vault.credential, target, { index });
  assert.deepEqual([again.appendedEvent, again.keysDestroyed, again.rebuiltIndex], [false, 0, false]);
  assert.deepEqual(keyStates(vault), keys);
});
