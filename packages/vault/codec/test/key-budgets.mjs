import assert from 'node:assert/strict';
import { mkdtempDisposableSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { decodeKeyring, encodeKeyring, ensureCollectionKeys } from '../dist/index.js';
import { formatRecoveryKey } from '../dist/recovery.js';
import { measurePeakRss } from './peak-rss.mjs';

// TEST ONLY: use the frozen synthetic hierarchy and production KDF sizes.
const vector = name => readFileSync(new URL('./vectors/' + name, import.meta.url));
const cases = JSON.parse(vector('cases.json'));
const script = fileURLToPath(new URL('./key-probe.mjs', import.meta.url));
const vaultId = cases.metadata.vault_id;
const current = cases.passphrase;
const passphrase = 'TEST ONLY replacement for memory measurement';
const recoveryKey = formatRecoveryKey(Buffer.from(cases.recovery_key, 'hex'));
// A-53: rekeyAll takes the new recovery key from the caller (TEST ONLY synthetic bytes).
const newRecoveryBytes = Buffer.alloc(32, 0x77);
const newRecoveryKey = formatRecoveryKey(newRecoveryBytes);
const initial = vector('ring-p2.json');
const initialVersion = JSON.parse(initial).version;
const recoveryBytes = Buffer.from(cases.recovery_key, 'hex');

const activeCollections = (bytes, recovery) => {
  const unlocked = decodeKeyring(bytes, { recoveryKey: recovery }, vaultId);
  unlocked.masterKey.fill(0);
  for (const key of unlocked.keys.values()) key.fill(0);
  return unlocked.keyring.keys.filter(entry => entry.kind === 'collection' && entry.state === 'active').length;
};

/**
 * R36-5: the rekey fixture. The vector's collection is historical under A-53 (its ID is not an A-41 ID), so a rekey of
 * the vector alone rotates no collection. This copy of `ring-p2.json` is re-encoded at version 1 (p=2 kept, so two
 * publishes fit under the version ceiling) and gets one A-41 labelled collection and its rule marker (TEST ONLY).
 */
function rekeyFixture() {
  using directory = mkdtempDisposableSync(join(tmpdir(), 'vault-key-budget-fixture-'));
  const path = join(directory.path, 'KEYRING.json');
  const unlocked = decodeKeyring(initial, { recoveryKey: recoveryBytes }, vaultId);
  try {
    const entries = unlocked.keyring.keys.map(entry => entry.state === 'destroyed' ? entry : {
      key_id: entry.key_id, kind: entry.kind, parent: entry.parent, state: entry.state, created_at: entry.created_at,
      key: unlocked.keys.get(entry.key_id),
      label: entry.kind === 'profile' ? unlocked.labels.get(entry.key_id)
        : entry.kind === 'collection' ? unlocked.collectionLabels.get(entry.key_id) : undefined,
    });
    writeFileSync(path, encodeKeyring({ vaultId, version: 1, masterKey: unlocked.masterKey, entries, parallelism: 2 },
      current, recoveryBytes));
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
  const ensured = ensureCollectionKeys(path, vaultId, { recoveryKey: recoveryBytes }, 'budget', ['budget/test-only']);
  assert.ok(ensured.created > 0, 'the fixture has an A-41 labelled collection');
  return readFileSync(path);
}
const rekeyInitial = rekeyFixture();
const rekeyVersion = JSON.parse(rekeyInitial).version;

assert.equal(process.versions.node, '24.22.3');
for (const [label, command, input] of [
  ['create (default p=1)', 'create', { passphrase }],
  ['create (p=2)', 'create', { passphrase, parallelism: 2 }],
  ['unlock by passphrase (p=2)', 'unlock-passphrase', { vaultId, passphrase: current }],
  ['unlock by recovery', 'unlock-recovery', { vaultId, recoveryKey }],
  ['passphrase change (p=2)', 'change', { vaultId, current, passphrase }],
  ['passphrase reset with the recovery key (p=2)', 'reset-passphrase', { vaultId, recoveryKey, passphrase }],
  ['rekey all (p=2)', 'rekey', { vaultId, current, passphrase, recoveryKey: newRecoveryKey, erased: {} }],
]) {
  using directory = mkdtempDisposableSync(join(tmpdir(), 'vault-key-budget-'));
  const path = join(directory.path, 'KEYRING.json');
  if (command !== 'create') writeFileSync(path, command === 'rekey' ? rekeyInitial : initial);
  const result = measurePeakRss(script, command, directory.path, JSON.stringify(input));
  assert.equal(result.status, 0, result.stderr);
  const probe = JSON.parse(result.stdout);
  assert.equal(probe.command, command);
  const published = readFileSync(path);
  if (command === 'create') {
    assert.equal(JSON.parse(published).version, 1);
  } else if (command === 'rekey') {
    assert.equal(JSON.parse(published).version, rekeyVersion + 1);
    // R36-5: the measured rekey creates replacement collection keys (the new A-41 entries beside the retained ones).
    const created = activeCollections(published, newRecoveryBytes) - activeCollections(rekeyInitial, recoveryBytes);
    console.log(`rekey all (p=2): ${created} new collection IDs`);
    assert.ok(created > 0, 'the rekey rotates at least one collection');
  } else if (command === 'change' || command === 'reset-passphrase') {
    assert.equal(JSON.parse(published).version, initialVersion + 1);
  } else {
    assert.deepEqual(published, initial);
  }

  const { peakRssKiB } = probe;
  const { externalPeakKiB } = result;
  console.log(`${label}: internal ${peakRssKiB} KiB, external ${externalPeakKiB} KiB`);
  assert.ok(Number.isFinite(peakRssKiB) && peakRssKiB > 0);
  assert.ok(Math.max(peakRssKiB, externalPeakKiB) <= 256 * 1024, 'Key operation exceeded the 256 MiB peak RSS budget.');
}
