// TEST ONLY: P-2d (A-57) `vault export-iso --include-keyring-irreversible` is recorded in the copy register and counts
// as "still holds the old key" after every later erase or rekey. Every vault, secret, name and path is synthetic.
// CI runs this file through an import at the end of second-copy-cli.test.mjs (no package.json change).
import assert from 'node:assert/strict';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { decodeKeyring, decodeVaultMetadata, ensureCollectionKeys, openVaultReplay, VaultWriter } from 'vault';
import { COPY_EXPORTED, registerFromEvents } from 'vault/second-copy';
import { parseCommandLine } from '../dist/args.js';
import { REGISTER_NAME } from '../dist/commands.js';
import { cleanEnv, initVault, PASSPHRASE, runInline, scratch } from './helpers.mjs';

const STDIN = { stdin: `${PASSPHRASE}\n` };
const ERASED = 'me/google-takeout/mail/2031';
const REKEYED = 'me/google-takeout/mail/2032';
const ntfs = () => ({ type: 'ntfs', method: 'injected' });

function vaultIdOf(home) {
  return decodeVaultMetadata(readFileSync(join(home, 'vault', 'VAULT.json'))).vault_id;
}

/** Write one synthetic event into data collection `name` of `me` (its own key, created now). */
function writeDataEvent(home, name) {
  const vaultDir = join(home, 'vault');
  const id = vaultIdOf(home);
  const keyringPath = join(vaultDir, 'keyring', 'keyring.json');
  const keyId = ensureCollectionKeys(keyringPath, id, { passphrase: PASSPHRASE }, 'me', [name]).keyIds.get(name);
  const unlocked = decodeKeyring(readFileSync(keyringPath), { passphrase: PASSPHRASE }, id);
  try {
    const writer = VaultWriter.open(vaultDir, unlocked);
    try {
      writer.appendBatch([{ type: 'event', keyId, event: {
        ts: '2026-01-01T00:00:00Z', kind: 'test.only-marker', profile: 'me', collection: name, sensitivity: 'personal', body: {},
      } }]);
    } finally {
      writer.release();
    }
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
}

/** The `copy.exported` events of the working vault (kind, profile, collection, body). */
function exportEvents(home) {
  const source = openVaultReplay(join(home, 'vault'), { passphrase: PASSPHRASE });
  try {
    const events = [];
    for (const entry of source.replay()) {
      if (entry.type === 'event' && entry.event.kind === COPY_EXPORTED) {
        const { profile, collection, sensitivity, body } = entry.event;
        events.push({ profile, collection, sensitivity, body });
      }
    }
    return events;
  } finally {
    source.close();
  }
}

async function home(t) {
  const dir = scratch(t, 'foundry-iso-');
  const { home: h } = await initVault(dir);
  const run = (argv, options = STDIN) => runInline(dir, [...argv, '--vault', h, '--passphrase-stdin'], options);
  const ok = async (argv, options) => {
    const result = await run(argv, options);
    assert.equal(result.code, 0, `${argv.join(' ')}: ${result.stderr}`);
    return result;
  };
  await ok(['profile', 'add', 'me']);
  return { dir, home: h, run, ok };
}

const registerOf = h => JSON.parse(readFileSync(join(h.home, REGISTER_NAME), 'utf8'));
const keyedExport = (h, name, hooks) => runInline(h.dir,
  ['vault', 'export-iso', join(h.dir, name), '--vault', h.home, '--include-keyring-irreversible', '--passphrase-stdin', '--json'],
  { ...STDIN, ...(hooks ? { hooks } : {}) });

test('(P-2d) parse: a credential flag needs --include-keyring-irreversible; the flag path takes one', () => {
  const parse = argv => parseCommandLine(argv, cleanEnv());
  assert.equal(parse(['vault', 'export-iso', 'x.iso', '--include-keyring-irreversible', '--passphrase-stdin']).passphraseStdin, true);
  assert.equal(parse(['vault', 'export-iso', 'x.iso', '--include-keyring-irreversible', '--recovery-key-stdin']).recoveryKeyStdin, true);
  for (const argv of [
    ['vault', 'export-iso', 'x.iso', '--passphrase-stdin'],
    ['vault', 'export-iso', 'x.iso', '--recovery-key-stdin'],
    ['vault', 'export-iso', 'x.iso', '--include-keyring-irreversible', '--passphrase-stdin', '--recovery-key-stdin'],
  ]) {
    assert.throws(() => parse(argv), { code: 'USAGE' }, argv.join(' '));
  }
});

test('(P-2d 1) export with the keyring: credential, one event, listed apart in vault status, M not N after an erase, old key after a rekey', async t => {
  const h = await home(t);
  writeDataEvent(h.home, ERASED);
  // The rekeyed collection only needs a key (the rekey cannot copy the synthetic marker event).
  ensureCollectionKeys(join(h.home, 'vault', 'keyring', 'keyring.json'), vaultIdOf(h.home), { passphrase: PASSPHRASE }, 'me', [REKEYED]);
  // No credential on stdin: refused before anything is written (no image, no register).
  const refused = await runInline(h.dir, ['vault', 'export-iso', join(h.dir, 'none.iso'), '--vault', h.home,
    '--include-keyring-irreversible', '--passphrase-stdin']);
  assert.notEqual(refused.code, 0);
  assert.ok(!existsSync(join(h.dir, 'none.iso')));
  assert.ok(!existsSync(join(h.home, REGISTER_NAME)));
  assert.equal(exportEvents(h.home).length, 0);

  const keyringBefore = readFileSync(join(h.home, 'vault', 'keyring', 'keyring.json'));
  const exported = await keyedExport(h, 'with-key.iso');
  assert.equal(exported.code, 0, exported.stderr);
  assert.equal(exported.kdf, 1, 'one fresh credential, no key cache');
  assert.match(exported.stderr, /^foundry: warning: --include-keyring-irreversible .*can never be destroyed/u);
  const json = JSON.parse(exported.stdout);
  assert.equal(json.keyringIncluded, true);
  assert.match(json.isoExport, /^iso-[0-9a-f]{8}$/u);
  assert.ok(existsSync(join(h.dir, 'with-key.iso')));

  // One event under me/system with the smallest body.
  const events = exportEvents(h.home);
  assert.equal(events.length, 1);
  const [event] = events;
  assert.equal(event.profile, 'me');
  assert.equal(event.collection, 'system');
  assert.equal(event.sensitivity, 'personal');
  assert.deepEqual(Object.keys(event.body).sort(), ['export_id', 'format', 'keyring_sha256', 'keyring_version']);
  assert.equal(event.body.format, 'iso');
  assert.equal(json.isoExport, `iso-${event.body.export_id.slice(0, 8)}`);
  // The digest is of the keyring on the image: the working keyring after `me/system`'s key existed (unchanged here).
  const { createHash } = await import('node:crypto');
  const keyringNow = readFileSync(join(h.home, 'vault', 'keyring', 'keyring.json'));
  assert.equal(event.body.keyring_sha256, createHash('sha256').update(keyringNow).digest('hex'));
  assert.ok(readFileSync(join(h.dir, 'with-key.iso')).includes(keyringNow), 'the recorded keyring bytes are on the image');
  assert.ok(keyringNow.length > 0 && keyringBefore.length > 0);

  // The register file: an `iso_exports` entry, no copy, not flagged.
  const register = registerOf(h);
  assert.equal(register.copies.length, 0);
  assert.equal(register.needs_replay, false);
  assert.deepEqual(register.iso_exports, [{
    export_id: event.body.export_id, exported_at: register.iso_exports[0].exported_at,
    keyring_sha256: event.body.keyring_sha256, keyring_version: event.body.keyring_version,
  }]);

  // `vault status` (keyless) lists it apart from the copies; never due, never overdue.
  const status = await runInline(h.dir, ['vault', 'status', '--vault', h.home, '--json'], { hooks: { now: '2099-01-01T00:00:00Z' } });
  assert.equal(status.code, 0, status.stderr);
  const parsed = JSON.parse(status.stdout);
  assert.equal(parsed.copies.length, 0);
  assert.equal(parsed.overdue, false);
  assert.deepEqual(parsed.isoExports, [{
    exportId: event.body.export_id, exportedAt: register.iso_exports[0].exported_at, keyringVersion: event.body.keyring_version,
  }]);
  const text = await runInline(h.dir, ['vault', 'status', '--vault', h.home]);
  assert.match(text.stdout, new RegExp(`^ISO exports with the keyring .*\\n${json.isoExport}  exported `, 'mu'));

  // A collection erase: the export is in M and not in N (the erase publishes other keyring bytes).
  const erased = await h.ok(['collection', 'erase', ERASED, '--confirm', ERASED, '--json']);
  assert.deepEqual(JSON.parse(erased.stdout).keyDestroyed, { onCopies: 1, ofCopies: 2, stillHolding: [json.isoExport] });
  const erasedText = await h.ok(['erase', 'status', ERASED]);
  assert.match(erasedText.stdout, new RegExp(`^Key destroyed: on 1 of 2 copies; still holds the old key: ${json.isoExport} `
    + '\\(an ISO export with the keyring cannot be resealed\\)$', 'mu'));

  // An export made after the erasure holds the keyring without the key: it is in N for that erasure.
  const later = await keyedExport(h, 'later.iso');
  assert.equal(later.code, 0, later.stderr);
  const laterName = JSON.parse(later.stdout).isoExport;
  const afterLater = JSON.parse((await h.ok(['erase', 'status', ERASED, '--json'])).stdout);
  assert.deepEqual(afterLater.keyDestroyed, { onCopies: 2, ofCopies: 3, stillHolding: [json.isoExport] });

  // A collection rekey: both exports keep the old keys, and the copy line says so.
  const rekeyed = await h.ok(['vault', 'rekey', REKEYED]);
  assert.match(rekeyed.stdout, /^0 of 2 second copies hold the new keys\. 2 ISO exports with the keyring still hold the old keys forever \(they cannot be resealed\)\.$/mu);
  const afterRekey = JSON.parse((await h.ok(['erase', 'status', ERASED, '--json'])).stdout);
  assert.deepEqual(afterRekey.keyDestroyed, { onCopies: 1, ofCopies: 3, stillHolding: [json.isoExport, laterName] });
});

test('(P-2d 1) a drive copy and an ISO export: the seal still selects the only drive, the export is never sealable or due', async t => {
  const h = await home(t);
  const drive = join(h.dir, 'drive');
  await h.ok(['vault', 'copy', 'init', drive], { ...STDIN, hooks: { secondCopyProbe: ntfs } });
  const exported = await keyedExport(h, 'disc.iso');
  assert.equal(exported.code, 0, exported.stderr);
  writeDataEvent(h.home, ERASED);
  // `vault seal` without --copy: the export is not a copy, so the one drive is selected (no COPY_AMBIGUOUS).
  await h.ok(['vault', 'seal', drive], { ...STDIN, hooks: { secondCopyProbe: ntfs } });
  const register = registerOf(h);
  assert.equal(register.copies.length, 1);
  assert.equal(register.iso_exports.length, 1);
  const status = JSON.parse((await runInline(h.dir, ['vault', 'status', '--vault', h.home, '--json'])).stdout);
  assert.equal(status.copies.length, 1);
  assert.equal(status.isoExports.length, 1);
  assert.equal(status.due, false, 'a sealed drive is not due; the export never is');
});

test('(P-2d 2) export without the flag: no credential, no event, no register, behaviour unchanged', async t => {
  const h = await home(t);
  const plain = await runInline(h.dir, ['vault', 'export-iso', join(h.dir, 'plain.iso'), '--vault', h.home, '--json']);
  assert.equal(plain.code, 0, plain.stderr);
  assert.equal(plain.kdf, 0);
  assert.equal(plain.stderr, '');
  const json = JSON.parse(plain.stdout);
  assert.equal(json.keyringIncluded, false);
  assert.ok(!Object.hasOwn(json, 'isoExport'));
  assert.ok(!existsSync(join(h.home, REGISTER_NAME)), 'nothing is written in the home');
  assert.equal(exportEvents(h.home).length, 0);
  const refused = await runInline(h.dir, ['vault', 'export-iso', join(h.dir, 'x.iso'), '--vault', h.home, '--passphrase-stdin'], STDIN);
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, /\[USAGE\]\n$/u);
});

test('(P-2d 3) the register rebuilt from the events still lists the ISO export', async t => {
  const h = await home(t);
  writeDataEvent(h.home, ERASED);
  const exported = await keyedExport(h, 'disc.iso');
  assert.equal(exported.code, 0, exported.stderr);
  const name = JSON.parse(exported.stdout).isoExport;
  const before = registerOf(h).iso_exports;
  rmSync(join(h.home, REGISTER_NAME));
  // Keyless status cannot replay: it reports the rebuild as needed.
  const keyless = JSON.parse((await runInline(h.dir, ['vault', 'status', '--vault', h.home, '--json'])).stdout);
  assert.equal(keyless.needsReplay, true);
  assert.deepEqual(keyless.isoExports, []);
  // A keyed reader rebuilds the copies from the events: the export is counted.
  const status = JSON.parse((await h.ok(['erase', 'status', ERASED, '--json'])).stdout);
  assert.equal(status.keyDestroyed.ofCopies, 2);
  // The next keyed export writes the rebuilt register: the first export is back, beside the second.
  const second = await keyedExport(h, 'disc-2.iso');
  assert.equal(second.code, 0, second.stderr);
  const rebuilt = registerOf(h).iso_exports;
  assert.equal(rebuilt.length, 2);
  assert.deepEqual(rebuilt[0], before[0]);
  assert.match(name, /^iso-/u);
});

test('(P-2d 3) replay: copy.exported is idempotent, skips a malformed body, never sets the cadence or evicts a copy', () => {
  const vaultId = 'ab'.repeat(16);
  const copyId = 'cd'.repeat(16);
  const exportId = 'ef'.repeat(16);
  const digest = '12'.repeat(32);
  const exported = { kind: COPY_EXPORTED, ts: '2026-02-01T00:00:00Z',
    body: { export_id: exportId, format: 'iso', keyring_sha256: digest, keyring_version: 3 } };
  const events = [
    { kind: 'copy.registered', ts: '2026-01-01T00:00:00Z',
      body: { copy_id: copyId, label: 'iso-efefefef', cadence: 'daily', adopted: false, previous_copy_id: null } },
    exported, exported,
    { kind: COPY_EXPORTED, ts: '2026-02-02T00:00:00Z', body: { export_id: '01'.repeat(16), format: 'udf', keyring_sha256: digest, keyring_version: 3 } },
    { kind: COPY_EXPORTED, ts: '2026-02-03T00:00:00Z', body: { export_id: '02'.repeat(16), format: 'iso', keyring_sha256: digest, keyring_version: 3, cadence: 'monthly' } },
  ];
  const register = registerFromEvents(vaultId, events);
  assert.equal(register.cadence, 'daily');
  assert.deepEqual(register.copies.map(copy => copy.copy_id), [copyId]);
  assert.deepEqual(register.iso_exports, [{ export_id: exportId, exported_at: '2026-02-01T00:00:00Z', keyring_sha256: digest, keyring_version: 3 }]);
  // No export event: the key is omitted, so a register without exports is unchanged.
  assert.ok(!Object.hasOwn(registerFromEvents(vaultId, events.slice(0, 1)), 'iso_exports'));
  // An export in the base register whose event is gone (older working data restored) is kept: it stays in M.
  const restored = registerFromEvents(vaultId, events.slice(0, 1), register);
  assert.deepEqual(restored.iso_exports, register.iso_exports);
});

test('(P-2d) refusals come before any record: an existing output and an output inside the vault write no event', async t => {
  const h = await home(t);
  const taken = await runInline(h.dir, ['vault', 'export-iso', join(h.dir, 'taken.iso'), '--vault', h.home, '--json']);
  assert.equal(taken.code, 0, taken.stderr);
  const exists = await keyedExport(h, 'taken.iso');
  assert.match(exists.stderr, /\[OUTPUT_EXISTS\]\n$/u);
  assert.equal(exists.kdf, 0, 'refused before the credential is used');
  const inside = await runInline(h.dir, ['vault', 'export-iso', join(h.home, 'vault', 'x.iso'), '--vault', h.home,
    '--include-keyring-irreversible', '--passphrase-stdin'], STDIN);
  assert.match(inside.stderr, /\[OUTPUT_UNSUITABLE\]\n$/u);
  assert.equal(exportEvents(h.home).length, 0);
  assert.ok(!existsSync(join(h.home, REGISTER_NAME)));
});

test('(P-2d) the open-segment count leaves out the export\'s own event (a rerun could never include it)', async t => {
  // A fresh vault: nothing in the open segment until the export appends its own event (and creates me/system's key).
  const dir = scratch(t, 'foundry-iso-');
  const { home: fresh } = await initVault(dir);
  const plain = await runInline(dir, ['vault', 'export-iso', join(dir, 'plain.iso'), '--vault', fresh, '--json']);
  assert.equal(plain.code, 0, plain.stderr);
  assert.equal(JSON.parse(plain.stdout).openFilesNotExported, 0);
  const text = await runInline(dir, ['vault', 'export-iso', join(dir, 'text.iso'), '--vault', fresh,
    '--include-keyring-irreversible', '--passphrase-stdin'], STDIN);
  assert.equal(text.code, 0, text.stderr);
  assert.match(text.stdout, /^Recorded as ISO export iso-[0-9a-f]{8}: /mu);
  assert.doesNotMatch(text.stdout, /open segment are not on the image/u);
  assert.equal(exportEvents(fresh).length, 1, 'the event is in the open segment, not on the image');
});

test('(P-2d 4) a failure after the event and before the image: the export is still counted; a rerun adds a second record', async t => {
  const h = await home(t);
  writeDataEvent(h.home, ERASED);
  const failed = await keyedExport(h, 'disc.iso', { failExportAfterEvent: true });
  assert.notEqual(failed.code, 0);
  assert.ok(!existsSync(join(h.dir, 'disc.iso')), 'no image was written');
  assert.equal(exportEvents(h.home).length, 1, 'the event is durable');
  assert.equal(registerOf(h).iso_exports.length, 1);
  const status = JSON.parse((await h.ok(['erase', 'status', ERASED, '--json'])).stdout);
  assert.equal(status.keyDestroyed.ofCopies, 2, 'counted on the safe side');
  const rerun = await keyedExport(h, 'disc-again.iso');
  assert.equal(rerun.code, 0, rerun.stderr);
  assert.ok(existsSync(join(h.dir, 'disc-again.iso')));
  assert.equal(exportEvents(h.home).length, 2);
  assert.equal(registerOf(h).iso_exports.length, 2);
});
