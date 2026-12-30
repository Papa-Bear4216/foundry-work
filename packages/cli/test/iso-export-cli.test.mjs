// TEST ONLY: P-2d (A-57) `vault export-iso --include-keyring-irreversible` is recorded in the copy register and counts
// as "still holds the old key" after every later erase or rekey. Every vault, secret, name and path is synthetic.
// CI runs this file through an import at the end of second-copy-cli.test.mjs (no package.json change).
import assert from 'node:assert/strict';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { collectionKeyId, decodeKeyring, decodeVaultMetadata, ensureCollectionKeys, openVaultReplay, VaultWriter } from 'vault';
import {
  addIsoExport, assertExportFitsRegister, COPY_EXPORTED, emptyRegister, MAX_REGISTER_BYTES, registerFromEvents,
  writeCopyRegister,
} from 'vault/second-copy';
import { parseCommandLine } from '../dist/args.js';
import { keyringExportOpenState, REGISTER_NAME } from '../dist/commands.js';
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
        const { profile, collection, sensitivity, body, ts } = entry.event;
        events.push({ profile, collection, sensitivity, body, ts });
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
  assert.match(exported.stderr, /^backthought: warning: --include-keyring-irreversible .*can never be destroyed/u);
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
  // Fix r1 (m9): the stored export time is the event's `ts`.
  assert.deepEqual(register.iso_exports, [{
    export_id: event.body.export_id, exported_at: event.ts,
    keyring_sha256: event.body.keyring_sha256, keyring_version: event.body.keyring_version,
  }]);

  // `vault status` (keyless) lists it apart from the copies; never due, never overdue.
  const status = await runInline(h.dir, ['vault', 'status', '--vault', h.home, '--json'], { hooks: { now: '2099-01-01T00:00:00Z' } });
  assert.equal(status.code, 0, status.stderr);
  const parsed = JSON.parse(status.stdout);
  assert.equal(parsed.copies.length, 0);
  assert.equal(parsed.overdue, false);
  assert.deepEqual(parsed.isoExports, [{
    exportId: event.body.export_id, exportedAt: event.ts, keyringVersion: event.body.keyring_version, holdsCurrentKeys: true,
  }]);
  const text = await runInline(h.dir, ['vault', 'status', '--vault', h.home]);
  assert.match(text.stdout, new RegExp(`^ISO exports with the keyring .*\\n${json.isoExport}  exported .*  holds the current keys$`, 'mu'));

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
  // Fix r1 (B5): `vault status` agrees: the export before the erase holds old keys, the one after it the current keys.
  const both = JSON.parse((await runInline(h.dir, ['vault', 'status', '--vault', h.home, '--json'])).stdout).isoExports;
  assert.deepEqual(both.map(entry => entry.holdsCurrentKeys), [false, true]);
  const bothText = (await runInline(h.dir, ['vault', 'status', '--vault', h.home])).stdout;
  assert.match(bothText, new RegExp(`^${json.isoExport}  .*  holds a different keyring \\(older keys may be on it\\)$`, 'mu'));
  assert.match(bothText, new RegExp(`^${laterName}  .*  holds the current keys$`, 'mu'));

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
  // Fix r3 (r3-2): the plain text keeps the one-line open-file count and seal hint of main c90c377, byte for byte.
  assert.ok(json.openFilesNotExported > 0, 'the plain export has open files');
  const plainText = await runInline(h.dir, ['vault', 'export-iso', join(h.dir, 'plain-text.iso'), '--vault', h.home]);
  assert.equal(plainText.code, 0, plainText.stderr);
  assert.ok(plainText.stdout.includes(`\n${json.openFilesNotExported} file(s) of the open segment are not on the image; `
    + 'run `backthought vault seal` first to include them.\n'), plainText.stdout);
  assert.doesNotMatch(plainText.stdout, /^Run `backthought vault seal`/mu);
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
  // Fix r1 (m8): only a base register of the same vault; another vault's exports are never taken over.
  const foreign = { ...register, vault_id: '99'.repeat(16) };
  assert.ok(!Object.hasOwn(registerFromEvents(vaultId, events.slice(0, 1), foreign), 'iso_exports'));
});

test('(P-2d fix r1 M7, B3) output refusals come before the lock, the credential and any record', async t => {
  const h = await home(t);
  const taken = await runInline(h.dir, ['vault', 'export-iso', join(h.dir, 'taken.iso'), '--vault', h.home, '--json']);
  assert.equal(taken.code, 0, taken.stderr);
  // Empty stdin: the destination refusal, not a credential error (M7).
  const noStdin = { stdin: '' };
  const keyedArgs = output => ['vault', 'export-iso', output, '--vault', h.home, '--include-keyring-irreversible', '--passphrase-stdin'];
  const exists = await runInline(h.dir, keyedArgs(join(h.dir, 'taken.iso')), noStdin);
  assert.match(exists.stderr, /\[OUTPUT_EXISTS\]\n$/u);
  assert.equal(exists.kdf, 0);
  const inside = await runInline(h.dir, keyedArgs(join(h.home, 'vault', 'x.iso')), noStdin);
  assert.match(inside.stderr, /\[OUTPUT_UNSUITABLE\]\n$/u);
  // B3: the register path of a fresh home (no register yet) is inside the Foundry folder: a usage refusal.
  assert.ok(!existsSync(join(h.home, REGISTER_NAME)));
  const register = await runInline(h.dir, keyedArgs(join(h.home, REGISTER_NAME)), noStdin);
  assert.equal(register.code, 1);
  assert.match(register.stderr, /image must be written outside the BackThought folder \[USAGE\]\n$/u);
  assert.equal(register.kdf, 0);
  const homeRoot = await runInline(h.dir, keyedArgs(join(h.home, 'x.iso')), noStdin);
  assert.match(homeRoot.stderr, /outside the BackThought folder \[USAGE\]\n$/u);
  assert.equal(exportEvents(h.home).length, 0);
  assert.ok(!existsSync(join(h.home, REGISTER_NAME)), 'nothing was recorded');
});

test('(P-2d fix r1 B2) open-segment state: no seal, a seal before the event, a seal after it', () => {
  // No auto-seal: the earlier open files and the event's own file are all missing from the image.
  assert.deepEqual(keyringExportOpenState({ segment: 3, openFiles: 2 }, { segment: 3, openFiles: 2 }),
    { openFilesNotExported: 2, ownRecordOnImage: false, otherOpenFilesNotExported: true });
  // No auto-seal and nothing open before: only the event's own record is missing (no hint to seal first).
  assert.deepEqual(keyringExportOpenState({ segment: 3, openFiles: 0 }, { segment: 3, openFiles: 1 }),
    { openFilesNotExported: 1, ownRecordOnImage: false, otherOpenFilesNotExported: false });
  // Boundary 1: the event did not fit, so the writer sealed the earlier open records first (they are on the image);
  // the event alone is in the new open segment.
  assert.deepEqual(keyringExportOpenState({ segment: 3, openFiles: 4 }, { segment: 4, openFiles: 1 }),
    { openFilesNotExported: 1, ownRecordOnImage: false, otherOpenFilesNotExported: false });
  // Boundary 2: the event filled the segment, so the writer sealed it with the event: the event is on the image.
  assert.deepEqual(keyringExportOpenState({ segment: 3, openFiles: 4 }, { segment: 4, openFiles: 0 }),
    { openFilesNotExported: 0, ownRecordOnImage: true, otherOpenFilesNotExported: false });
});

test('(P-2d fix r1 B2) the reported open count is what the image leaves out; the seal hint is only for other records', async t => {
  // A fresh vault: the open segment is empty until the export appends its own event.
  const dir = scratch(t, 'foundry-iso-');
  const { home: fresh } = await initVault(dir);
  const own = await runInline(dir, ['vault', 'export-iso', join(dir, 'own.iso'), '--vault', fresh,
    '--include-keyring-irreversible', '--passphrase-stdin'], STDIN);
  assert.equal(own.code, 0, own.stderr);
  assert.match(own.stdout, /^Recorded as ISO export iso-[0-9a-f]{8}: .* Its own record is in the open segment, so it is not on this image\.$/mu);
  // Fix r2 (m3): the count is on its own line; the hint is not there (only the export's own record is missing).
  assert.match(own.stdout, /^1 file\(s\) of the open segment are not on the image\.$/mu);
  assert.doesNotMatch(own.stdout, /backthought vault seal/u);
  const ownJson = await runInline(dir, ['vault', 'export-iso', join(dir, 'own.json.iso'), '--vault', fresh,
    '--include-keyring-irreversible', '--passphrase-stdin', '--json'], STDIN);
  const parsed = JSON.parse(ownJson.stdout);
  // The first export's record is now open too: another record is missing, so the hint applies.
  assert.equal(parsed.openFilesNotExported >= 1, true);
  assert.equal(parsed.ownRecordOnImage, false);
  assert.equal(parsed.otherOpenFilesNotExported, true);
  const plain = JSON.parse((await runInline(dir, ['vault', 'export-iso', join(dir, 'plain.iso'), '--vault', fresh, '--json'])).stdout);
  assert.equal(parsed.openFilesNotExported, plain.openFilesNotExported, 'the same open files the image leaves out');
  const text = await runInline(dir, ['vault', 'export-iso', join(dir, 'text.iso'), '--vault', fresh,
    '--include-keyring-irreversible', '--passphrase-stdin'], STDIN);
  assert.match(text.stdout, /^\d+ file\(s\) of the open segment are not on the image\.\nRun `backthought vault seal` first to include them\.$/mu);
});

test('(P-2d fix r2 m3) a first export from an empty open segment reports its own record as the one open file', async t => {
  const dir = scratch(t, 'foundry-iso-');
  const { home: fresh } = await initVault(dir);
  const first = await runInline(dir, ['vault', 'export-iso', join(dir, 'first.iso'), '--vault', fresh,
    '--include-keyring-irreversible', '--passphrase-stdin', '--json'], STDIN);
  assert.equal(first.code, 0, first.stderr);
  const parsed = JSON.parse(first.stdout);
  assert.equal(parsed.openFilesNotExported, 1);
  assert.equal(parsed.ownRecordOnImage, false);
  assert.equal(parsed.otherOpenFilesNotExported, false);
});

test('(P-2d fix r2 m4) after vault reset-passphrase the export is shown as holding a different keyring', async t => {
  const dir = scratch(t, 'foundry-iso-');
  const { home: h, recoveryKey } = await initVault(dir);
  const exported = await runInline(dir, ['vault', 'export-iso', join(dir, 'disc.iso'), '--vault', h,
    '--include-keyring-irreversible', '--passphrase-stdin', '--json'], STDIN);
  assert.equal(exported.code, 0, exported.stderr);
  const name = JSON.parse(exported.stdout).isoExport;
  const reset = await runInline(dir, ['vault', 'reset-passphrase', '--vault', h, '--recovery-key-stdin', '--passphrase-stdin'],
    { stdin: `${recoveryKey}\nTEST ONLY iso new passphrase\n` });
  assert.equal(reset.code, 0, reset.stderr);
  const json = JSON.parse((await runInline(dir, ['vault', 'status', '--vault', h, '--json'])).stdout);
  assert.deepEqual(json.isoExports.map(entry => entry.holdsCurrentKeys), [false]);
  const text = (await runInline(dir, ['vault', 'status', '--vault', h])).stdout;
  assert.match(text, new RegExp(`^${name}  .*  holds a different keyring \\(older keys may be on it\\)$`, 'mu'));
  assert.doesNotMatch(text, /erase or rekey occurred|erased or rekeyed key is still on it/u);
});

test('(P-2d fix r1 M6) a drive copy labelled like an export is shown as a drive copy', async t => {
  const h = await home(t);
  writeDataEvent(h.home, ERASED);
  const exported = await keyedExport(h, 'disc.iso');
  assert.equal(exported.code, 0, exported.stderr);
  const name = JSON.parse(exported.stdout).isoExport;
  await h.ok(['vault', 'copy', 'init', join(h.dir, 'drive'), '--label', name], { ...STDIN, hooks: { secondCopyProbe: ntfs } });
  await h.ok(['collection', 'erase', ERASED, '--confirm', ERASED]);
  const json = JSON.parse((await h.ok(['erase', 'status', ERASED, '--json'])).stdout);
  assert.deepEqual(json.keyDestroyed, { onCopies: 1, ofCopies: 3, stillHolding: [name, name] });
  const text = (await h.ok(['erase', 'status', ERASED])).stdout;
  assert.match(text, new RegExp(`; not confirmed: ${name} \\(a copy is confirmed after a \`backthought vault seal\``, 'u'));
  assert.match(text, new RegExp(`; still holds the old key: ${name} \\(an ISO export with the keyring cannot be resealed\\)$`, 'mu'));
  // After the drive's seal only the export is left, and it is still shown as an export.
  await h.ok(['vault', 'seal', join(h.dir, 'drive')], { ...STDIN, hooks: { secondCopyProbe: ntfs } });
  const sealed = (await h.ok(['erase', 'status', ERASED])).stdout;
  assert.match(sealed, new RegExp(`^Key destroyed: on 2 of 3 copies; still holds the old key: ${name} `, 'mu'));
  assert.doesNotMatch(sealed, /not confirmed/u);
});

/** A register of `vaultId` whose completed form (with `record`) is exactly `bytes` long (synthetic copies). */
function registerSized(vaultId, record, bytes) {
  const size = value => Buffer.byteLength(JSON.stringify(value));
  const completedSize = value => size({ ...addIsoExport(value, record), needs_replay: false });
  const register = emptyRegister(vaultId);
  const copy = i => ({
    copy_id: i.toString(16).padStart(32, '0'), label: `c${i.toString(36)}-`, created_at: '2026-01-01T00:00:00Z',
    head: null, keyring: null,
  });
  let i = 1;
  let total = completedSize(register);
  for (;;) {
    const next = copy(i);
    const cost = size(next) + (register.copies.length === 0 ? 0 : 1);
    if (total + cost > bytes) break;
    register.copies.push(next);
    total += cost;
    i += 1;
  }
  // Pad the last labels (up to 32 characters each) to reach the exact size.
  let gap = bytes - total;
  for (let k = register.copies.length - 1; gap > 0 && k >= 0; k -= 1) {
    const room = 32 - register.copies[k].label.length;
    const add = Math.min(room, gap);
    register.copies[k].label += 'x'.repeat(add);
    gap -= add;
  }
  assert.equal(completedSize(register), bytes);
  return register;
}

test('(P-2d fix r1 B1) both register states must fit: exactly at the limit is accepted, one byte over is refused', () => {
  const vaultId = 'ab'.repeat(16);
  const record = { export_id: 'ef'.repeat(16), exported_at: '2026-02-01T00:00:00Z', keyring_sha256: '12'.repeat(32), keyring_version: 7 };
  assert.doesNotThrow(() => assertExportFitsRegister(registerSized(vaultId, record, MAX_REGISTER_BYTES), record));
  assert.throws(() => assertExportFitsRegister(registerSized(vaultId, record, MAX_REGISTER_BYTES + 1), record),
    { name: 'SecondCopyError', code: 'REGISTER' });
});

test('(P-2d fix r1 B1, fix r2 B1) a register near the limit: refused before the system key, the flag, the event and the image', async t => {
  // A fresh vault (no `profile add`): `me/system` has no key yet.
  const dir = scratch(t, 'foundry-iso-');
  const h = { dir, home: (await initVault(dir)).home };
  const keyringPath = join(h.home, 'vault', 'keyring', 'keyring.json');
  const keyringBefore = readFileSync(keyringPath);
  // Fix r2 (B1): `me/system` has no key yet, so a later step would publish the keyring to create it.
  const unlocked = decodeKeyring(keyringBefore, { passphrase: PASSPHRASE }, vaultIdOf(h.home));
  try {
    assert.equal(collectionKeyId(unlocked, 'me', 'system'), undefined);
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
  const record = { export_id: 'ef'.repeat(16), exported_at: '2026-02-01T00:00:00Z', keyring_sha256: '12'.repeat(32), keyring_version: 7 };
  // Readable (the register alone fits), but not with one more export.
  const big = registerSized(vaultIdOf(h.home), record, MAX_REGISTER_BYTES + 10);
  writeCopyRegister(join(h.home, REGISTER_NAME), big);
  const before = readFileSync(join(h.home, REGISTER_NAME));
  assert.ok(before.length <= MAX_REGISTER_BYTES);
  const refused = await keyedExport(h, 'disc.iso');
  assert.notEqual(refused.code, 0);
  assert.match(refused.stderr, /\[REGISTER\]\n$/u);
  assert.deepEqual(readFileSync(join(h.home, REGISTER_NAME)), before, 'the register is untouched (not flagged)');
  assert.deepEqual(readFileSync(keyringPath), keyringBefore, 'the keyring is untouched (no system key published)');
  assert.equal(exportEvents(h.home).length, 0);
  assert.ok(!existsSync(join(h.dir, 'disc.iso')));
});

test('(P-2d fix r1 m9) a stop right after the event: the flagged register is rebuilt with the export', async t => {
  const h = await home(t);
  writeDataEvent(h.home, ERASED);
  const stopped = await keyedExport(h, 'disc.iso', { exportAfterEvent: () => { throw new Error('TEST ONLY stop after the event'); } });
  assert.notEqual(stopped.code, 0);
  assert.ok(!existsSync(join(h.dir, 'disc.iso')));
  const flagged = registerOf(h);
  assert.equal(flagged.needs_replay, true, 'the register is still flagged');
  assert.ok(!Object.hasOwn(flagged, 'iso_exports'), 'the register update did not happen');
  const [event] = exportEvents(h.home);
  assert.ok(event, 'the event is durable');
  // Keyless status reports the rebuild as needed; a keyed reader rebuilds and counts the export.
  assert.equal(JSON.parse((await runInline(h.dir, ['vault', 'status', '--vault', h.home, '--json'])).stdout).needsReplay, true);
  assert.equal(JSON.parse((await h.ok(['erase', 'status', ERASED, '--json'])).stdout).keyDestroyed.ofCopies, 2);
  // The next keyed export writes the rebuilt register: both exports, the first with the event's own time.
  const next = await keyedExport(h, 'disc-2.iso');
  assert.equal(next.code, 0, next.stderr);
  const register = registerOf(h);
  assert.equal(register.needs_replay, false);
  assert.equal(register.iso_exports.length, 2);
  assert.deepEqual(register.iso_exports[0], {
    export_id: event.body.export_id, exported_at: event.ts, keyring_sha256: event.body.keyring_sha256,
    keyring_version: event.body.keyring_version,
  });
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
