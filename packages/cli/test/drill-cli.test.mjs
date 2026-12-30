// TEST ONLY: registered sealed copies, synthetic records, and typed test credentials.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { cpSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { hostname } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { authenticateCopyKeyring, rebuildIndex } from 'foundry-index';
import { syntheticEmail, writeZipArchive } from 'importers/fixtures';
import { decodeRecoveryKey, ensureCollectionKeys, openVaultReplay, readVaultMetadata, stageIndexKey, verifyVault } from 'vault';
import { anchorPayload, chainAnchor, inspectSecondCopyRead, replayCopyRegister } from 'vault/second-copy';
import { parseCommandLine } from '../dist/args.js';
import { REGISTER_NAME } from '../dist/commands.js';
import { LOCK_NAME } from '../dist/lock.js';
import { cleanEnv, initVault, makeWritableTree, PASSPHRASE, runBin, runInline, scratch } from './helpers.mjs';
import { measureCliPeakRss } from './gates/peak-rss.mjs';

const marker = 'drillplainmarkerqz';
const nextPass = 'TEST ONLY drill replacement passphrase';
const collection = 'me/drill-mail';
const ntfs = { secondCopyProbe: () => ({ type: 'ntfs', method: 'injected' }) };
const keyring = root => join(root, 'keyring', 'keyring.json');
const segment = (root, n) => join(root, 'segments', String(n).padStart(6, '0'));
const hash = bytes => createHash('sha256').update(bytes).digest('hex');

function tree(root, prefix = '') {
  const out = [];
  for (const name of readdirSync(root).sort()) {
    const path = join(root, name);
    if (lstatSync(path).isDirectory()) out.push([prefix + name + '/'], ...tree(path, `${prefix}${name}/`));
    else out.push([prefix + name, hash(readFileSync(path))]);
  }
  return out;
}

function noMarker(root) {
  for (const name of readdirSync(root)) {
    const path = join(root, name);
    if (lstatSync(path).isDirectory()) noMarker(path);
    else assert.equal(readFileSync(path).includes(Buffer.from(marker)), false, 'no plaintext marker on disk');
  }
}

async function fixture(t, { imported = false, twoSegments = false, emptyKey = false } = {}) {
  const dir = scratch(t, 'foundry-drill-');
  const { home, recoveryKey } = await initVault(dir);
  const vault = join(home, 'vault');
  const drive = join(dir, 'copy');
  const register = join(home, REGISTER_NAME);
  const id = readVaultMetadata(vault).vault_id;
  const run = (argv, options = {}) => runInline(dir, [...argv, '--vault', home,
    options.recovery ? '--recovery-key-stdin' : '--passphrase-stdin'], {
    stdin: `${options.recovery ? recoveryKey : options.passphrase ?? PASSPHRASE}\n`, hooks: options.hooks,
  });
  const ok = async (argv, options) => {
    const result = await run(argv, options);
    assert.equal(result.code, 0, result.stderr);
    return result;
  };
  if (imported) {
    const zip = join(dir, 'mail.zip');
    const email = syntheticEmail('fixture');
    const data = Buffer.from([
      `From ${email} Mon Jan  2 00:00:00 2023`,
      `From: ${email}`, `To: ${email}`, 'Date: Mon, 2 Jan 2023 00:00:00 +0000',
      'Subject: Synthetic', 'Content-Type: text/plain; charset=utf-8', '', marker, '',
    ].join('\r\n'));
    await writeZipArchive(zip, [{ path: 'Takeout/Mail/All mail Including Spam and Trash.mbox', data, compression: 'deflate' }]);
    const result = await ok(['import', zip, '--collection', collection, '--json']);
    assert.equal(JSON.parse(result.stdout).itemsAdded, 1);
  }
  if (emptyKey) {
    const raw = decodeRecoveryKey(recoveryKey);
    try { ensureCollectionKeys(keyring(vault), id, { recoveryKey: raw }, 'me', ['me/empty']); }
    finally { raw.fill(0); }
  }
  await ok(['vault', 'copy', 'init', drive], { hooks: ntfs, recovery: true });
  const seal = options => ok(['vault', 'seal', drive, '--json'], { hooks: ntfs, recovery: true, ...options });
  await seal();
  if (twoSegments) await seal();
  const { copy_id: copyId, head } = JSON.parse(readFileSync(register, 'utf8')).copies[0];
  return { dir, home, recoveryKey, vault, drive, register, id, copyId, head, run, ok, seal };
}

function readEvents(f, recoveryKey = f.recoveryKey) {
  const raw = decodeRecoveryKey(recoveryKey);
  try {
    const replay = openVaultReplay(f.vault, { recoveryKey: raw });
    try { return Array.from(replay.replay({ blobFilter: () => false })).filter(r => r.type === 'event'); }
    finally { replay.close(); }
  } finally { raw.fill(0); }
}

function assertFailure(result, code, message) {
  assert.equal(result.code, 2, result.stderr);
  const failure = JSON.parse(result.stdout);
  assert.equal(failure.ok, false);
  assert.equal(failure.code, code, result.stderr);
  if (message) assert.match(failure.reason, message);
}

test('vault drill parses a path, optional exact copy id, either credential, and the 24-hour timeout', () => {
  const id = 'ab'.repeat(16);
  const argv = ['vault', 'drill', 'copy', '--copy', id, '--recovery-key-stdin'];
  const parsed = parseCommandLine(argv, {});
  assert.equal(parsed.command, 'vault drill');
  assert.equal(parsed.target, 'copy');
  assert.equal(parsed.copyLabel, id);
  assert.equal(parsed.timeoutSeconds, 86400);
  assert.equal(parseCommandLine([...argv, '--timeout', '21'], {}).timeoutSeconds, 21);
  for (const bad of [['vault', 'drill'], [...argv, '--passphrase-stdin'], ['vault', 'drill', 'copy', '--copy', id.toUpperCase()]]) {
    assert.throws(() => parseCommandLine(bad, {}));
  }
});

test('a passphrase drill runs exactly two KDFs, does not publish the index, and all existing replayers still work', async t => {
  const f = await fixture(t, { imported: true, emptyKey: true });
  const origDrive = tree(f.drive);
  const origIndex = tree(join(f.home, 'index'));
  const origRegister = readFileSync(f.register);
  const before = JSON.parse((await runInline(f.dir, ['vault', 'status', '--vault', f.home, '--json'])).stdout);
  let checkpoints = 0;
  const result = await f.ok(['vault', 'drill', f.drive, '--copy', f.copyId, '--json'], { hooks: {
    drillCheckpoint: stage => {
      ++checkpoints;
      assert.equal(existsSync(join(f.home, LOCK_NAME)), false);
      noMarker(stage);
      const ring = JSON.parse(readFileSync(join(stage, 'index-keyring.json'), 'utf8'));
      assert.ok(ring.keys.every(key => key.kind === 'index'));
    },
  } });
  assert.ok(checkpoints > 0);
  assert.equal(result.kdf, 2);
  const passed = JSON.parse(result.stdout);
  assert.equal(passed.ok, true);
  assert.equal(passed.credential, 'passphrase');
  assert.equal(passed.recoveryDrillPassed, false);
  assert.match(passed.suggestion, /recovery key/u);
  assert.ok(passed.recordsChecked > 1);
  assert.equal(passed.recordsSkipped, 0);
  assert.equal(passed.keysWithoutRecords, 2, 'the empty fixture key and the unused default collection key');
  assert.deepEqual(tree(f.drive), origDrive);
  assert.deepEqual(tree(join(f.home, 'index')), origIndex);
  assert.deepEqual(readFileSync(f.register), origRegister);
  const status = await runInline(f.dir, ['vault', 'status', '--vault', f.home, '--json']);
  assert.equal(status.code, 0, status.stderr);
  assert.deepEqual(JSON.parse(status.stdout), before);
  assert.ok(!readdirSync(f.home).some(name => name.startsWith('.drill-')));
  const found = readEvents(f).filter(r => r.event.kind === 'drill.completed');
  assert.equal(found.length, 1);
  assert.equal(found[0].event.profile, 'me');
  assert.equal(found[0].event.collection, 'system');
  const { by_recovery: slot } = JSON.parse(readFileSync(keyring(f.drive), 'utf8')).master;
  assert.deepEqual(found[0].event.body, {
    copy_id: f.copyId, segment: f.head.segment, head_hash: f.head.manifest_sha256, last_event_seq: passed.lastEventSequence,
    credential: 'passphrase', records_checked: passed.recordsChecked, records_skipped: 0, keys_without_records: 2,
    recovery_slot_sha256: hash(Buffer.from(slot, 'base64')),
  });
  const raw = decodeRecoveryKey(f.recoveryKey);
  try {
    const replayed = replayCopyRegister(f.vault, { recoveryKey: raw });
    assert.deepEqual(replayed.copies, JSON.parse(origRegister.toString('utf8')).copies);
  } finally { raw.fill(0); }
  unlinkSync(f.register); // force the keyed register replay in seal as well
  await f.seal();
  const statusAfter = await f.ok(['erase', 'status', collection, '--json'], { recovery: true });
  assert.equal(JSON.parse(statusAfter.stdout).hidden, false);
  const rekey = await f.ok(['vault', 'rekey', collection], { recovery: true });
  assert.match(rekey.stdout, /0 of 1 second copies hold the new keys/u);
  await f.ok(['index', 'rebuild'], { recovery: true });
  await f.seal();
  const skipped = JSON.parse((await f.ok(['vault', 'drill', f.drive, '--json'], { recovery: true })).stdout);
  assert.ok(skipped.recordsSkipped > 0, 'destroyed copy keys are explicitly counted as skips');
});

test('reset names the credential needed at the last seal; recovery history follows the current recovery slot', async t => {
  const f = await fixture(t);
  const driveBefore = tree(f.drive);
  const original = await f.ok(['vault', 'drill', f.drive, '--json'], { recovery: true });
  assert.equal(original.kdf, 0);
  assert.equal(JSON.parse(original.stdout).recoveryDrillPassed, true);
  const reset = await runInline(f.dir, ['vault', 'reset-passphrase', '--vault', f.home, '--recovery-key-stdin', '--passphrase-stdin'], {
    stdin: `${f.recoveryKey}\n${nextPass}\n`,
  });
  assert.equal(reset.code, 0, reset.stderr);
  const work = tree(f.home);
  const old = await f.run(['vault', 'drill', f.drive, '--json']);
  assertFailure(old, 'AUTH');
  assert.equal(old.kdf, 1, 'do not try the copy when the working credential failed');
  const next = await f.run(['vault', 'drill', f.drive, '--json'], { passphrase: nextPass });
  assertFailure(next, 'COPY_CREDENTIAL', /passphrase.*last seal.*recovery key.*vault session/u);
  assert.equal(next.kdf, 2);
  assert.deepEqual(tree(f.home), work);
  const confirmed = await f.ok(['vault', 'drill', f.drive, '--json'], { recovery: true });
  assert.equal(JSON.parse(confirmed.stdout).recoveryDrillPassed, true);
  assert.deepEqual(tree(f.drive), driveBefore);
  await f.seal();
  const followsReceipt = await f.ok(['vault', 'drill', f.drive, '--json'], { passphrase: nextPass });
  assert.equal(JSON.parse(followsReceipt.stdout).recoveryDrillPassed, true, 'passphrase drill finds the existing receipt');
  const rotated = 'TEST ONLY drill rotated passphrase';
  const rekey = await runInline(f.dir, ['vault', 'rekey', '--all', '--vault', f.home, '--passphrase-stdin'], {
    stdin: `${nextPass}\n${rotated}\n`,
  });
  assert.equal(rekey.code, 0, rekey.stderr);
  await f.seal({ recovery: false, passphrase: rotated });
  const history = await f.ok(['vault', 'drill', f.drive, '--json'], { passphrase: rotated });
  assert.equal(JSON.parse(history.stdout).recoveryDrillPassed, false, 'the old recovery receipt does not prove the rotated slot');
});

test('drive damage and rollback are named keyless refusals with zero writes and zero KDFs', async t => {
  const f = await fixture(t, { imported: true, twoSegments: true });
  const cases = [
    ['missing', copy => rmSync(segment(copy, 2), { recursive: true }), 'ROLLBACK_DETECTED'],
    ['swapped', copy => {
      const aside = join(copy, 'segments', 'aside');
      renameSync(segment(copy, 1), aside);
      renameSync(segment(copy, 2), segment(copy, 1));
      renameSync(aside, segment(copy, 2));
    }, 'COPY_VERIFY_FAILED', /CHAIN/u],
    ['flipped', copy => {
      const stream = join(segment(copy, 1), 'pack-0001.fvr');
      const bytes = readFileSync(stream);
      bytes[bytes.length - 1] ^= 1;
      writeFileSync(stream, bytes);
    }, 'COPY_VERIFY_FAILED', /FILE_HASH/u],
  ];
  const beforeHome = tree(f.home);
  for (const [name, corrupt, code, reason] of cases) {
    const copy = join(f.dir, name);
    cpSync(f.drive, copy, { recursive: true });
    makeWritableTree(copy);
    corrupt(copy);
    const beforeDrive = tree(copy);
    const result = await f.run(['vault', 'drill', copy, '--json']);
    assertFailure(result, code, reason);
    assert.equal(result.kdf, 0);
    assert.deepEqual(tree(copy), beforeDrive);
    assert.deepEqual(tree(f.home), beforeHome);
  }
  const other = await fixture(t);
  const beforeOther = tree(other.drive);
  const mismatch = await f.run(['vault', 'drill', other.drive, '--json']);
  assertFailure(mismatch, 'VAULT_MISMATCH');
  assert.equal(mismatch.kdf, 0);
  assert.deepEqual(tree(other.drive), beforeOther);
  assert.deepEqual(tree(f.home), beforeHome);

  const damaged = join(f.dir, 'damaged-keyring');
  cpSync(f.drive, damaged, { recursive: true });
  makeWritableTree(damaged);
  const bytes = readFileSync(keyring(damaged), 'utf8');
  const mac = JSON.parse(bytes).mac;
  writeFileSync(keyring(damaged), bytes.replace(mac, (mac[0] === 'A' ? 'B' : 'A') + mac.slice(1)));
  const beforeDamage = tree(damaged);
  const refused = await f.run(['vault', 'drill', damaged, '--json']);
  assertFailure(refused, 'COPY_KEYRING_DAMAGED');
  assert.equal(refused.kdf, 2);
  assert.deepEqual(tree(damaged), beforeDamage);
  assert.deepEqual(tree(f.home), beforeHome);
});

test('an open-segment redaction and a destroyed key each refuse before staging or a copy KDF', async t => {
  const f = await fixture(t, { imported: true });
  const origDrive = tree(f.drive);
  const item = readEvents(f).find(r => r.event.kind === 'item.imported');
  assert.ok(item);
  const seq = String(item.seq);
  await f.ok(['redact', seq, '--confirm', seq], { recovery: true });
  let before = tree(f.home);
  const drill = () => f.run(['vault', 'drill', f.drive, '--json'], { hooks: {
    drillCheckpoint: () => assert.fail('an older copy must never build a staging index'),
  } });
  const older = await drill();
  assertFailure(older, 'COPY_OLDER_THAN_WITHDRAWAL', /newest withdrawal/u);
  assert.equal(older.kdf, 1);
  assert.deepEqual(tree(f.home), before);
  await f.ok(['collection', 'erase', collection, '--confirm', collection], { recovery: true });
  before = tree(f.home);
  const erased = await drill();
  assertFailure(erased, 'COPY_OLDER_THAN_WITHDRAWAL', /holds a key destroyed on this device/u);
  assert.equal(erased.kdf, 1);
  assert.deepEqual(tree(f.home), before);
  assert.deepEqual(tree(f.drive), origDrive);
});

test('a withdrawal committed during projection is refused at the locked recheck', async t => {
  const f = await fixture(t, { imported: true });
  const item = readEvents(f).find(entry => entry.event.kind === 'item.imported');
  assert.ok(item);
  const before = tree(f.drive);
  let withdrawn = false;
  const result = await f.run(['vault', 'drill', f.drive, '--json'], { recovery: true, hooks: {
    drillCheckpoint: () => {
      if (withdrawn) return;
      const seq = String(item.seq);
      const redact = runBin(f.dir, ['redact', seq, '--confirm', seq, '--vault', f.home, '--recovery-key-stdin'], {
        stdin: `${f.recoveryKey}\n`,
      });
      assert.equal(redact.code, 0, redact.stderr);
      withdrawn = true;
    },
  } });
  assert.ok(withdrawn);
  assertFailure(result, 'COPY_OLDER_THAN_WITHDRAWAL', /newest withdrawal/u);
  assert.ok(!readEvents(f).some(r => r.event.kind === 'drill.completed'));
  assert.deepEqual(tree(f.drive), before);
  assert.ok(!readdirSync(f.home).some(name => name.startsWith('.drill-')));
});

test('a key destroyed during projection is refused at the locked recheck', async t => {
  const f = await fixture(t, { imported: true });
  const before = tree(f.drive);
  let erased = false;
  let staging;
  const result = await f.run(['vault', 'drill', f.drive, '--json'], { recovery: true, hooks: {
    drillCheckpoint: stage => {
      if (erased) return;
      staging = stage;
      const erase = runBin(f.dir, ['collection', 'erase', collection, '--confirm', collection,
        '--vault', f.home, '--recovery-key-stdin'], { stdin: `${f.recoveryKey}\n` });
      assert.equal(erase.code, 0, erase.stderr);
      erased = true;
    },
  } });
  assert.ok(erased);
  assertFailure(result, 'COPY_OLDER_THAN_WITHDRAWAL', /holds a key destroyed on this device/u);
  assert.ok(!readEvents(f).some(r => r.event.kind === 'drill.completed'));
  assert.equal(existsSync(staging), false);
  assert.deepEqual(tree(f.drive), before);
});

test('a hard stop during projection leaves only encrypted staging; retry cleans it, leaves a foreign folder, and passes', async t => {
  const f = await fixture(t, { imported: true });
  const isolatedTemp = join(f.dir, 'temp');
  mkdirSync(isolatedTemp);
  const env = { TMPDIR: isolatedTemp, TEMP: isolatedTemp, TMP: isolatedTemp };
  const argv = ['vault', 'drill', f.drive, '--vault', f.home, '--passphrase-stdin', '--json'];
  const beforeHome = tree(f.home);
  const beforeDrive = tree(f.drive);
  const js = `import { runCli } from ${JSON.stringify(new URL('../dist/cli.js', import.meta.url).href)};
    process.exitCode = await runCli(process.argv.slice(1), { inline: true, testHooks: { drillCheckpoint: () => process.exit(91) } });`;
  const stopped = spawnSync(process.execPath, ['--input-type=module', '-e', js, '--', ...argv], {
    input: `${PASSPHRASE}\n`, encoding: 'utf8', env: cleanEnv(env), timeout: 60000, windowsHide: true,
  });
  assert.ifError(stopped.error);
  assert.equal(stopped.status, 91, stopped.stderr);
  const stages = readdirSync(f.home).filter(name => name.startsWith('.drill-'));
  assert.equal(stages.length, 1);
  const staging = join(f.home, stages[0]);
  noMarker(staging);
  noMarker(isolatedTemp);
  assert.deepEqual(tree(f.home).filter(([path]) => !path.startsWith('.drill-')), beforeHome);
  assert.deepEqual(tree(f.drive), beforeDrive);
  const foreign = join(f.home, stages[0].slice(0, -6) + 'other0');
  mkdirSync(foreign);
  writeFileSync(join(foreign, 'keep'), 'foreign');
  const result = await f.ok(['vault', 'drill', f.drive], { recovery: true });
  assert.match(result.stdout, /passed using the recovery key/u);
  assert.equal(existsSync(staging), false);
  assert.equal(readFileSync(join(foreign, 'keep'), 'utf8'), 'foreign');
  assert.deepEqual(tree(f.drive), beforeDrive);
});

test('the preauthenticated index seam refuses a different snapshot before writing', async t => {
  const f = await fixture(t);
  const bytes = readFileSync(keyring(f.drive));
  const proof = authenticateCopyKeyring(bytes, f.id, { passphrase: PASSPHRASE });
  try {
    const read = inspectSecondCopyRead(f.drive, { workingVault: f.vault, copyId: f.copyId,
      recorded: { segment: f.head.segment, hash: f.head.manifest_sha256 } }).read;
    const different = Buffer.concat([bytes, Buffer.from(' ')]);
    const directory = join(f.dir, 'index-not-created');
    const indexKeyring = join(f.dir, 'keyring-not-created');
    assert.throws(() => rebuildIndex({ directory, vaultDirectory: f.drive, credential: { passphrase: PASSPHRASE },
      secondCopy: { read, keyring: different, indexKeyring, authenticated: proof } }), { code: 'CONFIG' });
    assert.equal(existsSync(directory), false);
    assert.equal(existsSync(indexKeyring), false);
  } finally { proof.dispose(); }
});

test('the shipped CLI stays within the OS peak RSS gate with either credential', async t => {
  const f = await fixture(t, { imported: true });
  const isolatedTemp = join(f.dir, 'temp');
  mkdirSync(isolatedTemp);
  const before = tree(f.drive);
  for (const [kind, flag, secret] of [
    ['passphrase', '--passphrase-stdin', PASSPHRASE], ['recovery', '--recovery-key-stdin', f.recoveryKey],
  ]) {
    const result = measureCliPeakRss(['vault', 'drill', f.drive, '--vault', f.home, flag, '--json'], {
      stdin: `${secret}\n`, env: { TMPDIR: isolatedTemp, TEMP: isolatedTemp, TMP: isolatedTemp },
    });
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(result.stdout);
    assert.equal(report.ok, true);
    assert.equal(report.credential, kind);
    assert.ok(report.recordsChecked > 1);
    const peakMiB = result.externalPeakKiB / 1024;
    t.diagnostic(`${process.platform} Node ${process.versions.node}: vault drill ${kind} peak RSS = ${peakMiB.toFixed(2)} MiB`);
    assert.ok(peakMiB <= 256 * 0.95, 'existing CLI gates require five percent headroom');
    noMarker(isolatedTemp);
    assert.ok(!readdirSync(f.home).some(name => name.startsWith('.drill-')));
    assert.deepEqual(tree(f.drive), before);
  }
});

function restoreAnchor(f) {
  return anchorPayload(chainAnchor(f.id, readVaultMetadata(f.vault).signing_public_key,
    { segment: f.head.segment, hash: f.head.manifest_sha256 }));
}

function restoreArgs(f, home, { source = f.drive, anchor = restoreAnchor(f), passphrase, json = true } = {}) {
  return ['vault', 'restore', source, '--anchor', anchor, '--vault', home,
    passphrase === undefined ? '--recovery-key-stdin' : '--passphrase-stdin', ...(json ? ['--json'] : [])];
}

function restore(f, home, options = {}) {
  return runInline(f.dir, restoreArgs(f, home, options), {
    stdin: `${options.passphrase ?? f.recoveryKey}\n`, hooks: options.hooks,
  });
}

function noPublication(home) {
  if (existsSync(home)) assert.deepEqual(readdirSync(home), []);
}

test('restore requires an anchor and an empty home; foreign staging and a target inside the copy are refused', async t => {
  const f = await fixture(t);
  const home = join(f.dir, 'restore');
  const args = restoreArgs(f, home);
  assert.equal(parseCommandLine(args, {}).timeoutSeconds, 86400);
  assert.throws(() => parseCommandLine(args.filter((_, i) => i !== 3 && i !== 4), {}), /requires --anchor/u);
  assert.throws(() => parseCommandLine([...args, '--passphrase-stdin'], {}));
  const malformed = await restore(f, home, { anchor: 'invalid-anchor' });
  assert.match(malformed.stderr, /\[USAGE\]/u);
  assert.equal(malformed.kdf, 0);
  assert.equal(existsSync(home), false);
  const foreign = join(home, '.restore-0101010101010101');
  mkdirSync(foreign, { recursive: true });
  writeFileSync(join(foreign, 'restore-stage'), 'unrelated');
  const before = tree(home);
  assertFailure(await restore(f, home), 'NOT_EMPTY', /no `vault` folder and nothing except/u);
  assert.deepEqual(tree(home), before);
  const inside = join(f.drive, 'not-created');
  assertFailure(await restore(f, inside), 'INSIDE_COPY');
  assert.equal(existsSync(inside), false);
  const nested = join(foreign, 'copy');
  writeFileSync(join(foreign, 'restore-stage'), 'foundry-restore/1 .restore-0101010101010101\n');
  cpSync(f.drive, nested, { recursive: true });
  const overlap = tree(home);
  assertFailure(await restore(f, home, { source: nested }), 'INSIDE_COPY');
  assert.deepEqual(tree(home), overlap);
});

test('restore verifies the sealed keyring snapshot, retires orphan keys and resumes the same registered copy without adopt', async t => {
  const f = await fixture(t, { imported: true });
  const home = join(f.dir, 'restore');
  const raw = decodeRecoveryKey(f.recoveryKey);
  try {
    for (const id of ['aa'.repeat(16), 'bb'.repeat(16)]) stageIndexKey(keyring(f.vault), f.id, { recoveryKey: raw }, id).fill(0);
  } finally { raw.fill(0); }
  const sealed = JSON.parse((await f.seal()).stdout);
  const snapshot = readFileSync(keyring(f.drive));
  const orphanIds = JSON.parse(snapshot).keys.filter(key => key.kind === 'index' && key.state === 'active').map(key => key.key_id);
  assert.ok(orphanIds.length >= 2);
  const origDrive = tree(f.drive);
  let checkedSnapshot = false;
  const result = await restore(f, home, { anchor: sealed.anchor, passphrase: PASSPHRASE, hooks: {
    restoreCheckpoint: (phase, stage) => {
      if (phase !== 'before-rebuild') return;
      assert.deepEqual(readFileSync(keyring(join(stage, 'vault'))), snapshot);
      checkedSnapshot = true;
    },
  } });
  assert.equal(result.code, 0, result.stderr);
  assert.equal(result.kdf, 1);
  assert.equal(checkedSnapshot, true);
  assert.equal(JSON.parse(result.stdout).suggestion, null);
  assert.deepEqual(readdirSync(home).sort(), ['index', 'vault']);
  const keys = JSON.parse(readFileSync(keyring(join(home, 'vault')))).keys.filter(key => key.kind === 'index');
  assert.equal(keys.filter(key => key.state === 'active').length, 1);
  for (const id of orphanIds) assert.equal(keys.find(key => key.key_id === id)?.state, 'destroyed');
  assert.deepEqual(tree(f.drive), origDrive);
  const search = await runInline(f.dir, ['search', marker, '--vault', home, '--recovery-key-stdin', '--json'], { stdin: `${f.recoveryKey}\n` });
  assert.equal(search.code, 0, search.stderr);
  assert.match(search.stdout, new RegExp(marker, 'u'));
  const session = await runInline(f.dir, ['vault', 'session', f.drive, '--vault', home, '--recovery-key-stdin', '--json'], {
    stdin: `${f.recoveryKey}\n`, hooks: ntfs,
  });
  assert.equal(session.code, 0, session.stderr);
  assert.equal(JSON.parse(readFileSync(join(home, REGISTER_NAME))).copies[0].copy_id, f.copyId);
});

function flip(path, offset = 0) {
  const bytes = readFileSync(path);
  bytes[offset < 0 ? bytes.length + offset : offset] ^= 1;
  writeFileSync(path, bytes);
}

const firstStream = root => join(segment(root, 1), readdirSync(segment(root, 1)).find(name => name.endsWith('.fvr')));

test('restore names rollback, chain, file hash, signature, wrong-vault, missing-keyring and authentication refusals', async t => {
  const f = await fixture(t, { twoSegments: true });
  const home = join(f.dir, 'restore');
  const other = await fixture(t);
  for (const [name, code, change, reason] of [
    ['missing', 'ANCHOR', root => rmSync(segment(root, 2), { recursive: true })],
    ['swapped', 'COPY_VERIFY_FAILED', root => {
      const tmp = join(f.dir, 'swap');
      renameSync(segment(root, 1), tmp);
      renameSync(segment(root, 2), segment(root, 1));
      renameSync(tmp, segment(root, 2));
    }, /CHAIN/u],
    ['stream', 'COPY_VERIFY_FAILED', root => flip(firstStream(root), -1), /FILE_HASH/u],
    ['signature', 'COPY_VERIFY_FAILED', root => flip(join(segment(root, 1), 'MANIFEST.sig')), /SIGNATURE/u],
    ['mounted-iso', 'COPY_NO_KEYRING', root => {
      rmSync(join(root, 'keyring'), { recursive: true });
      rmSync(join(root, 'COPY.json'));
    }, /this copy holds no keyring; a restore needs one/u],
  ]) {
    const source = join(f.dir, name);
    cpSync(f.drive, source, { recursive: true });
    makeWritableTree(source);
    change(source);
    const before = tree(source);
    const result = await restore(f, home, { source, passphrase: PASSPHRASE });
    assertFailure(result, code, reason);
    assert.equal(result.kdf, 0);
    noPublication(home);
    assert.deepEqual(tree(source), before);
  }
  const before = tree(other.drive);
  assertFailure(await restore(f, home, { source: other.drive }), 'ANCHOR');
  assert.deepEqual(tree(other.drive), before);
  const wrong = await restore(f, home, { passphrase: nextPass });
  assertFailure(wrong, 'AUTH', /wrong credential, or the copy’s keyring is damaged/u);
  assert.equal(wrong.kdf, 1);
  noPublication(home);
});

test('restore refuses a sealed copy with one flipped bit in the keyring MAC', async t => {
  const f = await fixture(t);
  const home = join(f.dir, 'restore');
  const source = join(f.dir, 'damaged');
  cpSync(f.drive, source, { recursive: true });
  makeWritableTree(source);
  const text = readFileSync(keyring(source), 'utf8');
  const { mac } = JSON.parse(text);
  const bytes = Buffer.from(mac, 'base64');
  bytes[0] ^= 1;
  writeFileSync(keyring(source), text.replace(mac, bytes.toString('base64')));
  const before = tree(source);
  const result = await restore(f, home, { source, passphrase: PASSPHRASE });
  assertFailure(result, 'MAC', /wrong credential, or the copy’s keyring is damaged/u);
  assert.equal(result.kdf, 1);
  noPublication(home);
  assert.deepEqual(tree(source), before);
});

test('restore compares transferred metadata, manifest, signature and stream bytes to inspection digests', async t => {
  const f = await fixture(t);
  const home = join(f.dir, 'restore');
  const source = join(f.dir, 'changed');
  cpSync(f.drive, source, { recursive: true });
  makeWritableTree(source);
  const before = tree(source);
  for (const path of [join(source, 'VAULT.json'), join(segment(source, 1), 'MANIFEST.json'),
    join(segment(source, 1), 'MANIFEST.sig'), firstStream(source)]) {
    const expected = readFileSync(path);
    const result = await restore(f, home, { source, hooks: {
      restoreCheckpoint: point => { if (point === 'before-copy') flip(path); },
    } });
    assertFailure(result, 'CHANGED', /changed after inspection/u);
    assert.notDeepEqual(readFileSync(path), expected);
    writeFileSync(path, expected);
    assert.deepEqual(tree(source), before);
    noPublication(home);
  }
});

test('restore writes a fresh verified HEAD and excludes an unfinished segment', async t => {
  const f = await fixture(t);
  const oldHead = readFileSync(join(f.drive, 'HEAD.json'));
  const sealed = JSON.parse((await f.seal()).stdout);
  const newHead = readFileSync(join(f.drive, 'HEAD.json'));
  const source = join(f.dir, 'behind');
  cpSync(f.drive, source, { recursive: true });
  makeWritableTree(source);
  writeFileSync(join(source, 'HEAD.json'), oldHead);
  mkdirSync(segment(source, 3));
  const before = tree(source);
  const home = join(f.dir, 'restore');
  const manifest = join(segment(source, 1), 'MANIFEST.json');
  const snapshot = keyring(source);
  const opens = { inspection: 0, transfer: 0, snapshot: 0 };
  const open = fs.openSync;
  let transfer = false;
  let result;
  fs.openSync = (path, ...args) => {
    if (path === manifest) opens[transfer ? 'transfer' : 'inspection']++;
    if (path === snapshot) opens.snapshot++;
    return open(path, ...args);
  };
  syncBuiltinESMExports();
  try {
    result = await restore(f, home, { source, hooks: {
      restoreCheckpoint: point => { if (point === 'before-copy') transfer = true; },
    } });
  } finally {
    fs.openSync = open;
    syncBuiltinESMExports();
  }
  assert.equal(result.code, 0, result.stderr);
  assert.deepEqual(opens, { inspection: 1, transfer: 1, snapshot: 1 });
  assert.equal(JSON.parse(result.stdout).anchor, sealed.anchor);
  assert.deepEqual(readFileSync(join(home, 'vault', 'HEAD.json')), newHead);
  assert.equal(existsSync(segment(join(home, 'vault'), 3)), false);
  assert.deepEqual(tree(source), before);
});

test('restore projects a sealed withdrawal before exposing any matching search result', async t => {
  const f = await fixture(t, { imported: true });
  const item = readEvents(f).find(r => r.event.kind === 'item.imported');
  assert.ok(item);
  const seq = String(item.seq);
  await f.ok(['redact', seq, '--confirm', seq], { recovery: true });
  const { anchor } = JSON.parse((await f.seal()).stdout);
  const before = tree(f.drive);
  const home = join(f.dir, 'restore');
  const result = await restore(f, home, { anchor });
  assert.equal(result.code, 0, result.stderr);
  const search = await runInline(f.dir, ['search', marker, '--vault', home, '--recovery-key-stdin', '--json'], {
    stdin: `${f.recoveryKey}\n`,
  });
  assert.equal(search.code, 0, search.stderr);
  assert.doesNotMatch(search.stdout, new RegExp(marker, 'u'));
  assert.deepEqual(tree(f.drive), before);
});

function stopRestoreChild(f, home, point, env) {
  const js = `import { runCli } from ${JSON.stringify(new URL('../dist/cli.js', import.meta.url).href)};
    process.exitCode = await runCli(process.argv.slice(1), { inline: true, testHooks: {
      restoreCheckpoint: p => { if (p === ${JSON.stringify(point)}) process.exit(91); }
    } });`;
  const stopped = spawnSync(process.execPath, ['--input-type=module', '-e', js, '--', ...restoreArgs(f, home)], {
    input: `${f.recoveryKey}\n`, encoding: 'utf8', env: cleanEnv(env), timeout: 60000, windowsHide: true,
  });
  assert.ifError(stopped.error);
  assert.equal(stopped.status, 91, stopped.stderr);
}

function stopRestore(f, home, point, env) {
  stopRestoreChild(f, home, point, env);
  const stage = readdirSync(home).find(name => name.startsWith('.restore-'));
  assert.ok(stage);
  return stage;
}

test('restore refuses a live restore lock and retries a hard stop before staging exists', async t => {
  const f = await fixture(t);
  const home = join(f.dir, 'restore');
  const lock = join(home, LOCK_NAME);
  mkdirSync(home);
  const live = JSON.stringify({ pid: process.pid, command: 'vault restore', started: new Date().toISOString(), host: hostname() });
  writeFileSync(lock, live);
  assertFailure(await restore(f, home), 'BUSY', /another backthought command is running/u);
  assert.deepEqual(readdirSync(home), [LOCK_NAME]);
  assert.equal(readFileSync(lock, 'utf8'), live);
  unlinkSync(lock);

  stopRestoreChild(f, home, 'before-stage');
  assert.deepEqual(readdirSync(home), [LOCK_NAME]);
  assert.equal(JSON.parse(readFileSync(lock, 'utf8')).command, 'vault restore');
  const before = tree(f.drive);
  const retry = await restore(f, home);
  assert.equal(retry.code, 0, retry.stderr);
  assert.match(retry.stderr, /recovered a stale lock/u);
  assert.deepEqual(readdirSync(home).sort(), ['index', 'vault']);
  assert.deepEqual(tree(f.drive), before);
});

test('restore removes staging contents before the marker and retries an interrupted deletion', async t => {
  const f = await fixture(t);
  const home = join(f.dir, 'restore');
  const before = tree(f.drive);
  const name = stopRestore(f, home, 'mid-copy');
  const stage = join(home, name);
  const markerFile = join(stage, 'restore-stage');
  const markerText = readFileSync(markerFile, 'utf8');
  mkdirSync(join(stage, 'index')); // Model a prior run that also began building its staging index.
  symlinkSync(f.drive, join(stage, 'index', 'drive-link'), process.platform === 'win32' ? 'junction' : 'dir');
  assert.deepEqual(readdirSync(stage).sort(), ['index', 'restore-stage', 'vault']);
  assert.equal(stopRestore(f, home, 'stage-entry-removed'), name);
  const remaining = readdirSync(stage).sort();
  assert.equal(remaining.length, 2, 'one data entry was removed before the stop');
  assert.ok(remaining.includes('restore-stage'));
  assert.equal(readFileSync(markerFile, 'utf8'), markerText);
  const retry = await restore(f, home);
  assert.equal(retry.code, 0, retry.stderr);
  assert.deepEqual(readdirSync(home).sort(), ['index', 'vault']);
  assert.deepEqual(tree(f.drive), before);
});

test('restore reclaims empty and incomplete-marker stages but will not delete unmarked content', async t => {
  const f = await fixture(t);
  const before = tree(f.drive);
  const name = '.restore-0101010101010101';
  const linkedHome = join(f.dir, 'linked-stage');
  mkdirSync(linkedHome);
  const linkedStage = join(linkedHome, name);
  symlinkSync(f.drive, linkedStage, process.platform === 'win32' ? 'junction' : 'dir');
  const linked = await restore(f, linkedHome);
  assertFailure(linked, 'NOT_EMPTY');
  assert.ok(linked.stderr.includes(name));
  assert.ok(lstatSync(linkedStage).isSymbolicLink());
  for (const incomplete of [false, true]) {
    const home = join(f.dir, incomplete ? 'partial-marker' : 'empty-stage');
    const stage = join(home, name);
    mkdirSync(stage, { recursive: true });
    if (incomplete) writeFileSync(join(stage, 'restore-stage'), 'foundry-restore/1 .restore-0101');
    const foreign = join(stage, 'keep');
    writeFileSync(foreign, 'unowned content');
    const refusal = await restore(f, home);
    assertFailure(refusal, 'NOT_EMPTY');
    assert.ok(refusal.stderr.includes(name));
    assert.equal(readFileSync(foreign, 'utf8'), 'unowned content');
    unlinkSync(foreign);
    const retry = await restore(f, home);
    assert.equal(retry.code, 0, retry.stderr);
    assert.deepEqual(readdirSync(home).sort(), ['index', 'vault']);
  }
  assert.deepEqual(tree(f.drive), before);
});

test('restore retries a hard stop during copy and refuses to clean up when the home has foreign data', async t => {
  const f = await fixture(t, { imported: true, twoSegments: true });
  const home = join(f.dir, 'restore');
  const isolatedTemp = join(f.dir, 'temp');
  mkdirSync(isolatedTemp);
  const before = tree(f.drive);
  const stage = stopRestore(f, home, 'mid-copy', { TMPDIR: isolatedTemp, TEMP: isolatedTemp, TMP: isolatedTemp });
  assert.equal(existsSync(join(home, 'vault')), false);
  assert.equal(existsSync(join(home, 'index')), false);
  noMarker(join(home, stage));
  noMarker(isolatedTemp);
  const unrelated = join(home, 'foreign');
  writeFileSync(unrelated, 'keep');
  assertFailure(await restore(f, home), 'NOT_EMPTY');
  assert.equal(readFileSync(unrelated, 'utf8'), 'keep');
  assert.ok(existsSync(join(home, stage)));
  unlinkSync(unrelated);
  const retry = await restore(f, home, { json: false });
  assert.equal(retry.code, 0, retry.stderr);
  assert.match(retry.stdout, /state as of the verified copy anchor/u);
  assert.match(retry.stdout, /passphrase current at the copy’s last seal/u);
  assert.match(retry.stdout, /backthought vault reset-passphrase/u);
  assert.deepEqual(readdirSync(home).sort(), ['index', 'vault']);
  assert.deepEqual(tree(f.drive), before);
});

test('vault-first interruption is usable; the next normal rebuild retires the sole stranded index key', async t => {
  const f = await fixture(t, { imported: true });
  const home = join(f.dir, 'restore');
  const isolatedTemp = join(f.dir, 'temp');
  mkdirSync(isolatedTemp);
  const before = tree(f.drive);
  const stage = stopRestore(f, home, 'vault-published', { TMPDIR: isolatedTemp, TEMP: isolatedTemp, TMP: isolatedTemp });
  const vault = join(home, 'vault');
  assert.equal(verifyVault(vault).position.hash, f.head.manifest_sha256);
  assert.equal(existsSync(join(home, 'index')), false);
  noMarker(join(home, stage));
  noMarker(isolatedTemp);
  const indexKeys = () => JSON.parse(readFileSync(keyring(vault))).keys.filter(key => key.kind === 'index');
  const stranded = indexKeys().filter(key => key.state === 'active');
  assert.equal(stranded.length, 1);
  const interrupted = tree(home);
  const refused = await restore(f, home);
  assertFailure(refused, 'NOT_EMPTY');
  assert.ok(refused.stderr.includes(stage));
  assert.deepEqual(tree(home), interrupted);
  const rebuilt = await runInline(f.dir, ['index', 'rebuild', '--vault', home, '--recovery-key-stdin'], { stdin: `${f.recoveryKey}\n` });
  assert.equal(rebuilt.code, 0, rebuilt.stderr);
  assert.equal(indexKeys().filter(key => key.state === 'active').length, 1);
  assert.equal(indexKeys().find(key => key.key_id === stranded[0].key_id)?.state, 'destroyed');
  assert.ok(existsSync(join(home, stage)), 'normal rebuild does not remove restore staging');
  assert.deepEqual(tree(f.drive), before);
});

test('an index rename failure after vault publish names the restored vault and manual recovery steps', async t => {
  const f = await fixture(t, { imported: true });
  const home = join(f.dir, 'restore');
  const before = tree(f.drive);
  let staged;
  const result = await restore(f, home, { hooks: {
    restoreCheckpoint: (point, stage) => {
      if (point !== 'vault-published') return;
      staged = stage;
      renameSync(join(stage, 'index'), join(stage, 'held-index'));
    },
  } });
  assertFailure(result, 'IO', /ENOENT/u);
  assert.match(result.stderr, /the vault was restored; run `backthought index rebuild` and delete the unfinished staging folder/u);
  assert.ok(staged);
  const stage = readdirSync(home).find(name => name.startsWith('.restore-'));
  assert.equal(join(home, stage), staged);
  assert.ok(result.stderr.includes(`"${stage}"`));
  assert.equal(verifyVault(join(home, 'vault')).position.hash, f.head.manifest_sha256);
  assert.equal(existsSync(join(home, 'index')), false);
  assert.deepEqual(tree(f.drive), before);
});

test('the shipped restore CLI passes the OS peak RSS gate and leaves no plaintext in either credential mode', async t => {
  const f = await fixture(t, { imported: true });
  const isolatedTemp = join(f.dir, 'temp');
  mkdirSync(isolatedTemp);
  const before = tree(f.drive);
  for (const kind of ['passphrase', 'recovery']) {
    const home = join(f.dir, `restore-${kind}`);
    const passphrase = kind === 'passphrase' ? PASSPHRASE : undefined;
    const result = measureCliPeakRss(restoreArgs(f, home, { passphrase }), {
      stdin: `${passphrase ?? f.recoveryKey}\n`, env: { TMPDIR: isolatedTemp, TEMP: isolatedTemp, TMP: isolatedTemp },
    });
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(result.stdout);
    assert.equal(report.credential, kind);
    if (kind === 'recovery') assert.match(report.suggestion, /backthought vault reset-passphrase/u);
    const peakMiB = result.externalPeakKiB / 1024;
    t.diagnostic(`${process.platform} Node ${process.versions.node}: vault restore ${kind} peak RSS = ${peakMiB.toFixed(2)} MiB`);
    assert.ok(peakMiB <= 256 * 0.95, 'existing CLI gates require five percent headroom');
    noMarker(home);
    noMarker(isolatedTemp);
    assert.deepEqual(tree(f.drive), before);
  }
});
