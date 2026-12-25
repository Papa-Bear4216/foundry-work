// TEST ONLY: registered sealed copies, synthetic records, and typed test credentials.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { authenticateCopyKeyring, rebuildIndex } from 'foundry-index';
import { syntheticEmail, writeZipArchive } from 'importers/fixtures';
import { decodeRecoveryKey, ensureCollectionKeys, openVaultReplay, readVaultMetadata } from 'vault';
import { inspectSecondCopyRead, replayCopyRegister } from 'vault/second-copy';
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
