// TEST ONLY: `foundry vault rekey --all` (P-2c1b). Synthetic archives and secrets only.
import assert from 'node:assert/strict';
import { copyFileSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { decodeKeyring, decodeRecoveryKey, decodeVaultMetadata } from 'vault';
import { parseCommandLine } from '../dist/args.js';
import { initVault, PASSPHRASE, runInline, scratch, takeoutFolder } from './helpers.mjs';

const NEW_PASSPHRASE = 'TEST ONLY rekey passphrase';
const THIRD_PASSPHRASE = 'TEST ONLY rekey passphrase three';
const KEYRING_OLDER = 'the vault keyring is older than the one this index last saw (a restored backup?); restore your current keyring and try again';

function printedRecovery(stdout) {
  const match = /^\s{4}(\S+)$/mu.exec(stdout);
  if (!match) throw new Error('rekey printed no recovery key');
  return match[1];
}

function keyringPath(home) {
  return join(home, 'vault', 'keyring', 'keyring.json');
}

async function importedVault(t) {
  const dir = scratch(t);
  const { home, recoveryKey } = await initVault(dir);
  const { folder } = await takeoutFolder(dir);
  const imported = await runInline(dir, ['import', folder, '--vault', home, '--passphrase-stdin', '--json'], {
    stdin: PASSPHRASE + '\n',
  });
  assert.equal(imported.code, 0, imported.stderr);
  return { dir, home, recoveryKey, folder, itemsAdded: JSON.parse(imported.stdout).itemsAdded };
}

test('vault rekey without --all, or with an extra argument, is a usage error', () => {
  assert.throws(() => parseCommandLine(['vault', 'rekey'], {}), error => {
    assert.equal(error.code, 'USAGE');
    assert.match(error.message, /only --all is available/u);
    return true;
  });
  // Design 4.4: the secret-input guard runs before any other argument decision, so a surplus token is
  // refused as an unexpected argument (it might be a pasted secret) rather than the --all usage line.
  for (const argv of [['vault', 'rekey', 'foo'], ['vault', 'rekey', '--all', 'foo']]) {
    assert.throws(() => parseCommandLine(argv, {}), error => {
      assert.match(error.message, /Unexpected command-line arguments/u);
      return true;
    });
  }
  const parsed = parseCommandLine(['vault', 'rekey', '--all'], {});
  assert.equal(parsed.command, 'vault rekey');
  assert.equal(parsed.timeoutSeconds, 21600);
});

test('happy path: passphrase rekey prints the recovery key once, old credentials fail, search and lineage skip work', async t => {
  const { dir, home, recoveryKey, folder, itemsAdded } = await importedVault(t);
  const before = decodeKeyring(
    readFileSync(keyringPath(home)),
    { passphrase: PASSPHRASE },
    decodeVaultMetadata(readFileSync(join(home, 'vault', 'VAULT.json'))).vault_id,
  );
  const beforeIds = before.keyring.keys.filter(entry => entry.kind === 'collection' && entry.state === 'active')
    .map(entry => entry.key_id).sort();
  before.masterKey.fill(0);
  for (const key of before.keys.values()) key.fill(0);

  const rekey = await runInline(dir, ['vault', 'rekey', '--all', '--vault', home, '--passphrase-stdin'], {
    stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n`,
  });
  assert.equal(rekey.code, 0, rekey.stderr);
  assert.equal(rekey.kdf, 2, 'current passphrase unlock + new passphrase wrap');
  const printed = printedRecovery(rekey.stdout);
  assert.equal(rekey.stdout.split(printed).length - 1, 1);
  assert.match(rekey.stdout, /The master key, profile keys, collection keys and index key are rotated/u);
  assert.match(rekey.stdout, /The index is rebuilt/u);
  assert.equal(rekey.stdout.includes('second copies hold the new keys'), false, 'no second copies: skip the wait-line');
  decodeRecoveryKey(printed);

  const after = decodeKeyring(
    readFileSync(keyringPath(home)),
    { passphrase: NEW_PASSPHRASE },
    decodeVaultMetadata(readFileSync(join(home, 'vault', 'VAULT.json'))).vault_id,
  );
  try {
    const afterIds = after.keyring.keys.filter(entry => entry.kind === 'collection' && entry.state === 'active')
      .map(entry => entry.key_id).sort();
    assert.notDeepEqual(afterIds, beforeIds, 'collection encryption key ids changed');
  } finally {
    after.masterKey.fill(0);
    for (const key of after.keys.values()) key.fill(0);
  }

  const oldPass = await runInline(dir, ['search', 'Given1', '--vault', home, '--passphrase-stdin'], { stdin: PASSPHRASE });
  assert.equal(oldPass.code, 2);
  assert.match(oldPass.stderr, /\[(AUTH|MAC)\]/u);
  const oldRecovery = await runInline(dir, ['search', 'Given1', '--vault', home, '--recovery-key-stdin'], {
    stdin: recoveryKey,
  });
  assert.equal(oldRecovery.code, 2);

  const found = await runInline(dir, ['search', 'Given1', '--vault', home, '--passphrase-stdin', '--json'], {
    stdin: NEW_PASSPHRASE,
  });
  assert.equal(found.code, 0, found.stderr);
  assert.ok(JSON.parse(found.stdout).results.some(hit => hit.snippet.includes('Given1')));

  const byNewRecovery = await runInline(dir, ['search', 'Given1', '--vault', home, '--recovery-key-stdin', '--json'], {
    stdin: printed,
  });
  assert.equal(byNewRecovery.code, 0, byNewRecovery.stderr);
  assert.ok(JSON.parse(byNewRecovery.stdout).results.length > 0);

  const again = await runInline(dir, ['import', folder, '--vault', home, '--passphrase-stdin', '--json'], {
    stdin: NEW_PASSPHRASE,
  });
  assert.equal(again.code, 0, again.stderr);
  const skipped = JSON.parse(again.stdout);
  assert.equal(skipped.itemsAdded, 0, 'R-C6: same archive is skipped after rekey');
  assert.equal(skipped.itemsAlreadyPresent, itemsAdded);

  const extra = scratch(t);
  const { folder: other } = await takeoutFolder(extra, { contactsCount: 2, calendarEvents: 1, mailMessages: 2 });
  const fresh = await runInline(dir, ['import', other, '--vault', home, '--passphrase-stdin', '--json'], {
    stdin: NEW_PASSPHRASE,
  });
  assert.equal(fresh.code, 0, fresh.stderr);
  assert.ok(JSON.parse(fresh.stdout).itemsAdded > 0, 'a new archive still stores');

  const second = await runInline(dir, ['vault', 'rekey', '--all', '--vault', home, '--passphrase-stdin'], {
    stdin: `${NEW_PASSPHRASE}\n${THIRD_PASSPHRASE}\n`,
  });
  assert.equal(second.code, 0, second.stderr);
  const twice = await runInline(dir, ['import', folder, '--vault', home, '--passphrase-stdin', '--json'], {
    stdin: THIRD_PASSPHRASE,
  });
  assert.equal(twice.code, 0, twice.stderr);
  const skippedTwice = JSON.parse(twice.stdout);
  assert.equal(skippedTwice.itemsAdded, 0, 'R-C6: same archive is skipped after a second rekey');
  assert.equal(skippedTwice.itemsAlreadyPresent, itemsAdded);
});

test('after two rekeys, erasing collection A hides its items and leaves B intact', async t => {
  const { dir, home } = await importedVault(t);
  const first = await runInline(dir, ['vault', 'rekey', '--all', '--vault', home, '--passphrase-stdin'], {
    stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n`,
  });
  assert.equal(first.code, 0, first.stderr);
  const second = await runInline(dir, ['vault', 'rekey', '--all', '--vault', home, '--passphrase-stdin'], {
    stdin: `${NEW_PASSPHRASE}\n${THIRD_PASSPHRASE}\n`,
  });
  assert.equal(second.code, 0, second.stderr);

  const listed = await runInline(dir, ['collection', 'list', '--reveal', '--vault', home, '--passphrase-stdin', '--json'], {
    stdin: THIRD_PASSPHRASE,
  });
  assert.equal(listed.code, 0, listed.stderr);
  const names = JSON.parse(listed.stdout).collections.map(row => row.collection).filter(Boolean);
  const contacts = names.find(name => String(name).includes('contacts'));
  const calendar = names.find(name => String(name).includes('calendar'));
  assert.ok(contacts && calendar, `expected contacts and calendar collections, got ${names.join(', ')}`);

  const erased = await runInline(
    dir,
    ['collection', 'erase', contacts, '--confirm', contacts, '--vault', home, '--passphrase-stdin', '--json'],
    { stdin: THIRD_PASSPHRASE },
  );
  assert.equal(erased.code, 0, erased.stderr);
  const erasedBody = JSON.parse(erased.stdout);
  assert.equal(erasedBody.hidden, true);
  assert.equal(erasedBody.removedFromIndex, true);
  assert.equal(erasedBody.keyDestroyed.onCopies, 1);

  const status = await runInline(
    dir,
    ['erase', 'status', contacts, '--vault', home, '--passphrase-stdin', '--json'],
    { stdin: THIRD_PASSPHRASE },
  );
  assert.equal(status.code, 0, status.stderr);
  assert.equal(JSON.parse(status.stdout).keyDestroyed.onCopies, 1);

  const fromA = await runInline(dir, ['search', 'Given1', '--vault', home, '--passphrase-stdin', '--json'], {
    stdin: THIRD_PASSPHRASE,
  });
  assert.equal(fromA.code, 0, fromA.stderr);
  assert.equal(JSON.parse(fromA.stdout).results.length, 0, 'erased collection A is absent from search');

  const fromB = await runInline(dir, ['search', 'session', '--vault', home, '--passphrase-stdin', '--json'], {
    stdin: THIRD_PASSPHRASE,
  });
  assert.equal(fromB.code, 0, fromB.stderr);
  assert.ok(JSON.parse(fromB.stdout).results.length > 0, 'collection B stays searchable');
});

test('recovery-key rekey: one KDF (new passphrase wrap); search works after', async t => {
  const { dir, home, recoveryKey } = await importedVault(t);
  const rekey = await runInline(
    dir,
    ['vault', 'rekey', '--all', '--vault', home, '--recovery-key-stdin', '--passphrase-stdin'],
    { stdin: `${recoveryKey}\n${NEW_PASSPHRASE}\n` },
  );
  assert.equal(rekey.code, 0, rekey.stderr);
  assert.equal(rekey.kdf, 1, 'recovery unlock is 0 scrypt; new passphrase wrap is 1');
  const printed = printedRecovery(rekey.stdout);
  const found = await runInline(dir, ['search', 'Given1', '--vault', home, '--passphrase-stdin', '--json'], {
    stdin: NEW_PASSPHRASE,
  });
  assert.equal(found.code, 0, found.stderr);
  assert.ok(JSON.parse(found.stdout).results.length > 0);
  const byRecovery = await runInline(dir, ['search', 'Given1', '--vault', home, '--recovery-key-stdin'], {
    stdin: printed,
  });
  assert.equal(byRecovery.code, 0, byRecovery.stderr);
});

test('tombstones survive a rekey: redacted item stays hidden and is refused on re-import', async t => {
  const { dir, home, folder } = await importedVault(t);
  const listed = await runInline(dir, ['search', 'Given1', '--vault', home, '--passphrase-stdin', '--json'], {
    stdin: PASSPHRASE,
  });
  const seq = JSON.parse(listed.stdout).results[0].eventSeq;
  const redacted = await runInline(
    dir,
    ['redact', String(seq), '--confirm', String(seq), '--vault', home, '--passphrase-stdin'],
    { stdin: PASSPHRASE },
  );
  assert.equal(redacted.code, 0, redacted.stderr);

  for (let i = 0; i < 2; i++) {
    const current = i === 0 ? PASSPHRASE : NEW_PASSPHRASE;
    const next = i === 0 ? NEW_PASSPHRASE : THIRD_PASSPHRASE;
    const rekey = await runInline(dir, ['vault', 'rekey', '--all', '--vault', home, '--passphrase-stdin'], {
      stdin: `${current}\n${next}\n`,
    });
    assert.equal(rekey.code, 0, rekey.stderr);
    const hidden = await runInline(dir, ['search', 'Given1', '--vault', home, '--passphrase-stdin', '--json'], {
      stdin: next,
    });
    assert.equal(hidden.code, 0, hidden.stderr);
    assert.equal(JSON.parse(hidden.stdout).results.length, 0);
    const rebuilt = await runInline(dir, ['index', 'rebuild', '--vault', home, '--passphrase-stdin'], { stdin: next });
    assert.equal(rebuilt.code, 0, rebuilt.stderr);
    const still = await runInline(dir, ['search', 'Given1', '--vault', home, '--passphrase-stdin', '--json'], {
      stdin: next,
    });
    assert.equal(JSON.parse(still.stdout).results.length, 0);
    const imported = await runInline(dir, ['import', folder, '--vault', home, '--passphrase-stdin', '--json'], {
      stdin: next,
    });
    assert.equal(imported.code, 0, imported.stderr);
    assert.ok(JSON.parse(imported.stdout).itemsRefusedRedacted >= 1);
  }
});

test('kill before-publish leaves the old keyring; kill after-publish prints guidance', async t => {
  const { dir, home } = await importedVault(t);
  const original = readFileSync(keyringPath(home));
  const before = await runInline(dir, ['vault', 'rekey', '--all', '--vault', home, '--passphrase-stdin'], {
    stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n`,
    hooks: { rekeyCheckpoint: point => { if (point === 'before-publish') throw new Error('TEST ONLY before publish'); } },
  });
  assert.equal(before.code, 2, before.stderr);
  assert.equal(before.stderr.includes('keys are already rotated'), false);
  assert.ok(original.equals(readFileSync(keyringPath(home))), 'keyring bytes unchanged');
  const stillOld = await runInline(dir, ['search', 'Given1', '--vault', home, '--passphrase-stdin'], {
    stdin: PASSPHRASE,
  });
  assert.equal(stillOld.code, 0, stillOld.stderr);

  const after = await runInline(dir, ['vault', 'rekey', '--all', '--vault', home, '--passphrase-stdin', '--debug'], {
    stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n`,
    hooks: { rekeyCheckpoint: point => { if (point === 'after-publish') throw new Error('TEST ONLY after publish'); } },
  });
  assert.equal(after.code, 2, after.stderr);
  assert.match(after.stderr, /the keys are already rotated/u);
  assert.match(after.stderr, /\[INTERNAL\]/u);
  assert.equal(after.stderr.includes(NEW_PASSPHRASE), false);
  assert.equal(after.stderr.includes(PASSPHRASE), false);
  const newWorks = await runInline(dir, ['search', 'Given1', '--vault', home, '--passphrase-stdin', '--json'], {
    stdin: NEW_PASSPHRASE,
  });
  assert.equal(newWorks.code, 0, newWorks.stderr);
  assert.ok(JSON.parse(newWorks.stdout).results.length > 0, 'search rebuilds after publish');
});

test('refusals before any write: empty new passphrase, older keyring, format 1', async t => {
  const { dir, home } = await importedVault(t);
  const empty = await runInline(dir, ['vault', 'rekey', '--all', '--vault', home, '--passphrase-stdin'], {
    stdin: `${PASSPHRASE}\n\n`,
  });
  assert.equal(empty.code, 2);
  assert.equal(empty.stderr, 'foundry: the new passphrase must not be empty [EMPTY_PASSPHRASE]\n');
  assert.equal(empty.kdf, 0);

  const backup = join(dir, 'keyring.bak');
  copyFileSync(keyringPath(home), backup);
  const rekey = await runInline(dir, ['vault', 'rekey', '--all', '--vault', home, '--passphrase-stdin'], {
    stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n`,
  });
  assert.equal(rekey.code, 0, rekey.stderr);
  copyFileSync(backup, keyringPath(home));
  const older = await runInline(dir, ['vault', 'rekey', '--all', '--vault', home, '--passphrase-stdin'], {
    stdin: `${PASSPHRASE}\n${THIRD_PASSPHRASE}\n`,
  });
  assert.equal(older.code, 2, older.stderr);
  assert.equal(older.stderr, `foundry: ${KEYRING_OLDER} [KEYRING_OLDER]\n`);

  const other = scratch(t);
  const { home: home2 } = await initVault(other);
  const ringText = readFileSync(keyringPath(home2), 'utf8');
  writeFileSync(keyringPath(home2), ringText.replace('foundry-keyring/2', 'foundry-keyring/1'));
  const version = await runInline(dir, ['vault', 'rekey', '--all', '--vault', home2, '--passphrase-stdin'], {
    stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n`,
  });
  assert.equal(version.code, 2, version.stderr);
  assert.match(version.stderr, /\[VERSION\]/u);
});

test('--json shape; copies not counted; --debug never quotes the new recovery key', async t => {
  const { dir, home } = await importedVault(t);
  const json = await runInline(dir, ['vault', 'rekey', '--all', '--vault', home, '--passphrase-stdin', '--json'], {
    stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n`,
  });
  assert.equal(json.code, 0, json.stderr);
  const body = JSON.parse(json.stdout);
  assert.equal(body.ok, true);
  assert.equal(body.indexRebuilt, true);
  decodeRecoveryKey(body.recoveryKey);
  assert.equal(body.copies.confirmed, 0);
  assert.equal(body.copies.total, 0);

  const { dir: dir2, home: home2 } = await importedVault(t);
  const counted = await runInline(dir2, ['vault', 'rekey', '--all', '--vault', home2, '--passphrase-stdin'], {
    stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n`,
    hooks: { eraseRegisterFault: true },
  });
  assert.equal(counted.code, 0, counted.stderr);
  assert.match(counted.stdout, /second copies: not counted/u);
  const printed = printedRecovery(counted.stdout);
  assert.equal(counted.stderr.includes(printed), false);
});
