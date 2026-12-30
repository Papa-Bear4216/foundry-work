// TEST ONLY: `foundry vault rekey --all` (P-2c1b). Synthetic archives and secrets only.
import assert from 'node:assert/strict';
import { copyFileSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { decodeKeyring, decodeRecoveryKey, decodeVaultMetadata, erasureKeyIds, openVaultReplay } from 'vault';
import { parseCommandLine } from '../dist/args.js';
import { initVault, PASSPHRASE, runInline, runWorker, scratch, takeoutFolder } from './helpers.mjs';
// P-2c2b: the collection rekey tests run with this file (the package test script lists its files explicitly).
import './rekey-collection.test.mjs';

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
  // P-2c2b: the usage line now names both forms (`<profile>/<name>` or --all); a single collection operand is legal.
  assert.throws(() => parseCommandLine(['vault', 'rekey'], {}), error => {
    assert.equal(error.code, 'USAGE');
    assert.match(error.message, /or --all, not both/u);
    return true;
  });
  // Design 4.4: the secret-input guard runs before any other argument decision, so a surplus token is
  // refused as an unexpected argument (it might be a pasted secret) rather than the --all usage line.
  for (const argv of [['vault', 'rekey', 'me/a/2023', 'foo'], ['vault', 'rekey', '--all', 'foo']]) {
    assert.throws(() => parseCommandLine(argv, {}), error => {
      assert.match(error.message, /Unexpected command-line arguments/u);
      return true;
    });
  }
  assert.throws(() => parseCommandLine(['vault', 'rekey', '--bogus'], {}), error => {
    assert.equal(error.code, 'USAGE');
    assert.match(error.message, /or --all, not both/u);
    return true;
  });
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
  assert.match(rekey.stdout, /0 of 0 second copies hold the new keys/u);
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

  const id = decodeVaultMetadata(readFileSync(join(home, 'vault', 'VAULT.json'))).vault_id;
  const beforeErase = decodeKeyring(readFileSync(keyringPath(home)), { passphrase: THIRD_PASSPHRASE }, id);
  let lineage;
  try {
    lineage = erasureKeyIds(beforeErase, { profile: 'me', collection: contacts });
    assert.ok(lineage.length >= 3, `expected current plus historical ids, got ${lineage.length}`);
  } finally {
    beforeErase.masterKey.fill(0);
    for (const key of beforeErase.keys.values()) key.fill(0);
  }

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

  const afterErase = decodeKeyring(readFileSync(keyringPath(home)), { passphrase: THIRD_PASSPHRASE }, id);
  try {
    for (const keyId of lineage) {
      const entry = afterErase.keyring.keys.find(row => row.key_id === keyId);
      assert.equal(entry?.state, 'destroyed', `historical id ${keyId} is destroyed`);
    }
  } finally {
    afterErase.masterKey.fill(0);
    for (const key of afterErase.keys.values()) key.fill(0);
  }

  const replay = openVaultReplay(join(home, 'vault'), { passphrase: THIRD_PASSPHRASE });
  try {
    const skipped = new Set();
    const liveCollections = new Set();
    for (const entry of replay.replay()) {
      if (entry.type === 'skipped' && lineage.includes(entry.keyId)) skipped.add(entry.keyId);
      if (entry.type === 'event' && entry.event.kind === 'item.imported') liveCollections.add(entry.event.collection);
    }
    assert.ok(skipped.size >= 1, 'replay skips records under collection A keys');
    assert.ok([...skipped].every(keyId => lineage.includes(keyId)));
    assert.equal(liveCollections.has(contacts), false, 'erased collection A has no live item.imported events');
    assert.ok([...liveCollections].some(name => String(name).includes('calendar')), 'collection B still replays');
  } finally {
    replay.close();
  }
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

  let seqNew;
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
    if (i === 0) {
      const listedNew = await runInline(dir, ['search', 'session', '--vault', home, '--passphrase-stdin', '--json'], {
        stdin: next,
      });
      assert.equal(listedNew.code, 0, listedNew.stderr);
      seqNew = JSON.parse(listedNew.stdout).results[0].eventSeq;
      const redactedNew = await runInline(
        dir,
        ['redact', String(seqNew), '--confirm', String(seqNew), '--vault', home, '--passphrase-stdin'],
        { stdin: next },
      );
      assert.equal(redactedNew.code, 0, redactedNew.stderr);
    }
    const rebuilt = await runInline(dir, ['index', 'rebuild', '--vault', home, '--passphrase-stdin'], { stdin: next });
    assert.equal(rebuilt.code, 0, rebuilt.stderr);
    const still = await runInline(dir, ['search', 'Given1', '--vault', home, '--passphrase-stdin', '--json'], {
      stdin: next,
    });
    assert.equal(JSON.parse(still.stdout).results.length, 0);
    const sessionHidden = await runInline(dir, ['search', 'session', '--vault', home, '--passphrase-stdin', '--json'], {
      stdin: next,
    });
    assert.equal(
      JSON.parse(sessionHidden.stdout).results.some(hit => hit.eventSeq === seqNew),
      false,
      'item redacted with the new credential stays hidden',
    );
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

  const after = await runWorker(dir, ['vault', 'rekey', '--all', '--vault', home, '--passphrase-stdin'], {
    stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n`,
    hooks: { rekeyStallRebuild: true },
  });
  assert.equal(after.code, 2, after.stderr);
  assert.match(after.stderr, /\[INTERRUPTED\]/u);
  assert.equal(after.stderr.includes('[INTERNAL]'), false);
  assert.equal(/terminated/iu.test(after.stderr), false);
  assert.match(after.stderr, /the keys are already rotated/u);
  assert.equal(after.stderr.includes(NEW_PASSPHRASE), false);
  assert.equal(after.stderr.includes(PASSPHRASE), false);

  const rebuilt = await runInline(dir, ['index', 'rebuild', '--vault', home, '--passphrase-stdin'], {
    stdin: NEW_PASSPHRASE,
  });
  assert.equal(rebuilt.code, 0, rebuilt.stderr);
  const found = await runInline(dir, ['search', 'Given1', '--vault', home, '--passphrase-stdin', '--json'], {
    stdin: NEW_PASSPHRASE,
  });
  assert.equal(found.code, 0, found.stderr);
  assert.ok(JSON.parse(found.stdout).results.length > 0);
  const id = decodeVaultMetadata(readFileSync(join(home, 'vault', 'VAULT.json'))).vault_id;
  const ring = decodeKeyring(readFileSync(keyringPath(home)), { passphrase: NEW_PASSPHRASE }, id);
  try {
    const live = ring.keyring.keys.filter(entry => entry.kind === 'index' && entry.state === 'active');
    assert.equal(live.length, 1, 'single live index key after rebuild');
  } finally {
    ring.masterKey.fill(0);
    for (const key of ring.keys.values()) key.fill(0);
  }
});

test('refusals before any write: empty new passphrase, older keyring, format 1', async t => {
  const { dir, home, recoveryKey } = await importedVault(t);
  const original = readFileSync(keyringPath(home));
  const empty = await runInline(dir, ['vault', 'rekey', '--all', '--vault', home, '--passphrase-stdin'], {
    stdin: `${PASSPHRASE}\n\n`,
  });
  assert.equal(empty.code, 2);
  assert.equal(empty.stderr, 'backthought: the new passphrase must not be empty [EMPTY_PASSPHRASE]\n');
  assert.equal(empty.kdf, 0);
  assert.ok(original.equals(readFileSync(keyringPath(home))), 'empty passphrase leaves the keyring unchanged');

  const reused = await runInline(dir, ['vault', 'rekey', '--all', '--vault', home, '--passphrase-stdin'], {
    stdin: `${PASSPHRASE}\n${PASSPHRASE}\n`,
  });
  assert.equal(reused.code, 2, reused.stderr);
  assert.equal(reused.stderr, 'backthought: the new passphrase must not be the current credential [PASSPHRASE_REUSED]\n');
  assert.equal(reused.kdf, 0);
  assert.ok(original.equals(readFileSync(keyringPath(home))), 'reused passphrase leaves the keyring unchanged');

  const reusedRecovery = await runInline(
    dir,
    ['vault', 'rekey', '--all', '--vault', home, '--recovery-key-stdin', '--passphrase-stdin'],
    { stdin: `${recoveryKey}\n${recoveryKey}\n` },
  );
  assert.equal(reusedRecovery.code, 2, reusedRecovery.stderr);
  assert.equal(reusedRecovery.stderr, 'backthought: the new passphrase must not be the current credential [PASSPHRASE_REUSED]\n');
  assert.equal(reusedRecovery.kdf, 0);
  assert.ok(original.equals(readFileSync(keyringPath(home))), 'reused recovery text leaves the keyring unchanged');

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
  assert.equal(older.stderr, `backthought: ${KEYRING_OLDER} [KEYRING_OLDER]\n`);
  assert.ok(backupBytesEqual(), 'older-keyring refusal leaves the restored keyring unchanged');
  function backupBytesEqual() {
    return readFileSync(backup).equals(readFileSync(keyringPath(home)));
  }

  const other = scratch(t);
  const { home: home2 } = await initVault(other);
  const beforeVersion = readFileSync(keyringPath(home2));
  const ringText = beforeVersion.toString('utf8');
  writeFileSync(keyringPath(home2), ringText.replace('foundry-keyring/2', 'foundry-keyring/1'));
  const format1 = readFileSync(keyringPath(home2));
  const version = await runInline(dir, ['vault', 'rekey', '--all', '--vault', home2, '--passphrase-stdin'], {
    stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n`,
  });
  assert.equal(version.code, 2, version.stderr);
  assert.match(version.stderr, /\[VERSION\]/u);
  assert.ok(format1.equals(readFileSync(keyringPath(home2))), 'format-1 refusal leaves the keyring unchanged');
});

test('--json shape; copies not counted; --debug never quotes the new recovery key', async t => {
  const { dir, home } = await importedVault(t);
  const json = await runInline(
    dir,
    ['vault', 'rekey', '--all', '--vault', home, '--passphrase-stdin', '--json', '--debug'],
    { stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n` },
  );
  assert.equal(json.code, 0, json.stderr);
  const body = JSON.parse(json.stdout);
  assert.equal(body.ok, true);
  assert.equal(body.indexRebuilt, true);
  decodeRecoveryKey(body.recoveryKey);
  assert.equal(body.copies.confirmed, 0);
  assert.equal(body.copies.total, 0);
  assert.equal(json.stderr.includes(body.recoveryKey), false);

  const { dir: dir2, home: home2 } = await importedVault(t);
  const counted = await runInline(dir2, ['vault', 'rekey', '--all', '--vault', home2, '--passphrase-stdin'], {
    stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n`,
    hooks: { eraseRegisterFault: true },
  });
  assert.equal(counted.code, 0, counted.stderr);
  assert.match(counted.stdout, /second copies: not counted/u);
  const printed = printedRecovery(counted.stdout);
  assert.equal(counted.stderr.includes(printed), false);

  const { dir: dir3, home: home3 } = await importedVault(t);
  const unreadable = await runInline(
    dir3,
    ['vault', 'rekey', '--all', '--vault', home3, '--passphrase-stdin', '--json'],
    { stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n`, hooks: { eraseRegisterFault: true } },
  );
  assert.equal(unreadable.code, 0, unreadable.stderr);
  const unreadableBody = JSON.parse(unreadable.stdout);
  assert.equal(unreadableBody.copies.confirmed, null);
  assert.equal(unreadableBody.copies.total, null);

  const { dir: dir4, home: home4, recoveryKey } = await importedVault(t);
  const debugFail = await runInline(
    dir4,
    ['vault', 'rekey', '--all', '--vault', home4, '--recovery-key-stdin', '--passphrase-stdin', '--debug'],
    { stdin: `${recoveryKey}\n${recoveryKey}\n` },
  );
  assert.equal(debugFail.code, 2, debugFail.stderr);
  assert.equal(debugFail.stderr.includes(recoveryKey), false);

  const { dir: dir5, home: home5 } = await importedVault(t);
  let keptPrinted;
  const afterPublish = await runInline(
    dir5,
    ['vault', 'rekey', '--all', '--vault', home5, '--passphrase-stdin', '--debug'],
    {
      stdin: `${PASSPHRASE}\n${NEW_PASSPHRASE}\n`,
      hooks: {
        rekeyCheckpoint: (point, printed) => {
          if (point !== 'after-publish') return;
          keptPrinted = printed;
          throw new Error('TEST ONLY ' + printed);
        },
      },
    },
  );
  assert.equal(afterPublish.code, 2, afterPublish.stderr);
  assert.match(afterPublish.stderr, /TEST ONLY/u);
  assert.match(afterPublish.stderr, /the keys are already rotated/u);
  assert.ok(keptPrinted);
  assert.equal(afterPublish.stderr.includes(keptPrinted), false);
});
