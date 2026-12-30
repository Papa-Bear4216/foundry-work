// TEST ONLY: P-2a (A-48) `foundry profile erase`, `foundry collection erase` and `foundry erase status`. Imported from
// `profiles-cli.test.mjs` (the package test script lists its files explicitly). Every archive, word and label here is
// synthetic.
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { syntheticEmail, writeZipArchive } from 'importers/fixtures';
import { decodeKeyring, decodeRecoveryKey, decodeVaultMetadata } from 'vault';
import { parseCommandLine } from '../dist/args.js';
import { ERASE_CONSENT_NOTE, ERASE_LIMITS } from '../dist/errors.js';
import { cleanEnv, initVault, PASSPHRASE, runInline, scratch } from './helpers.mjs';

export const WORDS = { a2023: 'zorblaxwhimsy', b2024: 'quimblefrost', owner: 'ownerlumarith' };
export const COLLECTION_2023 = 'partner/google-takeout/mail/2023';
export const COLLECTION_2024 = 'partner/google-takeout/mail/2024';
const STDIN = { stdin: `${PASSPHRASE}\n` };

function message(id, date, subject, body) {
  return [
    `From ${id}@xxx ${date.mbox}`,
    `From: <${syntheticEmail('sender-p2a')}>`,
    `To: <${syntheticEmail('recipient-p2a')}>`,
    `Date: ${date.rfc}`,
    `Subject: ${subject}`,
    'Content-Type: text/plain; charset="utf-8"',
    '',
    body,
    '',
  ].join('\r\n');
}

const Y2023 = { mbox: 'Tue Apr 11 14:30:00 +0000 2023', rfc: 'Tue, 11 Apr 2023 14:30:00 +0000' };
const Y2024 = { mbox: 'Mon Mar 04 10:00:00 +0000 2024', rfc: 'Mon, 04 Mar 2024 10:00:00 +0000' };

/** A mail archive whose messages land in the given years' default collections. */
export async function mailArchive(dir, name, messages) {
  const path = join(dir, name);
  await writeZipArchive(path, [{
    path: 'Takeout/Mail/All mail Including Spam and Trash.mbox',
    data: Buffer.from(messages.join(''), 'utf8'),
    compression: 'deflate',
  }]);
  return path;
}

/** A vault with `me` (one owner mail) and `partner` (one mail in 2023, one in 2024), both imported and indexed. */
export async function erasureHome(t) {
  const dir = scratch(t, 'foundry-erase-');
  const { home, recoveryKey } = await initVault(dir);
  const run = (argv, options = STDIN) => runInline(dir, [...argv, '--vault', home, '--passphrase-stdin'], options);
  const ok = async argv => {
    const result = await run(argv);
    assert.equal(result.code, 0, `${argv.join(' ')}: ${result.stderr}`);
    return result;
  };
  await ok(['profile', 'add', 'me', '--display-name', 'TEST ONLY Owner']);
  await ok(['profile', 'add', 'partner', '--display-name', 'TEST ONLY Partner Label']);
  await ok(['consent', 'record', 'partner', '--basis', 'exported-by-them']);
  const owner = await mailArchive(dir, 'owner.zip', [message(2001, Y2024, 'Owner note', `Owner text ${WORDS.owner}.`)]);
  const partner = await mailArchive(dir, 'partner.zip', [
    message(1001, Y2023, 'Partner older', `Older text ${WORDS.a2023}.`),
    message(1002, Y2024, 'Partner newer', `Newer text ${WORDS.b2024}.`),
  ]);
  await ok(['import', owner]);
  await ok(['import', partner, '--profile', 'partner']);
  const searchCount = async word => {
    const result = await ok(['search', word, '--json']);
    return JSON.parse(result.stdout).results.length;
  };
  return { dir, home, recoveryKey, run, ok, searchCount, archives: { owner, partner } };
}

/** Key states of the working keyring (no labels), sorted. */
export function keyStates(home) {
  const vaultDir = join(home, 'vault');
  const id = decodeVaultMetadata(readFileSync(join(vaultDir, 'VAULT.json'))).vault_id;
  const unlocked = decodeKeyring(readFileSync(join(vaultDir, 'keyring', 'keyring.json')), { passphrase: PASSPHRASE }, id);
  try {
    return unlocked.keyring.keys.filter(entry => entry.kind !== 'index').map(entry => `${entry.key_id}:${entry.state}`).sort();
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
}

export const recoveryOf = recoveryKey => ({ recoveryKey: decodeRecoveryKey(recoveryKey) });

test('P-2a CLI parse: --confirm is required and must match; me is refused; 0 KDF runs; nothing echoed', async t => {
  const dir = scratch(t);
  const { home } = await initVault(dir);
  const planted = 'PLANTED-CONFIRM-TOKEN-4417';
  for (const [argv, code, exit] of [
    [['profile', 'erase', 'partner'], 'USAGE', 1],
    [['profile', 'erase', 'partner', '--confirm', planted], 'USAGE', 1],
    [['profile', 'erase', 'partner', '--confirm', 'child'], 'USAGE', 1],
    [['collection', 'erase', COLLECTION_2023, '--confirm', `${COLLECTION_2023}x`], 'USAGE', 1],
    [['collection', 'erase', COLLECTION_2023], 'USAGE', 1],
    [['profile', 'erase', 'me', '--confirm', 'me'], 'ERASE_NOT_ALLOWED', 2],
    // R26-6: `<profile>/system` is no longer refused before the key (see the r1 #11 tests).
    [['erase', 'status', 'me'], 'ERASE_NOT_ALLOWED', 2],
  ]) {
    const result = await runInline(dir, [...argv, '--vault', home, '--passphrase-stdin'], STDIN);
    assert.equal(result.code, exit, argv.join(' '));
    assert.match(result.stderr, new RegExp(`\\[${code}\\]\\n$`, 'u'), argv.join(' '));
    assert.equal(result.kdf, 0, `${argv.join(' ')}: no key derivation`);
    assert.doesNotMatch(result.stderr, new RegExp(planted, 'u'));
    assert.equal(result.stdout, '');
  }
  // The value after --confirm is an option value, not an extra positional (the secret guard accepts it).
  const parsed = parseCommandLine(['collection', 'erase', COLLECTION_2023, '--confirm', COLLECTION_2023], cleanEnv());
  assert.equal(parsed.command, 'collection erase');
  assert.equal(parsed.targetCollection, COLLECTION_2023);
  assert.equal(parseCommandLine(['erase', 'status', COLLECTION_2023], cleanEnv()).eraseSubject, COLLECTION_2023);
  for (const argv of [['profile', 'erase', '--help'], ['collection', 'erase', '--help'], ['erase', 'status', '--help']]) {
    const help = await runInline(dir, argv);
    assert.equal(help.code, 0);
    assert.match(help.stdout, /^Usage: backthought /u);
  }
  const main = await runInline(dir, ['--help']);
  for (const word of ['profile erase', 'collection erase', 'erase status']) assert.ok(main.stdout.includes(word));
});

test('P-2a CLI collection erase: three states on three lines, the limits and the consent sentence; --json has three fields; a rerun resumes', async t => {
  const h = await erasureHome(t);
  const target = COLLECTION_2023;
  const erased = await h.run(['collection', 'erase', target, '--confirm', target]);
  assert.equal(erased.code, 0, erased.stderr);
  const lines = erased.stdout.split('\n');
  assert.deepEqual(lines.slice(0, 3), ['Hidden: yes', 'Removed from the index: yes', 'Key destroyed: on 1 of 1 copies']);
  assert.ok(erased.stdout.includes(ERASE_CONSENT_NOTE));
  for (const limit of ERASE_LIMITS) assert.ok(erased.stdout.includes(limit));
  assert.doesNotMatch(lines.slice(0, 3).join('\n'), /\b(deleted|erased|gone)\b/iu, 'the states are never one word');
  assert.equal(erased.kdf, 1, 'one passphrase KDF for the whole erasure');
  // A rerun finds every step done and reports the same states.
  const again = await h.run(['collection', 'erase', target, '--confirm', target, '--json']);
  assert.equal(again.code, 0, again.stderr);
  // R26-7: an erase's --json also carries the disclosure sentence as its own field; erase status keeps three.
  assert.deepEqual(JSON.parse(again.stdout), {
    hidden: true, removedFromIndex: true, keyDestroyed: { onCopies: 1, ofCopies: 1, stillHolding: [] },
    disclosure: ERASE_CONSENT_NOTE,
  });
  const status = await h.run(['erase', 'status', target, '--json']);
  assert.equal(status.code, 0, status.stderr);
  assert.deepEqual(Object.keys(JSON.parse(status.stdout)), ['hidden', 'removedFromIndex', 'keyDestroyed']);
  const text = await h.run(['erase', 'status', target]);
  assert.equal(text.stdout, 'Hidden: yes\nRemoved from the index: yes\nKey destroyed: on 1 of 1 copies\n');
  // Unknown target: refused with the fixed reason text.
  const unknown = await h.run(['collection', 'erase', 'partner/google-takeout/mail/1999', '--confirm', 'partner/google-takeout/mail/1999']);
  assert.equal(unknown.code, 2);
  assert.match(unknown.stderr, /nothing to erase.*\[ERASE_NOT_ALLOWED\]\n$/u);
  assert.doesNotMatch(unknown.stderr, /1999/u, 'the target is never echoed');
});

test('P-2a CLI profile erase: child can be added afterwards; partner is ERASED for profile add and import', async t => {
  const h = await erasureHome(t);
  const erased = await h.run(['profile', 'erase', 'partner', '--confirm', 'partner']);
  assert.equal(erased.code, 0, erased.stderr);
  assert.deepEqual(erased.stdout.split('\n').slice(0, 3), ['Hidden: yes', 'Removed from the index: yes', 'Key destroyed: on 1 of 1 copies']);
  const added = await h.run(['profile', 'add', 'child', '--display-name', 'TEST ONLY Child']);
  assert.equal(added.code, 0, added.stderr);
  const again = await h.run(['profile', 'add', 'partner']);
  assert.equal(again.code, 2);
  assert.match(again.stderr, /was erased.*\[ERASED\]\n$/u);
  const keys = keyStates(h.home);
  const reimport = await h.run(['import', h.archives.partner, '--profile', 'partner']);
  assert.equal(reimport.code, 2);
  assert.match(reimport.stderr, /\[ERASED\]\n$/u);
  assert.deepEqual(keyStates(h.home), keys, 'no key created');
});

for (const point of ['after-event', 'after-keys', 'index-before-publish']) {
  test(`P-2a CLI crash at ${point}: the rerun ends in the same state as an uninterrupted erase`, async t => {
    const h = await erasureHome(t);
    const target = COLLECTION_2023;
    const hooks = { eraseCheckpoint: at => { if (at === point) throw new Error(`TEST ONLY crash at ${point}`); } };
    const crashed = await h.run(['collection', 'erase', target, '--confirm', target], { ...STDIN, hooks });
    assert.equal(crashed.code, 2);
    const status = JSON.parse((await h.ok(['erase', 'status', target, '--json'])).stdout);
    assert.equal(status.hidden, true);
    // R33-4: after step 2 the generation's checkpoint predates the destroyed key, so status runs the writers' proof and
    // reports "index must be rebuilt"; after step 1 only (no key destroyed yet) step 3 is simply not done.
    assert.equal(status.removedFromIndex, point === 'after-event' ? false : 'rebuild-needed');
    assert.equal(status.keyDestroyed.onCopies, point === 'after-event' ? 0 : 1);
    assert.equal(status.keyDestroyed.ofCopies, 1);
    if (point === 'after-event') {
      // The step-1 window: search shows nothing, a re-import is ERASED and creates no key.
      assert.equal(await h.searchCount(WORDS.a2023), 0);
      assert.equal(await h.searchCount(WORDS.b2024), 1, 'the other collection stays');
      const keys = keyStates(h.home);
      const reimport = await h.run(['import', h.archives.partner, '--profile', 'partner']);
      assert.equal(reimport.code, 2);
      assert.match(reimport.stderr, /\[ERASED\]/u);
      assert.deepEqual(keyStates(h.home), keys, 'the refused import created no key');
    }
    const resumed = await h.run(['collection', 'erase', target, '--confirm', target, '--json']);
    assert.equal(resumed.code, 0, resumed.stderr);
    assert.deepEqual(JSON.parse(resumed.stdout), {
      hidden: true, removedFromIndex: true, keyDestroyed: { onCopies: 1, ofCopies: 1, stillHolding: [] },
      disclosure: ERASE_CONSENT_NOTE,
    });
    // Compare with an uninterrupted run on a second home: same key-state shape, same search results.
    const other = await erasureHome(t);
    await other.ok(['collection', 'erase', target, '--confirm', target]);
    const shape = home => keyStates(home).map(line => line.split(':')[1]).sort();
    assert.deepEqual(shape(h.home), shape(other.home));
    for (const word of Object.values(WORDS)) assert.equal(await h.searchCount(word), await other.searchCount(word));
  });
}
