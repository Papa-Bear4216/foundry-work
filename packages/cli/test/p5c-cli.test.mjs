import assert from 'node:assert/strict';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { runCli } from '../dist/cli.js';
import { initVault, PASSPHRASE, runInline, scratch } from './helpers.mjs';

describe('P-5c CLI additions (A-64: vault copy check-target and --fields-stdin)', () => {
  it('vault copy check-target is keyless, read-only, detects FAT32, disk relation, and existing copies', async t => {
    const dir = scratch(t);
    const run = async (argv, opts = {}) => {
      const r = await runInline(dir, argv, opts);
      return { code: r.code, out: r.stdout, err: r.stderr };
    };
    const { home } = await initVault(dir);
    const target = join(dir, 'copy-target');

    // Empty nonexistent target: check-target creates nothing and writes nothing
    const emptyRes = await run(['vault', 'copy', 'check-target', target, '--vault', home, '--json']);
    assert.equal(emptyRes.code, 0, emptyRes.err);
    assert.equal(existsSync(target), false, 'check-target must not create the target folder');
    const emptyJson = JSON.parse(emptyRes.out);
    assert.equal(emptyJson.ok, true);
    assert.equal(emptyJson.fileSystemRefused, false);
    assert.equal(emptyJson.existingCopy, false);
    assert.equal(emptyJson.state, 'empty');
    assert.equal(emptyJson.disk, 'same-volume');

    // FAT32 refusal reported structurally without throwing
    const fatRes = await run(['vault', 'copy', 'check-target', target, '--vault', home, '--json'], {
      hooks: { secondCopyProbe: () => ({ type: 'fat32', method: 'injected' }) },
    });
    assert.equal(fatRes.code, 0, fatRes.err);
    const fatJson = JSON.parse(fatRes.out);
    assert.equal(fatJson.eligible, false);
    assert.equal(fatJson.fileSystem, 'fat32');
    assert.equal(fatJson.fileSystemRefused, true);
    assert.equal(fatJson.existingCopy, null);
    assert.equal(fatJson.state, 'fat-refused');

    // Non-empty foreign folder is still refused
    const foreign = join(dir, 'foreign');
    mkdirSync(foreign);
    writeFileSync(join(foreign, 'notes.txt'), 'not a copy');
    const foreignRes = await run(['vault', 'copy', 'check-target', foreign, '--vault', home, '--json']);
    assert.equal(foreignRes.code, 2);
    assert.match(foreignRes.err, /\[TARGET_NOT_EMPTY\]/u);

    // Existing copy of this vault is detected as existingCopy: true
    const initCopy = await run(['vault', 'copy', 'init', target, '--vault', home, '--passphrase-stdin', '--json'], {
      stdin: `${PASSPHRASE}\n`,
    });
    assert.equal(initCopy.code, 0, initCopy.err);
    const existingRes = await run(['vault', 'copy', 'check-target', target, '--vault', home, '--json']);
    assert.equal(existingRes.code, 0, existingRes.err);
    const existingJson = JSON.parse(existingRes.out);
    assert.equal(existingJson.existingCopy, true);
    assert.equal(existingJson.state, 'copy');
    assert.ok(typeof existingJson.copyId === 'string' && existingJson.copyId.length === 32);
  });

  it('--fields-stdin passes displayName and consent note on stdin line 2 without argv leakage', async t => {
    const dir = scratch(t);
    const run = async (argv, opts = {}) => {
      const r = await runInline(dir, argv, opts);
      return { code: r.code, out: r.stdout, err: r.stderr };
    };
    const { home } = await initVault(dir);

    // Argument validation: requires stdin credential flag and forbids combining with argv field flags
    const noCred = await run(['profile', 'add', 'partner', '--fields-stdin', '--vault', home, '--json']);
    assert.equal(noCred.code, 1);
    const bothName = await run(['profile', 'add', 'partner', '--fields-stdin', '--display-name', 'Alex', '--passphrase-stdin', '--vault', home, '--json'], {
      stdin: `${PASSPHRASE}\n{}\n`,
    });
    assert.equal(bothName.code, 1);
    const bothNote = await run(['consent', 'record', 'partner', '--basis', 'other', '--fields-stdin', '--note', 'x', '--passphrase-stdin', '--vault', home, '--json'], {
      stdin: `${PASSPHRASE}\n{}\n`,
    });
    assert.equal(bothNote.code, 1);

    // Unknown or mismatched JSON key rejected before KDF
    const wrongField = await run(['profile', 'add', 'partner', '--fields-stdin', '--passphrase-stdin', '--vault', home, '--json'], {
      stdin: `${PASSPHRASE}\n{"note":"wrong"}\n`,
    });
    assert.equal(wrongField.code, 1);

    // Valid profile add with displayName via stdin JSON
    const addRes = await run(['profile', 'add', 'partner', '--fields-stdin', '--passphrase-stdin', '--vault', home, '--json'], {
      stdin: `${PASSPHRASE}\n${JSON.stringify({ displayName: 'Partner Display' })}\n`,
    });
    assert.equal(addRes.code, 0, addRes.err);
    const addJson = JSON.parse(addRes.out);
    assert.equal(addJson.ok, true);
    assert.equal(addJson.displayNameSet, true);
    assert.equal(addRes.out.includes('Partner Display'), false, 'mutation output stays masked');

    // Verify stored display name via --reveal
    const listRes = await run(['profile', 'list', '--reveal', '--passphrase-stdin', '--vault', home, '--json'], {
      stdin: `${PASSPHRASE}\n`,
    });
    assert.equal(listRes.code, 0, listRes.err);
    const partner = JSON.parse(listRes.out).profiles.find(p => p.profile === 'partner');
    assert.equal(partner?.displayName, 'Partner Display');

    // Valid consent record with basis=other and note via stdin JSON
    const emptyOther = await run(['consent', 'record', 'partner', '--basis', 'other', '--fields-stdin', '--passphrase-stdin', '--vault', home, '--json'], {
      stdin: `${PASSPHRASE}\n{}\n`,
    });
    assert.notEqual(emptyOther.code, 0, 'basis=other without note must fail');

    const consentRes = await run(['consent', 'record', 'partner', '--basis', 'other', '--fields-stdin', '--passphrase-stdin', '--vault', home, '--json'], {
      stdin: `${PASSPHRASE}\n${JSON.stringify({ note: 'Written agreement on file' })}\n`,
    });
    assert.equal(consentRes.code, 0, consentRes.err);
    const consentJson = JSON.parse(consentRes.out);
    assert.equal(consentJson.ok, true);
    assert.equal(consentJson.noteSet, true);
    assert.equal(consentRes.out.includes('Written agreement'), false, 'mutation output stays masked');

    const listConsent = await run(['consent', 'list', '--reveal', '--passphrase-stdin', '--vault', home, '--json'], {
      stdin: `${PASSPHRASE}\n`,
    });
    assert.equal(listConsent.code, 0, listConsent.err);
    const rec = JSON.parse(listConsent.out).consents.find(c => c.profile === 'partner');
    assert.equal(rec?.note, 'Written agreement on file');
  });
});
