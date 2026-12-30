import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import process from 'node:process';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  ChildRunner, childArguments, cleanWizardTempFiles, cloudSyncWarningText, deriveWizardState, detectCloudSync,
  HOME_POINTER_ERROR_CODE, HOME_POINTER_ERROR_MESSAGE, HomePointerError, inspectHomePointer, pointerPath,
  readHomePointer, readSettings, readWizardProgress, SETTINGS_FILE, startWizard, validateHomePath,
  WIZARD_COMMANDS, WIZARD_STATE_FILE, writeHomePointer, writeSettings, writeWizardProgress,
} from '../dist/index.js';

const REAL_CLI = fileURLToPath(new URL('../../cli/bin/backthought.mjs', import.meta.url));

function rawHttp(port, { method = 'GET', path = '/', headers = {}, body = '' } = {}) {
  return new Promise((resolveReq, rejectReq) => {
    const req = httpRequest({ host: '127.0.0.1', port, method, path, headers }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolveReq({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    req.on('error', rejectReq);
    if (body) req.write(body);
    req.end();
  });
}

async function openSession(handle) {
  const parsed = new URL(handle.url);
  const port = Number(parsed.port);
  const host = `127.0.0.1:${port}`;
  const origin = `http://127.0.0.1:${port}`;
  const tokenPath = `/?token=${parsed.searchParams.get('token')}`;
  const ex = await rawHttp(port, { method: 'GET', path: tokenPath, headers: { Host: host } });
  assert.equal(ex.status, 303);
  const cookie = (ex.headers['set-cookie']?.[0] ?? '').split(';')[0];
  const pageId = randomBytes(16).toString('hex');
  const postJson = async (path, payload = {}) => {
    const res = await rawHttp(port, {
      method: 'POST', path,
      headers: { Host: host, Origin: origin, Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...payload, pageId }),
    });
    return { status: res.status, json: res.body ? JSON.parse(res.body) : undefined, body: res.body };
  };
  const postText = async (path) => rawHttp(port, {
    method: 'POST', path,
    headers: { Host: host, Origin: origin, Cookie: cookie, 'Content-Type': 'text/plain' },
    body: pageId,
  });
  return { port, host, origin, cookie, pageId, postJson, postText };
}

function isolatedEnv(root) {
  const localApp = join(root, 'localappdata');
  const xdg = join(root, 'xdg-config');
  const userHome = join(root, 'userhome');
  mkdirSync(localApp, { recursive: true });
  mkdirSync(xdg, { recursive: true });
  mkdirSync(userHome, { recursive: true });
  return {
    ...process.env,
    BACKTHOUGHT_HOME: undefined,
    FOUNDRY_HOME: undefined,
    LOCALAPPDATA: localApp,
    XDG_CONFIG_HOME: xdg,
    HOME: userHome,
    USERPROFILE: userHome,
  };
}

describe('A-63 home pointer file', () => {
  it('computes platform pointer paths and validates paths strictly', () => {
    assert.equal(
      pointerPath({ LOCALAPPDATA: 'C:\\Users\\alice\\AppData\\Local', USERPROFILE: 'C:\\Users\\alice' }, 'win32'),
      'C:\\Users\\alice\\AppData\\Local\\BackThought-config\\home.json',
    );
    assert.equal(
      pointerPath({ LOCALAPPDATA: 'relative\\bad', USERPROFILE: 'C:\\Users\\alice' }, 'win32'),
      'C:\\Users\\alice\\AppData\\Local\\BackThought-config\\home.json',
    );
    assert.equal(
      pointerPath({ XDG_CONFIG_HOME: '/srv/acct/.cfg', HOME: '/srv/acct' }, 'linux'),
      '/srv/acct/.cfg/backthought/home.json',
    );
    assert.equal(
      pointerPath({ XDG_CONFIG_HOME: 'relative/cfg', HOME: '/srv/acct' }, 'linux'),
      '/srv/acct/.config/backthought/home.json',
    );

    // Windows rejects \foo, UNC, \\?\, \\.\, roots, relative, non-normalized, reserved names, ADS, trailing space/dot
    for (const bad of [
      '\\foo', '\\\\server\\share\\vault', '\\\\?\\C:\\Foundry', '\\\\.\\C:\\Foundry', 'C:\\', 'Foundry',
      'C:\\a\\..\\b', 'C:\\Users\\CON', 'C:\\Users\\nul.txt', 'C:\\Users\\alice\\vault:stream',
      'C:\\Users\\alice\\bad ', 'C:\\Users\\alice\\bad.',
    ]) {
      assert.equal(validateHomePath(bad, 'win32'), undefined, `win32 should reject ${bad}`);
    }
    assert.equal(validateHomePath('C:\\Users\\alice\\MyVault', 'win32'), 'C:\\Users\\alice\\MyVault');

    // Linux rejects relative, root, non-normalized, control chars
    for (const bad of ['/', 'Foundry', '/srv/acct/../other', '/srv/acct/', '/srv/acct\n']) {
      assert.equal(validateHomePath(bad, 'linux'), undefined, `linux should reject ${bad}`);
    }
    assert.equal(validateHomePath('/srv/acct/MyVault', 'linux'), '/srv/acct/MyVault');
  });

  it('throws fixed-text error on corrupt, BOM, oversized, extra-key, or symlink pointers with no path leak', () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-ptr-'));
    try {
      const env = isolatedEnv(dir);
      const file = pointerPath(env);
      const secretMarker = 'SECRET-POINTER-PATH-MARKER';
      assert.equal(readHomePointer(env), undefined);

      mkdirSync(dirname(file), { recursive: true });
      const badPayloads = [
        Buffer.from('not json ' + secretMarker),
        Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(JSON.stringify({ version: 1, home: join(dir, 'v') }))]),
        Buffer.from(JSON.stringify({ version: 1, home: join(dir, 'v'), extra: true })),
        Buffer.from(JSON.stringify({ version: 2, home: join(dir, 'v') })),
        Buffer.from(JSON.stringify({ version: 1, home: '\\foo' })),
        Buffer.from(JSON.stringify({ version: 1, home: '\\\\server\\share\\foundry' })),
        Buffer.from('{"version":1,"home":"' + 'a'.repeat(17 * 1024) + '"}'),
      ];
      for (const payload of badPayloads) {
        writeFileSync(file, payload);
        assert.throws(() => readHomePointer(env), err => {
          assert.ok(err instanceof HomePointerError);
          assert.equal(err.code, HOME_POINTER_ERROR_CODE);
          assert.equal(err.message, HOME_POINTER_ERROR_MESSAGE);
          assert.ok(!err.message.includes(secretMarker));
          assert.ok(!err.message.includes(file));
          return true;
        });
      }

      // Symlink pointer is refused both on read and on write (even with replaceInvalidRegular)
      rmSync(file, { force: true });
      const realTarget = join(dir, 'real-home.json');
      writeFileSync(realTarget, JSON.stringify({ version: 1, home: join(dir, 'vault-ok') }));
      let symlinkCreated = false;
      try {
        symlinkSync(realTarget, file);
        symlinkCreated = true;
      } catch {
        // Windows without Developer Mode may refuse file symlinks; skip symlink sub-check if OS denies EPERM.
      }
      if (symlinkCreated) {
        const info = inspectHomePointer(env);
        assert.equal(info.status, 'invalid');
        assert.equal(info.replaceable, false);
        assert.throws(
          () => writeHomePointer(join(dir, 'new-home'), env, process.platform, { replaceInvalidRegular: true }),
          HomePointerError,
        );
        rmSync(file, { force: true });
      }

      // Valid write and round-trip
      const chosen = join(dir, 'my-vault-home');
      writeHomePointer(chosen, env);
      assert.equal(readHomePointer(env), chosen);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('W9 cloud-sync folder warning', () => {
  it('detects Windows OneDrive env, whole segments, Box/MEGA scoping, realpath, and never warns on C:\\Dropbox-old', () => {
    const winEnv = {
      USERPROFILE: 'C:\\Users\\alice',
      OneDrive: 'C:\\Users\\alice\\CustomSync',
      OneDriveCommercial: 'C:\\', // root must be ignored
      OneDriveConsumer: 'relative\\path', // relative must be ignored
    };
    assert.equal(detectCloudSync('C:\\Users\\alice\\CustomSync\\Foundry', winEnv, 'win32', () => undefined), 'OneDrive');
    assert.equal(detectCloudSync('C:\\Users\\alice\\CustomSync\\..archive\\Foundry', winEnv, 'win32', () => undefined), 'OneDrive');
    assert.equal(detectCloudSync('C:\\Users\\alice\\CustomSync2\\Foundry', winEnv, 'win32', () => undefined), null);
    assert.equal(detectCloudSync('C:\\Users\\alice\\OneDrive - Acme\\Foundry', {}, 'win32', () => undefined), 'OneDrive');
    assert.equal(detectCloudSync('C:\\Users\\alice\\Dropbox (Personal)\\Foundry', {}, 'win32', () => undefined), 'Dropbox');
    assert.equal(detectCloudSync('C:\\Dropbox-old', {}, 'win32', () => undefined), null);
    assert.equal(detectCloudSync('C:\\Dropbox-old\\Foundry', {}, 'win32', () => undefined), null);
    assert.equal(detectCloudSync('C:\\Users\\alice\\Google Drive\\Foundry', {}, 'win32', () => undefined), 'Google Drive');
    assert.equal(detectCloudSync('C:\\Users\\alice\\iCloudDrive\\Foundry', {}, 'win32', () => undefined), 'iCloud');
    assert.equal(detectCloudSync('C:\\Users\\alice\\pCloud Drive\\Foundry', {}, 'win32', () => undefined), 'pCloud');

    // Box and MEGA match directly under user home or root (same drive root), not on another drive or deeply nested
    assert.equal(detectCloudSync('C:\\Users\\alice\\Box\\Foundry', winEnv, 'win32', () => undefined), 'Box');
    assert.equal(detectCloudSync('D:\\Users\\alice\\Box\\Foundry', winEnv, 'win32', () => undefined), null);
    assert.equal(detectCloudSync('C:\\MEGA\\Foundry', winEnv, 'win32', () => undefined), 'MEGA');
    assert.equal(detectCloudSync('C:\\Projects\\tool\\Box\\Foundry', winEnv, 'win32', () => undefined), null);
    assert.equal(detectCloudSync('/srv/acct/work/mega/Foundry', { HOME: '/srv/acct' }, 'linux', () => undefined), null);
    assert.equal(detectCloudSync('/srv/acct/mega/Foundry', { HOME: '/srv/acct' }, 'linux', () => undefined), 'MEGA');

    // Nearest existing ancestor realpath catches junctions/symlinks into synced folders
    assert.equal(
      detectCloudSync('C:\\LocalLink\\Foundry', {}, 'win32', () => 'C:\\Users\\alice\\OneDrive\\Foundry'),
      'OneDrive',
    );
    assert.match(cloudSyncWarningText('Dropbox'), /^This folder looks like it is synced by Dropbox\./u);
  });
});

describe('A-62 pre-init state & ChildRunner two-secret hardening', () => {
  it('enforces exact allowlist, secret count, and rejects CR/LF/NUL/empty/lone surrogates before spawn', async () => {
    assert.ok(WIZARD_COMMANDS.includes('vault rekey --all'));
    assert.ok(!WIZARD_COMMANDS.includes('vault rekey'));
    assert.throws(() => childArguments(REAL_CLI, { command: 'vault rekey' }), /may not run/u);

    const runner = new ChildRunner(REAL_CLI);
    // CR, LF, NUL, empty, lone surrogate in either secret must reject before spawning
    for (const bad of ['', 'abc\ndef', 'abc\rdef', 'abc\0def', 'abc\ud800def']) {
      await assert.rejects(() => runner.run({ command: 'init', secrets: [bad] }));
      await assert.rejects(() => runner.run({ command: 'vault rekey --all', secrets: [bad, 'valid-new'] }));
      await assert.rejects(() => runner.run({ command: 'vault rekey --all', secrets: ['valid-cur', bad] }));
    }
    // Wrong secret count and sparse arrays rejected before spawning
    await assert.rejects(() => runner.run({ command: 'vault rekey --all', secrets: ['only-one'] }));
    await assert.rejects(() => runner.run({ command: 'init', secrets: ['one', 'two'] }));
    // eslint-disable-next-line no-sparse-arrays
    await assert.rejects(() => runner.run({ command: 'vault rekey --all', secrets: [, 'valid-new'] }));
    const bufA = Buffer.from('buf-cur', 'utf8');
    const bufBad = Buffer.from('bad\nnew', 'utf8');
    await assert.rejects(() => runner.run({ command: 'vault rekey --all', secrets: [bufA, bufBad] }));
    assert.equal(bufA.every(b => b === 0), true, 'Buffer secret zeroed on rejected call');
    assert.equal(bufBad.every(b => b === 0), true, 'Bad Buffer secret zeroed on rejected call');
  });

  it('re-derives disk truth over corrupt settings/state and cleans .wizard-*.tmp leftovers', () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-state-'));
    try {
      const home = join(dir, 'home');
      mkdirSync(home, { recursive: true });
      writeFileSync(join(home, '.wizard-0123456789abcdef.tmp'), 'leftover');
      writeFileSync(join(home, 'keep.tmp'), 'keep');
      assert.equal(cleanWizardTempFiles(home), 1);
      assert.equal(existsSync(join(home, '.wizard-0123456789abcdef.tmp')), false);
      assert.equal(existsSync(join(home, 'keep.tmp')), true);

      // Corrupt settings & state
      writeFileSync(join(home, SETTINGS_FILE), '{bad');
      writeFileSync(join(home, WIZARD_STATE_FILE), '{bad');
      const d1 = deriveWizardState(home);
      assert.equal(d1.settingsCorrupt, true);
      assert.equal(d1.progressCorrupt, true);
      assert.equal(d1.progress.recoveryKeyConfirmed, false);
      assert.equal(d1.stepsUnlocked, false);

      // Valid settings + confirmed state WITHOUT vault on disk -> disk wins (not confirmed, not unlocked)
      writeSettings(home, 1);
      writeWizardProgress(home, 3, true);
      assert.deepEqual(readSettings(home), { settings: { version: 1, tier: 1 }, corrupt: false });
      assert.deepEqual(readWizardProgress(home), { progress: { version: 1, completedStep: 3, recoveryKeyConfirmed: true }, corrupt: false });
      const d2 = deriveWizardState(home);
      assert.equal(d2.vaultExists, false);
      assert.equal(d2.progress.recoveryKeyConfirmed, false);
      assert.equal(d2.stepsUnlocked, false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('P-5b end-to-end wizard Steps 2 and 3', () => {
  it('completes Step 2 (cloud warning + bad pointer repair + settings/pointer write), Step 3 init + 4-group check, restart verify-recovery, and lost-key rekey recovery', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-p5b-e2e-'));
    const env = isolatedEnv(dir);
    try {
      // Plant an invalid regular pointer file: wizard MUST still start cleanly.
      const ptr = pointerPath(env);
      mkdirSync(dirname(ptr), { recursive: true });
      writeFileSync(ptr, '{corrupt pointer');

      const chosenHome = join(dir, 'Dropbox', 'FoundryHome');
      const handle1 = await startWizard({ cliEntry: REAL_CLI, env, closeGraceMs: 20 });
      let recoveryKey;
      try {
        const s1 = await openSession(handle1);
        const st0 = await s1.postJson('/api/state');
        assert.equal(st0.status, 200);
        assert.equal(st0.json.pointer.status, 'invalid');
        assert.equal(st0.json.pointer.replaceable, true);
        assert.equal(st0.json.stepsUnlocked, false);

        // Step 2 refuses without cloud-sync acknowledgement first
        const cloudReq = await s1.postJson('/api/step/2', { path: chosenHome });
        assert.equal(cloudReq.json.ok, false);
        assert.equal(cloudReq.json.needsCloudAck, true);
        assert.equal(cloudReq.json.cloudSync.provider, 'Dropbox');

        // Step 2 refuses replacing bad pointer without explicit confirmation
        const ptrReq = await s1.postJson('/api/step/2', { path: chosenHome, acknowledgeCloudSync: true });
        assert.equal(ptrReq.json.ok, false);
        assert.equal(ptrReq.json.needsPointerConfirm, true);

        // Step 2 succeeds once both acknowledged: writes settings.json, wizard-state.json, pointer last
        const saved = await s1.postJson('/api/step/2', {
          path: chosenHome, acknowledgeCloudSync: true, replaceInvalidPointer: true,
        });
        assert.equal(saved.json.ok, true);
        assert.equal(saved.json.home, chosenHome);
        assert.equal(readHomePointer(env), chosenHome);
        assert.equal(existsSync(join(chosenHome, SETTINGS_FILE)), true);
        assert.equal(existsSync(join(chosenHome, WIZARD_STATE_FILE)), true);

        // Step 3 init succeeds right after Step 2 (ignoredByInit allows settings.json + wizard-state.json)
        const initRes = await s1.postJson('/api/step/3/init', {
          passphrase: 'TEST ONLY first pass',
          confirmPassphrase: 'TEST ONLY first pass',
        });
        assert.equal(initRes.json.ok, true, JSON.stringify(initRes.json));
        recoveryKey = initRes.json.recoveryKey;
        assert.match(recoveryKey, /^1(?:-[A-Z2-7]{4}){14}$/u);
        assert.equal(initRes.json.challengeIndices.length, 4);

        // Steps 4-6 stay locked until 4-group check passes
        const beforeConfirm = await s1.postJson('/api/state');
        assert.equal(beforeConfirm.json.vaultExists, true);
        assert.equal(beforeConfirm.json.recoveryKeyConfirmed, false);
        assert.equal(beforeConfirm.json.stepsUnlocked, false);
        assert.ok(!beforeConfirm.body.includes(recoveryKey), '/api/state must never echo recovery key');

        // Wrong 4-group answers rejected
        const badGroups = await s1.postJson('/api/step/3/confirm-groups', { answers: ['AAAA', 'BBBB', 'CCCC', 'DDDD'] });
        assert.equal(badGroups.json.ok, false);

        // Close wizard BEFORE confirming recovery key (simulate restart before check)
      } finally {
        await handle1.close('closed');
      }

      // Restart wizard: reads valid pointer, sees vault exists & recoveryKeyConfirmed=false
      const handle2 = await startWizard({ cliEntry: REAL_CLI, env, closeGraceMs: 20 });
      try {
        const s2 = await openSession(handle2);
        const st2 = await s2.postJson('/api/state');
        assert.equal(st2.json.home, chosenHome);
        assert.equal(st2.json.vaultExists, true);
        assert.equal(st2.json.recoveryKeyConfirmed, false);
        assert.equal(st2.json.stepsUnlocked, false);
        assert.equal(st2.json.challengeIndices, null);

        // Wrong full key rejected
        const badFull = await s2.postJson('/api/step/3/verify-recovery', { recoveryKey: '1-AAAA-BBBB' });
        assert.equal(badFull.json.ok, false);

        // Correct full key passes and unlocks Steps 4-6
        const goodFull = await s2.postJson('/api/step/3/verify-recovery', { recoveryKey });
        assert.equal(goodFull.json.ok, true, JSON.stringify(goodFull.json));
        assert.equal(goodFull.json.recoveryKeyConfirmed, true);
        assert.equal(goodFull.json.stepsUnlocked, true);

        // Lost recovery key path: rotates keys, persists recoveryKeyConfirmed=false before spawn,
        // returns new recovery key and requires 4-group confirmation again.
        const rekeyRes = await s2.postJson('/api/step/3/rekey', {
          currentPassphrase: 'TEST ONLY first pass',
          newPassphrase: 'TEST ONLY second pass',
          confirmNewPassphrase: 'TEST ONLY second pass',
        });
        assert.equal(rekeyRes.json.ok, true, JSON.stringify(rekeyRes.json));
        const newKey = rekeyRes.json.recoveryKey;
        assert.notEqual(newKey, recoveryKey);
        const groups = newKey.split('-');
        const rightAnswers = rekeyRes.json.challengeIndices.map(i => groups[i]);

        // Simulate crash/restart right after rekey before user confirms groups:
        // wizard-state.json MUST already have recoveryKeyConfirmed=false on disk!
        assert.equal(readWizardProgress(chosenHome).progress.recoveryKeyConfirmed, false);

        // Confirming the 4 groups unlocks Steps 4-6 again
        const confirmed = await s2.postJson('/api/step/3/confirm-groups', { answers: rightAnswers });
        assert.equal(confirmed.json.ok, true, JSON.stringify(confirmed.json));
        assert.equal(confirmed.json.recoveryKeyConfirmed, true);
        assert.equal(confirmed.json.stepsUnlocked, true);
      } finally {
        await handle2.close('closed');
      }

      // Explicit override locks Step 2 and NEVER writes pointer
      const overrideHome = join(dir, 'explicit-home');
      const handle3 = await startWizard({ cliEntry: REAL_CLI, vault: overrideHome, env, closeGraceMs: 20 });
      try {
        const s3 = await openSession(handle3);
        const st3 = await s3.postJson('/api/state');
        assert.equal(st3.json.explicitOverride, true);
        assert.equal(st3.json.home, overrideHome);
        const saved3 = await s3.postJson('/api/step/2', { path: join(dir, 'ignored-attempt') });
        assert.equal(saved3.json.ok, true);
        assert.equal(saved3.json.home, overrideHome);
        // Pointer still points to chosenHome, NOT overrideHome!
        assert.equal(readHomePointer(env), chosenHome);
      } finally {
        await handle3.close('closed');
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
