import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { writeMultiPartTakeoutFolder } from 'importers/fixtures';
import {
  checkImportPath,
  SPEC9_BASIS_LABELS,
  SPEC9_CHILD_PROMPT_RULE,
  SPEC9_ERASURE_LIMIT,
  SPEC9_LEGAL_NOTICE,
  startWizard,
  STEP4_SAME_DISK_WARNING,
  STEP4_SKIP_WARNING,
  STEP6_STALE_COPY_WARNING,
  stripOuterQuotes,
  validateRawImportPath,
  writeSettings,
  writeWizardProgress,
} from '../dist/index.js';

const REAL_CLI = fileURLToPath(new URL('../../cli/bin/backthought.mjs', import.meta.url));
const INTERRUPT_CLI = fileURLToPath(new URL('./fixtures/p5c-interrupt-cli.mjs', import.meta.url));
const SPEC_PATH = fileURLToPath(new URL('../../../docs/PRODUCT_SPEC.md', import.meta.url));
const HTML_PATH = fileURLToPath(new URL('../static/index.html', import.meta.url));
const PASSPHRASE = 'TEST ONLY p5c wizard passphrase';

function cleanEnv(extra = {}) {
  const env = {};
  for (const [name, value] of Object.entries(process.env)) {
    if (!/^(BACKTHOUGHT_|FOUNDRY_|VAULT_|NODE_OPTIONS$|LOCALAPPDATA$|XDG_CONFIG_HOME$|HOME$|USERPROFILE$)/iu.test(name)) {
      env[name] = value;
    }
  }
  return { ...env, ...extra };
}

function isolatedEnv(baseDir, extra = {}) {
  const localAppData = join(baseDir, 'local-app-data');
  const xdg = join(baseDir, 'xdg-config');
  const userHome = join(baseDir, 'user-root');
  mkdirSync(userHome, { recursive: true });
  return cleanEnv({
    LOCALAPPDATA: localAppData,
    XDG_CONFIG_HOME: xdg,
    HOME: userHome,
    USERPROFILE: userHome,
    ...extra,
  });
}

function rawHttp(port, { method, path, headers = {}, body = '' }) {
  return new Promise((resolveReq, rejectReq) => {
    const req = request({ host: '127.0.0.1', port, method, path, headers, agent: false }, res => {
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

async function openSession(wizard) {
  const host = `127.0.0.1:${wizard.port}`;
  const origin = `http://${host}`;
  const tokenPath = wizard.url.slice(wizard.url.indexOf('/?token='));
  const exchange = await rawHttp(wizard.port, { method: 'GET', path: tokenPath, headers: { Host: host } });
  assert.equal(exchange.status, 303);
  const cookie = (exchange.headers['set-cookie']?.[0] ?? '').split(';')[0];
  const pageId = randomBytes(16).toString('hex');
  return {
    pageId,
    async get(path) {
      const res = await rawHttp(wizard.port, { method: 'GET', path, headers: { Host: host, Cookie: cookie } });
      return { status: res.status, json: res.body ? JSON.parse(res.body) : null };
    },
    async postJson(path, payload = {}) {
      const res = await rawHttp(wizard.port, {
        method: 'POST',
        path,
        headers: { Host: host, Origin: origin, Cookie: cookie, 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...payload, pageId }),
      });
      return { status: res.status, json: res.body ? JSON.parse(res.body) : null };
    },
    async postText(path) {
      return rawHttp(wizard.port, {
        method: 'POST',
        path,
        headers: { Host: host, Origin: origin, Cookie: cookie, 'Content-Type': 'text/plain' },
        body: pageId,
      });
    },
  };
}

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function waitFor(condition, ms = 60_000) {
  const deadline = Date.now() + ms;
  while (true) {
    const val = await condition();
    if (val) return val;
    if (Date.now() > deadline) throw new Error('condition timed out');
    await new Promise(r => setTimeout(r, 50));
  }
}

function cliSync(args, env, stdin = '') {
  const res = spawnSync(process.execPath, [REAL_CLI, ...args], {
    input: stdin,
    encoding: 'utf8',
    env,
    windowsHide: true,
    timeout: 120_000,
  });
  assert.ifError(res.error);
  return res;
}

describe('P-5c unit checks: import path validation & verbatim PRODUCT_SPEC 9 wording', () => {
  it('strips one pair of quotes, rejects UNC/device/relative/vault-overlap, and warns on numbered siblings', () => {
    assert.equal(stripOuterQuotes('  "C:\\Data\\takeout.zip"  '), 'C:\\Data\\takeout.zip');
    assert.equal(stripOuterQuotes("'/srv/acct/takeout.zip'"), '/srv/acct/takeout.zip');

    for (const badWin of [
      'relative\\takeout.zip',
      'C:takeout.zip',
      'C:\\',
      '\\\\server\\share\\takeout.zip',
      '/\\server\\share\\takeout.zip',
      '\\/server\\share\\takeout.zip',
      '//server/share/takeout.zip',
      '\\\\?\\C:\\Data\\takeout.zip',
      '\\\\.\\C:\\Data\\takeout.zip',
      'C:\\Data\\bad\0.zip',
    ]) {
      assert.equal(validateRawImportPath(badWin, 'win32'), undefined, `win32 should reject ${badWin}`);
    }
    for (const badPosix of ['/', 'takeout.zip', '//server/share/a.zip', '/srv/bad\n.zip']) {
      assert.equal(validateRawImportPath(badPosix, 'linux'), undefined, `linux should reject ${badPosix}`);
    }

    const dir = mkdtempSync(join(tmpdir(), 'foundry-p5c-path-'));
    try {
      const vaultHome = join(dir, 'vault-home');
      const archiveDir = join(dir, 'takeout');
      mkdirSync(vaultHome, { recursive: true });
      mkdirSync(archiveDir, { recursive: true });
      const part1 = join(archiveDir, 'takeout-2026-001.zip');
      const part2 = join(archiveDir, 'takeout-2026-002.zip');
      const notZip = join(archiveDir, 'notes.txt');
      writeFileSync(part1, 'PK');
      writeFileSync(part2, 'PK');
      writeFileSync(notZip, 'hello');

      // Inside vault (including tricky `..backup` names) & containing vault both refused
      const insideVault = join(vaultHome, 'inside.zip');
      const dotdotInside = join(vaultHome, '..backup');
      mkdirSync(dotdotInside, { recursive: true });
      const dotdotZip = join(dotdotInside, 'archive.zip');
      writeFileSync(insideVault, 'PK');
      writeFileSync(dotdotZip, 'PK');
      assert.equal(checkImportPath(insideVault, vaultHome).ok, false);
      assert.equal(checkImportPath(dotdotZip, vaultHome).ok, false, '..backup inside vault must be refused');
      assert.equal(checkImportPath(dir, vaultHome).ok, false);
      // Leading/trailing control characters rejected BEFORE trimming
      assert.equal(validateRawImportPath(`\t${part1}\n`), undefined);
      // Non-zip file refused
      assert.equal(checkImportPath(notZip, vaultHome).ok, false);
      // Single numbered part warns about siblings; surrounding quotes accepted
      const partCheck = checkImportPath(`"${part1}"`, vaultHome);
      assert.equal(partCheck.ok, true);
      assert.equal(partCheck.path, part1);
      assert.ok(partCheck.warnings.some(w => /2 numbered parts/u.test(w)));
      // Whole directory passes cleanly
      const dirCheck = checkImportPath(archiveDir, vaultHome);
      assert.equal(dirCheck.ok, true);
      assert.equal(dirCheck.kind, 'directory');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('matches PRODUCT_SPEC.md section 9 wording verbatim in copy-text and index.html', () => {
    const spec = readFileSync(SPEC_PATH, 'utf8').replace(/\s+/gu, ' ');
    const html = readFileSync(HTML_PATH, 'utf8').replace(/\s+/gu, ' ');
    for (const phrase of [
      SPEC9_BASIS_LABELS['exported-by-them'],
      SPEC9_BASIS_LABELS['parent-or-guardian'],
      SPEC9_BASIS_LABELS['shared-conversation'],
      SPEC9_LEGAL_NOTICE,
      SPEC9_ERASURE_LIMIT,
      SPEC9_CHILD_PROMPT_RULE,
    ]) {
      assert.ok(spec.includes(phrase), `PRODUCT_SPEC.md must contain verbatim: ${phrase}`);
      assert.ok(html.includes(phrase), `index.html must contain verbatim: ${phrase}`);
    }
    assert.ok(html.includes('Coming in a later version'), 'Mode A disabled label present');
    assert.ok(html.includes('disabled'), 'Mode A control is disabled');
  });
});

describe('P-5c end-to-end Steps 4, 5, 6 and /api/unlock', () => {
  it('completes unlock, Step 4 (check-target, same-disk confirm, init, schedule, skip), Step 5 (masked profiles/consent), and Step 6 (import + stale-copy warning)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-p5c-e2e-'));
    let wizard;
    try {
      const env = isolatedEnv(dir);
      const vaultHome = join(dir, 'vault-home');
      const copyTarget = join(dir, 'second-copy');
      const takeoutDir = join(dir, 'takeout');
      await writeMultiPartTakeoutFolder(takeoutDir, { contactsCount: 3, calendarEvents: 2, mailMessages: 3 });

      // Pre-create vault via real CLI + mark Step 2 & 3 complete (recovery confirmed)
      const initRes = cliSync(['init', '--vault', vaultHome, '--passphrase-stdin', '--json'], env, `${PASSPHRASE}\n`);
      assert.equal(initRes.status, 0, initRes.stderr);
      writeSettings(vaultHome, 1);
      writeWizardProgress(vaultHome, 3, true);

      wizard = await startWizard({
        cliEntry: REAL_CLI,
        vault: vaultHome,
        env,
        heartbeatTimeoutMs: 60_000,
        idleWipeMs: 60_000,
        unlockBackoffBaseMs: 5,
      });
      const client = await openSession(wizard);

      // Without passphrase held, keyed Step 5 list returns 401 passphrase_required
      const unauth = await client.postJson('/api/step/5/list');
      assert.equal(unauth.status, 401);
      assert.equal(unauth.json.code, 'passphrase_required');

      // Wrong passphrase returns 401 wrong_passphrase
      const badUnlock = await client.postJson('/api/unlock', { passphrase: 'wrong-passphrase' });
      assert.equal(badUnlock.status, 401);
      assert.equal(badUnlock.json.code, 'wrong_passphrase');
      assert.equal(wizard.passphrase.has(), false);

      // Correct passphrase unlocks via read-only profile list
      const okUnlock = await client.postJson('/api/unlock', { passphrase: PASSPHRASE });
      assert.equal(okUnlock.status, 200);
      assert.equal(okUnlock.json.ok, true);
      assert.equal(wizard.passphrase.has(), true);

      // Step 4: check-target detects same-volume and returns exact same-disk warning
      const chk = await client.postJson('/api/step/4/check-target', { target: copyTarget });
      assert.equal(chk.status, 200);
      assert.equal(chk.json.ok, true);
      assert.equal(chk.json.disk, 'same-volume');
      assert.equal(chk.json.warningText, STEP4_SAME_DISK_WARNING);
      assert.equal(existsSync(copyTarget), false, 'check-target must not create target');

      // Step 4: skip marks Skipped without calling schedule set
      const skipped = await client.postJson('/api/step/4/skip');
      assert.equal(skipped.status, 200);
      assert.equal(skipped.json.ok, true);
      assert.equal(skipped.json.warning, STEP4_SKIP_WARNING);
      assert.equal(skipped.json.state.step4Skipped, true);

      // Step 4: init without confirmDisk asks for explicit confirmation
      const needConfirm = await client.postJson('/api/step/4/init', {
        target: copyTarget,
        label: 'usb-test',
        cadence: 'manual',
        confirmDisk: false,
      });
      assert.equal(needConfirm.status, 200);
      assert.equal(needConfirm.json.needsDiskConfirm, true);
      assert.equal(needConfirm.json.warning, STEP4_SAME_DISK_WARNING);
      assert.equal(existsSync(copyTarget), false);

      // Re-unlock if short idleWipeMs elapsed during test
      if (!wizard.passphrase.has()) {
        const re = await client.postJson('/api/unlock', { passphrase: PASSPHRASE });
        assert.equal(re.status, 200);
      }

      // Step 4: init with confirmDisk=true succeeds and sets manual cadence
      const copyDone = await client.postJson('/api/step/4/init', {
        target: copyTarget,
        label: 'usb-test',
        cadence: 'manual',
        confirmDisk: true,
      });
      assert.equal(copyDone.status, 200);
      assert.equal(copyDone.json.ok, true, JSON.stringify(copyDone.json));
      assert.equal(copyDone.json.copy.label, 'usb-test');
      assert.equal(copyDone.json.sameDiskWarning, STEP4_SAME_DISK_WARNING);
      assert.equal(copyDone.json.scheduleOk, true);
      assert.equal(copyDone.json.state.step4Skipped, false);

      // Step 5: parent-or-guardian refused for non-child; other requires note
      if (!wizard.passphrase.has()) await client.postJson('/api/unlock', { passphrase: PASSPHRASE });
      const badBasis = await client.postJson('/api/step/5/consent', {
        profile: 'partner',
        basis: 'parent-or-guardian',
      });
      assert.equal(badBasis.json.ok, false);
      const badOther = await client.postJson('/api/step/5/consent', {
        profile: 'partner',
        basis: 'other',
        note: '',
      });
      assert.equal(badOther.json.ok, false);

      // Step 5: add partner profile & consent via --fields-stdin; verify masked output never reveals raw name/note
      if (!wizard.passphrase.has()) await client.postJson('/api/unlock', { passphrase: PASSPHRASE });
      const secretName = 'SECRET-PARTNER-DISPLAY-NAME';
      const secretNote = 'SECRET-CONSENT-NOTE-TEXT';
      const addProf = await client.postJson('/api/step/5/profile', { profile: 'partner', displayName: secretName });
      assert.equal(addProf.json.ok, true, JSON.stringify(addProf.json));
      assert.equal(JSON.stringify(addProf.json).includes(secretName), false);

      if (!wizard.passphrase.has()) await client.postJson('/api/unlock', { passphrase: PASSPHRASE });
      const addCons = await client.postJson('/api/step/5/consent', {
        profile: 'partner',
        basis: 'other',
        note: secretNote,
      });
      assert.equal(addCons.json.ok, true, JSON.stringify(addCons.json));
      assert.equal(JSON.stringify(addCons.json).includes(secretNote), false);

      if (!wizard.passphrase.has()) await client.postJson('/api/unlock', { passphrase: PASSPHRASE });
      const listed = await client.postJson('/api/step/5/list');
      assert.equal(listed.json.ok, true, JSON.stringify(listed.json));
      const rawListed = JSON.stringify(listed.json);
      assert.equal(rawListed.includes(secretName), false, 'Step 5 list must keep displayName masked');
      assert.equal(rawListed.includes(secretNote), false, 'Step 5 list must keep consent note masked');
      assert.ok(listed.json.profiles.some(p => p.profile === 'partner' && p.displayNameSet === true && p.consentRecorded === true));

      if (!wizard.passphrase.has()) await client.postJson('/api/unlock', { passphrase: PASSPHRASE });
      const step5Done = await client.postJson('/api/step/5/complete');
      assert.equal(step5Done.json.ok, true);

      // Step 6: start async import (202 { jobId }), wait for succeeded, verify stale-copy warning
      const startRes = await client.postJson('/api/import', { path: takeoutDir, profile: 'me' });
      assert.equal(startRes.status, 202, JSON.stringify(startRes.json));
      assert.equal(startRes.json.ok, true);
      assert.ok(typeof startRes.json.jobId === 'string' && startRes.json.jobId.length === 32);

      // Stale jobId cancel gets 409
      const staleCancel = await client.postJson('/api/import/cancel', { jobId: '0'.repeat(32) });
      assert.equal(staleCancel.status, 409);

      const finalJob = await waitFor(async () => {
        const st = await client.get('/api/import/status');
        assert.equal(st.status, 200);
        return st.json.job && !['running', 'cancelling', 'finalizing'].includes(st.json.job.state)
          ? st.json.job
          : null;
      }, 120_000);
      assert.equal(finalJob.state, 'succeeded', JSON.stringify(finalJob));
      assert.ok(finalJob.summary.itemsAdded > 0);
      assert.ok(
        typeof finalJob.staleCopyWarning === 'string' && finalJob.staleCopyWarning.includes(STEP6_STALE_COPY_WARNING),
        `expected stale-copy warning, got: ${finalJob.staleCopyWarning}`,
      );
      assert.match(finalJob.staleCopyWarning, /backthought vault seal/u);
    } finally {
      if (wizard) await wizard.close('closed');
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('GET /api/import/status polls do not reset the passphrase idle timer (A-64 §5)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-p5c-idle-'));
    let wizard;
    try {
      const env = isolatedEnv(dir);
      const vaultHome = join(dir, 'vault-home');
      const initRes = cliSync(['init', '--vault', vaultHome, '--passphrase-stdin', '--json'], env, `${PASSPHRASE}\n`);
      assert.equal(initRes.status, 0, initRes.stderr);
      writeSettings(vaultHome, 0);
      writeWizardProgress(vaultHome, 3, true);

      wizard = await startWizard({
        cliEntry: REAL_CLI,
        vault: vaultHome,
        env,
        heartbeatTimeoutMs: 60_000,
        idleWipeMs: 250,
        unlockBackoffBaseMs: 5,
      });
      const client = await openSession(wizard);
      const ok = await client.postJson('/api/unlock', { passphrase: PASSPHRASE });
      assert.equal(ok.status, 200);
      assert.equal(wizard.passphrase.has(), true);

      const wiped = await waitFor(async () => {
        const st = await client.get('/api/import/status');
        assert.equal(st.status, 200);
        return !wizard.passphrase.has();
      }, 3000);
      assert.equal(wiped, true, 'GET /api/import/status must not extend idle passphrase retention');
    } finally {
      if (wizard) await wizard.close('closed');
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('P-5c required deterministic interrupted-import test (A-64 §5)', () => {
  it('survives Cancel before first write, after durable write, and during finalisation with zero duplicates and intact unrelated processes', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-p5c-int-'));
    try {
      const env = isolatedEnv(dir);
      const takeoutDir = join(dir, 'takeout');
      await writeMultiPartTakeoutFolder(takeoutDir, { contactsCount: 4, calendarEvents: 3, mailMessages: 5 });

      // 1. Baseline uninterrupted import into Vault A
      const vaultA = join(dir, 'vault-a');
      assert.equal(cliSync(['init', '--vault', vaultA, '--passphrase-stdin'], env, `${PASSPHRASE}\n`).status, 0);
      const impA = cliSync(['import', takeoutDir, '--vault', vaultA, '--passphrase-stdin', '--json'], env, `${PASSPHRASE}\n`);
      assert.equal(impA.status, 0, impA.stderr);
      const searchA = cliSync(['search', 'Synthetic', '--vault', vaultA, '--passphrase-stdin', '--limit', '1000', '--json'], env, `${PASSPHRASE}\n`);
      assert.equal(searchA.status, 0, searchA.stderr);
      const baselineItems = JSON.parse(searchA.stdout).results
        .map(r => `${r.source}:${r.title ?? ''}:${r.snippet ?? ''}`)
        .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      assert.ok(baselineItems.length > 0, 'baseline import must produce searchable items');

      // 2. Test deterministic interruption at all three phases in fresh vaults
      for (const phase of ['before-write', 'after-write', 'during-finalisation']) {
        const vaultB = join(dir, `vault-b-${phase}`);
        const readyFile = join(dir, `ready-${phase}.txt`);
        assert.equal(cliSync(['init', '--vault', vaultB, '--passphrase-stdin'], env, `${PASSPHRASE}\n`).status, 0);
        writeSettings(vaultB, 0);
        writeWizardProgress(vaultB, 3, true);

        // Spawn an unrelated background child process that MUST survive Cancel
        const bystander = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], {
          stdio: 'ignore',
          windowsHide: true,
        });
        let wizard;
        try {
          wizard = await startWizard({
            cliEntry: INTERRUPT_CLI,
            vault: vaultB,
            env: { ...env, P5C_INTERRUPT_MODE: phase, P5C_INTERRUPT_READY: readyFile },
            heartbeatTimeoutMs: 60_000,
          });
          const client = await openSession(wizard);
          const unlocked = await client.postJson('/api/unlock', { passphrase: PASSPHRASE });
          assert.equal(unlocked.status, 200, `${phase}: unlock`);

          const started = await client.postJson('/api/import', { path: takeoutDir, profile: 'me' });
          assert.equal(started.status, 202, `${phase}: start import`);
          const { jobId } = started.json;

          // Wait deterministically for the exact checkpoint (no blind sleep!)
          await waitFor(() => existsSync(readyFile) && readFileSync(readyFile, 'utf8') === phase, 60_000);

          // Cancel through HTTP endpoint (idempotent double call)
          const c1 = await client.postJson('/api/import/cancel', { jobId });
          assert.equal(c1.status, 200, `${phase}: cancel 1`);
          const c2 = await client.postJson('/api/import/cancel', { jobId });
          assert.equal(c2.status, 200, `${phase}: cancel 2 idempotent`);

          const cancelledJob = await waitFor(async () => {
            const st = await client.get('/api/import/status');
            assert.equal(st.status, 200);
            return st.json.job && !['running', 'cancelling', 'finalizing'].includes(st.json.job.state)
              ? st.json.job
              : null;
          }, 30_000);
          assert.equal(cancelledJob.state, 'cancelled', `${phase}: expected cancelled state`);

          // Server still responds and heartbeat works
          const hb = await client.postText('/api/heartbeat');
          assert.equal(hb.status, 204, `${phase}: heartbeat works after cancel`);
          // Unrelated process survived
          assert.equal(alive(bystander.pid), true, `${phase}: unrelated child process must survive Cancel`);
          await wizard.close('closed');
          wizard = undefined;

          // Vault B opens, passes integrity check, and has no blocking stale lock
          const verifyB = cliSync(['vault', 'verify', '--vault', vaultB, '--json'], env);
          assert.equal(verifyB.status, 0, `${phase}: vault verify failed: ${verifyB.stderr}`);

          // Rerun uninterrupted through the wizard and verify final item set equals baseline A with zero duplicates
          wizard = await startWizard({
            cliEntry: REAL_CLI,
            vault: vaultB,
            env,
            heartbeatTimeoutMs: 60_000,
          });
          const client2 = await openSession(wizard);
          const unlock2 = await client2.postJson('/api/unlock', { passphrase: PASSPHRASE });
          assert.equal(unlock2.status, 200, `${phase}: rerun unlock`);
          const rerunStart = await client2.postJson('/api/import', { path: takeoutDir, profile: 'me' });
          assert.equal(rerunStart.status, 202, `${phase}: rerun start`);
          const rerunJob = await waitFor(async () => {
            const st = await client2.get('/api/import/status');
            return st.json.job && !['running', 'cancelling', 'finalizing'].includes(st.json.job.state)
              ? st.json.job
              : null;
          }, 120_000);
          assert.equal(rerunJob.state, 'succeeded', `${phase}: rerun must succeed: ${JSON.stringify(rerunJob)}`);
          await wizard.close('closed');
          wizard = undefined;

          const searchB = cliSync(['search', 'Synthetic', '--vault', vaultB, '--passphrase-stdin', '--limit', '1000', '--json'], env, `${PASSPHRASE}\n`);
          assert.equal(searchB.status, 0, `${phase}: search B failed: ${searchB.stderr}`);
          const actualItems = JSON.parse(searchB.stdout).results
            .map(r => `${r.source}:${r.title ?? ''}:${r.snippet ?? ''}`)
            .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
          assert.deepEqual(actualItems, baselineItems, `${phase}: final item set must match baseline A with no duplicates`);
        } finally {
          if (wizard) await wizard.close('closed');
          try { bystander.kill('SIGKILL'); } catch { /* ignore */ }
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
