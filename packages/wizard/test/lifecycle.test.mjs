import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { spawn } from 'node:child_process';
import { request as httpRequest } from 'node:http';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { startWizard } from '../dist/server.js';

const REAL_CLI = fileURLToPath(new URL('../../cli/bin/foundry.mjs', import.meta.url));
const FAKE_CLI = fileURLToPath(new URL('./fixtures/fake-cli.mjs', import.meta.url));

function rawHttp(port, { method = 'GET', path = '/', headers = {} } = {}) {
  return new Promise((resolveReq, rejectReq) => {
    const req = httpRequest({ host: '127.0.0.1', port, method, path, headers }, res => {
      res.resume();
      res.on('end', () => resolveReq({ status: res.statusCode, headers: res.headers }));
    });
    req.on('error', rejectReq);
    req.end();
  });
}

async function signIn(handle) {
  const parsed = new URL(handle.url);
  const port = Number(parsed.port);
  const host = `127.0.0.1:${port}`;
  const origin = `http://127.0.0.1:${port}`;
  const res = await rawHttp(port, { path: `/?token=${parsed.searchParams.get('token')}`, headers: { Host: host } });
  const cookie = (res.headers['set-cookie']?.[0] ?? '').split(';')[0];
  return { port, host, origin, cookie };
}

describe('Wizard lifecycle (B3, W3)', () => {
  it('closes on /api/close beacon, cancels close on reload, and wipes passphrase', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-wiz-life-'));
    const handle = await startWizard({ cliEntry: REAL_CLI, vault: dir, closeGraceMs: 80 });
    try {
      handle.passphrase.set(Buffer.from('life-secret', 'utf8'));
      const internal = handle.passphrase.viewForTest();
      const { port, host, origin, cookie } = await signIn(handle);

      // Close beacon, then reload within grace period -> cancels stop
      await rawHttp(port, { method: 'POST', path: '/api/close', headers: { Host: host, Origin: origin, Cookie: cookie } });
      await new Promise(r => setTimeout(r, 25));
      const reload = await rawHttp(port, { method: 'GET', path: '/', headers: { Host: host, Cookie: cookie } });
      assert.equal(reload.status, 200);
      await new Promise(r => setTimeout(r, 90));
      assert.equal(handle.passphrase.has(), true, 'reload must cancel close and keep passphrase');

      // Now close without reload
      await rawHttp(port, { method: 'POST', path: '/api/close', headers: { Host: host, Origin: origin, Cookie: cookie } });
      const reason = await handle.closed;
      assert.equal(reason, 'closed');
      assert.equal(handle.passphrase.has(), false);
      assert.equal(internal.every(b => b === 0), true);
    } finally {
      await handle.close('closed');
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('stops on heartbeat timeout when idle, and heartbeats do not extend the passphrase idle limit', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-wiz-hb-'));
    const handle = await startWizard({
      cliEntry: FAKE_CLI, vault: dir, heartbeatTimeoutMs: 120, idleWipeMs: 90, closeGraceMs: 20,
    });
    try {
      handle.passphrase.set(Buffer.from('hb-secret', 'utf8'));
      const internal = handle.passphrase.viewForTest();
      const { port, host, origin, cookie } = await signIn(handle);

      // Send heartbeats; passphrase idle timer must still wipe after 90ms
      await new Promise(r => setTimeout(r, 50));
      await rawHttp(port, { method: 'POST', path: '/api/heartbeat', headers: { Host: host, Origin: origin, Cookie: cookie } });
      await new Promise(r => setTimeout(r, 65));
      assert.equal(handle.passphrase.has(), false, 'heartbeat must not reset passphrase idle timer');
      assert.equal(internal.every(b => b === 0), true);

      // Wait for heartbeat timeout
      const reason = await handle.closed;
      assert.equal(reason, 'heartbeat');
    } finally {
      await handle.close('closed');
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('never stops on a heartbeat timeout while a child runs; stops once it has ended', async () => {
    const handle = await startWizard({
      cliEntry: FAKE_CLI, heartbeatTimeoutMs: 60, closeGraceMs: 20,
      env: { ...process.env, FAKE_CLI_MODE: 'sleep', FAKE_CLI_MS: '700' },
    });
    try {
      let stoppedAt = 0;
      void handle.closed.then(() => { stoppedAt = Date.now(); });
      const started = Date.now();
      const run = handle.children.run({ command: 'check' });
      await new Promise(r => setTimeout(r, 400));
      assert.equal(stoppedAt, 0, 'the heartbeat timeout passed, but a child runs: the server must stay up');
      assert.equal(handle.children.running, 1);
      const result = await run;
      assert.equal(result.code, 0, 'the child ran to its end (not killed)');
      assert.equal(await handle.closed, 'heartbeat');
      assert.ok(stoppedAt - started >= 650, 'the server stopped only after the child ended');
    } finally {
      await handle.close('closed');
    }
  });

  it('stops on wall-clock timeout and SIGINT kills running children', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-wiz-wall-'));
    const handle = await startWizard({ cliEntry: REAL_CLI, vault: dir, wallClockMs: 80, closeGraceMs: 20 });
    try {
      const reason = await handle.closed;
      assert.equal(reason, 'timeout');
    } finally {
      await handle.close('closed');
      rmSync(dir, { recursive: true, force: true });
    }

    // SIGINT in a separate process with handleSignals: true, while a wizard child (a fake CLI) sleeps.
    const pidDir = mkdtempSync(join(tmpdir(), 'foundry-wiz-sigint-'));
    const pidFile = join(pidDir, 'child.pid');
    const child = spawn(process.execPath, [
      '--input-type=module', '-e',
      `import { existsSync, readFileSync } from 'node:fs';
       import { startWizard } from ${JSON.stringify(new URL('../dist/server.js', import.meta.url).href)};
       const h = await startWizard({ cliEntry: ${JSON.stringify(FAKE_CLI)}, handleSignals: true, closeGraceMs: 20,
         env: { ...process.env, FAKE_CLI_MODE: 'sleep', FAKE_CLI_MS: '60000', FAKE_CLI_PID_FILE: ${JSON.stringify(pidFile)} } });
       void h.children.run({ command: 'check' });
       while (!existsSync(${JSON.stringify(pidFile)}) || readFileSync(${JSON.stringify(pidFile)}, 'utf8') === '') {
         await new Promise(r => setTimeout(r, 20));
       }
       process.stdout.write('READY\\n');
       if (process.platform === 'win32') setTimeout(() => process.emit('SIGINT', 'SIGINT'), 30);
       const r = await h.closed;
       process.stdout.write('REASON:' + r + '\\n');`,
    ], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });

    let out = '';
    await new Promise((resolveReady, rejectReady) => {
      const t = setTimeout(() => rejectReady(new Error('wizard child did not become ready')), 5000);
      child.stdout.on('data', chunk => {
        out += chunk.toString('utf8');
        if (out.includes('READY')) {
          clearTimeout(t);
          resolveReady();
        }
      });
    });
    if (process.platform !== 'win32') child.kill('SIGINT');
    const code = await new Promise(resolveExit => child.on('close', resolveExit));
    assert.equal(code, 0);
    assert.match(out, /REASON:interrupted/u);
    const grandchild = Number(readFileSync(pidFile, 'utf8'));
    const deadline = Date.now() + 10_000;
    let alive = true;
    while (alive && Date.now() < deadline) {
      try { process.kill(grandchild, 0); await new Promise(r => setTimeout(r, 20)); } catch { alive = false; }
    }
    assert.equal(alive, false, 'Ctrl+C must kill the running child');
    rmSync(pidDir, { recursive: true, force: true });
  });
});
