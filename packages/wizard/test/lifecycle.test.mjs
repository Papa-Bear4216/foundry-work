import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { startWizard } from '../dist/server.js';

const REAL_CLI = fileURLToPath(new URL('../../cli/bin/backthought.mjs', import.meta.url));
const FAKE_CLI = fileURLToPath(new URL('./fixtures/fake-cli.mjs', import.meta.url));
const SERVER_URL = new URL('../dist/server.js', import.meta.url).href;

function rawHttp(port, { method = 'GET', path = '/', headers = {}, body = '' } = {}) {
  return new Promise((resolveReq, rejectReq) => {
    const req = httpRequest({ host: '127.0.0.1', port, method, path, headers }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolveReq({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', rejectReq);
    if (body) req.write(body);
    req.end();
  });
}

/**
 * The Origin a browser puts on a same-origin no-cors POST (a string `sendBeacon`), by the page's referrer policy
 * (Fetch, "append a request Origin header"). Only the policies the wizard can serve are modelled.
 */
function beaconOrigin(policy, pageOrigin) {
  if (policy === 'no-referrer') return 'null';
  if (policy === 'same-origin') return pageOrigin;
  throw new Error(`unmodelled referrer policy ${policy}`);
}

const newPage = () => randomBytes(16).toString('hex');

/** Token exchange, then the page itself: returns the Origin a browser would send under the page's served policy. */
async function signIn(handle) {
  const parsed = new URL(handle.url);
  const port = Number(parsed.port);
  const host = `127.0.0.1:${port}`;
  const res = await rawHttp(port, { path: `/?token=${parsed.searchParams.get('token')}`, headers: { Host: host } });
  const cookie = (res.headers['set-cookie']?.[0] ?? '').split(';')[0];
  const page = await rawHttp(port, { path: '/', headers: { Host: host, Cookie: cookie } });
  assert.equal(page.status, 200);
  const origin = beaconOrigin(page.headers['referrer-policy'], `http://127.0.0.1:${port}`);
  const post = (path, id) => rawHttp(port, { method: 'POST', path, headers: { Host: host, Origin: origin, Cookie: cookie }, body: id });
  return { port, host, origin, cookie, post };
}

const settled = (promise, ms) => Promise.race([promise.then(() => true), new Promise(r => setTimeout(() => r(false), ms))]);

describe('Wizard lifecycle (B3, W3; fix r1 B2, B3, M11)', () => {
  it('close is terminal per page: the beacon wipes at once, a late heartbeat is refused, only a new page cancels', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-wiz-life-'));
    const handle = await startWizard({ cliEntry: REAL_CLI, vault: dir, closeGraceMs: 300 });
    try {
      handle.passphrase.set(Buffer.from('life-secret', 'utf8'));
      const internal = handle.passphrase.viewForTest();
      const { port, host, cookie, post } = await signIn(handle);
      const pageA = newPage();
      assert.equal((await post('/api/heartbeat', pageA)).status, 204);

      // The beacon: accepted with the Origin the served policy gives, and the passphrase is wiped AT ONCE.
      assert.equal((await post('/api/close', pageA)).status, 204);
      assert.equal(handle.passphrase.has(), false, 'the beacon wipes the passphrase at once');
      assert.equal(internal.every(b => b === 0), true);

      // A late heartbeat of the closed page: refused, and the stop goes on.
      assert.equal((await post('/api/heartbeat', pageA)).status, 410);
      assert.equal((await post('/api/step/1', pageA)).status, 410, 'a closed page cannot start a step');
      // The reload's GET does not cancel the stop either; the reloaded page's first POST (a new id) does.
      assert.equal((await rawHttp(port, { path: '/', headers: { Host: host, Cookie: cookie } })).status, 200);
      const pageB = newPage();
      assert.equal((await post('/api/heartbeat', pageB)).status, 204);
      assert.equal(await settled(handle.closed, 450), false, 'a new page inside the grace period cancels the stop');
      assert.equal(handle.passphrase.has(), false, 'the reloaded page must ask for the passphrase again');
      assert.equal((await post('/api/heartbeat', pageA)).status, 410, 'the closed page stays closed');

      // The new page closes: the wizard stops.
      assert.equal((await post('/api/close', pageB)).status, 204);
      assert.equal(await handle.closed, 'closed');
    } finally {
      await handle.close('closed');
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('late heartbeats of the closed page never cancel the stop; bad page ids are refused', async () => {
    const handle = await startWizard({ cliEntry: FAKE_CLI, closeGraceMs: 200 });
    try {
      const { post } = await signIn(handle);
      const page = newPage();
      for (const bad of ['', 'x'.repeat(32), page.toUpperCase(), `${page}0`]) {
        assert.equal((await post('/api/heartbeat', bad)).status, 400, `page id ${JSON.stringify(bad)} is refused`);
      }
      assert.equal((await post('/api/heartbeat', page)).status, 204);
      assert.equal((await post('/api/close', page)).status, 204);
      const started = Date.now();
      let refused = 0;
      while (Date.now() - started < 150) {
        refused += (await post('/api/heartbeat', page)).status === 410 ? 1 : 0;
        await new Promise(r => setTimeout(r, 15));
      }
      assert.ok(refused > 0);
      assert.equal(await handle.closed, 'closed');
    } finally {
      await handle.close('closed');
    }
  });

  it('R2 reload race: the new page\'s heartbeat lands BEFORE the old page\'s beacon; the wizard stays up', async () => {
    const handle = await startWizard({ cliEntry: FAKE_CLI, closeGraceMs: 100 });
    try {
      handle.passphrase.set(Buffer.from('race-secret', 'utf8'));
      const held = handle.passphrase.viewForTest();
      const { post } = await signIn(handle);
      const oldPage = newPage();
      assert.equal((await post('/api/heartbeat', oldPage)).status, 204);
      const reloaded = newPage();
      assert.equal((await post('/api/heartbeat', reloaded)).status, 204, 'the reload wins the race');
      assert.equal((await post('/api/close', oldPage)).status, 204, 'then the old page\'s beacon arrives');
      assert.equal(handle.passphrase.has(), false, 'the beacon still wipes at once');
      assert.equal(held.every(b => b === 0), true);
      assert.equal(await settled(handle.closed, 300), false, 'a live page was seen: no stop');
      assert.equal((await post('/api/heartbeat', oldPage)).status, 410, 'the closed page cannot revive anything');
      assert.equal((await post('/api/heartbeat', reloaded)).status, 204);
      assert.equal((await post('/api/close', reloaded)).status, 204);
      assert.equal(await handle.closed, 'closed', 'the last live page closed: the wizard stops');
    } finally {
      await handle.close('closed');
    }
  });

  it('R2 two tabs: one closes and the wizard stays up; a page not seen for twice the heartbeat interval does not count', async () => {
    const handle = await startWizard({ cliEntry: FAKE_CLI, closeGraceMs: 100, heartbeatIntervalMs: 150 });
    try {
      const { post } = await signIn(handle);
      const tabA = newPage();
      const tabB = newPage();
      assert.equal((await post('/api/heartbeat', tabA)).status, 204);
      assert.equal((await post('/api/heartbeat', tabB)).status, 204);
      assert.equal((await post('/api/close', tabA)).status, 204);
      assert.equal(await settled(handle.closed, 250), false, 'tab B is live: no stop');
      assert.equal((await post('/api/heartbeat', tabA)).status, 410);
      assert.equal((await post('/api/heartbeat', tabB)).status, 204, 'tab B still works');
      // Tab B goes silent past twice the interval (300 ms); a third page closes: nothing live remains, so it stops.
      await new Promise(r => setTimeout(r, 400));
      const tabC = newPage();
      assert.equal((await post('/api/heartbeat', tabC)).status, 204);
      assert.equal((await post('/api/close', tabC)).status, 204);
      assert.equal(await handle.closed, 'closed', 'a page silent for longer than twice the interval is not live');
    } finally {
      await handle.close('closed');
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
      const { post } = await signIn(handle);

      // Send heartbeats; passphrase idle timer must still wipe after 90ms
      await new Promise(r => setTimeout(r, 50));
      assert.equal((await post('/api/heartbeat', newPage())).status, 204);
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

  it('stops on wall-clock timeout; Ctrl+C kills a running child AND its helper process', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-wiz-wall-'));
    const handle = await startWizard({ cliEntry: REAL_CLI, vault: dir, wallClockMs: 80, closeGraceMs: 20 });
    try {
      const reason = await handle.closed;
      assert.equal(reason, 'timeout');
    } finally {
      await handle.close('closed');
      rmSync(dir, { recursive: true, force: true });
    }

    // SIGINT in a separate process with handleSignals: true, while a wizard child (a fake CLI) runs a helper of its own.
    const pidDir = mkdtempSync(join(tmpdir(), 'foundry-wiz-sigint-'));
    const pidFile = join(pidDir, 'child.pid');
    const child = spawn(process.execPath, [
      '--input-type=module', '-e',
      `import { existsSync, readFileSync } from 'node:fs';
       import { startWizard } from ${JSON.stringify(SERVER_URL)};
       const h = await startWizard({ cliEntry: ${JSON.stringify(FAKE_CLI)}, handleSignals: true, closeGraceMs: 20,
         env: { ...process.env, FAKE_CLI_MODE: 'tree', FAKE_CLI_MS: '60000', FAKE_CLI_PID_FILE: ${JSON.stringify(pidFile)} } });
       void h.children.run({ command: 'check' });
       while (!existsSync(${JSON.stringify(pidFile)}) || !readFileSync(${JSON.stringify(pidFile)}, 'utf8').includes(' ')) {
         await new Promise(r => setTimeout(r, 20));
       }
       process.stdout.write('READY\\n');
       if (process.platform === 'win32') setTimeout(() => process.emit('SIGINT', 'SIGINT'), 30);
       const r = await h.closed;
       process.stdout.write('REASON:' + r + '\\n');`,
    ], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });

    let out = '';
    await new Promise((resolveReady, rejectReady) => {
      const t = setTimeout(() => rejectReady(new Error('wizard child did not become ready')), 10_000);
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
    const pids = readFileSync(pidFile, 'utf8').split(' ').map(Number);
    assert.equal(pids.length, 2);
    for (const pid of pids) {
      const deadline = Date.now() + 10_000;
      let alive = true;
      while (alive && Date.now() < deadline) {
        try { process.kill(pid, 0); await new Promise(r => setTimeout(r, 20)); } catch { alive = false; }
      }
      assert.equal(alive, false, `Ctrl+C must end process ${pid === pids[0] ? 'child' : 'grandchild'} too`);
    }
    rmSync(pidDir, { recursive: true, force: true });
  });

  it('Linux shutdown waits for a TERM-resistant helper with no CLI pipes, even after the leader exits', {
    skip: process.platform !== 'linux',
  }, () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-wiz-resistant-'));
    const pidFile = join(dir, 'pids');
    try {
      const result = spawnSync(process.execPath, ['--input-type=module', '-e', `
        import { readFileSync } from 'node:fs';
        import { startWizard } from ${JSON.stringify(SERVER_URL)};
        const h = await startWizard({ cliEntry: ${JSON.stringify(FAKE_CLI)}, handleSignals: true });
        const run = h.children.run({ command: 'check' });
        const readyBy = Date.now() + 5000;
        while (true) {
          try { if (/^\\d+ \\d+$/.test(readFileSync(process.env.FAKE_CLI_PID_FILE, 'utf8'))) break; } catch {}
          if (Date.now() > readyBy) throw new Error('resistant helper did not start');
          await new Promise(done => setTimeout(done, 10));
        }
        process.kill(process.pid, 'SIGTERM');
        const child = await run;
        if (child.code !== null || !child.killed) throw new Error('leader did not stop');
        if (await h.closed !== 'interrupted') throw new Error('wizard did not finish shutdown');
        // Inspect synchronously on wizard exit, rather than allowing late escalation in the test process.
        process.on('exit', () => {
          const [, pid] = readFileSync(process.env.FAKE_CLI_PID_FILE, 'utf8').split(' ');
          try {
            const stat = readFileSync('/proc/' + pid + '/stat', 'utf8');
            if (!['Z', 'X'].includes(stat.slice(stat.lastIndexOf(')') + 2)[0])) process.exitCode = 91;
          } catch (error) {
            if (error.code !== 'ENOENT') throw error;
          }
        });
      `], { env: { ...process.env, FAKE_CLI_MODE: 'resistant-tree', FAKE_CLI_PID_FILE: pidFile }, encoding: 'utf8', timeout: 12_000 });
      assert.ifError(result.error);
      assert.equal(result.status, 0, `the helper must be gone at wizard exit: ${result.stderr}`);
      assert.match(readFileSync(pidFile, 'utf8'), /^\d+ \d+$/u);
    } finally {
      if (existsSync(pidFile)) {
        const [leader] = readFileSync(pidFile, 'utf8').split(' ').map(Number);
        if (leader > 0) try { process.kill(-leader, 'SIGKILL'); } catch { /* group already gone */ }
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('a direct process.exit() still wipes the held passphrase and kills the child tree (M11)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-wiz-exit-'));
    try {
      const resultFile = join(dir, 'result.txt');
      const pidFile = join(dir, 'child.pid');
      const child = spawn(process.execPath, [
        '--input-type=module', '-e',
        `import { Buffer } from 'node:buffer';
         import { existsSync, readFileSync, writeFileSync } from 'node:fs';
         import { startWizard } from ${JSON.stringify(SERVER_URL)};
         const h = await startWizard({ cliEntry: ${JSON.stringify(FAKE_CLI)},
           env: { ...process.env, FAKE_CLI_MODE: 'tree', FAKE_CLI_MS: '60000', FAKE_CLI_PID_FILE: ${JSON.stringify(pidFile)} } });
         h.passphrase.set(Buffer.from('TEST ONLY synthetic exit secret', 'utf8'));
         const view = h.passphrase.viewForTest();
         void h.children.run({ command: 'check' });
         while (!existsSync(${JSON.stringify(pidFile)}) || !readFileSync(${JSON.stringify(pidFile)}, 'utf8').includes(' ')) {
           await new Promise(r => setTimeout(r, 20));
         }
         // Registered after startWizard, so it runs after the wizard's own exit handler.
         process.on('exit', () => {
           writeFileSync(${JSON.stringify(resultFile)}, view.length > 0 && view.every(b => b === 0) ? 'ZEROED' : 'HELD');
         });
         process.exit(0);`,
      ], { stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true });
      let stderr = '';
      child.stderr.on('data', c => { stderr += c.toString('utf8'); });
      const code = await new Promise(resolveExit => child.on('close', resolveExit));
      assert.equal(code, 0, stderr);
      assert.equal(readFileSync(resultFile, 'utf8'), 'ZEROED');
      for (const pid of readFileSync(pidFile, 'utf8').split(' ').map(Number)) {
        const deadline = Date.now() + 10_000;
        let alive = true;
        while (alive && Date.now() < deadline) {
          try { process.kill(pid, 0); await new Promise(r => setTimeout(r, 20)); } catch { alive = false; }
        }
        assert.equal(alive, false, `process ${pid} outlived the wizard`);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
