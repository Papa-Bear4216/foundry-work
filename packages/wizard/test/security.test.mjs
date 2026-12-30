import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { connect } from 'node:net';
import { networkInterfaces, tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { openerCommand } from '../dist/open.js';
import { startWizard } from '../dist/server.js';

const REAL_CLI = fileURLToPath(new URL('../../cli/bin/backthought.mjs', import.meta.url));
const PAGE = randomBytes(16).toString('hex');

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

describe('Wizard HTTP security & opener (W2, B1, B2)', () => {
  it('enforces one-time token, cookie, Host, Origin, fixed endpoints, body limit, and no CORS', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-wiz-sec-'));
    const handle = await startWizard({ cliEntry: REAL_CLI, vault: dir, closeGraceMs: 20 });
    try {
      assert.match(handle.url, /^http:\/\/127\.0\.0\.1:\d+\/\?token=[0-9a-f]{64}$/u);
      const parsed = new URL(handle.url);
      const port = Number(parsed.port);
      const tokenPath = `/?token=${parsed.searchParams.get('token')}`;
      const host = `127.0.0.1:${port}`;
      const origin = `http://127.0.0.1:${port}`;

      // HEAD on token URL must NOT consume the token
      const headToken = await rawHttp(port, { method: 'HEAD', path: tokenPath, headers: { Host: host } });
      assert.equal(headToken.status, 403);

      // Wrong Host refused
      const badHost = await rawHttp(port, { method: 'GET', path: '/', headers: { Host: `localhost:${port}` } });
      assert.equal(badHost.status, 400);

      // First GET on token URL exchanges it for HttpOnly SameSite=Strict cookie
      const exchange = await rawHttp(port, { method: 'GET', path: tokenPath, headers: { Host: host } });
      assert.equal(exchange.status, 303);
      assert.equal(exchange.headers.location, '/');
      // The token URL is never sent on as a Referer (B1: no-referrer stays on the redirect).
      assert.equal(exchange.headers['referrer-policy'], 'no-referrer');
      const setCookie = exchange.headers['set-cookie']?.[0] ?? '';
      // M10: the cookie name holds the port, so a second wizard in the same browser has its own cookie.
      assert.match(setCookie, new RegExp(`^backthought_wizard_${port}=[0-9a-f]{64}; HttpOnly; SameSite=Strict; Path=/$`, 'u'));
      assert.equal(exchange.headers['access-control-allow-origin'], undefined);
      assert.equal(exchange.headers['cache-control'], 'no-store');
      assert.equal(exchange.headers['x-frame-options'], 'DENY');
      const cookie = setCookie.split(';')[0];

      // Token reuse refused
      const reuse = await rawHttp(port, { method: 'GET', path: tokenPath, headers: { Host: host } });
      assert.equal(reuse.status, 403);
      assert.equal(reuse.headers['referrer-policy'], 'no-referrer');

      // Missing / forged cookie refused
      const noCookie = await rawHttp(port, { method: 'GET', path: '/', headers: { Host: host } });
      assert.equal(noCookie.status, 403);
      const badCookie = await rawHttp(port, {
        method: 'POST', path: '/api/heartbeat',
        headers: { Host: host, Origin: origin, Cookie: `backthought_wizard_${port}=0000` }, body: PAGE,
      });
      assert.equal(badCookie.status, 403);

      // Wrong or missing Origin on POST refused
      const noOrigin = await rawHttp(port, {
        method: 'POST', path: '/api/heartbeat', headers: { Host: host, Cookie: cookie }, body: PAGE,
      });
      assert.equal(noOrigin.status, 403);
      const badOrigin = await rawHttp(port, {
        method: 'POST', path: '/api/heartbeat',
        headers: { Host: host, Origin: 'http://evil.example', Cookie: cookie }, body: PAGE,
      });
      assert.equal(badOrigin.status, 403);
      // What a no-cors beacon sends under `no-referrer` (B1): refused. The page itself is served `same-origin`.
      const nullOrigin = await rawHttp(port, {
        method: 'POST', path: '/api/close', headers: { Host: host, Origin: 'null', Cookie: cookie }, body: PAGE,
      });
      assert.equal(nullOrigin.status, 403);

      // Unknown paths 404
      for (const [m, p] of [['GET', '/etc/passwd'], ['GET', '/?foo=bar'], ['POST', '/api/erase'], ['POST', '/api/step/4']]) {
        const res = await rawHttp(port, {
          method: m, path: p, headers: { Host: host, Origin: origin, Cookie: cookie }, body: m === 'POST' ? PAGE : '',
        });
        assert.equal(res.status, 404, `${m} ${p} should 404`);
      }

      // Over-limit body 413
      const bigBody = 'x'.repeat(65 * 1024);
      const tooBig = await rawHttp(port, {
        method: 'POST', path: '/api/heartbeat',
        headers: { Host: host, Origin: origin, Cookie: cookie, 'Content-Length': String(Buffer.byteLength(bigBody)) },
        body: bigBody,
      });
      assert.equal(tooBig.status, 413);

      // Static files 200
      for (const p of ['/', '/wizard.css', '/wizard.js']) {
        const res = await rawHttp(port, { method: 'GET', path: p, headers: { Host: host, Cookie: cookie } });
        assert.equal(res.status, 200, `GET ${p} should 200`);
        assert.equal(res.headers['access-control-allow-origin'], undefined);
        // B1: the page and its files are same-origin, so the page's own POSTs (the beacon too) carry the real Origin.
        assert.equal(res.headers['referrer-policy'], 'same-origin', `GET ${p} referrer policy`);
      }

      // Step 1 check
      const step1 = await rawHttp(port, {
        method: 'POST', path: '/api/step/1',
        headers: { Host: host, Origin: origin, Cookie: cookie }, body: PAGE,
      });
      assert.equal(step1.headers['referrer-policy'], 'no-referrer');
      assert.equal(step1.status, 200);
      const step1Json = JSON.parse(step1.body);
      assert.equal(step1Json.ok, true);
      assert.ok(typeof step1Json.check?.ram?.totalBytes === 'number');
      assert.ok(step1Json.check?.cpu?.cores === null || typeof step1Json.check?.cpu?.cores === 'number');
      assert.equal(typeof step1Json.check?.cpu?.logical, 'number');
      assert.equal(typeof step1Json.check?.partial, 'boolean');
    } finally {
      await handle.close('closed');
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('is unreachable on a non-loopback address and never puts the held secret in a response', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-wiz-sec2-'));
    const marker = 'TEST-ONLY-WIZARD-SECRET-MARKER';
    // Capture everything this process logs while the wizard runs (M12): the secret must appear in no log line.
    const logged = [];
    const originalOut = process.stdout.write;
    const originalErr = process.stderr.write;
    const consoleNames = ['log', 'info', 'warn', 'error', 'debug'];
    const originalConsole = consoleNames.map(name => console[name]);
    process.stdout.write = function captureOut(chunk, ...rest) { logged.push(String(chunk)); return originalOut.call(this, chunk, ...rest); };
    process.stderr.write = function captureErr(chunk, ...rest) { logged.push(String(chunk)); return originalErr.call(this, chunk, ...rest); };
    for (const name of consoleNames) console[name] = (...args) => { logged.push(args.map(String).join(' ')); };
    const handle = await startWizard({ cliEntry: REAL_CLI, vault: dir, closeGraceMs: 20 });
    try {
      handle.passphrase.set(Buffer.from(marker, 'utf8'));
      const held = handle.passphrase.viewForTest();
      const parsed = new URL(handle.url);
      const port = Number(parsed.port);

      // Non-loopback: every non-internal IPv4 address of this machine refuses the port (the server binds 127.0.0.1).
      const outside = Object.values(networkInterfaces()).flat()
        .filter(entry => entry !== undefined && entry.family === 'IPv4' && entry['internal'] !== true)
        .map(entry => entry.address);
      for (const address of outside) {
        const reached = await new Promise(resolveTry => {
          const socket = connect({ host: address, port, timeout: 1000 });
          socket.once('connect', () => { socket.destroy(); resolveTry(true); });
          socket.once('timeout', () => { socket.destroy(); resolveTry(false); });
          socket.once('error', () => resolveTry(false));
        });
        assert.equal(reached, false, 'the wizard port must not answer on a non-loopback address');
      }

      // Every endpoint, valid or not: no response (status line, headers or body) holds the secret.
      const host = `127.0.0.1:${port}`;
      const origin = `http://127.0.0.1:${port}`;
      const seen = [];
      const record = res => { seen.push(JSON.stringify(res.headers) + res.body); return res; };
      const ex = record(await rawHttp(port, { path: `/?token=${parsed.searchParams.get('token')}`, headers: { Host: host } }));
      const cookie = (ex.headers['set-cookie']?.[0] ?? '').split(';')[0];
      for (const [method, path] of [['GET', '/'], ['GET', '/wizard.js'], ['GET', '/wizard.css'], ['GET', '/nope'],
        ['POST', '/api/heartbeat'], ['POST', '/api/step/1'], ['POST', '/api/unknown']]) {
        record(await rawHttp(port, { method, path, headers: { Host: host, Origin: origin, Cookie: cookie }, body: marker }));
        record(await rawHttp(port, { method, path, headers: { Host: host, Origin: origin, Cookie: cookie }, body: PAGE }));
      }
      record(await rawHttp(port, { method: 'POST', path: '/api/heartbeat', headers: { Host: host, Origin: 'http://x', Cookie: cookie }, body: marker }));
      assert.equal(handle.passphrase.has(), true);
      // The close response too; the close wipes the held Buffer at once.
      const close = record(await rawHttp(port, { method: 'POST', path: '/api/close', headers: { Host: host, Origin: origin, Cookie: cookie }, body: PAGE }));
      assert.equal(close.status, 204);
      assert.equal(handle.passphrase.has(), false);
      assert.equal(held.every(b => b === 0), true);
      assert.equal(await handle.closed, 'closed');
      assert.equal(seen.some(text => text.includes(marker)), false, 'no response may hold the secret');
      assert.equal(logged.some(text => text.includes(marker)), false, 'no log line may hold the secret');
      assert.equal(handle.url.includes(marker), false);
    } finally {
      process.stdout.write = originalOut;
      process.stderr.write = originalErr;
      consoleNames.forEach((name, i) => { console[name] = originalConsole[i]; });
      await handle.close('closed');
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('two wizards in one browser keep separate cookies (M10)', async () => {
    const first = await startWizard({ cliEntry: REAL_CLI, closeGraceMs: 20 });
    const second = await startWizard({ cliEntry: REAL_CLI, closeGraceMs: 20 });
    try {
      const names = [];
      const jars = [];
      for (const handle of [first, second]) {
        const parsed = new URL(handle.url);
        const host = `127.0.0.1:${parsed.port}`;
        const ex = await rawHttp(Number(parsed.port), { path: `/?token=${parsed.searchParams.get('token')}`, headers: { Host: host } });
        const pair = (ex.headers['set-cookie']?.[0] ?? '').split(';')[0];
        names.push(pair.split('=')[0]);
        jars.push(pair);
      }
      assert.notEqual(names[0], names[1]);
      // One browser jar holds both cookies (cookies ignore the port): each wizard still finds its own.
      const jar = jars.join('; ');
      for (const handle of [first, second]) {
        const port = Number(new URL(handle.url).port);
        const page = await rawHttp(port, { path: '/', headers: { Host: `127.0.0.1:${port}`, Cookie: jar } });
        assert.equal(page.status, 200);
      }
    } finally {
      await first.close('closed');
      await second.close('closed');
    }
  });

  it('openerCommand uses fixed args without shell and rejects non-wizard URLs', () => {
    const valid = `http://127.0.0.1:43210/?token=${'a'.repeat(64)}`;
    const win = openerCommand(valid, 'win32', { SystemRoot: 'C:\\Windows' });
    assert.deepEqual(win, { command: 'C:\\Windows\\System32\\rundll32.exe', args: ['url.dll,FileProtocolHandler', valid] });
    const lin = openerCommand(valid, 'linux', {});
    assert.deepEqual(lin, { command: 'xdg-open', args: [valid] });
    assert.equal(openerCommand(valid, 'darwin', {}), undefined);
    assert.throws(() => openerCommand('https://example.com/', 'win32', {}), /not a wizard address/u);
  });
});
