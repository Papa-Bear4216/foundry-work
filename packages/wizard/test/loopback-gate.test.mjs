import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { request as httpRequest } from 'node:http';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { describe, it } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const PRELOAD_URL = pathToFileURL(fileURLToPath(new URL('../../cli/test/gates/offline-preload.mjs', import.meta.url))).href;
const SERVER_URL = pathToFileURL(fileURLToPath(new URL('../dist/server.js', import.meta.url))).href;
const REAL_CLI = fileURLToPath(new URL('../../cli/bin/backthought.mjs', import.meta.url));

function rawHttp(port, { method = 'GET', path = '/', headers = {}, body = '' } = {}) {
  return new Promise((resolveReq, rejectReq) => {
    const req = httpRequest({ host: '127.0.0.1', port, method, path, headers }, res => {
      res.resume();
      res.on('end', () => resolveReq({ status: res.statusCode, headers: res.headers }));
    });
    req.on('error', rejectReq);
    if (body) req.write(body);
    req.end();
  });
}

describe('Loopback-only offline test gate (W2)', () => {
  it('allows startWizard on 127.0.0.1 under CLI_OFFLINE_ALLOW_LOOPBACK=1 and blocks non-loopback/outbound', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-wiz-gate-'));
    try {
      const attemptLog = join(dir, 'attempts.log');
      writeFileSync(attemptLog, '', 'utf8');

      // 1. Negative controls
      for (const [label, code] of [
        ['wildcard-listen', "import http from 'node:http'; http.createServer().listen(0);"],
        ['0.0.0.0-listen', "import http from 'node:http'; http.createServer().listen({ port: 0, host: '0.0.0.0' });"],
        ['ipv6-any-listen', "import http from 'node:http'; http.createServer().listen({ port: 0, host: '::' });"],
        ['fetch', "await fetch('http://127.0.0.1:1');"],
        ['net.connect', "import net from 'node:net'; net.connect(1, '127.0.0.1');"],
        ['dns.lookup', "import dns from 'node:dns'; dns.lookup('example.com', () => {});"],
        ['socket-connect', "import net from 'node:net'; new net.Socket().connect(80, '192.0.2.1');"],
        ['socket-connect-options', "import net from 'node:net'; new net.Socket().connect({ port: 80, host: '192.0.2.1' });"],
        ['accessor-bind-denied', "import net from 'node:net'; new net.Server().listen({ port: 0, get host() { return '0.0.0.0'; } });"],
        ['accessor-connect-denied', "import net from 'node:net'; new net.Socket().connect({ port: 80, get host() { return '192.0.2.1'; } });"],
        // B4: Node takes the socket from `handle`, `_handle` or `fd`, so a loopback `host` next to them must not pass.
        ['handle-option', "import http from 'node:http'; http.createServer().listen({ port: 0, host: '127.0.0.1', handle: {} });"],
        ['_handle-option', "import http from 'node:http'; http.createServer().listen({ port: 0, host: '127.0.0.1', _handle: {} });"],
        ['fd-option', "import http from 'node:http'; http.createServer().listen({ port: 0, host: '127.0.0.1', fd: 3 });"],
        ['path-option', "import http from 'node:http'; http.createServer().listen({ host: '127.0.0.1', path: 'wizard-pipe' });"],
        ['pipe-string', "import http from 'node:http'; http.createServer().listen('wizard-pipe');"],
        ['other-key', "import http from 'node:http'; http.createServer().listen({ port: 0, host: '127.0.0.1', reusePort: true });"],
        ['server-handle-form', "import http from 'node:http'; const a = http.createServer(); a.listen({ port: 0, host: '127.0.0.1' }, () => { http.createServer().listen(a); });"],
        ['raw-handle-form', "import http from 'node:http'; const a = http.createServer(); a.listen({ port: 0, host: '127.0.0.1' }, () => { http.createServer().listen(a._handle); });"],
        ['inherited-handle', "import http from 'node:http'; const o = Object.create({ handle: {} }); o.port = 0; o.host = '127.0.0.1'; http.createServer().listen(o);"],
      ]) {
        const res = spawnSync(process.execPath, ['--import', PRELOAD_URL, '--input-type=module', '-e', code], {
          encoding: 'utf8',
          env: { ...process.env, CLI_OFFLINE_ALLOW_LOOPBACK: '1', CLI_OFFLINE_LOG: attemptLog },
          windowsHide: true,
        });
        assert.notEqual(res.status, 0, `${label} must fail`);
        assert.match(res.stderr, /OFFLINE_GATE_VIOLATION/u, `${label} must throw OFFLINE_GATE_VIOLATION`);
      }

      // 2. Positive control: startWizard under preload
      const okLog = join(dir, 'ok.log');
      writeFileSync(okLog, '', 'utf8');
      const child = spawn(process.execPath, [
        '--import', PRELOAD_URL, '--input-type=module', '-e',
        `import { startWizard } from ${JSON.stringify(SERVER_URL)};
         const h = await startWizard({ cliEntry: ${JSON.stringify(REAL_CLI)}, closeGraceMs: 20 });
         process.stdout.write(h.url + '\\n');
         await h.closed;`,
      ], {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, CLI_OFFLINE_ALLOW_LOOPBACK: '1', CLI_OFFLINE_LOG: okLog },
        windowsHide: true,
      });

      let url = '';
      await new Promise((resolveUrl, rejectUrl) => {
        const t = setTimeout(() => rejectUrl(new Error('wizard did not print url')), 5000);
        child.stdout.on('data', c => {
          url += c.toString('utf8');
          if (url.includes('\n')) {
            clearTimeout(t);
            resolveUrl();
          }
        });
      });

      const parsed = new URL(url.trim());
      const port = Number(parsed.port);
      const host = `127.0.0.1:${port}`;
      const origin = `http://127.0.0.1:${port}`;
      const ex = await rawHttp(port, { path: `/?token=${parsed.searchParams.get('token')}`, headers: { Host: host } });
      assert.equal(ex.status, 303);
      const cookie = (ex.headers['set-cookie']?.[0] ?? '').split(';')[0];
      const home = await rawHttp(port, { path: '/', headers: { Host: host, Cookie: cookie } });
      assert.equal(home.status, 200);
      assert.equal(home.headers['referrer-policy'], 'same-origin', 'the beacon carries the real Origin');
      const close = await rawHttp(port, { method: 'POST', path: '/api/close', headers: { Host: host, Origin: origin, Cookie: cookie }, body: 'a'.repeat(32) });
      assert.equal(close.status, 204);

      const exitCode = await new Promise(r => child.on('close', r));
      assert.equal(exitCode, 0);
      assert.equal(readFileSync(okLog, 'utf8').trim(), '', 'loopback wizard must trigger zero offline violations');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('never reads a validated bind or connect option again and uses only literal loopback options', () => {
    const res = spawnSync(process.execPath, ['--import', PRELOAD_URL, '--input-type=module', '-e', `
      import assert from 'node:assert/strict';
      import net from 'node:net';
      import { once } from 'node:events';
      function oneRead(values) {
        return Object.defineProperties({}, Object.fromEntries(Object.entries(values).map(([k, value]) => {
          let reads = 0;
          return [k, { enumerable: true, get() { assert.equal(++reads, 1, k + ' read twice'); return value; } }];
        })));
      }
      const server = new net.Server(client => client.end());
      server.listen(oneRead({ port: 0, host: '127.0.0.1', exclusive: true, backlog: 5, ipv6Only: false }));
      await once(server, 'listening');
      assert.equal(server.address().address, '127.0.0.1');
      const socket = new net.Socket();
      socket.connect(oneRead({ port: server.address().port, host: '127.0.0.1' }));
      await once(socket, 'connect');
      assert.equal(socket.remoteAddress, '127.0.0.1');
      await once(socket, 'close');
      await new Promise(done => server.close(done));
    `], { encoding: 'utf8', env: { ...process.env, CLI_OFFLINE_ALLOW_LOOPBACK: '1' }, windowsHide: true, timeout: 5000 });
    assert.ifError(res.error);
    assert.equal(res.status, 0, res.stderr);
  });
});
