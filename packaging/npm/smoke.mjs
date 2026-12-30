import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { request } from 'node:http';
import { existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { basename, delimiter, dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
// The generator comes from the checkout (the workspace link), never from the installed tester package.
import { writeMultiPartTakeoutFolder } from 'importers/fixtures';

function resolveTar() {
  const exe = process.platform === 'win32' ? 'tar.exe' : 'tar';
  const fixed = process.platform === 'win32' ? ['C:\\Windows\\System32'] : ['/usr/bin', '/bin', '/usr/local/bin'];
  for (const dir of [...fixed, ...(process.env.PATH ?? '').split(delimiter).filter(Boolean)]) {
    const candidate = join(dir, exe);
    if (existsSync(candidate)) return candidate;
  }
  return exe;
}

const byCodeUnits = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
// Usage: node packaging/npm/smoke.mjs PACKED_TGZ VERIFIED_BINARIES DRY_RUN_PACK_JSON
const [tgzPath, binaryDir, packJson] = process.argv.slice(2);
const tgz = resolve(tgzPath);
const packed = JSON.parse(readFileSync(packJson, 'utf8'))[0];
const expected = readFileSync('packaging/npm/allowlist.txt', 'utf8').trim().split(/\r?\n/);
assert.deepEqual(packed.files.map(f => f.path).sort(byCodeUnits), [...expected].sort(byCodeUnits));
// The real archive holds exactly the allowlisted files. tar gets the bare file name from the archive's folder: GNU
// tar would read a `D:` path prefix as a remote host name.
const listing = spawnSync(resolveTar(), ['-tzf', basename(tgz)], { cwd: dirname(tgz), encoding: 'utf8' });
assert.ifError(listing.error);
assert.equal(listing.status, 0, listing.stderr);
const entries = listing.stdout.split(/\r?\n/).filter(Boolean);
assert(entries.every(entry => entry.startsWith('package/')), 'Every archive entry is under package/');
assert.deepEqual(entries.map(entry => entry.slice('package/'.length)).sort(byCodeUnits), [...expected].sort(byCodeUnits));
const consumer = mkdtempSync(join(tmpdir(), 'foundry-v8-consumer-'));
writeFileSync(join(consumer, 'package.json'), '{"name":"v8-consumer","version":"1.0.0","private":true}');
// An empty npm cache of this run only: nothing can come from an earlier download.
const cache = mkdtempSync(join(tmpdir(), 'foundry-v8-npm-cache-'));
assert.deepEqual(readdirSync(cache), []);
const win = process.platform === 'win32';
function run(program, args, input, env = process.env) {
  const result = spawnSync(program, args, { cwd: consumer, input, env, encoding: 'utf8', timeout: 120000 });
  assert.ifError(result.error);
  return result;
}
function command(program, args, input, env) {
  const result = run(program, args, input, env);
  assert.equal(result.status, 0, result.stderr);
  return result.stdout;
}
const installArgs = ['install', '--offline', '--no-audit', '--no-fund', '--cache', cache, tgz];
if (process.env.V8_NPM_CLI) {
  command(process.execPath, [process.env.V8_NPM_CLI, ...installArgs]);
} else if (win) {
  command('cmd.exe', ['/d', '/c', 'npm', ...installArgs]);
} else {
  command('npm', installArgs);
}
const bin = win ? 'node_modules\\.bin\\backthought.cmd' : './node_modules/.bin/backthought';
function cliResult(args, input, env) {
  return win ? run('cmd.exe', ['/d', '/c', bin, ...args], input, env) : run(bin, args, input, env);
}
function cli(args, input, env) {
  const result = cliResult(args, input, env);
  assert.equal(result.status, 0, result.stderr);
  return result.stdout;
}
assert.match(cli(['--version']), /^backthought 0\.1\.0\r?\n$/u);
const pass = 'V8 synthetic fixture only\n';
cli(['init', '--vault', 'home', '--passphrase-stdin'], pass);
await writeMultiPartTakeoutFolder(join(consumer, 'takeout'), { contactsCount: 5, calendarEvents: 4, mailMessages: 6 });
assert(JSON.parse(cli(['import', 'takeout', '--vault', 'home', '--passphrase-stdin', '--json'], pass)).itemsAdded > 0);
assert(JSON.parse(cli(['search', 'Synthetic', '--vault', 'home', '--passphrase-stdin', '--json'], pass)).results.length > 0);
cli(['vault', 'verify', '--vault', 'home']);
const installed = join(consumer, 'node_modules/backthought');
const requireInstalled = createRequire(join(installed, 'package.json'));
assert(!existsSync(join(installed, 'node_modules/importers/dist/fixtures')), 'The tester package must not ship fixture generators');
assert.deepEqual(JSON.parse(readFileSync(join(installed, 'node_modules/importers/package.json'), 'utf8')).exports, { '.': './dist/index.js' });
// P-5a fix r1 m13: one step-1 wizard session through the INSTALLED package: its wizard export, its static files and
// its child entry. The installed bin runs under this Node directly (not the .cmd shim, so a kill reaches it).
{
  const installedBin = join(installed, 'bin', 'backthought.mjs');
  const wizard = spawn(process.execPath, [installedBin, 'wizard', '--no-browser', '--vault', 'home', '--timeout', '120'], {
    cwd: consumer, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, detached: !win,
  });
  let out = '';
  let err = '';
  wizard.stdout.on('data', chunk => { out += chunk; });
  wizard.stderr.on('data', chunk => { err += chunk; });
  const exited = new Promise(resolveExit => wizard.on('close', code => resolveExit(code)));
  const killTree = () => {
    if (win) spawnSync('C:\\Windows\\System32\\taskkill.exe', ['/PID', String(wizard.pid), '/T', '/F'], { stdio: 'ignore' });
    else try { process.kill(-wizard.pid, 'SIGKILL'); } catch { /* gone */ }
  };
  const guard = setTimeout(killTree, 90_000);
  try {
    const deadline = Date.now() + 30_000;
    let match;
    while ((match = /http:\/\/127\.0\.0\.1:([0-9]+)\/\?token=([0-9a-f]{64})/u.exec(out)) === null) {
      assert(Date.now() < deadline, `the installed wizard printed no address: ${err}`);
      await new Promise(r => setTimeout(r, 50));
    }
    const port = Number(match[1]);
    const host = `127.0.0.1:${port}`;
    const http = (method, path, headers, body = '') => new Promise((resolveReq, rejectReq) => {
      const req = request({ host: '127.0.0.1', port, method, path, headers, agent: false }, res => {
        const chunks = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => resolveReq({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
      });
      req.on('error', rejectReq);
      if (body) req.write(body);
      req.end();
    });
    const exchange = await http('GET', `/?token=${match[2]}`, { Host: host });
    assert.equal(exchange.status, 303);
    const cookie = (exchange.headers['set-cookie']?.[0] ?? '').split(';')[0];
    assert.match(cookie, new RegExp(`^backthought_wizard_${port}=[0-9a-f]{64}$`, 'u'));
    for (const path of ['/', '/wizard.css', '/wizard.js']) {
      const res = await http('GET', path, { Host: host, Cookie: cookie });
      assert.equal(res.status, 200, `installed static ${path}`);
      assert.equal(res.headers['referrer-policy'], 'same-origin');
      assert(res.body.length > 0);
    }
    const page = randomBytes(16).toString('hex');
    const post = path => http('POST', path, { Host: host, Origin: `http://${host}`, Cookie: cookie }, page);
    assert.equal((await post('/api/heartbeat')).status, 204);
    const step1 = await post('/api/step/1');
    assert.equal(step1.status, 200);
    const step1Json = JSON.parse(step1.body);
    assert.equal(step1Json.ok, true, `step 1 through the installed child entry: ${step1.body}`);
    assert(Number.isSafeInteger(step1Json.check.ram.totalBytes));
    assert.equal(typeof step1Json.check.partial, 'boolean');
    assert.equal((await post('/api/close')).status, 204);
    assert.equal(await exited, 0, `the installed wizard did not stop after close: ${err}`);
  } finally {
    clearTimeout(guard);
    if (wizard.exitCode === null && wizard.signalCode === null) killTree();
  }
}
const binaryName = process.platform + '-x64.node';
const binary = join(installed, 'node_modules/better-sqlite3-multiple-ciphers/prebuilds', binaryName);
const digest = path => createHash('sha256').update(readFileSync(path)).digest('hex');
const attested = digest(join(binaryDir, binaryName));
assert.equal(digest(binary), attested);
// The installed `foundry` command, worker thread included, loads exactly the attested binary. A preload from the
// checkout (never from the package) records every native module load of every thread.
const trace = join(mkdtempSync(join(tmpdir(), 'foundry-v8-trace-')), 'dlopen.jsonl');
const traceEnv = {
  ...process.env,
  FOUNDRY_V8_DLOPEN_LOG: trace,
  NODE_OPTIONS: [process.env.NODE_OPTIONS, '--import=' + pathToFileURL(resolve('packaging/npm/dlopen-trace.mjs')).href]
    .filter(Boolean).join(' '),
};
assert(JSON.parse(cli(['search', 'Synthetic', '--vault', 'home', '--passphrase-stdin', '--json'], pass, traceEnv)).results.length > 0);
const records = readFileSync(trace, 'utf8').trim().split(/\r?\n/).map(line => JSON.parse(line));
assert(records.some(record => record.preload && record.threadId === 0), 'The preload ran in the main thread');
assert(records.some(record => record.preload && record.threadId !== 0), 'The preload ran in the worker thread');
const loads = records.filter(record => record.filename !== undefined);
assert(loads.some(record => record.threadId !== 0), 'The worker thread loaded a native module');
// Node passes Windows paths in their \\?\ namespaced form; Windows file names compare without case.
const plainPath = path => (win && path.startsWith('\\\\?\\') ? path.slice(4) : path);
const samePath = path => (win ? realpathSync(path).toLowerCase() : realpathSync(path));
assert.deepEqual([...new Set(loads.map(record => samePath(plainPath(record.filename))))], [samePath(binary)]);
for (const record of loads) assert.equal(digest(plainPath(record.filename)), attested);
renameSync(binary, binary + '.missing');
try {
  const missing = spawnSync(process.execPath, ['-e', "new (require('better-sqlite3-multiple-ciphers'))(':memory:')"], { cwd: installed });
  assert.notEqual(missing.status, 0);
  assert.match(String(missing.stderr), /binding|prebuild|MODULE_NOT_FOUND/i);
  // The installed command without its binary: the fixed ADDON line and exit 2, no stack trace, no results.
  const searchWithout = cliResult(['search', 'Synthetic', '--vault', 'home', '--passphrase-stdin', '--json'], pass);
  assert.equal(searchWithout.status, 2, searchWithout.stderr);
  assert.equal(searchWithout.stderr, 'backthought: the encrypted index engine could not be loaded [ADDON]\n');
  assert.equal(searchWithout.stdout, '');
} finally {
  renameSync(binary + '.missing', binary);
}
const Database = requireInstalled('better-sqlite3-multiple-ciphers');
const indexDir = join(consumer, 'home', 'index');
const generations = readdirSync(indexDir).filter(file => /^generation-.*\.sqlite$/.test(file));
assert(generations.length > 0, 'Expected an encrypted index after import');
for (const file of generations) {
  const unkeyed = new Database(join(indexDir, file), { readonly: true });
  try {
    assert.throws(() => unkeyed.prepare('SELECT count(*) FROM sqlite_master').get(), { code: 'SQLITE_NOTADB' });
  } finally {
    unkeyed.close();
  }
}
const db = new Database(':memory:');
db.exec('CREATE VIRTUAL TABLE ft USING fts5(text); CREATE VIRTUAL TABLE rt USING rtree(id, lo, hi)');
assert(Object.keys(requireInstalled.cache).some(path => path.endsWith(binaryName) && digest(path) === digest(binary)));
db.close();
console.log(JSON.stringify({ node: process.version, abi: process.versions.modules, platform: process.platform,
  arch: process.arch, glibc: process.report.getReport().header.glibcVersionRuntime, files: entries.length,
  sha256: attested, workerLoads: loads.filter(record => record.threadId !== 0).length }));
