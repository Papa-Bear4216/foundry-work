import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { childArguments, ChildRunner, taskkillPath } from '../dist/child.js';

const REAL_CLI = fileURLToPath(new URL('../../cli/bin/backthought.mjs', import.meta.url));
const FAKE_CLI = fileURLToPath(new URL('./fixtures/fake-cli.mjs', import.meta.url));
const PASSPHRASE = 'TEST ONLY wizard child passphrase';

/** Environment for the real CLI: no FOUNDRY_* / VAULT_* variables (the secret guard refuses some of them). */
function cleanEnv(extra = {}) {
  const env = {};
  for (const [name, value] of Object.entries(process.env)) {
    if (!/^(BACKTHOUGHT_|FOUNDRY_|VAULT_|NODE_OPTIONS$)/iu.test(name)) env[name] = value;
  }
  return { ...env, ...extra };
}

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function waitFor(condition, ms = 10_000) {
  const deadline = Date.now() + ms;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error('condition not reached');
    await new Promise(r => setTimeout(r, 20));
  }
}

describe('ChildRunner & childArguments (W1, B2, A-59)', () => {
  it('builds fixed argument lists and refuses disallowed or invalid requests', () => {
    assert.deepEqual(childArguments('/cli.mjs', { command: 'check' }), ['/cli.mjs', 'check', '--json']);
    assert.deepEqual(
      childArguments('/cli.mjs', { command: 'vault status', vault: '/tmp/v', secretKind: 'passphrase' }),
      ['/cli.mjs', 'vault', 'status', '--json', '--vault=/tmp/v', '--passphrase-stdin'],
    );
    assert.deepEqual(
      childArguments('/cli.mjs', { command: 'vault status', secretKind: 'recovery-key' }),
      ['/cli.mjs', 'vault', 'status', '--json', '--recovery-key-stdin'],
    );
    // A folder that starts with `-` stays one `--vault=` argument and cannot become an option.
    assert.deepEqual(childArguments('/cli.mjs', { command: 'check', vault: '--passphrase=x' }),
      ['/cli.mjs', 'check', '--json', '--vault=--passphrase=x']);

    for (const bad of ['erase', 'redact', 'vault rekey', 'collection erase', 'profile erase', 'vault export-iso']) {
      assert.throws(() => childArguments('/cli.mjs', { command: bad }), /may not run/u);
    }
    assert.throws(() => childArguments('/cli.mjs', { command: 'check', vault: '' }), /not valid/u);
    assert.throws(() => childArguments('/cli.mjs', { command: 'check', vault: 'a\nb' }), /not valid/u);
  });

  it('runs the real `foundry check --json` and `foundry vault status --json` on a real vault', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-wiz-child-'));
    try {
      const home = join(dir, 'home');
      const init = spawnSync(process.execPath, [REAL_CLI, 'init', '--vault', home, '--passphrase-stdin'], {
        input: `${PASSPHRASE}\n`, encoding: 'utf8', env: cleanEnv(), windowsHide: true, timeout: 120_000,
      });
      assert.equal(init.status, 0, init.stderr);

      const runner = new ChildRunner(REAL_CLI, cleanEnv());
      const checkRes = await runner.run({ command: 'check', vault: home });
      assert.equal(checkRes.code, 0, checkRes.errorLine);
      assert.equal(checkRes.killed, false);
      assert.equal(typeof checkRes.json?.ram?.totalBytes, 'number');
      assert.equal(typeof checkRes.json?.cpu?.logical, 'number');
      assert.equal(typeof checkRes.json?.partial, 'boolean');

      // Keyless: no secret goes to this child.
      const statusRes = await runner.run({ command: 'vault status', vault: home });
      assert.equal(statusRes.code, 0, statusRes.errorLine);
      assert.ok(Array.isArray(statusRes.json?.copies), 'vault status --json lists the copies');
      assert.equal(statusRes.json.copies.length, 0);

      // A failing child: its one CLI error line comes back, never thrown.
      const missing = await runner.run({ command: 'vault status', vault: join(dir, 'no-vault-here') });
      assert.equal(missing.code, 2);
      assert.match(missing.errorLine, /\[NO_VAULT\]$/u);
      assert.equal(runner.running, 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('sends a secret only on stdin and zeroes the handed-over copy', async () => {
    // The fixture compares the sha256 of the EXACT stdin bytes; only the digest is in its environment.
    const expected = createHash('sha256').update(`${PASSPHRASE}\n`, 'utf8').digest('hex');
    const runner = new ChildRunner(FAKE_CLI, { ...process.env, FAKE_CLI_MODE: 'stdin-sha256', FAKE_CLI_STDIN_SHA256: expected });
    const secret = Buffer.from(PASSPHRASE, 'utf8');
    const res = await runner.run({ command: 'init', secret: { kind: 'passphrase', bytes: secret } });
    assert.equal(res.code, 0);
    assert.equal(secret.every(b => b === 0), true, 'the secret copy is zeroed');
    assert.equal(res.json.stdinMatch, true, 'the child got exactly the secret bytes on stdin');
    assert.equal(res.json.stdinLen, Buffer.byteLength(`${PASSPHRASE}\n`));
    // Negative control: equally long other bytes do not match.
    const other = Buffer.from('x'.repeat(Buffer.byteLength(PASSPHRASE)), 'utf8');
    const wrong = await runner.run({ command: 'init', secret: { kind: 'passphrase', bytes: other } });
    assert.equal(wrong.json.stdinMatch, false);
    assert.equal(wrong.json.stdinLen, Buffer.byteLength(`${PASSPHRASE}\n`));
    assert.deepEqual(res.json.argv, ['init', '--json', '--passphrase-stdin'], 'the secret is not in the arguments');
    assert.equal(JSON.stringify(res).includes(PASSPHRASE), false, 'the secret is not in the result');
  });

  it('killAll() kills a running child and refuses new runs (secret zeroed)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-wiz-kill-'));
    try {
      const pidFile = join(dir, 'child.pid');
      const runner = new ChildRunner(FAKE_CLI, { ...process.env, FAKE_CLI_MODE: 'sleep', FAKE_CLI_MS: '60000', FAKE_CLI_PID_FILE: pidFile });
      const running = runner.run({ command: 'check' });
      await waitFor(() => existsSync(pidFile) && readFileSync(pidFile, 'utf8').length > 0);
      const pid = Number(readFileSync(pidFile, 'utf8'));
      assert.equal(runner.running, 1);
      assert.equal(alive(pid), true);

      runner.killAll();
      const res = await running;
      assert.equal(res.killed, true);
      assert.notEqual(res.code, 0);
      assert.equal(runner.running, 0);
      await waitFor(() => !alive(pid));

      const refusedSecret = Buffer.from('after-stop', 'utf8');
      await assert.rejects(
        () => runner.run({ command: 'check', secret: { kind: 'passphrase', bytes: refusedSecret } }),
        /stopping/u,
      );
      assert.equal(refusedSecret.every(b => b === 0), true, 'secret buffer must be zeroed on a refused run');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('killAll() ends the child AND a helper process it started (B3 process tree)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-wiz-tree-'));
    try {
      const pidFile = join(dir, 'child.pid');
      const runner = new ChildRunner(FAKE_CLI, { ...process.env, FAKE_CLI_MODE: 'tree', FAKE_CLI_MS: '60000', FAKE_CLI_PID_FILE: pidFile });
      const running = runner.run({ command: 'check' });
      await waitFor(() => existsSync(pidFile) && readFileSync(pidFile, 'utf8').includes(' '));
      const [pid, helper] = readFileSync(pidFile, 'utf8').split(' ').map(Number);
      assert.equal(alive(pid), true);
      assert.equal(alive(helper), true);
      runner.killAll();
      const res = await running;
      assert.equal(res.killed, true);
      await waitFor(() => !alive(pid) && !alive(helper));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('taskkill comes from a validated SystemRoot only', () => {
    assert.equal(taskkillPath({ SystemRoot: 'C:\\Windows' }), 'C:\\Windows\\System32\\taskkill.exe');
    assert.equal(taskkillPath({ SystemRoot: 'C:\\Win"dows' }), 'taskkill.exe');
    assert.equal(taskkillPath({ SystemRoot: '\\\\server\\share' }), 'taskkill.exe');
    assert.equal(taskkillPath({}), 'taskkill.exe');
  });
});
