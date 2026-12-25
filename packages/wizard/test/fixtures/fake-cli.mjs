// TEST ONLY: a stand-in for `bin/foundry.mjs`. ChildRunner passes a fixed argument list, so the behaviour is chosen by
// the environment: FAKE_CLI_MODE (ok | sleep | tree | resistant-tree | stdin-sha256 | echo-stdin-len | bad-json | fail), FAKE_CLI_MS
// (sleep length), FAKE_CLI_PID_FILE (this process writes its pid there first; `tree` writes "<pid> <grandchild pid>")
// and FAKE_CLI_STDIN_SHA256 (`stdin-sha256`: the expected digest of the exact stdin bytes, so no secret is in the
// environment; the answer holds only the match and the length).
import { Buffer } from 'node:buffer';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import process from 'node:process';

const args = process.argv.slice(2);
const mode = process.env.FAKE_CLI_MODE ?? 'ok';
if (process.env.FAKE_CLI_PID_FILE) writeFileSync(process.env.FAKE_CLI_PID_FILE, String(process.pid), 'utf8');

if (mode === 'sleep') {
  const ms = Number(process.env.FAKE_CLI_MS ?? '5000');
  setTimeout(() => {
    process.stdout.write(JSON.stringify({ ok: true, slept: ms }) + '\n');
    process.exit(0);
  }, ms);
} else if (mode === 'tree') {
  // A helper of our own: stopping must reach it too (B3). Linux: it stays in our process group, like PowerShell or
  // smartctl under `foundry check`. Windows: libuv puts a plain child in a kill-on-close job, so it would die with us
  // anyway; `detached` breaks it out of that job, which models a helper that only a tree kill (`taskkill /T`) reaches.
  const grandchild = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 120000)'], {
    stdio: 'ignore', windowsHide: true, detached: process.platform === 'win32',
  });
  if (process.env.FAKE_CLI_PID_FILE) writeFileSync(process.env.FAKE_CLI_PID_FILE, `${process.pid} ${grandchild.pid}`, 'utf8');
  setTimeout(() => process.exit(0), Number(process.env.FAKE_CLI_MS ?? '60000'));
} else if (mode === 'resistant-tree') {
  // Linux regression: the group leader dies on TERM; this helper ignores it and keeps no CLI pipe open.
  spawn(process.execPath, ['--input-type=module', '-e', `
    import { writeFileSync } from 'node:fs';
    process.on('SIGTERM', () => {});
    writeFileSync(process.env.FAKE_CLI_PID_FILE, process.ppid + ' ' + process.pid);
    setTimeout(() => {}, 60000);
  `], { stdio: 'ignore' });
} else if (mode === 'stdin-sha256') {
  const chunks = [];
  process.stdin.on('data', c => chunks.push(c));
  process.stdin.on('end', () => {
    const buf = Buffer.concat(chunks);
    const digest = createHash('sha256').update(buf).digest('hex');
    const len = buf.length;
    buf.fill(0);
    for (const chunk of chunks) chunk.fill(0);
    process.stdout.write(JSON.stringify({
      ok: true, stdinMatch: digest === process.env.FAKE_CLI_STDIN_SHA256, stdinLen: len, argv: args,
    }) + '\n');
    process.exit(0);
  });
} else if (mode === 'echo-stdin-len') {
  const chunks = [];
  process.stdin.on('data', c => chunks.push(c));
  process.stdin.on('end', () => {
    const buf = Buffer.concat(chunks);
    const len = buf.length;
    buf.fill(0);
    for (const chunk of chunks) chunk.fill(0);
    process.stdout.write(JSON.stringify({ ok: true, stdinLen: len, argv: args }) + '\n');
    process.exit(0);
  });
} else if (mode === 'bad-json') {
  process.stdout.write('not-json\n');
  process.stderr.write('first stderr line\nfinal error line\n');
  process.exit(2);
} else if (mode === 'fail') {
  process.stderr.write('foundry: failed on purpose [TEST_FAIL]\n');
  process.exit(2);
} else {
  process.stdout.write(JSON.stringify({ ok: true, argv: args }) + '\n');
  process.exit(0);
}
