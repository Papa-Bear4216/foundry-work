// TEST ONLY: a stand-in for `bin/foundry.mjs`. ChildRunner passes a fixed argument list, so the behaviour is chosen by
// the environment: FAKE_CLI_MODE (ok | sleep | echo-stdin-len | bad-json | fail), FAKE_CLI_MS (sleep length) and
// FAKE_CLI_PID_FILE (this process writes its pid there first).
import { Buffer } from 'node:buffer';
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
