import { writeFileSync } from 'node:fs';
import process from 'node:process';

const args = process.argv.slice(2);
const modeArg = args.find(a => a.startsWith('--mode='));
const mode = modeArg ? modeArg.slice('--mode='.length) : 'ok';
const pidFileArg = args.find(a => a.startsWith('--pid-file='));
if (pidFileArg) {
  writeFileSync(pidFileArg.slice('--pid-file='.length), String(process.pid), 'utf8');
}

if (mode === 'sleep') {
  const msArg = args.find(a => a.startsWith('--ms='));
  const ms = msArg ? Number(msArg.slice('--ms='.length)) : 5000;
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
    process.stdout.write(JSON.stringify({ ok: true, stdinLen: len, argv: args }) + '\n');
    process.exit(0);
  });
} else if (mode === 'bad-json') {
  process.stdout.write('not-json\n');
  process.stderr.write('first stderr line\nfinal error line\n');
  process.exit(2);
} else if (mode === 'fail') {
  process.stderr.write('foundry: TEST_FAIL: failed on purpose\n');
  process.exit(2);
} else {
  process.stdout.write(JSON.stringify({ ok: true, argv: args }) + '\n');
  process.exit(0);
}
