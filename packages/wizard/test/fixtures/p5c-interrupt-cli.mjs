// TEST ONLY: deterministic CLI wrapper for the P-5c interrupted-import test (A-64 §5).
// Runs the real CLI (`runCli` inline) for every command; on `import`, pauses deterministically at a
// requested checkpoint (`before-write`, `after-write`, or `during-finalisation`) by writing a marker
// file and waiting for cancellation from `POST /api/import/cancel`, never using blind sleeps.
import { writeFileSync } from 'node:fs';
import process from 'node:process';
import { runCli } from '../../../cli/dist/cli.js';

const argv = process.argv.slice(2);
const mode = process.env.P5C_INTERRUPT_MODE || '';
const readyFile = process.env.P5C_INTERRUPT_READY || '';

function parkUntilKilled(stage) {
  if (readyFile) writeFileSync(readyFile, stage, 'utf8');
  const sab = new SharedArrayBuffer(4);
  const view = new Int32Array(sab);
  // Block deterministically until the wizard cancels this process (bounded fallback so a leaked child cannot hang forever).
  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline) {
    Atomics.wait(view, 0, 0, 200);
  }
}

if (argv[0] === 'import' && mode === 'before-write') {
  parkUntilKilled('before-write');
}

const hooks = {};
if (argv[0] === 'import' && mode === 'after-write') {
  hooks.betweenRuns = () => parkUntilKilled('after-write');
}
if (argv[0] === 'import' && mode === 'during-finalisation') {
  hooks.beforeFinalIndexUpdate = () => parkUntilKilled('during-finalisation');
}

const code = await runCli(argv, {
  inline: true,
  stdinFd: 0,
  stdout: text => { process.stdout.write(text); },
  stderr: text => { process.stderr.write(text); },
  testHooks: hooks,
});
process.exit(code);
