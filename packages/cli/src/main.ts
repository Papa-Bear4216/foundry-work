#!/usr/bin/env node
/** The `foundry` bin. */
import process from 'node:process';
import { stalledProbes } from './check.ts';
import { runCli } from './cli.ts';

process.on('uncaughtException', () => {
  // Crash text never carries the error message: it could quote input. The lock is recovered as stale later.
  process.stderr.write('foundry: an unexpected internal error occurred [INTERNAL]\n');
  process.exit(2);
});

process.exitCode = await runCli(process.argv.slice(2), { exitOnTimeout: true, handleSignals: true });
// `foundry check` cancels and reaps its helpers before returning the report. A file-system call still stuck in the
// OS (a hung network mount) must not keep the process alive after that cleanup.
if (stalledProbes() > 0) process.exit(process.exitCode);
