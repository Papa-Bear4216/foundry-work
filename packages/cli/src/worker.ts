/** Worker-thread entry: runs one command body and reports output, errors and the exit code to the main thread. */
import { parentPort, workerData } from 'node:worker_threads';
import { assumeLockHeld, heldLockNames } from 'vault';
import { executeCommand } from './commands.ts';
import type { CommandRequest, TestHooks } from './commands.ts';

const { request, hooks, homeLockHeld, rekeyPublishedFlag } = workerData as {
  request: CommandRequest; hooks: TestHooks; homeLockHeld: boolean; rekeyPublishedFlag: Int32Array;
};
const port = parentPort!;
// A-51, AR2-F2: when the supervisor thread holds the home lock (rank 1) for this run, this thread records it as held.
// The seal/session preflight, `redact status`, `erase status` and anchor-only `verify-copy` run without it.
if (homeLockHeld) assumeLockHeld('home');
if (hooks.reportHeldLocks) port.postMessage({ type: 'err', text: `TEST ONLY held locks: ${heldLockNames().join(',') || 'none'}\n` });
const code = await executeCommand(request, {
  out: text => port.postMessage({ type: 'out', text }),
  err: text => port.postMessage({ type: 'err', text }),
  rekeyPublished: () => port.postMessage({ type: 'published' }),
  rekeyPublishedFlag,
  rekeyStalled: () => port.postMessage({ type: 'stalled' }),
}, hooks);
port.postMessage({ type: 'done', code });
