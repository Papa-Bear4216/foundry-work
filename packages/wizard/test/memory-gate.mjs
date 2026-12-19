// TEST ONLY: P-5a memory gate (B1, A-59), pinned runtime, OS peak counter of the process itself (Windows
// GetProcessMemoryInfo PeakWorkingSetSize, Linux wait4 ru_maxrss), the same wrapper as the CLI memory gate.
// 1. `foundry check --json`: the 128 MiB keyless ceiling (the `vault verify` row of ARCHITECTURE 9).
// 2. `foundry wizard --no-browser`: a whole session driven from inside the process (fixtures/wizard-driver.mjs:
//    token exchange, page, heartbeats, step 1 with its `foundry check` child, close beacon). The wizard process must
//    measure at or under 128 MiB (B1) so a 256 MiB child fits the 384 MiB process-tree ceiling; its ceiling stays
//    192 MiB. Children are separate processes with their own ceilings and are not in this number.
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { measureCliPeakRss } from '../../cli/test/gates/peak-rss.mjs';

assert.equal(process.versions.node, '24.22.3', `Expected pinned Node 24.22.3, got ${process.versions.node}`);

/** The CLI memory gate's 95% headroom rule. */
const HEADROOM_FACTOR = 0.95;
const DRIVER = new URL('./fixtures/wizard-driver.mjs', import.meta.url).href;

function report(command, result, ceilingMiB, extra = {}) {
  const peakMiB = Number((result.externalPeakKiB / 1024).toFixed(2));
  const limitMiB = Number((ceilingMiB * HEADROOM_FACTOR).toFixed(2));
  console.log(JSON.stringify({
    gate: 'p5a-memory', os: process.platform, command, externalPeakKiB: result.externalPeakKiB, peakMiB,
    limitMiB, headroomFactor: HEADROOM_FACTOR, wallMs: result.wallMs, overBudget: peakMiB > limitMiB, ...extra,
  }));
  assert.ok(peakMiB <= limitMiB, `${command} peak ${peakMiB} MiB > ${limitMiB} MiB`);
}

const root = mkdtempSync(join(tmpdir(), 'foundry-p5a-mem-'));
try {
  const checkRes = measureCliPeakRss(['check', '--json', '--vault', root]);
  assert.equal(checkRes.status, 0, `check failed: ${checkRes.stderr}`);
  report('check', checkRes, 128);

  const wizardRes = measureCliPeakRss(['wizard', '--no-browser', '--vault', root, '--timeout', '120'], {
    extraNodeArgs: ['--import', DRIVER], timeoutMs: 180_000,
  });
  assert.doesNotMatch(wizardRes.stderr, /DRIVER_FAILED/u, wizardRes.stderr);
  assert.match(wizardRes.stderr, /DRIVER_DONE/u, 'the driver finished the session');
  assert.equal(wizardRes.status, 0, `wizard exited ${wizardRes.status}: ${wizardRes.stderr}`);
  report('wizard', wizardRes, 128, { ceilingMiB: 192, treeCeilingMiB: 384 });
} finally {
  rmSync(root, { recursive: true, force: true });
}
