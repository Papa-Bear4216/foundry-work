// TEST ONLY: P-5a memory gate (B1, A-59; fix r1 B6), pinned runtime. Every number is printed.
// 1. `foundry check --json` (the only child a P-5a session runs: step 1), measured on its own with the OS peak counter
//    of that process (Windows GetProcessMemoryInfo, Linux wait4): the 128 MiB keyless ceiling.
// 2. The helper `foundry check` starts, measured on its own the same way: Windows the exact PowerShell query; Linux
//    `smartctl` when it is installed (otherwise check starts no helper).
// 3. `foundry wizard --no-browser`: a whole session driven from inside the process (fixtures/wizard-driver.mjs:
//    token exchange, page, heartbeats, step 1 with its `foundry check` child, close beacon). The wizard's OWN peak is
//    `process.resourceUsage().maxRSS`, read by the driver inside the process at exit: on Linux wait4 would fold a
//    reaped child's peak into the number. Asserted at or under 128 MiB (B1).
// 4. The trees (ARCHITECTURE 9: helpers count against a process-tree ceiling of twice the command's own). `check` +
//    its helper at or under 2 x 128 = 256 MiB. The wizard runs one step, so one child at a time: own + (check + its
//    helper) at or under the 384 MiB wizard tree ceiling (A-59). Parts are added whole although they overlap only in
//    part, so each sum is an upper bound.
// Every ceiling is applied with the CLI memory gate's 95% headroom factor.
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { CHECK_PATH_VARIABLE, windowsQueryScript } from '../../cli/dist/check.js';
import { measureCliPeakRss, measureProgramPeakRss } from '../../cli/test/gates/peak-rss.mjs';

assert.equal(process.versions.node, '24.22.3', `Expected pinned Node 24.22.3, got ${process.versions.node}`);

const HEADROOM_FACTOR = 0.95;
const WIZARD_OWN_MIB = 128;
const CHECK_MIB = 128;
const TREE_MIB = 384;
const CHECK_TREE_MIB = 2 * CHECK_MIB;
const DRIVER = new URL('./fixtures/wizard-driver.mjs', import.meta.url).href;
const mib = kib => Number((kib / 1024).toFixed(2));
const limit = ceiling => Number((ceiling * HEADROOM_FACTOR).toFixed(2));

function line(fields) {
  console.log(JSON.stringify({ gate: 'p5a-memory', os: process.platform, headroomFactor: HEADROOM_FACTOR, ...fields }));
}

function helperPeak(root) {
  if (process.platform === 'win32') {
    const root32 = process.env.SystemRoot ?? 'C:\\Windows';
    const result = measureProgramPeakRss(`${root32}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`,
      ['-NoProfile', '-NonInteractive', '-Command', windowsQueryScript()], { env: { [CHECK_PATH_VARIABLE]: root }, timeoutMs: 60_000 });
    assert.equal(result.status, 0, `the check helper failed: ${result.stderr}`);
    return { helper: 'powershell', peakKiB: result.externalPeakKiB };
  }
  const smartctl = ['/usr/sbin/smartctl', '/usr/bin/smartctl', '/sbin/smartctl', '/usr/local/sbin/smartctl'].find(existsSync);
  if (smartctl === undefined) return { helper: 'none', peakKiB: 0 };
  const result = measureProgramPeakRss(smartctl, ['-H', '-n', 'standby', '/dev/null'], { env: { LC_ALL: 'C' }, timeoutMs: 30_000 });
  return { helper: 'smartctl', peakKiB: result.externalPeakKiB };
}

const root = mkdtempSync(join(tmpdir(), 'foundry-p5a-mem-'));
try {
  const checkRes = measureCliPeakRss(['check', '--json', '--vault', root]);
  assert.equal(checkRes.status, 0, `check failed: ${checkRes.stderr}`);
  const checkMiB = mib(checkRes.externalPeakKiB);
  line({ command: 'check', peakMiB: checkMiB, limitMiB: limit(CHECK_MIB), wallMs: checkRes.wallMs });

  const helper = helperPeak(root);
  const helperMiB = mib(helper.peakKiB);
  line({ command: `check helper (${helper.helper})`, peakMiB: helperMiB });
  const checkTreeMiB = Number((checkMiB + helperMiB).toFixed(2));
  line({ command: 'check tree (check + helper)', peakMiB: checkTreeMiB, limitMiB: limit(CHECK_TREE_MIB) });

  const wizardRes = measureCliPeakRss(['wizard', '--no-browser', '--vault', root, '--timeout', '120'], {
    extraNodeArgs: ['--import', DRIVER], timeoutMs: 180_000,
  });
  assert.doesNotMatch(wizardRes.stderr, /DRIVER_FAILED/u, wizardRes.stderr);
  assert.match(wizardRes.stderr, /DRIVER_DONE/u, 'the driver finished the session');
  assert.equal(wizardRes.status, 0, `wizard exited ${wizardRes.status}: ${wizardRes.stderr}`);
  const own = /WIZARD_OWN_PEAK_KIB=([0-9]+)/u.exec(wizardRes.stderr);
  assert.ok(own !== null, 'the driver reported the wizard process peak');
  const ownMiB = mib(Number(own[1]));
  line({
    command: 'wizard (own process)', peakMiB: ownMiB, limitMiB: limit(WIZARD_OWN_MIB), ceilingMiB: 192,
    externalPeakMiB: mib(wizardRes.externalPeakKiB), wallMs: wizardRes.wallMs,
  });

  const treeMiB = Number((ownMiB + checkMiB + helperMiB).toFixed(2));
  line({ command: 'tree (wizard + check + helper)', peakMiB: treeMiB, limitMiB: limit(TREE_MIB) });

  assert.ok(checkMiB <= limit(CHECK_MIB), `check peak ${checkMiB} MiB > ${limit(CHECK_MIB)} MiB`);
  assert.ok(checkTreeMiB <= limit(CHECK_TREE_MIB), `check tree ${checkTreeMiB} MiB > ${limit(CHECK_TREE_MIB)} MiB`);
  assert.ok(ownMiB <= limit(WIZARD_OWN_MIB), `wizard own peak ${ownMiB} MiB > ${limit(WIZARD_OWN_MIB)} MiB`);
  assert.ok(treeMiB <= limit(TREE_MIB), `process tree ${treeMiB} MiB > ${limit(TREE_MIB)} MiB`);
} finally {
  rmSync(root, { recursive: true, force: true });
}
