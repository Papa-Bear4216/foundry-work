// TEST ONLY: P-5a memory gate (B1, A-59). Drive one real session and measure both Node processes from inside,
// excluding Linux wait4's inherited/reaped-child accounting. For a helper, replay the exact command, args, cwd
// and query environment recorded/checked in the real session, and verify that the same query completed.
// Add individual peaks rather than samples taken at different times: the sums bound the peak of each tree.
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { CHECK_PATH_VARIABLE, linuxBackingDisk, mountFor } from '../../cli/dist/check.js';
import { cleanChildEnv, measureCliPeakRss, measureProgramPeakRss } from '../../cli/test/gates/peak-rss.mjs';
import { helperResult, windowsFolder } from './fixtures/check-rss.mjs';

assert.equal(process.versions.node, '24.22.3', `Expected pinned Node 24.22.3, got ${process.versions.node}`);

const HEADROOM_FACTOR = 0.95;
const WIZARD_OWN_MIB = 128;
const CHECK_MIB = 128;
const TREE_MIB = 384;
const CHECK_TREE_MIB = 2 * CHECK_MIB;
const DRIVER = new URL('./fixtures/wizard-driver.mjs', import.meta.url).href;
const OBSERVER = new URL('./fixtures/check-rss.mjs', import.meta.url).href;
const mib = kib => Number((kib / 1024).toFixed(2));
const limit = ceiling => Number((ceiling * HEADROOM_FACTOR).toFixed(2));
const within = (kib, ceiling) => kib <= ceiling * HEADROOM_FACTOR * 1024;

function line(fields) {
  console.log(JSON.stringify({ gate: 'p5a-memory', os: process.platform, headroomFactor: HEADROOM_FACTOR, ...fields }));
}

async function helperPeak(root, trace, sessionEnv) {
  const windows = process.platform === 'win32';
  if (windows) {
    assert.equal(trace.length, 1, 'the real session ran exactly one CIM helper');
  } else {
    const mount = mountFor(realpathSync(root), readFileSync('/proc/self/mountinfo', 'utf8'));
    assert.ok(mount, 'the actual vault test volume resolved');
    const disk = await linuxBackingDisk(mount.device);
    const smartctl = ['/usr/sbin/smartctl', '/usr/bin/smartctl', '/sbin/smartctl', '/usr/local/sbin/smartctl'].find(existsSync);
    assert.equal(trace.length, disk && smartctl ? 1 : 0, 'the session ran only the applicable SMART query');
    if (trace.length === 0) return { helper: 'none', peakKiB: 0, outcome: disk ? 'smartctl-not-installed' : 'no-unique-backing-disk' };
    assert.equal(trace[0].command, smartctl);
    assert.equal(trace[0].args.at(-1), `/dev/${disk}`);
  }

  const [{ command, args, result: actual }] = trace;
  assert.ok(Number.isInteger(actual?.status) && actual.signal === null, 'the real helper completed without a signal');
  const env = windows ? cleanChildEnv({ ...sessionEnv, [CHECK_PATH_VARIABLE]: windowsFolder(root) })
    : { LC_ALL: 'C', PATH: '/usr/sbin:/usr/bin:/sbin:/bin' };
  const measured = measureProgramPeakRss(command, args, {
    env, replaceEnv: true, timeoutMs: windows ? 20_000 : 5000,
  });
  const replayed = helperResult(measured.stdout, measured.status, null);
  assert.deepEqual(replayed, actual, 'the measured invocation completed the same workload as the real helper');
  if (windows) {
    assert.equal(replayed.status, 0);
    assert.ok(replayed.completed && replayed.healthQueried && replayed.cpuKnown && replayed.gpuKnown
      && replayed.fs && replayed.spaceKnown, 'the measured CIM query finished the CPU, GPU and backing volume probes');
  } else {
    assert.equal(replayed.answered, true, 'smartctl answered for the actual backing device');
  }
  return { helper: windows ? 'powershell' : 'smartctl', peakKiB: measured.externalPeakKiB, outcome: replayed.health };
}

const root = mkdtempSync(join(tmpdir(), 'foundry-p5a-mem-'));
try {
  const traceFile = join(root, 'check-rss.json');
  const sessionEnv = { NODE_OPTIONS: `--import=${OBSERVER}`, FOUNDRY_RSS_TRACE: traceFile };
  const wizardRes = measureCliPeakRss(['wizard', '--no-browser', '--vault', root, '--timeout', '120'], {
    extraNodeArgs: ['--import', DRIVER], timeoutMs: 180_000,
    env: sessionEnv,
  });
  assert.doesNotMatch(wizardRes.stderr, /DRIVER_FAILED/u, wizardRes.stderr);
  assert.match(wizardRes.stderr, /DRIVER_DONE/u, 'the driver finished the session');
  assert.equal(wizardRes.status, 0, `wizard exited ${wizardRes.status}: ${wizardRes.stderr}`);
  const own = /WIZARD_OWN_PEAK_KIB=([0-9]+)/u.exec(wizardRes.stderr);
  assert.ok(own !== null, 'the driver reported the wizard process peak');
  const wizardKiB = Number(own[1]);
  const check = JSON.parse(readFileSync(traceFile, 'utf8'));
  assert.equal(check.code, 0);
  assert.ok(Number.isFinite(check.peakKiB) && check.peakKiB > 0, 'the actual check child reported its own peak');
  assert.ok(wizardKiB > 0, 'the wizard reported its own peak');
  const helper = await helperPeak(root, check.trace, sessionEnv);
  const checkTreeKiB = check.peakKiB + helper.peakKiB;
  const treeKiB = wizardKiB + checkTreeKiB;
  line({ command: 'check (own process)', peakMiB: mib(check.peakKiB), limitMiB: limit(CHECK_MIB) });
  line({ command: `check helper (${helper.helper})`, peakMiB: mib(helper.peakKiB), outcome: helper.outcome });
  line({ command: 'check tree (check + helper)', peakMiB: mib(checkTreeKiB), limitMiB: limit(CHECK_TREE_MIB) });
  line({ command: 'wizard (own process)', peakMiB: mib(wizardKiB), limitMiB: limit(WIZARD_OWN_MIB), ceilingMiB: 192,
    externalPeakMiB: mib(wizardRes.externalPeakKiB), externalPeakScope: wizardRes.externalPeakScope, wallMs: wizardRes.wallMs });
  line({ command: 'tree (wizard + check + helper)', peakMiB: mib(treeKiB), limitMiB: limit(TREE_MIB) });

  assert.ok(within(check.peakKiB, CHECK_MIB), `check peak ${mib(check.peakKiB)} MiB > ${limit(CHECK_MIB)} MiB`);
  assert.ok(within(checkTreeKiB, CHECK_TREE_MIB), `check tree ${mib(checkTreeKiB)} MiB > ${limit(CHECK_TREE_MIB)} MiB`);
  assert.ok(within(wizardKiB, WIZARD_OWN_MIB), `wizard own peak ${mib(wizardKiB)} MiB > ${limit(WIZARD_OWN_MIB)} MiB`);
  assert.ok(within(treeKiB, TREE_MIB), `process tree ${mib(treeKiB)} MiB > ${limit(TREE_MIB)} MiB`);
} finally {
  rmSync(root, { recursive: true, force: true });
}
