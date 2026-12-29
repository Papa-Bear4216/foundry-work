// Test-only preload: shorten the report timer (not the helper timer) and substitute a small provider fixture.
// Use the real CLI and its real spawn, cancellation and reaping path. Record child close before report stdout.
import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import { appendFileSync, readFileSync } from 'node:fs';
import fs from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';

const log = process.env.CHECK_TEST_LOG;
const record = text => appendFileSync(log, `${text}\n`);
const late = process.env.CHECK_TEST_LATE === '1';
const windows = process.platform === 'win32';
const reportMs = windows ? 4000 : 800;
let armed = false;
const schedule = globalThis.setTimeout;
globalThis.setTimeout = (fn, ms, ...args) => {
  if (!armed && ms === 20_000) {
    armed = true;
    return schedule(() => { record('deadline'); fn(...args); }, reportMs);
  }
  return schedule(fn, ms, ...args);
};

if (windows) {
  const { realpath } = fs;
  fs.realpath = (path, ...args) => typeof path === 'string' && path.includes('foundry-check-deadline-')
    ? Promise.resolve('T:\\mount\\foundry') : realpath(path, ...args);
} else {
  const { access, readFile, realpath, readdir } = fs;
  fs.readFile = (path, ...args) => path === '/proc/self/mountinfo'
    ? Promise.resolve('42 1 253:0 / / rw - xfs /dev/dm-0 rw\n') : readFile(path, ...args);
  fs.realpath = (path, ...args) => path === '/sys/dev/block/253:0' ? Promise.resolve('/sys/test/dm-0')
    : path === '/sys/test/dm-0/slaves/sda2' ? Promise.resolve('/sys/test/sda/sda2') : realpath(path, ...args);
  fs.readdir = (path, ...args) => {
    if (path === '/sys/test/dm-0/slaves') return Promise.resolve(['sda2']);
    if (path === '/sys/class/drm' && process.env.CHECK_TEST_STUCK === '1') {
      // A report may still need forced exit for an unrelated filesystem probe holding the loop open.
      return new Promise(resolve => schedule(() => resolve([]), 60_000));
    }
    return readdir(path, ...args);
  };
  fs.access = async (path, ...args) => {
    if (path === '/sys/test/sda/sda2/partition') return;
    if (path === '/usr/sbin/smartctl') {
      if (late) {
        await new Promise(resolve => schedule(resolve, reportMs * 2));
        record('late-probe-resolved');
      }
      return;
    }
    return access(path, ...args);
  };
}

const spawn = childProcess.spawn;
childProcess.spawn = (command, args, options) => {
  if (windows) {
    assert.match(command, /powershell\.exe$/iu);
    const provider = readFileSync(new URL('./check-cim.ps1', import.meta.url), 'utf8');
    args = [...args.slice(0, -1), provider + '\n' + args.at(-1)];
    options.env = { ...options.env, CHECK_CIM_MODE: 'stall' };
  } else {
    assert.equal(command, '/usr/sbin/smartctl');
    assert.deepEqual(args, ['-H', '-n', 'standby', '/dev/sda']);
    command = process.execPath;
    args = ['-e', 'setTimeout(() => {}, 60000)'];
  }
  const child = spawn(command, args, options);
  record(`spawn ${child.pid}`);
  child.on('close', () => record('close'));
  return child;
};
syncBuiltinESMExports();

const write = process.stdout.write.bind(process.stdout);
process.stdout.write = (chunk, ...args) => {
  record('report');
  return write(chunk, ...args);
};