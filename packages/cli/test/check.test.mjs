import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import process from 'node:process';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  adapterDiscrete, CHECK_PATH_VARIABLE, checkText, diskFromSysfs, gatherCheck, mountFor, parseSmartctl,
  parseWindowsAnswer, physicalCoresFromCpuinfo, runHelper, summariseGpus, tierFor, wholeGib, windowsQueryScript,
} from '../dist/check.js';

const BIN = fileURLToPath(new URL('../bin/foundry.mjs', import.meta.url));
const FAKE_CLI = fileURLToPath(new URL('../../wizard/test/fixtures/fake-cli.mjs', import.meta.url));
const GIB = 1024 ** 3;

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function gone(pid, ms = 10_000) {
  const deadline = Date.now() + ms;
  while (alive(pid) && Date.now() < deadline) await new Promise(r => setTimeout(r, 20));
  return !alive(pid);
}

/** Every string value anywhere in a parsed JSON value. */
function strings(value) {
  if (typeof value === 'string') return [value];
  if (value === null || typeof value !== 'object') return [];
  return Object.values(value).flatMap(strings);
}

const NUMBER_OR_NULL = value => value === null || (Number.isSafeInteger(value) && value >= 0);

/** The full shape of `foundry check --json` (M12): every key, and each value's type or allowed values. */
function assertReport(report) {
  assert.deepEqual(Object.keys(report).sort(), ['cpu', 'disk', 'gpu', 'partial', 'ram', 'tier']);
  assert.deepEqual(Object.keys(report.ram).sort(), ['freeBytes', 'totalBytes']);
  assert.ok(Number.isSafeInteger(report.ram.totalBytes) && report.ram.totalBytes > 0);
  assert.ok(Number.isSafeInteger(report.ram.freeBytes) && report.ram.freeBytes >= 0);
  assert.deepEqual(Object.keys(report.cpu).sort(), ['cores', 'logical', 'method']);
  assert.ok(report.cpu.cores === null || (Number.isSafeInteger(report.cpu.cores) && report.cpu.cores > 0));
  assert.ok(Number.isSafeInteger(report.cpu.logical) && report.cpu.logical > 0);
  assert.ok(report.cpu.cores === null || report.cpu.cores <= report.cpu.logical, 'physical cores never exceed threads');
  assert.ok(['cim', 'cpuinfo', 'sysfs', 'none'].includes(report.cpu.method));
  assert.deepEqual(Object.keys(report.gpu).sort(), ['discrete', 'method', 'present']);
  assert.ok([true, false, null].includes(report.gpu.present));
  assert.ok([true, null].includes(report.gpu.discrete), 'discrete is verified-true or unknown');
  assert.ok(['cim', 'sysfs', 'none'].includes(report.gpu.method));
  assert.deepEqual(Object.keys(report.disk).sort(),
    ['fileSystem', 'fileSystemMethod', 'fileSystemRefused', 'freeBytes', 'health', 'healthMethod']);
  assert.ok(NUMBER_OR_NULL(report.disk.freeBytes));
  assert.ok(report.disk.fileSystem === null || /^[a-z0-9]{2,16}$/u.test(report.disk.fileSystem));
  assert.ok(['storage-cim', 'mountinfo', 'none'].includes(report.disk.fileSystemMethod));
  assert.equal(typeof report.disk.fileSystemRefused, 'boolean');
  assert.ok(['healthy', 'warning', 'unhealthy', 'not-readable'].includes(report.disk.health));
  assert.ok(['storage-cim', 'smartctl', 'none'].includes(report.disk.healthMethod));
  assert.deepEqual(Object.keys(report.tier).sort(), ['halfFreeRamBytes', 'reason', 'tier']);
  assert.ok([0, 1, 2, null].includes(report.tier.tier));
  assert.equal(typeof report.tier.reason, 'string');
  assert.equal(report.tier.halfFreeRamBytes, Math.floor(report.ram.freeBytes / 2));
  assert.equal(typeof report.partial, 'boolean');
}

describe('foundry check & wizard CLI (W8, A-59; fix r1 B3, B5, M7, M8, M9, M12)', () => {
  it('tiers use physical cores; unknown cores or an unverified card never raise the tier', () => {
    assert.equal(wholeGib(15.7 * GIB), 16);
    assert.equal(tierFor(3.0 * GIB, 4, null).tier, null);
    assert.equal(tierFor(4 * GIB, 2, null).tier, 0);
    assert.equal(tierFor(8 * GIB, 2, null).tier, 0, 'two physical cores (four threads) stay below tier 1');
    assert.equal(tierFor(8 * GIB, null, null).tier, 0, 'unknown cores never meet the 4-core minimum');
    assert.match(tierFor(8 * GIB, null, null).reason, /an unknown number of processor cores/u);
    assert.equal(tierFor(8 * GIB, 4, null).tier, 1);
    assert.equal(tierFor(8 * GIB, 4, true).tier, 2);
    assert.equal(tierFor(16 * GIB, 4, null).tier, 2);

    // Physical cores from /proc/cpuinfo: 2 cores with 2 threads each count as 2.
    const twoCoreFourThread = [0, 1, 2, 3].map(n => `processor\t: ${n}\nphysical id\t: 0\ncore id\t\t: ${n % 2}\n`).join('\n');
    assert.equal(physicalCoresFromCpuinfo(twoCoreFourThread), 2);
    const twoSockets = [0, 1, 2, 3].map(n => `processor\t: ${n}\nphysical id\t: ${n >> 1}\ncore id\t\t: 0\n`).join('\n');
    assert.equal(physicalCoresFromCpuinfo(twoSockets), 2);
    assert.equal(physicalCoresFromCpuinfo('processor\t: 0\nmodel name\t: x\n'), undefined);
  });

  it('a graphics card counts as separate only when verified; built-in Arc and Radeon are unknown', () => {
    assert.equal(adapterDiscrete({ vendor: '10de', name: 'NVIDIA GeForce RTX 4060' }), true);
    assert.equal(adapterDiscrete({ vendor: '8086', name: 'Intel(R) Arc(TM) A770 Graphics' }), true);
    assert.equal(adapterDiscrete({ vendor: '8086', name: 'Intel(R) Arc(TM) Pro B50 Graphics' }), true);
    for (const name of ['Intel(R) UHD Graphics 770', 'Intel(R) Iris(R) Xe Graphics', 'Intel(R) Arc(TM) Graphics',
      'Intel(R) Arc(TM) 140V GPU', '']) {
      assert.equal(adapterDiscrete({ vendor: '8086', name }), null, `${name || 'no name (Linux)'} is unknown`);
    }
    assert.equal(adapterDiscrete({ vendor: '1002', name: 'AMD Radeon RX 6600' }), true);
    assert.equal(adapterDiscrete({ vendor: '1002', name: 'AMD Radeon(TM) RX Vega 10 Graphics' }), null);
    assert.equal(adapterDiscrete({ vendor: '1002', name: 'AMD Radeon 780M Graphics' }), null);
    assert.equal(adapterDiscrete({ vendor: undefined, name: 'Something' }), null);
    assert.deepEqual(summariseGpus([]), { present: false, discrete: null });
    assert.deepEqual(summariseGpus([{ vendor: '8086', name: 'UHD' }]), { present: true, discrete: null });
    assert.deepEqual(summariseGpus([{ vendor: '8086', name: 'UHD' }, { vendor: '10de', name: 'RTX' }]), { present: true, discrete: true });
  });

  it('Windows: one query, the folder as data, one partition for free space, file system and health', () => {
    const script = windowsQueryScript();
    assert.match(script, new RegExp(`\\$env:${CHECK_PATH_VARIABLE}`, 'u'));
    assert.match(script, /MSFT_Partition/u);
    assert.match(script, /MSFT_Volume/u);
    assert.match(script, /MSFT_Disk/u);
    assert.match(script, /AccessPaths/u);
    // R1: CIM classes only; the Storage module's cmdlets took the helper near 192 MiB.
    assert.doesNotMatch(script, /Get-(Partition|Volume|Disk)\b/u);
    assert.match(script, /NumberOfCores/u);
    assert.doesNotMatch(script, /DriveLetter/u, 'the drive letter in the path is not the volume identity (M7)');

    const parsed = parseWindowsAnswer(JSON.stringify({
      gpus: [
        { name: 'Microsoft Basic Display Adapter', pnp: 'ROOT\\BASICDISPLAY\\0000' },
        { name: 'Intel(R) Iris(R) Xe Graphics', pnp: 'PCI\\VEN_8086&DEV_9A49' },
      ],
      cores: 6,
      volume: { fs: 'FAT32', free: 1234, health: 'Healthy' },
    }));
    assert.deepEqual(parsed, {
      adapters: [{ vendor: '8086', name: 'Intel(R) Iris(R) Xe Graphics' }],
      cores: 6,
      volume: { fileSystem: 'fat32', freeBytes: 1234, health: 'healthy' },
    });
    // M9: a failed query is unknown (undefined), never "none found" (an empty list).
    assert.deepEqual(parseWindowsAnswer('{"gpus":null,"cores":null,"volume":null}'),
      { adapters: undefined, cores: undefined, volume: undefined });
    assert.deepEqual(parseWindowsAnswer('{"gpus":[],"cores":null,"volume":null}').adapters, []);
    assert.deepEqual(parseWindowsAnswer('not json'), { adapters: undefined, cores: undefined, volume: undefined });
    assert.deepEqual(parseWindowsAnswer(JSON.stringify({ gpus: { name: 'NVIDIA', pnp: 'PCI\\VEN_10DE&DEV_1' } })).adapters,
      [{ vendor: '10de', name: 'NVIDIA' }]);
    assert.equal(parseWindowsAnswer(JSON.stringify({ volume: { fs: 'NTFS', free: 1, health: 'Unknown' } })).volume.health, 'not-readable');
  });

  it('Linux: the mount and disk behind the path, and a read-only smartctl health parse', () => {
    const mountinfo = [
      '22 1 8:2 / / rw,relatime - ext4 /dev/sda2 rw',
      '40 22 8:17 / /mnt/usb rw - vfat /dev/sdb1 rw',
      '41 22 0:44 / /mnt/my\\040drive rw - btrfs /dev/sdc rw',
      '42 22 253:0 / /mnt/usbx rw - xfs /dev/mapper/x rw',
    ].join('\n');
    assert.deepEqual(mountFor('/srv/data/foundry', mountinfo), { fileSystem: 'ext4', device: '8:2' });
    assert.deepEqual(mountFor('/mnt/usb/foundry', mountinfo), { fileSystem: 'vfat', device: '8:17' });
    assert.deepEqual(mountFor('/mnt/usbx/foundry', mountinfo), { fileSystem: 'xfs', device: '253:0' }, 'not /mnt/usb');
    assert.deepEqual(mountFor('/mnt/my drive/f', mountinfo), { fileSystem: 'btrfs', device: '0:44' });

    assert.equal(diskFromSysfs('/sys/devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda/sda1', true), 'sda');
    assert.equal(diskFromSysfs('/sys/devices/pci0000:00/0000:00:1d.0/nvme/nvme0/nvme0n1', false), 'nvme0n1');
    assert.equal(diskFromSysfs('/sys/devices/pci0000:00/nvme/nvme0/nvme0n1/nvme0n1p2', true), 'nvme0n1');
    assert.equal(diskFromSysfs('/sys/devices/virtual/block/dm-0', false), undefined);
    assert.equal(diskFromSysfs('/sys/devices/virtual/block/loop0', false), undefined);
    assert.equal(diskFromSysfs('/sys/devices/virtual/block/md0', false), undefined);

    assert.equal(parseSmartctl(0, 'SMART overall-health self-assessment test result: PASSED\n'), 'healthy');
    assert.equal(parseSmartctl(0, 'SMART Health Status: OK\n'), 'healthy');
    assert.equal(parseSmartctl(8, 'SMART overall-health self-assessment test result: FAILED!\n'), 'unhealthy');
    assert.equal(parseSmartctl(2, 'Smartctl open device: /dev/sda failed: Permission denied\n'), 'not-readable');
    assert.equal(parseSmartctl(null, ''), 'not-readable');
    assert.equal(parseSmartctl(0, 'Device is in STANDBY mode, exit(2)\n'), 'not-readable');
  });

  it('one deadline: a stalled helper gives a partial report on time, all unknown (M9)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-check-stall-'));
    try {
      const started = Date.now();
      const report = await gatherCheck(join(dir, 'home'), process.env, 'win32', {
        deadlineMs: 300, run: () => new Promise(() => {}),
      });
      assert.ok(Date.now() - started < 3000, 'the report did not wait for the stalled helper');
      assertReport(report);
      assert.equal(report.partial, true);
      assert.deepEqual(report.gpu, { present: null, discrete: null, method: 'none' });
      assert.equal(report.cpu.cores, null);
      assert.equal(report.tier.tier === null || report.tier.tier === 0, true, 'unknown cores keep the tier low');
      assert.deepEqual([report.disk.freeBytes, report.disk.fileSystem, report.disk.health], [null, null, 'not-readable']);
      assert.match(checkText(report), /did not finish in time/u);

      // A query that failed inside PowerShell: unknown, not "none found", and not partial.
      const failed = await gatherCheck(join(dir, 'home'), process.env, 'win32', {
        run: async () => ({ status: 0, stdout: '{"gpus":null,"cores":null,"volume":null}', timedOut: false }),
      });
      assert.equal(failed.partial, false);
      assert.equal(failed.gpu.present, null);
      assert.match(checkText(failed), /Graphics: unknown\./u);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('a helper past its time limit is killed with the process it started (B3)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-check-tree-'));
    try {
      const pidFile = join(dir, 'pids');
      const result = await runHelper(process.execPath, [FAKE_CLI],
        { ...process.env, FAKE_CLI_MODE: 'tree', FAKE_CLI_MS: '60000', FAKE_CLI_PID_FILE: pidFile }, 2000);
      assert.equal(result.timedOut, true);
      assert.equal(result.status, null);
      assert.ok(existsSync(pidFile));
      const pids = readFileSync(pidFile, 'utf8').split(' ').map(Number);
      assert.equal(pids.length, 2, 'the helper started its own process');
      for (const pid of pids) assert.equal(await gone(pid), true, `process ${pid} outlived the time limit`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('runs `foundry check` (--json and text): the full report, and the folder in no output (M12)', () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-check-cli-'));
    const marker = basename(dir);
    try {
      const jsonRun = spawnSync(process.execPath, [BIN, 'check', '--json', '--vault', join(dir, 'home')], {
        encoding: 'utf8', windowsHide: true,
      });
      assert.equal(jsonRun.status, 0, jsonRun.stderr);
      // The unique folder name catches the raw, JSON-escaped and forward-slash forms of the path alike.
      assert.equal(jsonRun.stdout.includes(marker), false, 'check --json must not print the folder');
      assert.equal(jsonRun.stderr.includes(marker), false);
      const report = JSON.parse(jsonRun.stdout);
      assertReport(report);
      assert.equal(strings(report).some(text => text.includes(marker)), false, 'no decoded value holds the folder');

      const textRun = spawnSync(process.execPath, [BIN, 'check', '--vault', join(dir, 'home')], { encoding: 'utf8', windowsHide: true });
      assert.equal(textRun.status, 0, textRun.stderr);
      assert.equal(textRun.stdout.includes(marker), false, 'check text must not print the folder');
      assert.equal(textRun.stderr.includes(marker), false);
      assert.match(textRun.stdout, /^Memory: .*\nProcessor: .* cores \([0-9]+ threads\)\.\nGraphics: /u);

      for (const tool of ['check', 'wizard']) {
        const help = spawnSync(process.execPath, [BIN, tool, '--help'], { encoding: 'utf8', windowsHide: true });
        assert.equal(help.status, 0);
        const secretArg = spawnSync(process.execPath, [BIN, tool, 'extra-secret-arg'], { encoding: 'utf8', windowsHide: true });
        assert.equal(secretArg.status, 1);
        assert.equal(secretArg.stderr.includes('extra-secret-arg'), false);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
