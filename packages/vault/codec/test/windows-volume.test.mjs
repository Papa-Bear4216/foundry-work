import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { describe, it } from 'node:test';
import {
  checkFileSystem,
  clearWindowsVolumeCache,
  diskRelation,
  isValidLocalWindowsPath,
  matchWindowsVolume,
  parseWindowsStorageSnapshot,
  probeFileSystem,
  queryWindowsStorageSnapshot,
  SecondCopyError,
  windowsDiskRelation,
  windowsPowershellPath,
  windowsStorageCimScript,
} from '../dist/second-copy-index.js';

const GUID_ROOT = '\\\\?\\Volume{00000000-0000-0000-0000-000000000001}\\';
const GUID_MOUNT = '\\\\?\\Volume{00000000-0000-0000-0000-000000000002}\\';
const GUID_UNI = '\\\\?\\Volume{00000000-0000-0000-0000-000000000003}\\';
const GUID_C = '\\\\?\\Volume{11111111-1111-1111-1111-111111111111}\\';
const GUID_D = '\\\\?\\Volume{22222222-2222-2222-2222-222222222222}\\';
const GUID_E = '\\\\?\\Volume{33333333-3333-3333-3333-333333333333}\\';
const GUID_V = '\\\\?\\Volume{44444444-4444-4444-4444-444444444444}\\';
const GUID_S = '\\\\?\\Volume{55555555-5555-5555-5555-555555555555}\\';
const GUID_M = '\\\\?\\Volume{66666666-6666-6666-6666-666666666666}\\';
const GUID_L = '\\\\?\\Volume{77777777-7777-7777-7777-777777777777}\\';
const GUID_SCSI = '\\\\?\\Volume{88888888-8888-8888-8888-888888888888}\\';
const GUID_FC = '\\\\?\\Volume{99999999-9999-9999-9999-999999999999}\\';
const GUID_NS2 = '\\\\?\\Volume{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}\\';

function makeSnapshotJson(parts, vols, disks) {
  return [
    JSON.stringify({ partitions: parts }),
    JSON.stringify({ volumes: vols }),
    JSON.stringify({ disks }),
  ].join('\n');
}

describe('A-65 shared Windows CIM volume and physical disk resolver', () => {
  it('matches mounted folders (including Unicode) over drive roots and enforces strict separator boundaries (D:\\foo vs D:\\foobar)', () => {
    const stdout = makeSnapshotJson(
      [
        { disk: 0, paths: ['D:\\', GUID_ROOT], mbr: null, gpt: '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' },
        { disk: 1, paths: ['D:\\foo\\', GUID_MOUNT], mbr: null, gpt: '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' },
        { disk: 1, paths: ['D:\\caf\u00e9\\', GUID_UNI], mbr: null, gpt: '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' },
      ],
      [
        { path: GUID_ROOT, fs: 'NTFS', free: 500_000 },
        { path: GUID_MOUNT, fs: 'FAT32', free: 100_000 },
        { path: GUID_UNI, fs: 'exFAT', free: 250_000 },
        // Malformed volume GUIDs must be ignored
        { path: '\\\\?\\Volume{not-a-guid}\\extra', fs: 'NTFS', free: 999 },
      ],
      [
        { number: 0, health: 0, bus: 17 }, // NVMe
        { number: 1, health: 1, bus: 7 },  // USB
      ],
    );
    const snapshot = parseWindowsStorageSnapshot(stdout);
    assert.ok(snapshot !== undefined);
    assert.equal(snapshot.volumes.length, 3, 'malformed volume GUID must be ignored');

    // Inside mounted folder beats drive root (case-insensitive)
    const mounted = matchWindowsVolume('d:\\FOO\\sub\\copy', snapshot);
    assert.deepEqual(mounted, {
      fileSystem: 'fat32',
      freeBytes: 100_000,
      health: 'warning',
      diskNumber: 1,
      serialNumber: undefined,
      physicalDiskReliable: true,
    });

    // Extended volume GUID descendant path is accepted and matched
    const guidDescendant = matchWindowsVolume(`${GUID_MOUNT}sub\\copy`, snapshot);
    assert.equal(guidDescendant?.fileSystem, 'fat32');
    assert.equal(guidDescendant?.diskNumber, 1);

    // Unicode mount folder matches cleanly
    const unicodeMount = matchWindowsVolume('D:\\caf\u00e9\\copy', snapshot);
    assert.equal(unicodeMount?.fileSystem, 'exfat');
    assert.equal(unicodeMount?.diskNumber, 1);

    // Exact mount point without trailing backslash also matches the mounted volume
    const exactMount = matchWindowsVolume('D:\\foo', snapshot);
    assert.equal(exactMount?.fileSystem, 'fat32');
    assert.equal(exactMount?.diskNumber, 1);

    // Separator boundary: D:\foobar must NOT match D:\foo\
    const sibling = matchWindowsVolume('D:\\foobar\\copy', snapshot);
    assert.deepEqual(sibling, {
      fileSystem: 'ntfs',
      freeBytes: 500_000,
      health: 'healthy',
      diskNumber: 0,
      serialNumber: undefined,
      physicalDiskReliable: true,
    });

    // Extended-length local prefix \\?\D:\foo\copy works cleanly
    const extended = matchWindowsVolume('\\\\?\\D:\\foo\\copy', snapshot);
    assert.equal(extended?.fileSystem, 'fat32');
    assert.equal(extended?.diskNumber, 1);

    // probeFileSystem + checkFileSystem refuse FAT32 on a mounted folder
    const report = probeFileSystem('D:\\foo\\vault-copy', { platform: 'win32', snapshot, resolveRealPath: false });
    assert.deepEqual(report, { type: 'fat32', method: 'storage-cim' });
    assert.throws(() => checkFileSystem(report), err => err instanceof SecondCopyError && err.code === 'FILESYSTEM_UNSUPPORTED');
  });

  it('distinguishes same-disk partitions, reliable local physical disks, and treats virtual/SAN/dynamic/network/relative paths as unknown', () => {
    const snapshot = parseWindowsStorageSnapshot(makeSnapshotJson(
      [
        { disk: 0, paths: ['C:\\', GUID_C], mbr: null, gpt: '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' },
        { disk: 0, paths: ['D:\\', GUID_D], mbr: null, gpt: '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' },
        { disk: 1, paths: ['E:\\', GUID_E], mbr: null, gpt: '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' },
        { disk: 2, paths: ['V:\\', GUID_V], mbr: null, gpt: '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' },
        { disk: 3, paths: ['S:\\', GUID_S], mbr: null, gpt: '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' },
        { disk: 4, paths: ['M:\\', GUID_M], mbr: 66, gpt: null },
        { disk: 5, paths: ['L:\\', GUID_L], mbr: null, gpt: '{5808c8aa-7e8f-42e0-85d2-e1e90434cfb3}' },
        { disk: 6, paths: ['Q:\\', GUID_SCSI], mbr: null, gpt: '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' },
        { disk: 7, paths: ['F:\\', GUID_FC], mbr: null, gpt: '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' },
        { disk: 8, paths: ['N:\\', GUID_NS2], mbr: null, gpt: '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' },
      ],
      [
        { path: GUID_C, fs: 'NTFS', free: 1 },
        { path: GUID_D, fs: 'NTFS', free: 1 },
        { path: GUID_E, fs: 'exFAT', free: 1 },
        { path: GUID_V, fs: 'NTFS', free: 1 },
        { path: GUID_S, fs: 'NTFS', free: 1 },
        { path: GUID_M, fs: 'NTFS', free: 1 },
        { path: GUID_L, fs: 'NTFS', free: 1 },
        { path: GUID_SCSI, fs: 'NTFS', free: 1 },
        { path: GUID_FC, fs: 'NTFS', free: 1 },
        { path: GUID_NS2, fs: 'NTFS', free: 1 },
      ],
      [
        { number: 0, health: 0, bus: 17, serial: 'SER-NVME-0' }, // NVMe
        { number: 1, health: 0, bus: 7, serial: 'SER-USB-1' },   // USB
        { number: 2, health: 0, bus: 15 }, // File Backed Virtual (VHDX)
        { number: 3, health: 0, bus: 16 }, // Storage Spaces
        { number: 4, health: 0, bus: 11 }, // SATA with MBR dynamic (0x42)
        { number: 5, health: 0, bus: 11 }, // SATA with GPT LDM data
        { number: 6, health: 0, bus: 1 },  // SCSI (could be shared SAN/LUN)
        { number: 7, health: 0, bus: 6 },  // Fibre Channel (could be shared SAN)
        { number: 8, health: 0, bus: 17, serial: 'SER-NVME-0' }, // Second NVMe namespace on same physical device!
      ],
    ));
    assert.ok(snapshot !== undefined);

    const synth = { platform: 'win32', snapshot, resolveRealPath: false };
    // Two partitions on the same physical disk => same-disk
    assert.equal(diskRelation('C:\\vault', 'D:\\copy', synth), 'same-disk');
    // Distinct disk numbers with matching SerialNumber (e.g. NVMe multi-namespace) => same-disk
    assert.equal(diskRelation('C:\\vault', 'N:\\copy', synth), 'same-disk');
    // Two distinct verified local physical disks (NVMe + USB) => different-disk
    assert.equal(diskRelation('C:\\vault', 'E:\\copy', synth), 'different-disk');
    // Mapped network drive letter Z:\ (not in local CIM partitions) returns unknown without touching network
    assert.equal(diskRelation('C:\\vault', 'Z:\\backup', synth), 'unknown');
    // VHDX, Storage Spaces, SCSI, Fibre Channel, dynamic MBR/GPT MUST stay unknown when disk numbers differ
    assert.equal(diskRelation('C:\\vault', 'V:\\copy', synth), 'unknown');
    assert.equal(diskRelation('C:\\vault', 'S:\\copy', synth), 'unknown');
    assert.equal(diskRelation('C:\\vault', 'M:\\copy', synth), 'unknown');
    assert.equal(diskRelation('C:\\vault', 'L:\\copy', synth), 'unknown');
    assert.equal(diskRelation('C:\\vault', 'Q:\\copy', synth), 'unknown');
    assert.equal(diskRelation('C:\\vault', 'F:\\copy', synth), 'unknown');
    // Two paths on the SAME virtual disk are still same-disk
    assert.equal(windowsDiskRelation('V:\\a', 'V:\\b', { snapshot, resolveRealPath: false }), 'same-disk');
    // Relative, drive-relative, UNC, mixed-separator UNC, and device paths fail closed before any FS access
    for (const bad of [
      'relative\\path',
      'C:drive-relative',
      '\\root-relative',
      '\\\\server\\share\\copy',
      '/\\server\\share\\copy',
      '\\/server\\share\\copy',
      '//server/share/copy',
      '\\\\?\\UNC\\server\\share\\copy',
      '\\\\.\\PhysicalDrive0',
      'C:\\bad\0path',
    ]) {
      assert.equal(isValidLocalWindowsPath(bad), false, `should reject ${bad}`);
      assert.equal(diskRelation('C:\\vault', bad, synth), 'unknown');
    }
  });

  it('fails closed on missing/invalid SystemRoot, enforces UTF-8 stdout, and rejects user-path interpolation', () => {
    const script = windowsStorageCimScript();
    assert.match(script, /UTF8Encoding/u);
    assert.match(script, /MSFT_Partition/u);
    assert.match(script, /MSFT_Volume/u);
    assert.match(script, /MSFT_Disk/u);
    assert.doesNotMatch(script, /Get-(Partition|Volume|Disk)\b/u);
    assert.doesNotMatch(script, /\$env:/u);

    assert.equal(windowsPowershellPath({}), undefined);
    assert.equal(windowsPowershellPath({ SystemRoot: 'relative\\Windows' }), undefined);
    assert.equal(windowsPowershellPath({ SystemRoot: 'C:\\Windows' }), 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');

    let called = false;
    const shouldNotRun = () => {
      called = true;
      return { status: 0, stdout: '', stderr: '' };
    };
    assert.equal(queryWindowsStorageSnapshot({ run: shouldNotRun, env: {} }), undefined);
    assert.equal(called, false, 'must fail closed without invoking bare powershell.exe');

    const failRun = () => ({ status: 1, stdout: '', stderr: 'CIM error' });
    const winEnv = { SystemRoot: 'C:\\Windows' };
    assert.deepEqual(probeFileSystem('C:\\vault', { platform: 'win32', run: failRun, env: winEnv }), { type: undefined, method: 'none' });
    assert.equal(diskRelation('C:\\vault', 'D:\\copy', { platform: 'win32', run: failRun, env: winEnv }), 'unknown');
    assert.equal(parseWindowsStorageSnapshot('not json at all'), undefined);
  });

  it('resolves nonexistent targets on the current OS cleanly', () => {
    const root = mkdtempSync(join(tmpdir(), 'foundry-a65-nonexist-'));
    try {
      const missingChild = join(root, 'not-yet-created', 'sub');
      assert.equal(diskRelation(root, missingChild), 'same-volume');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('runs cleanly as a standard Windows user on real Windows, including nonexistent child targets and process memoisation', {
    skip: process.platform !== 'win32',
  }, () => {
    clearWindowsVolumeCache();
    const root = mkdtempSync(join(tmpdir(), 'foundry-a65-'));
    try {
      const nonexistentChild = join(root, 'not-created-yet', 'second-copy');
      const report = probeFileSystem(nonexistentChild);
      assert.equal(report.method, 'storage-cim');
      assert.equal(typeof report.type, 'string');
      assert.ok(!['fat', 'fat12', 'fat16', 'fat32'].includes(report.type));

      // Nonexistent target under the same drive resolves to same-volume
      assert.equal(diskRelation(root, nonexistentChild), 'same-volume');

      // Snapshot cache is populated by the first real call
      const snap = queryWindowsStorageSnapshot();
      assert.ok(snap !== undefined && snap.partitions.length > 0 && snap.volumes.length > 0);
    } finally {
      rmSync(root, { recursive: true, force: true });
      clearWindowsVolumeCache();
    }
  });
});
