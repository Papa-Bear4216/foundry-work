/**
 * Shared Windows volume and physical-disk identity resolver (A-65).
 *
 * Used by both `packages/vault/codec/src/second-copy.ts` (`probeFileSystem`, `diskRelation`) and
 * `packages/cli/src/check.ts` (`foundry check`). Never interpolates any user path into PowerShell:
 * the CIM query reads all partitions, volumes and disks from `root/Microsoft/Windows/Storage`
 * without administrator rights, and all path matching happens in JavaScript.
 *
 * Rules (A-65):
 * - Rejects relative, drive-relative (`C:foo`), UNC (`\\server\share`), mixed-separator UNC
 *   (`/\server\share`), `\\?\UNC\...`, device (`\\.\...`), and control-char paths BEFORE any
 *   filesystem call, and requires an exact local CIM partition root (`X:\` or `\\?\Volume{guid}\`)
 *   before `statSync`/`realpathSync.native` so mapped network drives (`Z:\backup`) are rejected
 *   without network access; any local symlink resolving to a UNC target is also rejected after realpath.
 * - Nearest existing ancestor resolved with `realpathSync.native` (following junctions/symlinks).
 * - Longest `AccessPaths` prefix match, case-insensitively and strictly at a `\` separator boundary
 *   (`D:\foo` matches `D:\foo` and `D:\foo\bar`, never `D:\foobar`).
 * - Physical disk relation: same `DiskNumber` or matching non-empty `SerialNumber` => `'same-disk'`.
 *   Differing `DiskNumber`s return `'different-disk'` ONLY when BOTH disks are verified local
 *   physical non-virtual, non-Storage-Spaces, non-dynamic disks without matching serial numbers;
 *   file-backed virtual disks (VHD/VHDX), Storage Spaces, iSCSI, SCSI/Fibre Channel/SAN, virtual
 *   buses, dynamic disks, network paths and query failures return `'unknown'`.
 * - Synchronous CIM execution (`spawnSync` with `shell: false`, absolute validated System32
 *   `powershell.exe` failing closed if `SystemRoot` is absent/invalid, `-NoProfile -NonInteractive`,
 *   UTF-8 output encoding, 15 s timeout) is memoised briefly (5 s TTL) per short-lived CLI process;
 *   the wizard server never calls this in-process.
 */
import { spawnSync } from 'node:child_process';
import { realpathSync, statSync } from 'node:fs';
import { win32 } from 'node:path';
import { env as hostEnv, platform as hostPlatform } from 'node:process';

export type WindowsDiskHealth = 'healthy' | 'warning' | 'unhealthy' | 'not-readable';

export interface WindowsPartitionInfo {
  readonly diskNumber: number | undefined;
  readonly accessPaths: readonly string[];
  readonly mbrType: number | undefined;
  readonly gptType: string | undefined;
}

export interface WindowsVolumeInfo {
  readonly path: string;
  readonly fileSystem: string | undefined;
  readonly freeBytes: number | undefined;
}

export interface WindowsDiskInfo {
  readonly number: number;
  readonly health: WindowsDiskHealth;
  readonly busType: number | undefined;
  readonly serialNumber: string | undefined;
}

export interface WindowsStorageSnapshot {
  readonly partitions: readonly WindowsPartitionInfo[];
  readonly volumes: readonly WindowsVolumeInfo[];
  readonly disks: readonly WindowsDiskInfo[];
}

export interface WindowsVolumeMatch {
  readonly fileSystem: string | undefined;
  readonly freeBytes: number | undefined;
  readonly health: WindowsDiskHealth;
  readonly diskNumber: number | undefined;
  readonly serialNumber: string | undefined;
  readonly physicalDiskReliable: boolean;
}

export interface WindowsCommandResult {
  status: number | null;
  stdout: string;
  stderr: string;
  errorCode?: string;
}

export type WindowsCommandRunner = (command: string, args: readonly string[], input?: string) => WindowsCommandResult;

const CIM_TIMEOUT_MS = 15_000;
const SNAPSHOT_TTL_MS = 5000;

/**
 * Direct local physical `STORAGE_BUS_TYPE` values where distinct `DiskNumber`s (with non-matching
 * serial numbers) indicate distinct local hardware. Excludes Unknown (0), SCSI (1), SSA (5),
 * Fibre Channel (6), RAID (8), iSCSI (9), SAS (10), Virtual (14), File Backed Virtual / VHDX (15),
 * and Storage Spaces (16).
 */
const PHYSICAL_BUS_TYPES = new Set<number>([
  2,  // ATAPI
  3,  // ATA
  4,  // 1394
  7,  // USB
  11, // SATA
  12, // SD
  13, // MMC
  17, // NVMe
  18, // SCM
  19, // UFS
]);

/** Dynamic disk (LDM) partition type markers. */
const MBR_LDM_TYPE = 66; // 0x42
const GPT_LDM_TYPES = new Set<string>([
  '{af9b60a0-1431-4f62-bc68-3311714a69ad}', // LDM Metadata
  '{5808c8aa-7e8f-42e0-85d2-e1e90434cfb3}', // LDM Data
]);

const VOLUME_GUID_ROOT = /^\\\\\?\\volume\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$/iu;
const VOLUME_GUID_PATH = /^\\\\\?\\volume\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}(?:\\.*)?$/iu;

/**
 * Fixed CIM query snippet for `root/Microsoft/Windows/Storage` (no Storage module cmdlets,
 * no user path input). Emits three independent JSON lines (`partitions`, `volumes`, `disks`).
 */
export const WINDOWS_STORAGE_CIM_SNIPPET = [
  'try { Emit @{ partitions = @(Get-CimInstance -Namespace $ns -ClassName MSFT_Partition | ForEach-Object { @{ disk = $_.DiskNumber; paths = @($_.AccessPaths); mbr = $_.MbrType; gpt = $_.GptType } }) } } catch { }',
  'try { Emit @{ volumes = @(Get-CimInstance -Namespace $ns -ClassName MSFT_Volume | ForEach-Object { @{ path = $_.Path; fs = $_.FileSystem; free = $(if ($null -ne $_.SizeRemaining) { [int64]$_.SizeRemaining }) } }) } } catch { }',
  'try { Emit @{ disks = @(Get-CimInstance -Namespace $ns -ClassName MSFT_Disk | ForEach-Object { @{ number = $_.Number; health = $_.HealthStatus; bus = $_.BusType; serial = $_.SerialNumber } }) } } catch { }',
].join('\n');

/** Standalone PowerShell script for synchronous CIM storage snapshot queries (UTF-8 stdout). */
export function windowsStorageCimScript(): string {
  return [
    "$ErrorActionPreference = 'Stop'",
    '[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)',
    "$ns = 'root/Microsoft/Windows/Storage'",
    'function Emit($fact) { [Console]::WriteLine(($fact | ConvertTo-Json -Compress -Depth 4)) }',
    WINDOWS_STORAGE_CIM_SNIPPET,
  ].join('\n');
}

/**
 * Validate `SystemRoot` (trusted local process env per ARCH 10) and return the absolute path to
 * Windows PowerShell 5.1, or undefined (fail closed). Rejects relative paths and `..` segments.
 */
export function windowsPowershellPath(env: Readonly<Record<string, string | undefined>> = hostEnv): string | undefined {
  const root = env.SystemRoot ?? env.SYSTEMROOT
    ?? Object.entries(env).find(([key, value]) => key.toLowerCase() === 'systemroot' && value !== undefined)?.[1];
  if (root === undefined) return undefined;
  if (!/^[A-Za-z]:\\[^"<>|?*\u0000-\u001f]*$/u.test(root)) return undefined;
  if (/(?:^|[\\/])\.\.(?:[\\/]|$)/u.test(root)) return undefined;
  return `${root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
}

/** Strip a `\\?\` extended-length prefix only for local drive paths (`\\?\C:\...`). */
export function plainWindowsPath(value: string): string {
  return /^\\\\\?\\[A-Za-z]:\\/u.test(value) ? value.slice(4) : value;
}

/**
 * True when `value` is a valid absolute local Windows drive path (or extended `\\?\C:\...` or
 * `\\?\Volume{guid}\...` path) without control characters. Rejects relative, drive-relative
 * (`C:foo`), UNC (`\\server\share`), mixed-separator UNC (`/\server\share`), `\\?\UNC\...`, and
 * `\\.\...` BEFORE any filesystem call.
 */
export function isValidLocalWindowsPath(value: string): boolean {
  if (value.length === 0 || /[\u0000-\u001f\u007f]/u.test(value)) return false;
  if (/^[/\\]{2}/u.test(value)) {
    if (/^\\\\\?\\[A-Za-z]:\\/u.test(value)) return true;
    return VOLUME_GUID_PATH.test(value);
  }
  return /^[A-Za-z]:[/\\]/u.test(value);
}

function normalizeDrivePath(raw: string): string | undefined {
  if (!isValidLocalWindowsPath(raw)) return undefined;
  const plain = plainWindowsPath(raw).replaceAll('/', '\\');
  if (VOLUME_GUID_PATH.test(plain)) {
    const guidEnd = plain.indexOf('}') + 1;
    const guid = plain.slice(0, guidEnd);
    const rest = plain.slice(guidEnd).replace(/^\\+/u, '').replace(/\\+$/u, '');
    if (rest.length === 0) return `${guid}\\`;
    const segments = rest.split('\\');
    if (segments.some(seg => seg === '' || seg === '.' || seg === '..')) return undefined;
    return `${guid}\\${segments.join('\\')}\\`;
  }
  if (!/^[A-Za-z]:\\/u.test(plain)) return undefined;
  const resolved = win32.resolve(plain);
  if (!/^[A-Za-z]:\\/u.test(resolved)) return undefined;
  return resolved.replace(/\\+$/u, '') + '\\';
}

function toArray(value: unknown): readonly unknown[] {
  if (value === null || value === undefined) return [];
  return Array.isArray(value) ? value : [value];
}

function nonNegInt(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : undefined;
}

function healthFromCim(value: unknown): WindowsDiskHealth {
  if (value === 0 || value === 'Healthy') return 'healthy';
  if (value === 1 || value === 'Warning') return 'warning';
  if (value === 2 || value === 'Unhealthy') return 'unhealthy';
  return 'not-readable';
}

function normalizeVolumeGuid(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim().replace(/\\+$/u, '').toLowerCase();
  return VOLUME_GUID_ROOT.test(trimmed) ? trimmed : undefined;
}

/** Parse independent JSON lines emitted by `WINDOWS_STORAGE_CIM_SNIPPET`. */
export function parseWindowsStorageSnapshot(stdout: string): WindowsStorageSnapshot | undefined {
  let seenPartitions = false;
  let seenVolumes = false;
  let rawPartitions: readonly unknown[] = [];
  let rawVolumes: readonly unknown[] = [];
  let rawDisks: readonly unknown[] = [];

  for (const line of stdout.split(/\r?\n/u)) {
    if (line.trim().length === 0) continue;
    let record: unknown;
    try {
      record = JSON.parse(line) as unknown;
    } catch {
      continue;
    }
    if (typeof record !== 'object' || record === null || Array.isArray(record)) continue;
    const obj = record as Record<string, unknown>;
    if (Object.hasOwn(obj, 'partitions')) {
      seenPartitions = true;
      rawPartitions = toArray(obj.partitions);
    }
    if (Object.hasOwn(obj, 'volumes')) {
      seenVolumes = true;
      rawVolumes = toArray(obj.volumes);
    }
    if (Object.hasOwn(obj, 'disks')) {
      rawDisks = toArray(obj.disks);
    }
  }

  if (!seenPartitions && !seenVolumes) return undefined;

  const partitions: WindowsPartitionInfo[] = [];
  for (const entry of rawPartitions) {
    if (typeof entry !== 'object' || entry === null) continue;
    const p = entry as Record<string, unknown>;
    const paths = toArray(p.paths)
      .filter((item): item is string => typeof item === 'string' && item.trim().length > 0);
    if (paths.length === 0) continue;
    partitions.push({
      diskNumber: nonNegInt(p.disk),
      accessPaths: paths,
      mbrType: nonNegInt(p.mbr),
      gptType: typeof p.gpt === 'string' && p.gpt.trim().length > 0 ? p.gpt.trim().toLowerCase() : undefined,
    });
  }

  const volumes: WindowsVolumeInfo[] = [];
  for (const entry of rawVolumes) {
    if (typeof entry !== 'object' || entry === null) continue;
    const v = entry as Record<string, unknown>;
    const guid = normalizeVolumeGuid(v.path);
    if (guid === undefined) continue;
    const fs = typeof v.fs === 'string' && /^[A-Za-z0-9]{2,16}$/u.test(v.fs) ? v.fs.toLowerCase() : undefined;
    volumes.push({
      path: guid,
      fileSystem: fs,
      freeBytes: nonNegInt(v.free),
    });
  }

  const disks: WindowsDiskInfo[] = [];
  for (const entry of rawDisks) {
    if (typeof entry !== 'object' || entry === null) continue;
    const d = entry as Record<string, unknown>;
    const number = nonNegInt(d.number);
    if (number === undefined) continue;
    const rawSerial = typeof d.serial === 'string' ? d.serial.trim() : '';
    disks.push({
      number,
      health: healthFromCim(d.health),
      busType: nonNegInt(d.bus),
      serialNumber: rawSerial.length > 0 ? rawSerial.toLowerCase() : undefined,
    });
  }

  return { partitions, volumes, disks };
}

function isDynamicPartition(partition: WindowsPartitionInfo): boolean {
  if (partition.mbrType === MBR_LDM_TYPE) return true;
  if (partition.gptType !== undefined && GPT_LDM_TYPES.has(partition.gptType)) return true;
  return false;
}

function isReliablePhysicalDisk(disk: WindowsDiskInfo | undefined, partition: WindowsPartitionInfo): boolean {
  if (disk === undefined) return false;
  if (isDynamicPartition(partition)) return false;
  return disk.busType !== undefined && PHYSICAL_BUS_TYPES.has(disk.busType);
}

/**
 * True when `targetPath`'s root (drive letter `X:\` or `\\?\Volume{guid}\`) appears in the local
 * CIM partition table, proving the path is not a mapped network drive before any `statSync` call.
 */
function hasLocalPartitionRoot(targetPath: string, snapshot: WindowsStorageSnapshot): boolean {
  const normalized = normalizeDrivePath(targetPath);
  if (normalized === undefined) return false;
  const lower = normalized.toLowerCase();
  const rootPrefix = VOLUME_GUID_PATH.test(lower)
    ? lower.slice(0, lower.indexOf('}') + 1) + '\\'
    : lower.slice(0, 3);
  for (const partition of snapshot.partitions) {
    for (const rawAccess of partition.accessPaths) {
      const access = rawAccess.trim().replaceAll('/', '\\').replace(/\\+$/u, '').toLowerCase() + '\\';
      if (access === rootPrefix) return true;
    }
  }
  return false;
}

/**
 * Match a resolved Windows path against a CIM storage snapshot using the longest `AccessPaths`
 * prefix, case-insensitively and strictly on a `\` separator boundary.
 */
export function matchWindowsVolume(targetPath: string, snapshot: WindowsStorageSnapshot): WindowsVolumeMatch | undefined {
  const want = normalizeDrivePath(targetPath);
  if (want === undefined) return undefined;
  const wantLower = want.toLowerCase();
  const matchingByGuid = VOLUME_GUID_PATH.test(wantLower);

  let best: WindowsPartitionInfo | undefined;
  let bestLen = -1;
  for (const partition of snapshot.partitions) {
    for (const rawAccess of partition.accessPaths) {
      const access = rawAccess.trim().replaceAll('/', '\\');
      if (access.length === 0) continue;
      const isGuid = VOLUME_GUID_ROOT.test(access.replace(/\\+$/u, ''));
      if (isGuid && !matchingByGuid) continue;
      if (!isGuid && !/^[A-Za-z]:\\/u.test(access)) continue;
      const prefix = (access.replace(/\\+$/u, '') + '\\').toLowerCase();
      if (prefix.length > bestLen && wantLower.startsWith(prefix)) {
        best = partition;
        bestLen = prefix.length;
      }
    }
  }

  if (best === undefined) return undefined;

  const guids = new Set<string>();
  for (const rawAccess of best.accessPaths) {
    const guid = normalizeVolumeGuid(rawAccess);
    if (guid !== undefined) guids.add(guid);
  }
  const volume = snapshot.volumes.find(v => guids.has(v.path));
  const disk = best.diskNumber === undefined ? undefined : snapshot.disks.find(d => d.number === best.diskNumber);

  return {
    fileSystem: volume?.fileSystem,
    freeBytes: volume?.freeBytes,
    health: disk?.health ?? 'not-readable',
    diskNumber: best.diskNumber,
    serialNumber: disk?.serialNumber,
    physicalDiskReliable: isReliablePhysicalDisk(disk, best),
  };
}

function defaultCimRunner(command: string, args: readonly string[]): WindowsCommandResult {
  const result = spawnSync(command, args, {
    shell: false,
    encoding: 'utf8',
    windowsHide: true,
    timeout: CIM_TIMEOUT_MS,
  });
  if (result.error) {
    const code = (result.error as { code?: unknown }).code;
    return { status: null, stdout: '', stderr: '', ...(typeof code === 'string' ? { errorCode: code } : {}) };
  }
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

let cachedSnapshot: { expiresAt: number; value: WindowsStorageSnapshot | undefined } | undefined;

/** Clear the short-lived memoised Windows storage snapshot (tests or post-mount-change callers). */
export function clearWindowsVolumeCache(): void {
  cachedSnapshot = undefined;
}

export interface WindowsVolumeOptions {
  run?: WindowsCommandRunner;
  env?: Readonly<Record<string, string | undefined>>;
  snapshot?: WindowsStorageSnapshot;
  noCache?: boolean;
  /** Resolve the nearest existing ancestor with `realpathSync.native` on native win32. Default: `hostPlatform === 'win32'`. */
  resolveRealPath?: boolean;
}

/**
 * Synchronously query Windows CIM storage metadata, memoised briefly (5 s TTL) per short-lived
 * CLI process for the default runner. Fails closed (returns undefined) when `SystemRoot` is absent
 * or invalid so a bare `powershell.exe` is never searched on `PATH`.
 */
export function queryWindowsStorageSnapshot(options: WindowsVolumeOptions = {}): WindowsStorageSnapshot | undefined {
  if (options.snapshot !== undefined) return options.snapshot;
  const useCache = options.run === undefined && options.noCache !== true;
  const now = Date.now();
  if (useCache && cachedSnapshot !== undefined && now < cachedSnapshot.expiresAt) {
    return cachedSnapshot.value;
  }

  const exe = windowsPowershellPath(options.env ?? hostEnv);
  if (exe === undefined) return undefined;

  const runner = options.run ?? defaultCimRunner;
  const result = runner(exe, ['-NoProfile', '-NonInteractive', '-Command', windowsStorageCimScript()]);
  const parsed = result.status === 0 ? parseWindowsStorageSnapshot(result.stdout) : undefined;
  if (useCache) cachedSnapshot = { expiresAt: now + SNAPSHOT_TTL_MS, value: parsed };
  return parsed;
}

/**
 * Walk up to the nearest existing ancestor and resolve junctions/symlinks with `realpathSync.native`.
 * Fails closed (`undefined`) on any OS/permission error during resolution. If no ancestor exists on
 * the current host (e.g. a synthetic drive letter in unit tests), returns the normalized input path.
 */
function resolveNearestRealWindowsPath(targetPath: string): string | undefined {
  const plain = plainWindowsPath(targetPath).replaceAll('/', '\\');
  if (VOLUME_GUID_PATH.test(plain)) return plain;
  const resolved = win32.resolve(plain);
  let current = resolved;
  const suffixParts: string[] = [];
  for (;;) {
    try {
      if (statSync(current, { bigint: true, throwIfNoEntry: false }) !== undefined) {
        const real = plainWindowsPath(realpathSync.native(current));
        return suffixParts.length > 0 ? win32.join(real, ...suffixParts) : real;
      }
    } catch {
      return undefined;
    }
    const parent = win32.dirname(current);
    if (parent === current) return resolved;
    suffixParts.unshift(win32.basename(current));
    current = parent;
  }
}

/** Resolve the volume and disk backing `targetPath` on Windows via shared CIM matching. */
export function resolveWindowsVolume(targetPath: string, options: WindowsVolumeOptions = {}): WindowsVolumeMatch | undefined {
  if (!isValidLocalWindowsPath(targetPath)) return undefined;
  const snapshot = queryWindowsStorageSnapshot(options);
  if (snapshot === undefined) return undefined;
  // Exact local-partition root check before statSync/realpathSync prevents touching mapped network drives (e.g. Z:\).
  if (!hasLocalPartitionRoot(targetPath, snapshot)) return undefined;
  const shouldReal = options.resolveRealPath ?? (hostPlatform === 'win32');
  const normalized = shouldReal ? resolveNearestRealWindowsPath(targetPath) : targetPath;
  if (normalized === undefined) return undefined;
  return matchWindowsVolume(normalized, snapshot);
}

/**
 * Physical-disk relationship between two Windows paths using the shared CIM snapshot.
 * Same `DiskNumber` or matching non-empty `SerialNumber` => `'same-disk'`. Differing `DiskNumber`s
 * => `'different-disk'` ONLY when both disks are verified local physical non-virtual,
 * non-Storage-Spaces, non-dynamic disks; else `'unknown'`.
 */
export function windowsDiskRelation(
  pathA: string,
  pathB: string,
  options: WindowsVolumeOptions = {},
): 'same-disk' | 'different-disk' | 'unknown' {
  if (!isValidLocalWindowsPath(pathA) || !isValidLocalWindowsPath(pathB)) return 'unknown';
  const snapshot = queryWindowsStorageSnapshot(options);
  if (snapshot === undefined) return 'unknown';
  const matchA = resolveWindowsVolume(pathA, { ...options, snapshot });
  const matchB = resolveWindowsVolume(pathB, { ...options, snapshot });
  if (matchA === undefined || matchB === undefined) return 'unknown';
  if (matchA.diskNumber === undefined || matchB.diskNumber === undefined) return 'unknown';
  if (matchA.diskNumber === matchB.diskNumber) return 'same-disk';
  if (matchA.serialNumber !== undefined && matchA.serialNumber === matchB.serialNumber) return 'same-disk';
  return matchA.physicalDiskReliable && matchB.physicalDiskReliable ? 'different-disk' : 'unknown';
}
