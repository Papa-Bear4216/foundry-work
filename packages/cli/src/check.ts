/**
 * `foundry check` (ROADMAP P-5 step 1; PRODUCT_SPEC 4; ruling W8; A-59; fix r1 B3, B5, M7, M8, M9).
 *
 * Reports this computer's memory, PHYSICAL processor cores, graphics, and, for the volume that backs (or will back) the
 * Foundry folder, its free space, file system and disk health where it can be read; then the hardware tier with its
 * reason. Keyless: no vault, no lock, no worker; nothing is written. The Foundry folder path is never printed (it may
 * come from `--vault` or `FOUNDRY_HOME`).
 *
 * One volume identity (M7): the folder is resolved to its real path first (links and junctions followed). Windows: the
 * partition whose access path (drive letter, mounted folder or `\\?\Volume{...}\`) is the longest prefix of that path
 * gives the free space, the file system and the disk health, all three. Linux: the mount with the longest mount point
 * that holds the path gives the file system and the device; `statfs` on the same path gives the free space. A volume
 * that cannot be resolved makes all three "unknown".
 *
 * Read-only OS queries, fixed argument lists, `shell: false` (A-59): Windows runs ONE PowerShell query (a fixed script;
 * the folder reaches it as DATA in an environment variable, never in the script text). Linux reads `/proc` and `/sys`
 * and, when `smartctl` is installed in a fixed system folder, runs `smartctl -H` read-only on the backing disk (B5):
 * success gives the health; anything else (no permission, no disk behind the volume, a sleeping disk) is "not
 * readable". A failed query is "unknown", never "none" (M9).
 *
 * One deadline for the whole report (M9): independent probes run asynchronously. At the deadline the report uses
 * facts that finished (`partial: true`), stops launching helpers and kills and reaps active helpers before returning.
 * Cancellation includes descendants (Windows `taskkill /T /F`; Linux `/proc`). Helpers are not detached, so the
 * wizard's process-group kill of this CLI reaches them too (B3).
 *
 * Tiers (M8): physical cores, never logical threads. A graphics card counts as separate only when it is verified (a
 * known separate vendor or model); anything else is "unknown", which never raises the tier. Unknown cores never meet
 * the 4-core minimum. v1 enables nothing by tier. PRODUCT_SPEC 4's rule "never enable a feature whose measured peak
 * memory exceeds half of the free RAM" is reported (`halfFreeRamBytes`) for later phases.
 */
import { spawn, spawnSync } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { access, readdir, readFile, realpath, statfs } from 'node:fs/promises';
import { cpus, freemem, totalmem } from 'node:os';
import { dirname, resolve } from 'node:path';
import process from 'node:process';

export type DiskHealth = 'healthy' | 'warning' | 'unhealthy' | 'not-readable';

export interface CheckReport {
  ram: { totalBytes: number; freeBytes: number };
  /** `cores`: physical cores (null when unknown); `logical`: hardware threads, reported only. */
  cpu: { cores: number | null; logical: number; method: 'cim' | 'cpuinfo' | 'sysfs' | 'none' };
  gpu: { present: boolean | null; discrete: boolean | null; method: 'cim' | 'sysfs' | 'none' };
  disk: {
    freeBytes: number | null;
    fileSystem: string | null;
    fileSystemMethod: 'storage-cim' | 'mountinfo' | 'none';
    /** FAT file systems cannot hold a vault or a second copy (4 GiB file limit). */
    fileSystemRefused: boolean;
    health: DiskHealth;
    healthMethod: 'storage-cim' | 'smartctl' | 'none';
  };
  tier: { tier: 0 | 1 | 2 | null; reason: string; halfFreeRamBytes: number };
  /** True when a probe passed the report's deadline: its fields are unknown. */
  partial: boolean;
}

const GIB = 1024 ** 3;
/** The whole report's deadline (M9). */
export const CHECK_DEADLINE_MS = 20_000;
/** `smartctl` is quick or not readable at all. */
const SMARTCTL_TIMEOUT_MS = 5000;
const MAX_HELPER_OUTPUT = 1024 * 1024;
const TASKKILL_TIMEOUT_MS = 10_000;

/** Whole GiB for display only, not eligibility. */
export function wholeGib(bytes: number): number {
  return Math.round(bytes / GIB);
}

/** PRODUCT_SPEC 4 tiers. Tier 2 builds on tier 1, so it needs tier 1's minimum too. Pure, for unit tests. */
export function tierFor(totalBytes: number, cores: number | null, discreteGpu: boolean | null): { tier: 0 | 1 | 2 | null; reason: string } {
  const has = `${gibText(totalBytes)} of memory and ${cores === null ? 'an unknown number of' : cores} processor cores`;
  if (totalBytes < 4 * GIB) return { tier: null, reason: `${has}: below the 4 GiB minimum for Foundry` };
  if (totalBytes < 8 * GIB || cores === null || cores < 4) return { tier: 0, reason: `${has}: tier 1 needs 8 GiB and 4 cores` };
  if (totalBytes >= 16 * GIB) return { tier: 2, reason: `${has}: tier 2 needs 16 GiB or a separate graphics card` };
  if (discreteGpu === true) return { tier: 2, reason: `${has} and a separate graphics card: tier 2 needs 16 GiB or a separate graphics card` };
  return { tier: 1, reason: `${has}: tier 2 needs 16 GiB or a separate graphics card` };
}

/** One graphics adapter as the OS names it: vendor id (lowercase hex) and name (empty on Linux). */
export interface GpuAdapter { vendor: string | undefined; name: string }

/**
 * Separate only when verified (M8): NVIDIA (PCI vendor 10de); Intel numbered Arc A/B cards (Arc A770, Arc Pro B50;
 * the built-in "Arc Graphics" and "Arc 140V" are not); AMD Radeon RX <number>, Radeon Pro, FirePro, Radeon VII.
 * Everything else is `null` (unknown), never `false`: built-in and separate parts share vendor ids, and dedicated
 * memory is not reported reliably (built-in adapters report shared memory). Software adapters are left out by callers.
 */
export function adapterDiscrete(adapter: GpuAdapter): true | null {
  switch (adapter.vendor) {
    case '10de':
      return true;
    case '8086':
      return /\bArc\b(?:\(TM\))?\s+(?:Pro\s+)?[AB][0-9]{2,3}[A-Z]?\b/iu.test(adapter.name) ? true : null;
    case '1002':
      return /\bRX\s?[0-9]|Radeon(?:\(TM\))? Pro\b|FirePro|Radeon VII/iu.test(adapter.name) ? true : null;
    default:
      return null;
  }
}

/** Summarise adapters: any verified separate card gives true; otherwise unknown. None found: `present: false`. */
export function summariseGpus(adapters: readonly GpuAdapter[]): { present: boolean; discrete: true | null } {
  if (adapters.length === 0) return { present: false, discrete: null };
  return { present: true, discrete: adapters.some(adapter => adapterDiscrete(adapter) === true) ? true : null };
}

/** Physical cores from `/proc/cpuinfo`: distinct (physical id, core id) pairs. Undefined when not listed. */
export function physicalCoresFromCpuinfo(text: string): number | undefined {
  return cpuinfoTopology(text).cores;
}

function cpuinfoTopology(text: string): { cores: number | undefined; logical: number } {
  const pairs = new Set<string>();
  const threads = new Set<string>();
  for (const block of text.split(/\n\s*\n/u)) {
    const thread = /^processor\s*:\s*(\d+)\s*$/mu.exec(block)?.[1];
    const socket = /^physical id\s*:\s*(\d+)\s*$/mu.exec(block)?.[1];
    const core = /^core id\s*:\s*(\d+)\s*$/mu.exec(block)?.[1];
    if (thread !== undefined) threads.add(thread);
    if (core !== undefined) pairs.add(`${socket ?? '0'}:${core}`);
  }
  return { cores: pairs.size || undefined, logical: threads.size };
}

// ---------------------------------------------------------------------------------------------------------------
// Helpers: async, fixed arguments, no shell, killed with their descendants on their time limit.

export interface HelperResult { status: number | null; stdout: string; timedOut: boolean }
export type HelperRunner = (command: string, args: readonly string[], env: Readonly<Record<string, string | undefined>>,
  timeoutMs: number, signal?: AbortSignal) => Promise<HelperResult>;

function systemRoot(env: Readonly<Record<string, string | undefined>>): string | undefined {
  const root = env.SystemRoot ?? env.SYSTEMROOT
    ?? Object.entries(env).find(([key, value]) => key.toLowerCase() === 'systemroot' && value !== undefined)?.[1];
  return root !== undefined && /^[A-Za-z]:\\[^"<>|?*\u0000-\u001f]*$/u.test(root) ? root : undefined;
}

function powershellPath(env: Readonly<Record<string, string | undefined>>): string {
  const root = systemRoot(env);
  return root !== undefined ? `${root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe` : 'powershell.exe';
}

/** Linux: every descendant of `pid`, deepest first, from `/proc/<n>/stat` (field 4 is the parent). */
function linuxDescendants(pid: number): number[] {
  const parentOf = new Map<number, number>();
  try {
    for (const name of readdirSync('/proc')) {
      if (!/^[0-9]+$/u.test(name)) continue;
      try {
        const stat = readFileSync(`/proc/${name}/stat`, 'utf8');
        const parent = Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[1]);
        if (Number.isSafeInteger(parent)) parentOf.set(Number(name), parent);
      } catch {
        // The process ended while we looked.
      }
    }
  } catch {
    return [];
  }
  const found: number[] = [];
  let level = [pid];
  while (level.length > 0) {
    const next: number[] = [];
    for (const [child, parent] of parentOf) if (level.includes(parent)) next.push(child);
    found.unshift(...next);
    level = next;
  }
  return found;
}

/** Kill a helper and its descendants (B3). Windows: `taskkill /T /F` before anything else. Never throws. */
export function killHelperTree(pid: number, env: Readonly<Record<string, string | undefined>> = process.env,
  platform: string = process.platform): void {
  if (!Number.isSafeInteger(pid) || pid <= 0) return;
  if (platform === 'win32') {
    const root = systemRoot(env);
    try {
      spawnSync(root !== undefined ? `${root}\\System32\\taskkill.exe` : 'taskkill.exe', ['/PID', String(pid), '/T', '/F'], {
        shell: false, windowsHide: true, stdio: 'ignore', timeout: TASKKILL_TIMEOUT_MS,
      });
    } catch {
      // Best effort: the tree may already be gone.
    }
    return;
  }
  for (const target of [...linuxDescendants(pid), pid]) {
    try {
      process.kill(target, 'SIGKILL');
    } catch {
      // Already gone.
    }
  }
}

/** The default helper runner: async `spawn`, `shell: false`, stdout only (bounded); the tree is killed on timeout. */
export const runHelper: HelperRunner = (command, args, env, timeoutMs, signal) => new Promise<HelperResult>(resolveRun => {
  if (signal?.aborted) {
    resolveRun({ status: null, stdout: '', timedOut: true });
    return;
  }
  let child: ChildProcess;
  try {
    child = spawn(command, args, { shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'], env: { ...env } });
  } catch {
    resolveRun({ status: null, stdout: '', timedOut: false });
    return;
  }
  const chunks: Uint8Array[] = [];
  let size = 0;
  let timedOut = false;
  const cancel = () => {
    if (timedOut) return;
    timedOut = true;
    if (child.pid !== undefined) killHelperTree(child.pid, env);
    child.kill('SIGKILL');
  };
  const timer = setTimeout(cancel, Math.max(1, timeoutMs));
  signal?.addEventListener('abort', cancel, { once: true });
  child.stdout?.on('data', chunk => {
    if (size + chunk.length <= MAX_HELPER_OUTPUT) chunks.push(chunk);
    size += chunk.length;
  });
  // `close` follows process exit (reaping) and stdout EOF, even on a failed spawn.
  child.on('error', () => {});
  child.on('close', status => {
    clearTimeout(timer);
    signal?.removeEventListener('abort', cancel);
    const stdout = size <= MAX_HELPER_OUTPUT ? new TextDecoder().decode(concat(chunks)) : '';
    resolveRun({ status: timedOut ? null : status, stdout, timedOut });
  });
});

function concat(chunks: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(chunks.reduce((sum, chunk) => sum + chunk.length, 0));
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.length;
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// Windows: one fixed PowerShell query.

/** The environment variable that carries the resolved folder to the Windows query, as data. */
export const CHECK_PATH_VARIABLE = 'FOUNDRY_CHECK_PATH';

/**
 * The fixed Windows query: graphics adapters, physical cores, and the partition backing the folder in
 * `$env:FOUNDRY_CHECK_PATH` (longest access-path prefix) with its file system, free space and disk health. Each part
 * that fails stays `$null` (unknown), never an empty list.
 */
export function windowsQueryScript(): string {
  // CIM classes only (fix r1 R1): the Storage module's cmdlets (Get-Partition, Get-Volume, Get-Disk) load a module
  // that alone took the helper near 192 MiB. The same facts come from root/Microsoft/Windows/Storage directly.
  return [
    "$ErrorActionPreference = 'Stop'",
    "$ns = 'root/Microsoft/Windows/Storage'",
    'function Emit($fact) { [Console]::WriteLine(($fact | ConvertTo-Json -Compress -Depth 4)) }',
    'try { Emit @{ gpus = @(Get-CimInstance -ClassName Win32_VideoController | ForEach-Object { @{ name = [string]$_.Name; pnp = [string]$_.PNPDeviceID } }) } } catch { }',
    'try { $n = 0; $l = 0; foreach ($c in @(Get-CimInstance -ClassName Win32_Processor)) { $n += [int]$c.NumberOfCores; $l += [int]$c.NumberOfLogicalProcessors }; Emit @{ cores = $n; logical = $l } } catch { }',
    'try {',
    `  $path = [string]$env:${CHECK_PATH_VARIABLE}`,
    '  if ($path) {',
    "    $want = $path.TrimEnd('\\') + '\\'",
    '    $best = $null; $bestLength = -1',
    '    foreach ($p in @(Get-CimInstance -Namespace $ns -ClassName MSFT_Partition)) {',
    '      foreach ($a in @($p.AccessPaths)) {',
    '        if (-not $a) { continue }',
    "        $prefix = ([string]$a).TrimEnd('\\') + '\\'",
    '        if ($prefix.Length -gt $bestLength -and $want.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) { $best = $p; $bestLength = $prefix.Length }',
    '      }',
    '    }',
    '    if ($best) {',
    "      $ids = @(@($best.AccessPaths) | Where-Object { $_ -and ([string]$_).StartsWith('\\\\?\\Volume{') } | ForEach-Object { ([string]$_).TrimEnd('\\').ToLowerInvariant() })",
    '      $v = $null; $k = $null',
    "      try { $v = @(Get-CimInstance -Namespace $ns -ClassName MSFT_Volume | Where-Object { $_.Path -and $ids -contains ([string]$_.Path).TrimEnd('\\').ToLowerInvariant() })[0] } catch { }",
    '      Emit @{ volume = @{ fs = $v.FileSystem; free = $(if ($null -ne $v.SizeRemaining) { [int64]$v.SizeRemaining }) } }',
    "      try { $k = @(Get-CimInstance -Namespace $ns -ClassName MSFT_Disk | Where-Object { $null -ne $_.Number -and $null -ne $best.DiskNumber -and $_.Number -eq $best.DiskNumber })[0] } catch { }",
    '      $h = $null',
    "      if ($null -ne $k.HealthStatus) { $h = switch ([int]$k.HealthStatus) { 0 { 'Healthy' } 1 { 'Warning' } 2 { 'Unhealthy' } default { $null } } }",
    '      Emit @{ health = $h }',
    '    }',
    '  }',
    '} catch { }',
    'Emit @{ complete = $true }',
  ].join('\n');
}

export interface WindowsFacts {
  /** Undefined when the graphics query failed (unknown). */
  adapters: GpuAdapter[] | undefined;
  cores: number | undefined;
  logical?: number;
  /** Undefined when the backing partition could not be resolved. */
  volume: { fileSystem: string | undefined; freeBytes: number | undefined; health: DiskHealth } | undefined;
}

interface WindowsAnswer {
  gpus?: { name?: string; pnp?: string }[] | { name?: string; pnp?: string } | null;
  cores?: unknown;
  logical?: unknown;
  health?: unknown;
  volume?: { fs?: unknown; free?: unknown; health?: unknown } | null;
}

/** Parse independently emitted facts. A cut-off final record does not discard earlier ones. */
export function parseWindowsAnswer(text: string): WindowsFacts {
  const answer: WindowsAnswer = {};
  for (const line of text.split(/\r?\n/u)) {
    try {
      const record = JSON.parse(line) as WindowsAnswer;
      if (record !== null && typeof record === 'object') Object.assign(answer, record);
    } catch {
      // The helper can be killed mid-write.
    }
  }
  const raw = answer.gpus;
  const list = raw === null || raw === undefined ? undefined : Array.isArray(raw) ? raw : [raw];
  const adapters = list?.filter(gpu => gpu !== null && typeof gpu === 'object' && typeof gpu.pnp === 'string'
      && !gpu.pnp.toUpperCase().startsWith('ROOT\\') && !/^Microsoft (Basic|Remote) Display/iu.test(gpu.name ?? ''))
    .map(gpu => ({ vendor: /VEN_([0-9A-F]{4})/iu.exec(gpu.pnp ?? '')?.[1]?.toLowerCase(), name: gpu.name ?? '' }));
  const cores = typeof answer.cores === 'number' && Number.isSafeInteger(answer.cores) && answer.cores > 0 ? answer.cores : undefined;
  const logical = typeof answer.logical === 'number' && Number.isSafeInteger(answer.logical) && answer.logical >= (cores ?? 1)
    ? answer.logical : undefined;
  let volume: WindowsFacts['volume'];
  const v = answer.volume;
  if (v !== null && v !== undefined && typeof v === 'object') {
    const fileSystem = typeof v.fs === 'string' && /^[A-Za-z0-9]{2,16}$/u.test(v.fs) ? v.fs.toLowerCase() : undefined;
    const freeBytes = typeof v.free === 'number' && Number.isSafeInteger(v.free) && v.free >= 0 ? v.free : undefined;
    const rawHealth = answer.health ?? v.health;
    const health: DiskHealth = rawHealth === 'Healthy' ? 'healthy' : rawHealth === 'Warning' ? 'warning'
      : rawHealth === 'Unhealthy' ? 'unhealthy' : 'not-readable';
    volume = { fileSystem, freeBytes, health };
  }
  return { adapters, cores, volume, ...(logical === undefined ? {} : { logical }) };
}

/** `realpath` gives `\\?\C:\...` for long paths: the drive form matches the partition's access path. */
function plainWindowsPath(path: string): string {
  return /^\\\\\?\\[A-Za-z]:\\/u.test(path) ? path.slice(4) : path;
}

// ---------------------------------------------------------------------------------------------------------------
// Linux.

/** The mount that holds `path` (longest mount point), from `/proc/self/mountinfo`: file system and device number. */
export function mountFor(path: string, mountinfo: string): { fileSystem: string; device: string } | undefined {
  let best: { point: string; fileSystem: string; device: string } | undefined;
  for (const line of mountinfo.split('\n')) {
    const separator = line.indexOf(' - ');
    if (separator < 0) continue;
    const fields = line.slice(0, separator).split(' ');
    const fileSystem = line.slice(separator + 3).split(' ')[0];
    const device = fields[2];
    const point = fields[4]?.replace(/\\([0-7]{3})/gu, (_, octal: string) => String.fromCharCode(Number.parseInt(octal, 8)));
    if (!point || !fileSystem || !device || !/^[0-9]+:[0-9]+$/u.test(device)) continue;
    const inside = point === '/' || path === point || path.startsWith(point.endsWith('/') ? point : `${point}/`);
    if (inside && (best === undefined || point.length > best.point.length)) best = { point, fileSystem: fileSystem.toLowerCase(), device };
  }
  return best === undefined ? undefined : { fileSystem: best.fileSystem, device: best.device };
}

/** Whole-disk names `smartctl` can be given; device-mapper, loop, md and the like are not a disk. */
const DISK_NAME = /^(?:sd[a-z]{1,3}|hd[a-z]{1,3}|vd[a-z]{1,3}|xvd[a-z]{1,3}|nvme[0-9]{1,3}n[0-9]{1,3}|mmcblk[0-9]{1,3})$/u;

/**
 * The whole disk behind a block device's sysfs path (`realpath /sys/dev/block/M:m`): a partition maps to its parent
 * folder, a whole disk to itself. Undefined for anything that is not a plain disk.
 */
export function diskFromSysfs(sysfsPath: string, isPartition: boolean): string | undefined {
  const parts = sysfsPath.split('/').filter(Boolean);
  const name = isPartition ? parts.at(-2) : parts.at(-1);
  return name !== undefined && DISK_NAME.test(name) ? name : undefined;
}

/** `smartctl -H` result: status bits 0-2 must be clear; then PASSED / OK is healthy and FAILED is unhealthy. */
export function parseSmartctl(status: number | null, stdout: string): DiskHealth {
  if (status === null || (status & 7) !== 0) return 'not-readable';
  if (/^SMART overall-health self-assessment test result:\s*PASSED\s*$/mu.test(stdout)
    || /^SMART Health Status:\s*OK\s*$/mu.test(stdout)) return 'healthy';
  if (/^SMART overall-health self-assessment test result:\s*FAILED/mu.test(stdout)) return 'unhealthy';
  return 'not-readable';
}

const SMARTCTL_PATHS = ['/usr/sbin/smartctl', '/usr/bin/smartctl', '/sbin/smartctl', '/usr/local/sbin/smartctl'];

async function linuxCpuTopology(): Promise<CheckReport['cpu'] | undefined> {
  let onlineThreads = 0;
  try {
    const { cores, logical } = cpuinfoTopology(await readFile('/proc/cpuinfo', 'utf8'));
    if (cores !== undefined && logical >= cores) return { cores, logical, method: 'cpuinfo' };
    onlineThreads = logical;
  } catch {
    // Try the topology below.
  }
  try {
    const groups = new Set<string>();
    let logical = 0;
    for (const name of (await readdir('/sys/devices/system/cpu')).filter(name => /^cpu[0-9]+$/u.test(name))) {
      let siblings: string;
      try {
        siblings = await readFile(`/sys/devices/system/cpu/${name}/topology/core_cpus_list`, 'utf8');
      } catch {
        try {
          siblings = await readFile(`/sys/devices/system/cpu/${name}/topology/thread_siblings_list`, 'utf8');
        } catch {
          continue; // Offline CPUs have no topology files.
        }
      }
      if (siblings.trim()) {
        groups.add(siblings.trim());
        logical += 1;
      }
    }
    // Do not report a partial core total if sysfs omitted any CPUs visible in cpuinfo.
    if (groups.size > 0 && logical >= onlineThreads) return { cores: groups.size, logical, method: 'sysfs' };
  } catch {
    // The hardware thread count may still be known.
  }
  return onlineThreads > 0 ? { cores: null, logical: onlineThreads, method: 'none' } : undefined;
}

async function linuxAdapters(): Promise<GpuAdapter[] | undefined> {
  let cards: string[];
  try {
    cards = (await readdir('/sys/class/drm')).filter(name => /^card[0-9]+$/u.test(name));
  } catch {
    return undefined;
  }
  const adapters: GpuAdapter[] = [];
  for (const card of cards) {
    try {
      const vendor = (await readFile(`/sys/class/drm/${card}/device/vendor`, 'utf8')).trim().replace(/^0x/u, '').toLowerCase();
      adapters.push({ vendor, name: '' });
    } catch {
      // A card without a PCI vendor file (for example a virtual display) is left out.
    }
  }
  return adapters;
}

/** A dm volume is queryable only if every backing branch resolves to the same whole disk. */
export async function linuxBackingDisk(device: string, sysDevBlock = '/sys/dev/block'): Promise<string | undefined> {
  if (!/^\d+:\d+$/u.test(device)) return undefined;
  const leaves = new Set<string>();
  async function visit(path: string, ancestors: ReadonlySet<string>): Promise<boolean> {
    const sysfs = await realpath(path);
    if (ancestors.has(sysfs)) return false;
    if (/\/dm-\d+$/u.test(sysfs)) {
      const slaves = await readdir(`${sysfs}/slaves`);
      if (slaves.length === 0) return false;
      const nested = new Set([...ancestors, sysfs]);
      for (const slave of slaves) {
        if (!await visit(`${sysfs}/slaves/${slave}`, nested) || leaves.size > 1) return false;
      }
      return true;
    }
    const isPartition = await access(`${sysfs}/partition`).then(() => true, () => false);
    const disk = diskFromSysfs(sysfs, isPartition);
    if (disk === undefined) return false;
    leaves.add(disk);
    return true;
  }
  try {
    if (await visit(`${sysDevBlock}/${device}`, new Set())) return leaves.values().next().value;
  } catch {
    // A missing or unreadable branch cannot establish an unambiguous backing disk.
  }
  return undefined;
}

async function linuxHealth(device: string, run: HelperRunner): Promise<{ health: DiskHealth; method: 'smartctl' | 'none'; timedOut?: boolean }> {
  const none = { health: 'not-readable' as const, method: 'none' as const };
  const disk = await linuxBackingDisk(device);
  if (disk === undefined) return none;
  let smartctl: string | undefined;
  for (const candidate of SMARTCTL_PATHS) {
    if (await access(candidate).then(() => true, () => false)) {
      smartctl = candidate;
      break;
    }
  }
  if (smartctl === undefined) return none;
  // Read-only, no elevation; `-n standby` never wakes a sleeping disk (it then answers "not readable").
  const result = await run(smartctl, ['-H', '-n', 'standby', `/dev/${disk}`],
    { LC_ALL: 'C', PATH: '/usr/sbin:/usr/bin:/sbin:/bin' }, SMARTCTL_TIMEOUT_MS);
  const health = parseSmartctl(result.status, result.stdout);
  return { health, method: health === 'not-readable' ? 'none' : 'smartctl', timedOut: result.timedOut };
}

// ---------------------------------------------------------------------------------------------------------------
// The report.

/** The nearest existing folder at or above `path` (the Foundry folder may not exist yet). */
async function existingAncestor(path: string): Promise<string> {
  let current = resolve(path);
  for (;;) {
    if (await access(current).then(() => true, () => false)) return current;
    const parent = dirname(current);
    if (parent === current) return current;
    current = parent;
  }
}

let stalled = 0;
/** Probes that may still hold the event loop after the deadline. The bin checks only after owned helpers are reaped. */
export function stalledProbes(): number {
  return stalled;
}

export interface GatherOptions {
  /** The report's deadline. Default `CHECK_DEADLINE_MS`. */
  deadlineMs?: number;
  /** TEST ONLY: replace the helper runner with a synthetic probe, never an owning process runner. */
  run?: HelperRunner;
}

interface DiskFacts {
  freeBytes: number | null;
  fileSystem: string | null;
  fileSystemMethod: CheckReport['disk']['fileSystemMethod'];
  health: DiskHealth;
  healthMethod: CheckReport['disk']['healthMethod'];
}

const UNKNOWN_DISK: DiskFacts = { freeBytes: null, fileSystem: null, fileSystemMethod: 'none', health: 'not-readable', healthMethod: 'none' };

/** Gather the report. `vaultHome` is the resolved Foundry folder (it need not exist). */
export async function gatherCheck(vaultHome: string, env: Readonly<Record<string, string | undefined>> = process.env,
  platform: string = process.platform, options: GatherOptions = {}): Promise<CheckReport> {
  const deadlineMs = options.deadlineMs ?? CHECK_DEADLINE_MS;
  const until = Date.now() + deadlineMs;
  const controller = new AbortController();
  const owned = new Set<Promise<HelperResult>>();
  const run: HelperRunner = (command, args, helperEnv, timeoutMs) => {
    if (controller.signal.aborted || Date.now() >= until) return Promise.resolve({ status: null, stdout: '', timedOut: true });
    if (options.run !== undefined) return options.run(command, args, helperEnv, timeoutMs, controller.signal);
    const task = runHelper(command, args, helperEnv, timeoutMs, controller.signal);
    owned.add(task);
    void task.then(() => owned.delete(task), () => owned.delete(task));
    return task;
  };
  const totalBytes = totalmem();
  const freeBytes = freemem();

  let partial = false;
  let deadlineTimer: { unref(): void } | undefined;
  const expired = Symbol('deadline');
  const deadline = new Promise<typeof expired>(resolveDeadline => {
    deadlineTimer = setTimeout(() => {
      resolveDeadline(expired);
      controller.abort();
    }, deadlineMs);
  });
  /** Race one probe against the shared deadline; a late probe gives `fallback` and marks the report partial. */
  const bounded = async <T>(probe: Promise<T>, fallback: T): Promise<T> => {
    const guarded = probe.catch(() => fallback);
    const winner = await Promise.race([guarded, deadline]);
    if (winner === expired) {
      partial = true;
      stalled += 1;
      void guarded.then(() => { stalled -= 1; });
      return fallback;
    }
    return winner as T;
  };

  let cpu: CheckReport['cpu'] = { cores: null, logical: cpus().length || 1, method: 'none' };
  let adapters: GpuAdapter[] | undefined;
  let gpuMethod: CheckReport['gpu']['method'] = 'none';
  let disk: DiskFacts = UNKNOWN_DISK;
  const fat = async (name: string | undefined) => name !== undefined && (await import('vault/second-copy')).fatFileSystems().has(name);
  let fileSystemRefused = false;

  try {
    const resolvedFolder = bounded(existingAncestor(vaultHome).then(found => realpath(found)), undefined);
    if (platform === 'win32') {
      const folder = await resolvedFolder;
      const query = run(powershellPath(env), ['-NoProfile', '-NonInteractive', '-Command', windowsQueryScript()],
        { ...env, [CHECK_PATH_VARIABLE]: folder === undefined ? '' : plainWindowsPath(folder) }, deadlineMs);
      // The real helper has been cancelled at the deadline. Wait for its close to collect facts it emitted.
      const answer = await bounded(query, undefined) ?? (options.run === undefined ? await query : undefined);
      const facts = parseWindowsAnswer(answer !== undefined && (answer.status === 0 || answer.timedOut) ? answer.stdout : '');
      if (answer?.timedOut === true) partial = true;
      adapters = facts.adapters;
      if (adapters !== undefined) gpuMethod = 'cim';
      const logical = facts.logical ?? cpu.logical;
      if (facts.cores !== undefined && facts.cores <= logical) cpu = { cores: facts.cores, logical, method: 'cim' };
      else cpu.logical = logical;
      if (facts.volume !== undefined && folder !== undefined) {
        disk = {
          freeBytes: facts.volume.freeBytes ?? null,
          fileSystem: facts.volume.fileSystem ?? null,
          fileSystemMethod: facts.volume.fileSystem === undefined ? 'none' : 'storage-cim',
          health: facts.volume.health,
          healthMethod: facts.volume.health === 'not-readable' ? 'none' : 'storage-cim',
        };
      }
    } else if (platform === 'linux') {
      const [topology, found] = await Promise.all([
        bounded(linuxCpuTopology(), undefined),
        bounded(linuxAdapters(), undefined),
        (async () => {
          const folder = await resolvedFolder;
          if (folder === undefined) return;
          const mount = await bounded(readFile('/proc/self/mountinfo', 'utf8').then(text => mountFor(folder, text)), undefined);
          if (mount === undefined) return;
          // Space and health are independent once the backing mount is known.
          const [free, health] = await Promise.all([
            bounded(statfs(folder).then(stats => Number(stats.bavail) * Number(stats.bsize)), null),
            bounded(linuxHealth(mount.device, run), undefined),
          ]);
          if (health?.timedOut) partial = true;
          disk = {
            freeBytes: Number.isSafeInteger(free) ? free : null,
            fileSystem: mount.fileSystem,
            fileSystemMethod: 'mountinfo',
            health: health?.health ?? UNKNOWN_DISK.health,
            healthMethod: health?.method ?? UNKNOWN_DISK.healthMethod,
          };
        })(),
      ]);
      if (topology !== undefined) cpu = topology;
      adapters = found;
      if (adapters !== undefined) gpuMethod = 'sysfs';
    } else await resolvedFolder;
    fileSystemRefused = await fat(disk.fileSystem ?? undefined);
  } finally {
    clearTimeout(deadlineTimer);
    controller.abort();
    await Promise.allSettled(owned);
  }

  const gpu = adapters === undefined ? { present: null, discrete: null } : summariseGpus(adapters);
  const tier = tierFor(totalBytes, cpu.cores, gpu.discrete);
  return {
    ram: { totalBytes, freeBytes },
    cpu,
    gpu: { ...gpu, method: gpuMethod },
    disk: { ...disk, fileSystemRefused },
    tier: { ...tier, halfFreeRamBytes: Math.floor(freeBytes / 2) },
    partial,
  };
}

function gibText(bytes: number | null): string {
  return bytes === null ? 'unknown' : `${(bytes / GIB).toFixed(1)} GiB`;
}

/** The text form of the report (the path is never printed). */
export function checkText(report: CheckReport): string {
  const { cpu, gpu, disk, tier } = report;
  const graphics = gpu.present === null ? 'unknown' : !gpu.present ? 'none found'
    : gpu.discrete === true ? 'a separate graphics card' : 'found (not verified as a separate card)';
  const health = disk.health === 'not-readable' ? 'not readable on this computer' : disk.health;
  return `Memory: ${gibText(report.ram.totalBytes)} in total, ${gibText(report.ram.freeBytes)} free now.\n`
    + `Processor: ${cpu.cores === null ? 'unknown number of' : cpu.cores} cores (${cpu.logical} threads).\n`
    + `Graphics: ${graphics}.\n`
    + `Drive of the Foundry folder: ${gibText(disk.freeBytes)} free, file system ${disk.fileSystem ?? 'unknown'}.\n`
    + (disk.fileSystemRefused ? 'This drive is formatted FAT32 or FAT: it cannot hold a vault. Choose another drive.\n' : '')
    + `Disk health: ${health}.\n`
    + `${tier.tier === null ? 'Below the minimum' : `Tier ${tier.tier}`}: ${tier.reason}.\n`
    + (report.partial ? 'Some checks did not finish in time; they show as unknown.\n' : '')
    + 'Nothing is switched on by tier yet. No feature is ever switched on that needs more than half of the free memory'
    + ` (${gibText(tier.halfFreeRamBytes)} now).\n`;
}
