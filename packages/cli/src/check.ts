/**
 * `foundry check` (ROADMAP P-5 step 1; PRODUCT_SPEC 4; ruling W8; A-59).
 *
 * Reports this computer's memory, processor cores, graphics, the free space and file system of the drive that holds
 * (or will hold) the Foundry folder, and that disk's health where it can be read, then the hardware tier with its
 * reason. Keyless: no vault, no lock, no worker; nothing is written. The Foundry folder path is never printed (it may
 * come from `--vault` or `FOUNDRY_HOME`).
 *
 * Read-only OS queries, fixed argument lists, `shell: false` (A-59): Windows runs ONE PowerShell storage and graphics
 * query (fixed script; the only variable part is a drive letter checked to be one ASCII letter) and `fsutil` through
 * the existing `probeFileSystem`. `fsutil` needs administrator rights, so the file system then comes from the same
 * PowerShell query (`Get-Volume`). Linux reads `/sys` and uses `statfs`. Disk health on Linux needs root (SMART), so it
 * is reported as not readable.
 *
 * v1 enables nothing by tier. PRODUCT_SPEC 4's rule "never enable a feature whose measured peak memory exceeds half of
 * the free RAM" is reported (`halfFreeRamBytes`) for later phases.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statfsSync } from 'node:fs';
import { availableParallelism, freemem, totalmem } from 'node:os';
import { dirname, resolve } from 'node:path';
import process from 'node:process';

export type DiskHealth = 'healthy' | 'warning' | 'unhealthy' | 'not-readable';

export interface CheckReport {
  ram: { totalBytes: number; freeBytes: number };
  cpu: { cores: number };
  gpu: { present: boolean | null; discrete: boolean | null; method: 'cim' | 'sysfs' | 'none' };
  disk: {
    freeBytes: number | null;
    fileSystem: string | null;
    fileSystemMethod: string;
    /** FAT file systems cannot hold a vault or a second copy (4 GiB file limit). */
    fileSystemRefused: boolean;
    health: DiskHealth;
    healthMethod: 'storage-cmdlet' | 'none';
  };
  tier: { tier: 0 | 1 | 2 | null; reason: string; halfFreeRamBytes: number };
}

const GIB = 1024 ** 3;
const QUERY_TIMEOUT_MS = 30_000;

/** Whole GiB: firmware reserves part of the installed memory, so a 16 GiB machine reports about 15.7 GiB. */
export function wholeGib(bytes: number): number {
  return Math.round(bytes / GIB);
}

/** PRODUCT_SPEC 4 tiers. Tier 2 builds on tier 1, so it needs tier 1's minimum too. Pure, for unit tests. */
export function tierFor(totalBytes: number, cores: number, discreteGpu: boolean | null): { tier: 0 | 1 | 2 | null; reason: string } {
  const gib = wholeGib(totalBytes);
  const has = `${gib} GiB of memory and ${cores} processor cores`;
  if (gib < 4) return { tier: null, reason: `${has}: below the 4 GiB minimum for Foundry` };
  if (gib < 8 || cores < 4) return { tier: 0, reason: `${has}: tier 1 needs 8 GiB and 4 cores` };
  if (gib >= 16) return { tier: 2, reason: `${has}: tier 2 needs 16 GiB or a separate graphics card` };
  if (discreteGpu === true) return { tier: 2, reason: `${has} and a separate graphics card: tier 2 needs 16 GiB or a separate graphics card` };
  return { tier: 1, reason: `${has}: tier 2 needs 16 GiB or a separate graphics card` };
}

/** One graphics adapter as the OS names it: vendor id (lowercase hex) and name. */
export interface GpuAdapter { vendor: string | undefined; name: string }

/**
 * Integrated or separate, by vendor (a heuristic; `null` when it cannot be told). NVIDIA: separate. Intel: integrated
 * unless an Arc card. AMD: separate only for Radeon RX / Pro / FirePro / VII names (AMD's integrated graphics share the
 * vendor id). Software adapters are left out by the callers.
 */
export function adapterDiscrete(adapter: GpuAdapter): boolean | null {
  switch (adapter.vendor) {
    case '10de':
      return true;
    case '8086':
      return /\bArc\b/u.test(adapter.name);
    case '1002':
      return /\bRX\s?[0-9]|Radeon Pro|FirePro|Radeon VII/iu.test(adapter.name) ? true : null;
    default:
      return null;
  }
}

/** Summarise adapters: any separate card wins; all integrated gives false; otherwise unknown. */
export function summariseGpus(adapters: readonly GpuAdapter[]): { present: boolean; discrete: boolean | null } {
  if (adapters.length === 0) return { present: false, discrete: null };
  const kinds = adapters.map(adapterDiscrete);
  if (kinds.includes(true)) return { present: true, discrete: true };
  if (kinds.every(kind => kind === false)) return { present: true, discrete: false };
  return { present: true, discrete: null };
}

/** The nearest existing folder at or above `path` (the Foundry folder may not exist yet). */
function existingAncestor(path: string): string {
  let current = resolve(path);
  for (;;) {
    if (existsSync(current)) return current;
    const parent = dirname(current);
    if (parent === current) return current;
    current = parent;
  }
}

function powershellPath(env: Readonly<Record<string, string | undefined>>): string {
  const root = env.SystemRoot ?? env.SYSTEMROOT;
  return root !== undefined && /^[A-Za-z]:\\[^"<>|?*\u0000-\u001f]*$/u.test(root)
    ? `${root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe` : 'powershell.exe';
}

/** The fixed Windows query: graphics adapters, and the health of the disk that holds drive `letter` (if any). */
export function windowsQueryScript(letter: string | undefined): string {
  if (letter !== undefined && !/^[A-Za-z]$/u.test(letter)) throw new Error('not a drive letter');
  return [
    "$ErrorActionPreference = 'SilentlyContinue'",
    '$g = @(Get-CimInstance -ClassName Win32_VideoController | ForEach-Object { @{ name = [string]$_.Name; pnp = [string]$_.PNPDeviceID } })',
    '$d = $null',
    '$f = $null',
    ...(letter === undefined ? [] : [
      `$p = Get-Partition -DriveLetter '${letter}'`,
      'if ($p) { $k = $p | Get-Disk; if ($k) { $d = @{ health = [string]$k.HealthStatus } } }',
      `$v = Get-Volume -DriveLetter '${letter}'`,
      'if ($v) { $f = [string]$v.FileSystemType }',
    ]),
    '@{ gpus = $g; disk = $d; fs = $f } | ConvertTo-Json -Compress -Depth 4',
  ].join('\n');
}

interface WindowsAnswer { gpus?: { name?: string; pnp?: string }[]; disk?: { health?: string } | null; fs?: string | null }

/** Parse the Windows query's JSON (exported for tests). Software adapters are left out. */
export function parseWindowsAnswer(text: string): WindowsFacts {
  let answer: WindowsAnswer;
  try {
    answer = JSON.parse(text) as WindowsAnswer;
  } catch {
    return { adapters: undefined, health: 'not-readable', fileSystem: undefined };
  }
  const list = Array.isArray(answer.gpus) ? answer.gpus : answer.gpus === undefined ? [] : [answer.gpus as { name?: string; pnp?: string }];
  const adapters = list
    .filter(gpu => typeof gpu.pnp === 'string' && !gpu.pnp.toUpperCase().startsWith('ROOT\\')
      && !/^Microsoft (Basic|Remote) Display/iu.test(gpu.name ?? ''))
    .map(gpu => ({ vendor: /VEN_([0-9A-F]{4})/iu.exec(gpu.pnp ?? '')?.[1]?.toLowerCase(), name: gpu.name ?? '' }));
  const raw = answer.disk?.health;
  const health: DiskHealth = raw === 'Healthy' ? 'healthy' : raw === 'Warning' ? 'warning' : raw === 'Unhealthy' ? 'unhealthy' : 'not-readable';
  // `Get-Volume` names the file system without administrator rights (`fsutil` needs them).
  const fileSystem = typeof answer.fs === 'string' && /^[A-Za-z0-9]{2,16}$/u.test(answer.fs) ? answer.fs.toLowerCase() : undefined;
  return { adapters, health, fileSystem };
}

interface WindowsFacts { adapters: GpuAdapter[] | undefined; health: DiskHealth; fileSystem: string | undefined }

function windowsFacts(folder: string, env: Readonly<Record<string, string | undefined>>): WindowsFacts {
  const letter = /^([A-Za-z]):[\\/]/u.exec(folder)?.[1];
  const result = spawnSync(powershellPath(env), ['-NoProfile', '-NonInteractive', '-Command', windowsQueryScript(letter)], {
    shell: false, encoding: 'utf8', windowsHide: true, timeout: QUERY_TIMEOUT_MS,
  });
  if (result.error !== undefined || result.status !== 0) return { adapters: undefined, health: 'not-readable', fileSystem: undefined };
  return parseWindowsAnswer(result.stdout.trim());
}

function linuxAdapters(): GpuAdapter[] | undefined {
  try {
    const cards = readdirSync('/sys/class/drm').filter(name => /^card[0-9]+$/u.test(name));
    const adapters: GpuAdapter[] = [];
    for (const card of cards) {
      try {
        const vendor = readFileSync(`/sys/class/drm/${card}/device/vendor`, 'utf8').trim().replace(/^0x/u, '').toLowerCase();
        adapters.push({ vendor, name: '' });
      } catch {
        // A card without a PCI vendor file (for example a virtual display) is left out.
      }
    }
    return adapters;
  } catch {
    return undefined;
  }
}

/** Gather the report. `vaultHome` is the resolved Foundry folder (it need not exist). */
export async function gatherCheck(vaultHome: string, env: Readonly<Record<string, string | undefined>> = process.env,
  platform: string = process.platform): Promise<CheckReport> {
  const totalBytes = totalmem();
  const freeBytes = freemem();
  const cores = availableParallelism();
  const folder = existingAncestor(vaultHome);

  let diskFree: number | null = null;
  try {
    const stats = statfsSync(folder);
    diskFree = Number(stats.bavail) * Number(stats.bsize);
  } catch {
    diskFree = null;
  }
  let fileSystem: string | null = null;
  let fileSystemMethod = 'none';
  let fileSystemRefused = false;
  try {
    const { fatFileSystems, probeFileSystem } = await import('vault/second-copy');
    const report = probeFileSystem(folder);
    fileSystem = report.type ?? null;
    fileSystemMethod = report.method;
    fileSystemRefused = fileSystem !== null && fatFileSystems().has(fileSystem);
  } catch {
    fileSystem = null;
  }

  let adapters: GpuAdapter[] | undefined;
  let gpuMethod: CheckReport['gpu']['method'] = 'none';
  let health: DiskHealth = 'not-readable';
  let healthMethod: CheckReport['disk']['healthMethod'] = 'none';
  if (platform === 'win32') {
    const facts = windowsFacts(folder, env);
    adapters = facts.adapters;
    if (adapters !== undefined) gpuMethod = 'cim';
    health = facts.health;
    if (health !== 'not-readable') healthMethod = 'storage-cmdlet';
    if (fileSystem === null && facts.fileSystem !== undefined) {
      const { fatFileSystems } = await import('vault/second-copy');
      fileSystem = facts.fileSystem;
      fileSystemMethod = 'storage-cmdlet';
      fileSystemRefused = fatFileSystems().has(fileSystem);
    }
  } else if (platform === 'linux') {
    adapters = linuxAdapters();
    if (adapters !== undefined) gpuMethod = 'sysfs';
  }
  const gpu = adapters === undefined ? { present: null, discrete: null } : summariseGpus(adapters);
  const tier = tierFor(totalBytes, cores, gpu.discrete);
  return {
    ram: { totalBytes, freeBytes },
    cpu: { cores },
    gpu: { ...gpu, method: gpuMethod },
    disk: { freeBytes: diskFree, fileSystem, fileSystemMethod, fileSystemRefused, health, healthMethod },
    tier: { ...tier, halfFreeRamBytes: Math.floor(freeBytes / 2) },
  };
}

function gibText(bytes: number | null): string {
  return bytes === null ? 'unknown' : `${(bytes / GIB).toFixed(1)} GiB`;
}

/** The text form of the report (the path is never printed). */
export function checkText(report: CheckReport): string {
  const { gpu, disk, tier } = report;
  const graphics = gpu.present === null ? 'unknown' : !gpu.present ? 'none found'
    : gpu.discrete === true ? 'a separate graphics card' : gpu.discrete === false ? 'built-in graphics only' : 'found (type unknown)';
  const health = disk.health === 'not-readable' ? 'not readable on this computer' : disk.health;
  return `Memory: ${gibText(report.ram.totalBytes)} in total, ${gibText(report.ram.freeBytes)} free now.\n`
    + `Processor: ${report.cpu.cores} cores.\n`
    + `Graphics: ${graphics}.\n`
    + `Drive of the Foundry folder: ${gibText(disk.freeBytes)} free, file system ${disk.fileSystem ?? 'unknown'}.\n`
    + (disk.fileSystemRefused ? 'This drive is formatted FAT32 or FAT: it cannot hold a vault. Choose another drive.\n' : '')
    + `Disk health: ${health}.\n`
    + `${tier.tier === null ? 'Below the minimum' : `Tier ${tier.tier}`}: ${tier.reason}.\n`
    + 'Nothing is switched on by tier yet. No feature is ever switched on that needs more than half of the free memory'
    + ` (${gibText(tier.halfFreeRamBytes)} now).\n`;
}
