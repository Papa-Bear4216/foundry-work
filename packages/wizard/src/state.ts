/**
 * Pre-init settings (`settings.json`) and non-secret wizard UI progress (`wizard-state.json`) (A-62, rulings W6 & B5).
 *
 * - Both live at the root of the chosen Foundry home, have exact keys, <= 4 KiB, regular non-symlink files, written
 *   atomically via `.wizard-<16hex>.tmp` (`wx`, 0600, fsync, rename).
 * - Neither holds any secret, path or vault ID.
 * - `wizard-state.json` is ONLY a UI hint outside A-52; disk always wins (e.g. `vault/VAULT.json` presence).
 * - `cleanWizardTempFiles` removes only regular non-symlink `.wizard-<16hex>.tmp` leftovers at the home root.
 */
import { Buffer } from 'node:buffer';
import { randomBytes } from 'node:crypto';
import {
  closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readdirSync, readSync, renameSync,
  unlinkSync, writeSync,
} from 'node:fs';
import { join } from 'node:path';
import process from 'node:process';

export const SETTINGS_FILE = 'settings.json';
export const WIZARD_STATE_FILE = 'wizard-state.json';
export const WIZARD_TEMP_PATTERN = /^\.wizard-[0-9a-f]{16}\.tmp$/u;
const MAX_STATE_BYTES = 4 * 1024;
const MAX_STEP = 6;

export type HardwareTier = 0 | 1 | 2 | null;

export interface FoundrySettings {
  version: 1;
  tier: HardwareTier;
}

export interface WizardProgress {
  version: 1;
  completedStep: number;
  recoveryKeyConfirmed: boolean;
  step4Skipped?: boolean;
  step6Skipped?: boolean;
}

export interface DerivedWizardState {
  vaultExists: boolean;
  settings: FoundrySettings | null;
  settingsCorrupt: boolean;
  progress: WizardProgress;
  progressCorrupt: boolean;
  stepsUnlocked: boolean;
}

function readSmallRegular(file: string): Buffer | 'missing' | 'invalid' {
  let stat;
  try {
    stat = lstatSync(file, { bigint: true });
  } catch (error) {
    if ((error as { code?: unknown } | null)?.code === 'ENOENT') return 'missing';
    return 'invalid';
  }
  if (stat.isSymbolicLink() || !stat.isFile()) return 'invalid';
  let fd: number;
  try {
    fd = openSync(file, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0));
  } catch (error) {
    if ((error as { code?: unknown } | null)?.code === 'ENOENT') return 'missing';
    return 'invalid';
  }
  try {
    const fstat = fstatSync(fd, { bigint: true });
    if (!fstat.isFile()) return 'invalid';
    if (stat.ino !== 0n && (fstat.dev !== stat.dev || fstat.ino !== stat.ino)) return 'invalid';
    const buf = Buffer.alloc(MAX_STATE_BYTES + 1);
    let total = 0;
    while (total < buf.length) {
      const n = readSync(fd, buf, total, buf.length - total, null);
      if (n === 0) break;
      total += n;
    }
    if (total > MAX_STATE_BYTES) return 'invalid';
    return buf.subarray(0, total);
  } catch {
    return 'invalid';
  } finally {
    try { closeSync(fd); } catch { /* never mask sentinel return */ }
  }
}

function parseJsonObject(bytes: Buffer): Record<string, unknown> | undefined {
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) return undefined;
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return undefined;
  }
  if (text.startsWith('\uFEFF')) return undefined;
  try {
    const parsed = JSON.parse(text) as unknown;
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return undefined;
    return parsed as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

function isValidTier(value: unknown): value is HardwareTier {
  return value === 0 || value === 1 || value === 2 || value === null;
}

export function readSettings(home: string): { settings: FoundrySettings | null; corrupt: boolean } {
  const raw = readSmallRegular(join(home, SETTINGS_FILE));
  if (raw === 'missing') return { settings: null, corrupt: false };
  if (raw === 'invalid') return { settings: null, corrupt: true };
  const obj = parseJsonObject(raw);
  if (obj === undefined) return { settings: null, corrupt: true };
  const keys = Object.keys(obj).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (keys.length !== 2 || keys[0] !== 'tier' || keys[1] !== 'version') return { settings: null, corrupt: true };
  if (obj.version !== 1 || !isValidTier(obj.tier)) return { settings: null, corrupt: true };
  return { settings: { version: 1, tier: obj.tier }, corrupt: false };
}

const ALLOWED_PROGRESS_KEYS = new Set(['version', 'completedStep', 'recoveryKeyConfirmed', 'step4Skipped', 'step6Skipped']);

export function readWizardProgress(home: string): { progress: WizardProgress | null; corrupt: boolean } {
  const raw = readSmallRegular(join(home, WIZARD_STATE_FILE));
  if (raw === 'missing') return { progress: null, corrupt: false };
  if (raw === 'invalid') return { progress: null, corrupt: true };
  const obj = parseJsonObject(raw);
  if (obj === undefined) return { progress: null, corrupt: true };
  const keys = Object.keys(obj);
  if (!keys.every(k => ALLOWED_PROGRESS_KEYS.has(k))) return { progress: null, corrupt: true };
  if (!Object.hasOwn(obj, 'version') || !Object.hasOwn(obj, 'completedStep') || !Object.hasOwn(obj, 'recoveryKeyConfirmed')) {
    return { progress: null, corrupt: true };
  }
  const step = obj.completedStep;
  if (obj.version !== 1 || typeof step !== 'number' || !Number.isInteger(step) || step < 0 || step > MAX_STEP) {
    return { progress: null, corrupt: true };
  }
  if (typeof obj.recoveryKeyConfirmed !== 'boolean') return { progress: null, corrupt: true };
  if (obj.step4Skipped !== undefined && typeof obj.step4Skipped !== 'boolean') return { progress: null, corrupt: true };
  if (obj.step6Skipped !== undefined && typeof obj.step6Skipped !== 'boolean') return { progress: null, corrupt: true };
  return {
    progress: {
      version: 1,
      completedStep: step,
      recoveryKeyConfirmed: obj.recoveryKeyConfirmed,
      ...(obj.step4Skipped === true ? { step4Skipped: true } : {}),
      ...(obj.step6Skipped === true ? { step6Skipped: true } : {}),
    },
    corrupt: false,
  };
}

function syncDirBestEffort(dir: string): void {
  if (process.platform === 'win32') return;
  try {
    const fd = openSync(dir, constants.O_RDONLY);
    try { fsyncSync(fd); } finally { closeSync(fd); }
  } catch {
    // Best effort on POSIX.
  }
}

function writeAtomicJson(home: string, filename: string, data: FoundrySettings | WizardProgress): void {
  mkdirSync(home, { recursive: true, mode: 0o700 });
  const target = join(home, filename);
  // Never overwrite a symlink or non-regular file at the target path.
  try {
    const stat = lstatSync(target);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Error(`cannot write ${filename}: target is not a regular file`);
    }
  } catch (error) {
    if ((error as { code?: unknown } | null)?.code !== 'ENOENT') throw error;
  }
  const temp = join(home, `.wizard-${randomBytes(8).toString('hex')}.tmp`);
  const payload = Buffer.from(JSON.stringify(data) + '\n', 'utf8');
  if (payload.length > MAX_STATE_BYTES) throw new Error(`${filename} exceeds size limit`);
  let fd: number | undefined;
  try {
    fd = openSync(temp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
    for (let offset = 0; offset < payload.length;) {
      const n = writeSync(fd, payload, offset, payload.length - offset);
      if (n === 0) throw new Error(`short write for ${filename}`);
      offset += n;
    }
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    renameSync(temp, target);
    syncDirBestEffort(home);
  } catch (error) {
    if (fd !== undefined) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
    try { unlinkSync(temp); } catch { /* ignore */ }
    throw error;
  }
}

export function writeSettings(home: string, tier: HardwareTier): FoundrySettings {
  const value: FoundrySettings = { version: 1, tier };
  writeAtomicJson(home, SETTINGS_FILE, value);
  return value;
}

export function writeWizardProgress(
  home: string,
  completedStep: number,
  recoveryKeyConfirmed: boolean,
  flags: { step4Skipped?: boolean; step6Skipped?: boolean } = {},
): WizardProgress {
  const clamped = Math.max(0, Math.min(MAX_STEP, Math.trunc(completedStep)));
  const value: WizardProgress = {
    version: 1,
    completedStep: clamped,
    recoveryKeyConfirmed,
    ...(flags.step4Skipped === true ? { step4Skipped: true } : {}),
    ...(flags.step6Skipped === true ? { step6Skipped: true } : {}),
  };
  writeAtomicJson(home, WIZARD_STATE_FILE, value);
  return value;
}

/** Remove only regular non-symlink `.wizard-<16hex>.tmp` leftovers at the home root (A-62). */
export function cleanWizardTempFiles(home: string): number {
  let entries: string[];
  try {
    entries = readdirSync(home);
  } catch {
    return 0;
  }
  let removed = 0;
  for (const name of entries) {
    if (!WIZARD_TEMP_PATTERN.test(name)) continue;
    const full = join(home, name);
    try {
      const stat = lstatSync(full);
      if (!stat.isSymbolicLink() && stat.isFile()) {
        unlinkSync(full);
        removed++;
      }
    } catch {
      // Best effort cleanup; never throw on startup.
    }
  }
  return removed;
}

function hasVaultOnDisk(home: string): boolean {
  try {
    const vaultDir = lstatSync(join(home, 'vault'));
    if (vaultDir.isSymbolicLink() || !vaultDir.isDirectory()) return false;
    const meta = lstatSync(join(home, 'vault', 'VAULT.json'));
    return !meta.isSymbolicLink() && meta.isFile();
  } catch {
    return false;
  }
}

/**
 * Re-derive wizard state from disk (W6, A-62): disk always wins over `wizard-state.json`.
 * - If `vault/VAULT.json` is absent, Step 3 is NOT done (`recoveryKeyConfirmed: false`, `completedStep <= 2`).
 * - If `wizard-state.json` is missing or corrupt, recompute with `recoveryKeyConfirmed: false`.
 * - Steps 4-6 stay locked until `vaultExists && recoveryKeyConfirmed`.
 */
export function deriveWizardState(home: string): DerivedWizardState {
  const vaultExists = hasVaultOnDisk(home);
  const { settings, corrupt: settingsCorrupt } = readSettings(home);
  const { progress: stored, corrupt: progressCorrupt } = readWizardProgress(home);

  let completedStep: number;
  let recoveryKeyConfirmed: boolean;
  let step4Skipped = false;
  let step6Skipped = false;
  if (stored === null) {
    completedStep = settings !== null ? 2 : 0;
    recoveryKeyConfirmed = false;
  } else {
    completedStep = stored.completedStep;
    recoveryKeyConfirmed = stored.recoveryKeyConfirmed;
    step4Skipped = stored.step4Skipped === true;
    step6Skipped = stored.step6Skipped === true;
  }

  if (!vaultExists) {
    recoveryKeyConfirmed = false;
    step4Skipped = false;
    step6Skipped = false;
    if (completedStep > 2) completedStep = settings !== null ? 2 : 0;
  } else if (recoveryKeyConfirmed && completedStep < 3) {
    completedStep = 3;
  } else if (!recoveryKeyConfirmed && completedStep >= 3) {
    completedStep = 2;
  }

  return {
    vaultExists,
    settings,
    settingsCorrupt,
    progress: {
      version: 1,
      completedStep,
      recoveryKeyConfirmed,
      ...(step4Skipped ? { step4Skipped: true } : {}),
      ...(step6Skipped ? { step6Skipped: true } : {}),
    },
    progressCorrupt,
    stepsUnlocked: vaultExists && recoveryKeyConfirmed,
  };
}
