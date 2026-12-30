/**
 * Foundry home pointer file (A-63, advisor amendment B4).
 *
 * Lets Step 2 of the setup wizard remember a user-chosen Foundry home folder without requiring
 * `--vault` or `FOUNDRY_HOME` on every CLI run or scheduled reminder.
 *
 * Precedence: explicit `--vault` > non-empty `FOUNDRY_HOME` > pointer file > default `<homedir>/Foundry`.
 * When an explicit override is present, the pointer is NEVER read (escape hatch for a bad pointer).
 *
 * Safety rules (A-63):
 * - Windows: `%LOCALAPPDATA%\Foundry-config\home.json` (fallback `<homedir>\AppData\Local`); never `%APPDATA%`
 *   (no roaming of machine-local paths) and never `...\Foundry\` (avoids `NOT_EMPTY` collision with a home).
 * - Linux: `$XDG_CONFIG_HOME/foundry/home.json` (when absolute), else `<homedir>/.config/foundry/home.json`.
 * - Schema: `{ "version": 1, "home": "<normalized absolute non-root path>" }`, exact keys, valid UTF-8, no BOM, <= 16 KiB.
 * - Windows path validation requires `^[A-Za-z]:\\`; rejects `\foo`, UNC `\\server\share`, `\\?\`, `\\.\`, and drive roots.
 * - Only `ENOENT` means "no pointer". Any other error (corrupt, symlink, non-regular, oversized, relative, bad perms,
 *   unreadable) throws a fixed-text `HomePointerError` that NEVER echoes the path or contents and NEVER falls back.
 */
import { Buffer } from 'node:buffer';
import { randomBytes } from 'node:crypto';
import {
  closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readSync, renameSync, unlinkSync,
  writeSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, posix, win32 } from 'node:path';
import process from 'node:process';

export const HOME_POINTER_ERROR_CODE = 'INVALID_HOME_POINTER';
export const HOME_POINTER_ERROR_MESSAGE = 'BackThought home pointer is invalid. Run the setup wizard to repair it.';
const MAX_POINTER_BYTES = 16 * 1024;
const MAX_HOME_PATH_CHARS = 4096;
const WINDOWS_DRIVE_PREFIX = /^[A-Za-z]:\\/u;
const WINDOWS_RESERVED_NAME = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/iu;
const WINDOWS_ILLEGAL_COMPONENT_CHAR = /[<>:"|?*]/u;
// eslint-disable-next-line no-control-regex -- control characters are explicitly refused.
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/u;

function hasValidWindowsComponents(raw: string): boolean {
  const rest = raw.slice(3); // after `X:\`
  if (rest.length === 0) return false;
  for (const part of rest.split('\\')) {
    if (part.length === 0) return false;
    if (part.endsWith(' ') || part.endsWith('.')) return false;
    if (WINDOWS_ILLEGAL_COMPONENT_CHAR.test(part)) return false;
    if (WINDOWS_RESERVED_NAME.test(part)) return false;
  }
  return true;
}

export class HomePointerError extends Error {
  readonly code = HOME_POINTER_ERROR_CODE;
  readonly exit = 2 as const;
  readonly reason: 'symlink' | 'not-regular' | 'oversized' | 'corrupt' | 'permissions' | 'io';

  constructor(reason: HomePointerError['reason']) {
    super(HOME_POINTER_ERROR_MESSAGE);
    this.name = 'HomePointerError';
    this.reason = reason;
  }
}

function hasLoneSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) i++;
      else return true;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function errnoOf(error: unknown): string | undefined {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === 'string' ? code : undefined;
}

function userHome(env: Readonly<Record<string, string | undefined>>, platform: string): string {
  if (platform === 'win32') {
    const profile = env.USERPROFILE;
    if (typeof profile === 'string' && WINDOWS_DRIVE_PREFIX.test(profile)) return profile;
  } else {
    const home = env.HOME;
    if (typeof home === 'string' && home.startsWith('/')) return home;
  }
  return homedir();
}

/** Default Foundry home (`<homedir>/Foundry`) when no override and no pointer exist. */
export function defaultHomePath(
  env: Readonly<Record<string, string | undefined>> = process.env,
  platform: string = process.platform,
): string {
  const base = userHome(env, platform);
  return platform === 'win32' ? win32.normalize(win32.join(base, 'BackThought')) : posix.normalize(posix.join(base, 'BackThought'));
}

/** Absolute path of the per-user home pointer file. */
export function pointerPath(
  env: Readonly<Record<string, string | undefined>> = process.env,
  platform: string = process.platform,
): string {
  if (platform === 'win32') {
    const localAppData = env.LOCALAPPDATA;
    const base = typeof localAppData === 'string' && WINDOWS_DRIVE_PREFIX.test(localAppData)
      && !localAppData.startsWith('\\\\') && !CONTROL_CHARS.test(localAppData)
      ? win32.normalize(localAppData)
      : win32.join(userHome(env, platform), 'AppData', 'Local');
    return win32.join(base, 'BackThought-config', 'home.json');
  }
  const xdg = env.XDG_CONFIG_HOME;
  const base = typeof xdg === 'string' && xdg.startsWith('/') && !CONTROL_CHARS.test(xdg)
    ? posix.normalize(xdg)
    : posix.join(userHome(env, platform), '.config');
  return posix.join(base, 'backthought', 'home.json');
}

/**
 * Validate a Foundry home path string per A-63:
 * 1..4096 chars, no control chars or lone surrogates, normalized, absolute (Windows requires `^[A-Za-z]:\\` and
 * rejects `\foo`, UNC, `\\?\`, `\\.\`), and never a filesystem root.
 */
export function validateHomePath(raw: unknown, platform: string = process.platform): string | undefined {
  if (typeof raw !== 'string') return undefined;
  if (raw.length === 0 || raw.length > MAX_HOME_PATH_CHARS) return undefined;
  if (CONTROL_CHARS.test(raw) || hasLoneSurrogate(raw)) return undefined;
  if (platform === 'win32') {
    if (raw.startsWith('\\\\') || !WINDOWS_DRIVE_PREFIX.test(raw)) return undefined;
    const normalized = win32.normalize(raw);
    if (normalized !== raw) return undefined;
    const parsed = win32.parse(raw);
    if (parsed.root === raw || raw.endsWith('\\')) return undefined;
    if (!hasValidWindowsComponents(raw)) return undefined;
    return raw;
  }
  if (!raw.startsWith('/')) return undefined;
  const normalized = posix.normalize(raw);
  if (normalized !== raw) return undefined;
  if (raw === '/' || raw.endsWith('/')) return undefined;
  return raw;
}

/** Normalize a user-supplied folder path before validation (strips trailing separator unless root). */
export function normalizeCandidateHomePath(raw: string, platform: string = process.platform): string | undefined {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > MAX_HOME_PATH_CHARS) return undefined;
  if (CONTROL_CHARS.test(raw) || hasLoneSurrogate(raw)) return undefined;
  if (platform === 'win32') {
    if (raw.startsWith('\\\\') || !WINDOWS_DRIVE_PREFIX.test(raw)) return undefined;
    let normalized = win32.normalize(raw);
    const root = win32.parse(normalized).root;
    while (normalized.length > root.length && normalized.endsWith('\\')) normalized = normalized.slice(0, -1);
    return validateHomePath(normalized, platform);
  }
  if (!raw.startsWith('/')) return undefined;
  let normalized = posix.normalize(raw);
  while (normalized.length > 1 && normalized.endsWith('/')) normalized = normalized.slice(0, -1);
  return validateHomePath(normalized, platform);
}

/**
 * Read and validate the pointer file.
 * Returns `undefined` ONLY on `ENOENT`. Throws `HomePointerError` on any invalid/unreadable/symlinked pointer.
 */
export function readHomePointer(
  env: Readonly<Record<string, string | undefined>> = process.env,
  platform: string = process.platform,
): string | undefined {
  const file = pointerPath(env, platform);
  let stat;
  try {
    stat = lstatSync(file, { bigint: true });
  } catch (error) {
    if (errnoOf(error) === 'ENOENT') return undefined;
    throw new HomePointerError('io');
  }
  if (stat.isSymbolicLink()) throw new HomePointerError('symlink');
  if (!stat.isFile()) throw new HomePointerError('not-regular');

  let fd: number;
  try {
    fd = openSync(file, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0));
  } catch (error) {
    const code = errnoOf(error);
    if (code === 'ENOENT') return undefined;
    if (code === 'ELOOP') throw new HomePointerError('symlink');
    if (code === 'EISDIR') throw new HomePointerError('not-regular');
    throw new HomePointerError('io');
  }

  let bytes: Buffer;
  try {
    const fstat = fstatSync(fd, { bigint: true });
    if (!fstat.isFile()) throw new HomePointerError('not-regular');
    // Verify opened handle matches lstat identity (closes Windows symlink swap where O_NOFOLLOW is absent).
    if (stat.ino !== 0n && (fstat.dev !== stat.dev || fstat.ino !== stat.ino)) {
      throw new HomePointerError('symlink');
    }
    if (platform !== 'win32') {
      const uid = typeof process.getuid === 'function' ? BigInt(process.getuid()) : undefined;
      if (uid !== undefined && fstat.uid !== uid) throw new HomePointerError('permissions');
      if ((fstat.mode & 0o022n) !== 0n) throw new HomePointerError('permissions');
    }
    const buf = Buffer.alloc(MAX_POINTER_BYTES + 1);
    let total = 0;
    while (total < buf.length) {
      const n = readSync(fd, buf, total, buf.length - total, null);
      if (n === 0) break;
      total += n;
    }
    if (total > MAX_POINTER_BYTES) throw new HomePointerError('oversized');
    bytes = buf.subarray(0, total);
  } catch (error) {
    if (error instanceof HomePointerError) throw error;
    throw new HomePointerError('io');
  } finally {
    try { closeSync(fd); } catch { /* never mask structured errors or valid results */ }
  }

  // Reject UTF-8 BOM explicitly before decoding.
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    throw new HomePointerError('corrupt');
  }
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new HomePointerError('corrupt');
  }
  if (text.startsWith('\uFEFF')) throw new HomePointerError('corrupt');

  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch {
    throw new HomePointerError('corrupt');
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new HomePointerError('corrupt');
  }
  const keys = Object.keys(parsed).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (keys.length !== 2 || keys[0] !== 'home' || keys[1] !== 'version') {
    throw new HomePointerError('corrupt');
  }
  const record = parsed as { version: unknown; home: unknown };
  if (record.version !== 1) throw new HomePointerError('corrupt');
  const validHome = validateHomePath(record.home, platform);
  if (validHome === undefined) throw new HomePointerError('corrupt');
  return validHome;
}

export type PointerInspection =
  | { status: 'missing' }
  | { status: 'valid'; home: string }
  | { status: 'invalid'; reason: HomePointerError['reason']; replaceable: boolean };

/** Non-throwing inspection for wizard startup so Step 2 can offer repair on a corrupt regular file and refuse symlinks. */
export function inspectHomePointer(
  env: Readonly<Record<string, string | undefined>> = process.env,
  platform: string = process.platform,
): PointerInspection {
  try {
    const home = readHomePointer(env, platform);
    return home === undefined ? { status: 'missing' } : { status: 'valid', home };
  } catch (error) {
    if (error instanceof HomePointerError) {
      const replaceable = error.reason === 'corrupt' || error.reason === 'oversized' || error.reason === 'permissions';
      return { status: 'invalid', reason: error.reason, replaceable };
    }
    return { status: 'invalid', reason: 'io', replaceable: false };
  }
}

function syncDirBestEffort(dir: string, platform: string): void {
  if (platform === 'win32') return;
  try {
    const fd = openSync(dir, constants.O_RDONLY);
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  } catch {
    // Best effort on POSIX filesystems that reject directory fsync.
  }
}

/**
 * Atomically write the pointer file (same-directory temp file `wx` 0600, fsync, rename).
 * Refuses symlinks and non-regular files always. Refuses replacing an existing invalid regular file unless
 * `replaceInvalidRegular` is true.
 */
export function writeHomePointer(
  home: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
  platform: string = process.platform,
  options: { replaceInvalidRegular?: boolean } = {},
): void {
  const validHome = validateHomePath(home, platform);
  if (validHome === undefined) throw new HomePointerError('corrupt');

  const file = pointerPath(env, platform);
  const existing = inspectHomePointer(env, platform);
  if (existing.status === 'invalid') {
    if (!existing.replaceable || options.replaceInvalidRegular !== true) {
      throw new HomePointerError(existing.reason);
    }
  }

  // Re-check target entry directly with lstat right before write so a symlink is never overwritten.
  try {
    const stat = lstatSync(file);
    if (stat.isSymbolicLink()) throw new HomePointerError('symlink');
    if (!stat.isFile()) throw new HomePointerError('not-regular');
  } catch (error) {
    if (error instanceof HomePointerError) throw error;
    if (errnoOf(error) !== 'ENOENT') throw new HomePointerError('io');
  }

  const dir = dirname(file);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const temp = join(dir, `.home-${randomBytes(8).toString('hex')}.tmp`);
  const payload = Buffer.from(JSON.stringify({ version: 1, home: validHome }) + '\n', 'utf8');
  let fd: number | undefined;
  try {
    fd = openSync(temp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
    for (let offset = 0; offset < payload.length;) {
      const n = writeSync(fd, payload, offset, payload.length - offset);
      if (n === 0) throw new HomePointerError('io');
      offset += n;
    }
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    renameSync(temp, file);
    syncDirBestEffort(dir, platform);
  } catch (error) {
    if (fd !== undefined) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
    try { unlinkSync(temp); } catch { /* ignore */ }
    if (error instanceof HomePointerError) throw error;
    throw new HomePointerError('io');
  }
}
