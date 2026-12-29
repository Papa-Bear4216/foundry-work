/**
 * Cloud-sync folder detection (ruling W9, Step 2).
 *
 * Warning only, never a refusal: checks both the chosen path and the realpath of its nearest existing ancestor
 * (to catch junctions and symlinks pointing into a synced folder). Pure function with injectable realpath resolver
 * for deterministic unit tests on any OS.
 */
import { existsSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { posix, win32 } from 'node:path';
import process from 'node:process';

export type CloudSyncProvider =
  | 'OneDrive'
  | 'Dropbox'
  | 'Google Drive'
  | 'iCloud'
  | 'Box'
  | 'pCloud'
  | 'MEGA';

const ONEDRIVE_SEGMENT = /^onedrive( - .+)?$/iu;
const DROPBOX_SEGMENT = /^dropbox( \(.+\))?$/iu;
const GOOGLE_DRIVE_SEGMENTS = new Set(['google drive', 'googledrive', 'my drive', 'shared drives']);
const ICLOUD_SEGMENTS = new Set(['iclouddrive', 'icloud drive']);
const BOX_SEGMENTS = new Set(['box', 'box sync']);
const PCLOUD_SEGMENTS = new Set(['pcloud', 'pclouddrive', 'pcloud drive']);
const MEGA_SEGMENTS = new Set(['mega', 'megasync']);
const WINDOWS_DRIVE = /^[A-Za-z]:\\/u;

function resolveNearestRealpath(targetPath: string, platform: string): string | undefined {
  const pathLib = platform === 'win32' ? win32 : posix;
  // Walk ancestors without lexical normalization first so POSIX symlink + `..` traversal preserves OS semantics.
  let current = targetPath;
  const tail: string[] = [];
  for (;;) {
    try {
      if (existsSync(current)) {
        const real = realpathSync.native(current);
        return tail.length > 0 ? pathLib.join(real, ...tail.reverse()) : real;
      }
    } catch {
      return undefined;
    }
    const parent = pathLib.dirname(current);
    if (parent === current) return undefined;
    tail.push(pathLib.basename(current));
    current = parent;
  }
}

function isInsideWindows(target: string, base: string): boolean {
  const rel = win32.relative(base.toLowerCase(), target.toLowerCase());
  return rel === '' || (rel !== '..' && !rel.startsWith('..\\') && !win32.isAbsolute(rel));
}

function segmentsOf(value: string, platform: string): { root: string; segments: string[] } {
  const pathLib = platform === 'win32' ? win32 : posix;
  const normalized = pathLib.normalize(value);
  const root = pathLib.parse(normalized).root;
  const rest = normalized.slice(root.length);
  const sep = platform === 'win32' ? '\\' : '/';
  const segments = rest.split(sep).filter(part => part.length > 0);
  return { root, segments };
}

function userHomeRootAndSegments(
  env: Readonly<Record<string, string | undefined>>,
  platform: string,
): { root: string; segments: string[] } | undefined {
  const raw = platform === 'win32'
    ? (env.USERPROFILE && WINDOWS_DRIVE.test(env.USERPROFILE) ? env.USERPROFILE : homedir())
    : (env.HOME && env.HOME.startsWith('/') ? env.HOME : homedir());
  if (!raw) return undefined;
  const parsed = segmentsOf(raw, platform);
  return {
    root: platform === 'win32' ? parsed.root.toLowerCase() : parsed.root,
    segments: parsed.segments.map(s => (platform === 'win32' ? s.toLowerCase() : s)),
  };
}

function matchPath(
  candidate: string,
  env: Readonly<Record<string, string | undefined>>,
  platform: string,
): CloudSyncProvider | null {
  // 1. Windows env check for OneDrive roots (case-insensitive path.relative containment; ignore empty/relative/root).
  if (platform === 'win32') {
    for (const key of ['OneDrive', 'OneDriveCommercial', 'OneDriveConsumer'] as const) {
      const value = env[key];
      if (typeof value !== 'string' || value.length === 0 || value.startsWith('\\\\') || !WINDOWS_DRIVE.test(value)) {
        continue;
      }
      const norm = win32.normalize(value);
      if (win32.parse(norm).root === norm) continue;
      if (isInsideWindows(candidate, norm)) return 'OneDrive';
    }
  }

  // 2. Whole path segments, case-insensitive, both platforms.
  const { root, segments } = segmentsOf(candidate, platform);
  const normRoot = platform === 'win32' ? root.toLowerCase() : root;
  const homeInfo = userHomeRootAndSegments(env, platform);
  const underHomePrefix = homeInfo !== undefined
    && homeInfo.root === normRoot
    && segments.length > homeInfo.segments.length
    && homeInfo.segments.every((seg, i) => (platform === 'win32' ? segments[i]!.toLowerCase() === seg : segments[i] === seg));

  for (let i = 0; i < segments.length; i++) {
    const rawSeg = segments[i]!;
    const seg = rawSeg.toLowerCase();
    if (ONEDRIVE_SEGMENT.test(rawSeg)) return 'OneDrive';
    if (DROPBOX_SEGMENT.test(rawSeg)) return 'Dropbox';
    if (GOOGLE_DRIVE_SEGMENTS.has(seg)) return 'Google Drive';
    if (ICLOUD_SEGMENTS.has(seg)) return 'iCloud';
    if (PCLOUD_SEGMENTS.has(seg)) return 'pCloud';
    const directlyUnderRootOrHome = i === 0 || (underHomePrefix && i === homeInfo.segments.length);
    if (directlyUnderRootOrHome && BOX_SEGMENTS.has(seg)) return 'Box';
    if (directlyUnderRootOrHome && MEGA_SEGMENTS.has(seg)) return 'MEGA';
  }
  return null;
}

/**
 * Pure cloud-sync warning detector (ruling W9). Returns the provider name or `null`.
 * Checks both `targetPath` and the realpath of its nearest existing ancestor.
 */
export function detectCloudSync(
  targetPath: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
  platform: string = process.platform,
  resolveReal: (p: string, plat: string) => string | undefined = resolveNearestRealpath,
): CloudSyncProvider | null {
  if (typeof targetPath !== 'string' || targetPath.length === 0) return null;
  const direct = matchPath(targetPath, env, platform);
  if (direct !== null) return direct;
  const resolved = resolveReal(targetPath, platform);
  if (resolved !== undefined && resolved !== targetPath) {
    return matchPath(resolved, env, platform);
  }
  return null;
}

export function cloudSyncWarningText(provider: CloudSyncProvider): string {
  return `This folder looks like it is synced by ${provider}. Syncing a live vault can corrupt it or create `
    + 'conflicting copies. A local folder is safer.';
}
