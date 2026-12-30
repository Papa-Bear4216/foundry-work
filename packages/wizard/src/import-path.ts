/**
 * Server-side archive path validation for Wizard Step 6 (A-64 §5).
 *
 * - Rejects control characters (including NUL, CR, LF, TAB) BEFORE trimming.
 * - Trims spaces and strips ONE matching pair of surrounding quotes (`"..."` or `'...'`,
 *   as added by Windows Explorer's "Copy as path").
 * - Rejects empty, relative, drive-relative, UNC (`\\server\share`, `/\...`, `//...`),
 *   `\\?\`, and `\\.\` paths BEFORE any filesystem call, and re-validates after `realpathSync`
 *   so local symlinks pointing to UNC targets are also refused.
 * - Verifies the path exists and is a directory or supported `.zip` archive, returns the
 *   verified canonical path, and refuses if it lies inside the Foundry home/vault or contains it
 *   (including tricky names like `..backup`).
 * - Bounds directory scanning (<= 256 entries, non-following `lstatSync`) so large directories
 *   or symlinked entries never block the wizard event loop or follow unverified targets.
 */
import { type Stats, lstatSync, opendirSync, realpathSync, statfsSync } from 'node:fs';
import { basename, dirname, extname, join, posix, win32 } from 'node:path';
import process from 'node:process';

export interface ImportPathCheck {
  readonly ok: boolean;
  readonly path?: string;
  readonly kind?: 'file' | 'directory';
  readonly warnings: readonly string[];
  readonly error?: string;
}

const MAX_IMPORT_PATH_LEN = 4096;
const MAX_SCAN_ENTRIES = 256;
/** Multi-part Takeout naming: `<prefix>-001.zip` (3+ digits before `.zip`). */
const NUMBERED_PART = /^(.+)-(\d{3,})\.zip$/iu;

/** Trim ASCII spaces (linear-time) and strip at most ONE matching pair of surrounding quotes. */
function trimAsciiSpaces(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && text.charCodeAt(start) === 0x20) start++;
  while (end > start && text.charCodeAt(end - 1) === 0x20) end--;
  return text.slice(start, end);
}

export function stripOuterQuotes(raw: string): string {
  const trimmed = trimAsciiSpaces(raw);
  if (trimmed.length >= 2) {
    const first = trimmed[0];
    const last = trimmed[trimmed.length - 1];
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return trimAsciiSpaces(trimmed.slice(1, -1));
    }
  }
  return trimmed;
}

/** Validate syntax of an absolute local archive path BEFORE any filesystem call. */
export function validateRawImportPath(raw: string, platform: string = process.platform): string | undefined {
  // Bound raw length and reject control characters BEFORE trimming.
  if (raw.length === 0 || raw.length > MAX_IMPORT_PATH_LEN + 64) return undefined;
  if (/[\u0000-\u001f\u007f]/u.test(raw)) return undefined;
  const cleaned = stripOuterQuotes(raw);
  if (cleaned.length === 0 || cleaned.length > MAX_IMPORT_PATH_LEN) return undefined;
  if (platform === 'win32') {
    if (/^[/\\]{2}/u.test(cleaned)) return undefined;
    if (!/^[A-Za-z]:[/\\]/u.test(cleaned)) return undefined;
    const normalized = win32.normalize(cleaned.replaceAll('/', '\\'));
    if (!/^[A-Za-z]:\\/u.test(normalized)) return undefined;
    const parsed = win32.parse(normalized);
    if (normalized === parsed.root) return undefined;
    return normalized;
  }
  if (!cleaned.startsWith('/')) return undefined;
  if (cleaned.startsWith('//')) return undefined;
  const normalized = posix.normalize(cleaned);
  if (normalized === '/') return undefined;
  return normalized;
}

/** Validate a canonical path returned by realpathSync (no trimming/quote-stripping). */
function isSafeLocalCanonicalPath(candidate: string, platform: string): boolean {
  if (/[\u0000-\u001f\u007f]/u.test(candidate)) return false;
  if (candidate.length === 0 || candidate.length > MAX_IMPORT_PATH_LEN) return false;
  if (platform === 'win32') {
    if (/^[/\\]{2}/u.test(candidate)) return false;
    if (!/^[A-Za-z]:\\/u.test(candidate)) return false;
    return candidate !== win32.parse(candidate).root;
  }
  return candidate.startsWith('/') && !candidate.startsWith('//') && candidate !== '/';
}

/**
 * Walk every path segment from root to `normalized` with non-following `lstatSync` BEFORE any
 * symlink-following call. Rejects symlinks/reparse points so a local link to a UNC share cannot
 * initiate Windows SMB/NTLM network traffic or bypass local-path / extension validation.
 */
function inspectNoSymlinkPath(normalized: string, platform: string): { ok: true; st: Stats } | { ok: false; reason: 'not_found' | 'symlink' } {
  const pathMod = platform === 'win32' ? win32 : posix;
  const sep = platform === 'win32' ? '\\' : '/';
  const parsed = pathMod.parse(normalized);
  const rest = normalized.slice(parsed.root.length);
  const segments = rest.split(sep).filter(Boolean);
  let current = parsed.root;
  let lastStat: Stats | undefined;
  for (const segment of segments) {
    current = pathMod.join(current, segment);
    let st: Stats;
    try {
      st = lstatSync(current);
    } catch {
      return { ok: false, reason: 'not_found' };
    }
    if (st.isSymbolicLink()) return { ok: false, reason: 'symlink' };
    lastStat = st;
  }
  if (lastStat === undefined) return { ok: false, reason: 'not_found' };
  return { ok: true, st: lastStat };
}

/** True iff `child` is the same path as `parent` or strictly inside `parent` (safe for `..backup` names). */
function sameOrInside(parent: string, child: string, platform: string): boolean {
  const pathMod = platform === 'win32' ? win32 : posix;
  const sep = platform === 'win32' ? '\\' : '/';
  const p = platform === 'win32' ? parent.toLowerCase() : parent;
  const c = platform === 'win32' ? child.toLowerCase() : child;
  const rel = pathMod.relative(p, c);
  if (rel === '') return true;
  if (rel === '..' || rel.startsWith(`..${sep}`) || pathMod.isAbsolute(rel)) return false;
  return true;
}

function scanNumberedSiblings(filePath: string): { count: number; totalBytes: number } {
  const name = basename(filePath);
  const match = NUMBERED_PART.exec(name);
  if (!match) return { count: 0, totalBytes: 0 };
  const prefix = match[1]!.toLowerCase();
  const dir = dirname(filePath);
  let count = 0;
  let totalBytes = 0;
  try {
    const handle = opendirSync(dir);
    try {
      for (let i = 0; i < MAX_SCAN_ENTRIES; i++) {
        const dirent = handle.readSync();
        if (dirent === null) break;
        const sibling = NUMBERED_PART.exec(dirent.name);
        if (!sibling || sibling[1]!.toLowerCase() !== prefix) continue;
        try {
          const st = lstatSync(join(dir, dirent.name));
          if (!st.isSymbolicLink() && st.isFile()) {
            count++;
            totalBytes += st.size;
          }
        } catch {
          // Best effort for warning only.
        }
      }
    } finally {
      handle.closeSync();
    }
  } catch {
    return { count: 0, totalBytes: 0 };
  }
  return { count, totalBytes };
}

function directoryArchiveSize(dirPath: string): number {
  let total = 0;
  try {
    const handle = opendirSync(dirPath);
    try {
      for (let i = 0; i < MAX_SCAN_ENTRIES; i++) {
        const dirent = handle.readSync();
        if (dirent === null) break;
        if (extname(dirent.name).toLowerCase() !== '.zip') continue;
        try {
          // Non-following lstatSync so symlinked .zip entries never traverse to vault or network targets.
          const st = lstatSync(join(dirPath, dirent.name));
          if (!st.isSymbolicLink() && st.isFile()) total += st.size;
        } catch {
          // Ignore unreadable entries; CLI remains authoritative.
        }
      }
    } finally {
      handle.closeSync();
    }
  } catch {
    return 0;
  }
  return total;
}

/**
 * Validate a pasted archive file or folder path server-side (A-64 §5).
 * Returns the verified canonical path on success; never enumerates unrelated folders.
 */
export function checkImportPath(
  rawPath: string,
  vaultHome: string,
  platform: string = process.platform,
): ImportPathCheck {
  const cleaned = validateRawImportPath(rawPath, platform);
  if (cleaned === undefined) {
    return {
      ok: false,
      warnings: [],
      error: 'Enter a full local path to a .zip file or a folder containing your Takeout archive parts (network paths and relative paths are not allowed).',
    };
  }

  const inspected = inspectNoSymlinkPath(cleaned, platform);
  if (!inspected.ok) {
    return {
      ok: false,
      warnings: [],
      error: inspected.reason === 'symlink'
        ? 'Symbolic links are not accepted for archive paths. Enter the direct local path to the archive.'
        : 'That file or folder could not be found. Check the path and try again.',
    };
  }

  const st = inspected.st;
  const isDir = st.isDirectory();
  const isFile = st.isFile();
  if (!isDir && !isFile) {
    return {
      ok: false,
      warnings: [],
      error: 'Choose a regular .zip archive file or a folder containing .zip archive parts.',
    };
  }
  if (isFile && extname(cleaned).toLowerCase() !== '.zip') {
    return {
      ok: false,
      warnings: [],
      error: 'Supported Takeout archives must be .zip files (or a folder containing .zip parts).',
    };
  }

  let realHome: string;
  try {
    realHome = realpathSync(vaultHome);
  } catch {
    return {
      ok: false,
      warnings: [],
      error: 'Could not verify the vault location.',
    };
  }

  // Every segment of `cleaned` was verified non-symlink via lstatSync; compare directly without following links.
  if (!isSafeLocalCanonicalPath(cleaned, platform)) {
    return {
      ok: false,
      warnings: [],
      error: 'The archive path resolves outside local storage and cannot be used.',
    };
  }

  if (sameOrInside(realHome, cleaned, platform) || sameOrInside(cleaned, realHome, platform)) {
    return {
      ok: false,
      warnings: [],
      error: 'The archive path cannot be inside your BackThought vault folder or contain it.',
    };
  }

  const warnings: string[] = [];
  let estimatedBytes = isFile ? st.size : directoryArchiveSize(cleaned);
  if (isFile) {
    const siblings = scanNumberedSiblings(cleaned);
    if (siblings.count > 1) {
      warnings.push(
        `Found ${siblings.count} numbered parts in this folder. Importing the first part or the whole folder brings in all parts together.`,
      );
      if (siblings.totalBytes > estimatedBytes) estimatedBytes = siblings.totalBytes;
    }
  }

  if (estimatedBytes > 0) {
    try {
      const fsStats = statfsSync(realHome);
      const freeBytes = Number(fsStats.bavail) * Number(fsStats.bsize);
      if (Number.isFinite(freeBytes) && freeBytes < estimatedBytes * 2) {
        warnings.push(
          'Free disk space on your BackThought drive is low compared to this archive. Free up space before importing large archives.',
        );
      }
    } catch {
      // statfsSync is best-effort for warning only.
    }
  }

  return {
    ok: true,
    path: cleaned,
    kind: isDir ? 'directory' : 'file',
    warnings,
  };
}
