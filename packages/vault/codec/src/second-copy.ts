/**
 * Mode B second copy: an offline drive that is writable only during a vault session (Architecture 8.1, 8.2; Product 8).
 *
 * Session steps (Architecture 8.1), in two phases (P-3 fix round 1, ruling R18-2):
 *
 * Phase 1, keyless and read-only (nothing on the drive or the working device is written, no lock is taken):
 *  1. Detect the target folder, refuse a file system with a 4 GiB file limit (FAT), read VAULT.json and refuse a
 *     different vault, and read `COPY.json`: its `copy_id` must be the selected record's (`COPY_MISMATCH`, R18-3).
 *  2. Check the type of every root and keyring entry (a link is refused), bound every read of a drive file, and
 *     verify every manifest, signature, file hash and the whole chain without any secret. When `SESSION.json` (an
 *     interrupted session, R19-2) exists, every segment folder after the head it names is uncommitted: those folders
 *     are only type-checked, never read, and the committed chain must end at that head. R20-1: when `HEAD.json`
 *     names a later segment (a stop after the head was published), that head ends the committed chain instead and
 *     must verify as its exact end; only the folders after it are uncommitted. Without `SESSION.json`, a trailing
 *     segment folder without a manifest (an interrupted session of an earlier version) is left out of this check.
 *  3. Compare the drive's verified chain with the head recorded on the working device for this copy, and with the
 *     working vault's own chain. Older than recorded: `ROLLBACK_DETECTED`. A different manifest hash at the same
 *     segment number: `TAMPER_DETECTED`. Only after this comparison is `HEAD.json` (a convenience copy that is never
 *     trusted) classified: it must name a verified chain position at or after the recorded head.
 *
 * Phase 2, after phase 1 passed (R19-7): a write-access check that writes nothing, the drive's writer lock, a
 * re-check that the drive did not change, the writability probe (a hardware write-protect switch still on is
 * reported as `WRITE_PROTECTED`), then recovery of an interrupted session: its uncommitted segment folders are
 * removed, a pending head is discarded, and every committed segment (recorded ones included) is made read-only
 * again, durably, and checked. `HEAD.json` is not written here.
 *  4. Close the open segment on the working device (`seal`), then write `SESSION.json` (the session's durable
 *     "in progress" state: the verified head it starts from), unless the interrupted session's one is still there.
 *  5. Copy each missing segment in order: stream files first, then `MANIFEST.sig`, then `MANIFEST.json` through a
 *     pending name and a rename, with fsync of every file and (on POSIX) of the segment folder and `segments/`.
 *  6. Re-read every copied segment from the drive: exact file names, the manifest hash, every stream hash; the chain
 *     head is derived from those bytes.
 *  7. Mark the copied segments read-only and check them, write `keyring/keyring.json` (temp file, fsync, rename)
 *     and read it back, write `HEAD.json` (also when no segment was copied and it was behind), and only then remove
 *     `SESSION.json`. R20-1: on POSIX every segment whose modes were set or checked in this session (phase 2
 *     included) and the keyring file and folder are synced before the head, whether or not this session changed
 *     them.
 *  8. and 9. are done by the caller with the returned result: append `copy.sealed`, record the new head on the
 *     working device, and print the anchor.
 *
 * The working-device register is a projection of the `copy.registered` and `copy.sealed` events (R18-2): a missing,
 * unreadable or flagged register is rebuilt from a keyed replay, never silently treated as empty.
 *
 * The chain is only tamper-evident (Architecture 8.2): it shows a change, it cannot stop one; an exact copy of a
 * drive cannot be told from the original, and an out-of-date recorded head cannot reveal the loss of segments
 * written after it.
 */
import { Buffer } from 'node:buffer';
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import {
  accessSync, chmodSync, closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync,
  opendirSync, readSync, realpathSync, rmdirSync, statfsSync, statSync, unlinkSync, writeSync,
} from 'node:fs';
import { dirname, join, posix, resolve, win32 } from 'node:path';
import type { PlatformPath } from 'node:path';
import { platform as hostPlatform } from 'node:process';
import { canonical, check, hex, integer, object, parseCanonical, sha256, timestamp, VaultFormatError } from './bytes.ts';
import type { Json } from './bytes.ts';
import { chainAnchor } from './anchor.ts';
import { collectionKeyId } from './collection-keys.ts';
import type { Unlock } from './keyring.ts';
import { acquireWriterLock, renameWithRetry, syncDirectory } from './keyring-file.ts';
import { LockOrderError, rankedLock } from './lock-order.ts';
import { checkManifestLink, checkManifestRecords, decodeManifest, GENESIS_HASH } from './manifest.ts';
import type { ChainPosition, ManifestFile } from './manifest.ts';
import { StreamScanner } from './record-file.ts';
import type { UnlockedKeyring } from './record-file.ts';
import {
  checkRootInventory, COPY_IDENTITY, COPY_IDENTITY_PENDING, COPY_SESSION, COPY_SESSION_PENDING, HEAD, HEAD_PENDING,
  headMatches, LOCK, makeReadOnly,
  MANIFEST, MANIFEST_PENDING, MAX_MANIFEST_BYTES, metadata, parseHead, publishHead, readDocument, readHead, scanOpen, scanSealed, scanStreams,
  segmentName, SIGNATURE, statIfPresent, streamNames, VAULT_METADATA, writePending,
} from './vault-directory.ts';
import type { VaultAnchor, VaultMetadata } from './vault-directory.ts';
import { openVaultReplay } from './vault-replay.ts';
import type { SecondCopyRead } from './vault-replay.ts';
import { initializeVaultLocked, VaultWriter } from './vault-writer.ts';
import {
  isValidLocalWindowsPath, resolveWindowsVolume, windowsDiskRelation,
} from './windows-volume.ts';
import type { WindowsStorageSnapshot } from './windows-volume.ts';

export type SecondCopyErrorCode =
  | 'FILESYSTEM_UNSUPPORTED' | 'WRITE_PROTECTED' | 'ROLLBACK_DETECTED' | 'TAMPER_DETECTED' | 'VAULT_MISMATCH'
  | 'NOT_A_COPY' | 'TARGET_NOT_EMPTY' | 'TARGET_UNSUITABLE' | 'COPY_BUSY' | 'COPY_VERIFY_FAILED'
  | 'WORKING_VAULT_DAMAGED' | 'OUTPUT_EXISTS' | 'REGISTER' | 'COPY_UNKNOWN' | 'COPY_AMBIGUOUS' | 'INVALID_LABEL' | 'INVALID_CADENCE'
  | 'SCHEDULER_UNSUPPORTED' | 'SCHEDULER_FAILED' | 'ISO_TOO_MANY_EXTENTS' | 'COPY_MISMATCH' | 'OUTPUT_UNSUITABLE'
  | 'KEYRING_INVALID' | 'COPY_UNVERIFIABLE';

/** A typed second-copy failure. `reason` is a fixed token (never a path or user text). */
export class SecondCopyError extends Error {
  readonly code: SecondCopyErrorCode;
  readonly reason: string | undefined;

  constructor(code: SecondCopyErrorCode, reason?: string) {
    super(reason === undefined ? code : `${code}: ${reason}`);
    this.name = 'SecondCopyError';
    this.code = code;
    this.reason = reason;
  }
}

function errorCode(error: unknown): string | undefined {
  return (error as { code?: unknown } | null)?.code as string | undefined;
}

function nowStamp(now: Date): string {
  const text = now.toISOString().replace(/\.\d{3}Z$/u, 'Z');
  timestamp(text);
  return text;
}

/**
 * P-3c A2 (A-46): an error the OS reported for a read (EACCES, EIO, ...): it carries a string `code` and is neither a
 * format fault nor one of this module's own refusals.
 */
function osReadError(error: unknown): boolean {
  return !(error instanceof VaultFormatError) && !(error instanceof SecondCopyError) && typeof errorCode(error) === 'string';
}

const READ_ONLY_CODES = ['EROFS', 'EACCES', 'EPERM'];

/** Run `work`; a write refused by the medium or its permissions becomes `WRITE_PROTECTED`. */
function writeProtected<T>(work: () => T): T {
  try {
    return work();
  } catch (error) {
    if (READ_ONLY_CODES.includes(errorCode(error) ?? '')) throw new SecondCopyError('WRITE_PROTECTED');
    throw error;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// External commands (fsutil, schtasks, systemctl, crontab, notify-send): always explicit arguments, never a shell.

export interface CommandResult {
  status: number | null;
  stdout: string;
  stderr: string;
  /**
   * A spawn failure's errno code when the program did not run: `ENOENT` for a missing program, `ETIMEDOUT` for the
   * runner's timeout (finding 48). Absent when the program ran.
   */
  errorCode?: string;
}

export type CommandRunner = (command: string, args: readonly string[], input?: string) => CommandResult;

/** Runs a program with `shell: false`. A program that cannot be started gives status `null` and its errno code. */
export const defaultRunner: CommandRunner = (command, args, input) => {
  const result = spawnSync(command, args, {
    shell: false, encoding: 'utf8', windowsHide: true, timeout: 30_000, ...(input === undefined ? {} : { input }),
  });
  if (result.error) {
    const code = (result.error as { code?: unknown }).code;
    return { status: null, stdout: '', stderr: '', ...(typeof code === 'string' ? { errorCode: code } : {}) };
  }
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
};

// ---------------------------------------------------------------------------------------------------------------
// Step 1: the file system.

export interface FileSystemReport {
  /** Lowercase file-system name, or undefined when it could not be detected. */
  type: string | undefined;
  method: 'statfs' | 'mountinfo' | 'storage-cim' | 'fsutil' | 'injected' | 'none';
}

export type FileSystemProbe = (path: string) => FileSystemReport;

let fatCache: ReadonlySet<string> | undefined;
/** File systems with a 4 GiB file-size limit (every FAT variant). Built on first use (R18-8 D2). */
export function fatFileSystems(): ReadonlySet<string> {
  return fatCache ??= new Set(['vfat', 'msdos', 'fat', 'fat12', 'fat16', 'fat32', 'umsdos', 'uvfat']);
}

let magicCache: ReadonlyMap<number, string> | undefined;
/** Linux `statfs` magic numbers (`linux/magic.h`). vfat and msdos share `MSDOS_SUPER_MAGIC`. Built on first use. */
function linuxMagic(): ReadonlyMap<number, string> {
  return magicCache ??= new Map([
    [0x4d44, 'vfat'], [0x2011bab0, 'exfat'], [0xef53, 'ext4'], [0x5346544e, 'ntfs3'], [0x9123683e, 'btrfs'],
    [0x58465342, 'xfs'], [0x01021994, 'tmpfs'], [0xf2f52010, 'f2fs'], [0x2fc12fc1, 'zfs'], [0xca451a4e, 'bcachefs'],
    [0x6969, 'nfs'], [0xff534d42, 'cifs'], [0xfe534d42, 'smb2'], [0x794c7630, 'overlay'], [0x15013346, 'udf'],
    [0x9660, 'iso9660'], [0x3153464a, 'jfs'], [0x52654973, 'reiserfs'],
  ]);
}

function unescapeMount(value: string): string {
  return value.replace(/\\([0-7]{3})/gu, (_, octal: string) => String.fromCharCode(Number.parseInt(octal, 8)));
}

/** The fstype of the longest mount point that holds `path`, from `/proc/self/mountinfo`. */
export function mountInfoType(path: string, mountinfo: string): string | undefined {
  let best: { point: string; type: string } | undefined;
  for (const line of mountinfo.split('\n')) {
    const separator = line.indexOf(' - ');
    if (separator < 0) continue;
    const fields = line.slice(0, separator).split(' ');
    const type = line.slice(separator + 3).split(' ')[0];
    const point = fields[4] === undefined ? undefined : unescapeMount(fields[4]);
    if (!point || !type) continue;
    const inside = point === '/' || path === point || path.startsWith(point.endsWith('/') ? point : point + '/');
    if (inside && (!best || point.length > best.point.length)) best = { point, type };
  }
  return best?.type.toLowerCase();
}

/**
 * The file-system name from `fsutil fsinfo volumeinfo` output, read by its exact key `File System Name` (R18-5).
 * A value under any other key (for example a volume label that reads "NTFS") is never used. Localized output has
 * another key, so the type is unknown there and the caller warns instead of claiming the drive is safe (A-44).
 */
export function fsutilType(output: string): string | undefined {
  for (const line of output.split(/\r?\n/u)) {
    const colon = line.indexOf(':');
    if (colon < 0 || line.slice(0, colon).trim() !== 'File System Name') continue;
    const value = line.slice(colon + 1).trim();
    return value === '' ? undefined : value.toLowerCase();
  }
  return undefined;
}

/** Detect the file system that holds `path` (an existing or prospective path). Never throws for an undetectable type. */
export function probeFileSystem(
  path: string,
  {
    platform = hostPlatform,
    run,
    env,
    snapshot,
    resolveRealPath,
  }: {
    platform?: string;
    run?: CommandRunner;
    env?: Readonly<Record<string, string | undefined>>;
    snapshot?: WindowsStorageSnapshot;
    resolveRealPath?: boolean;
  } = {},
): FileSystemReport {
  if (platform === 'win32') {
    const match = resolveWindowsVolume(path, {
      ...(run !== undefined ? { run } : {}),
      ...(env !== undefined ? { env } : {}),
      ...(snapshot !== undefined ? { snapshot } : {}),
      resolveRealPath: resolveRealPath ?? (platform === hostPlatform),
    });
    return { type: match?.fileSystem, method: match?.fileSystem ? 'storage-cim' : 'none' };
  }
  if (platform === 'linux') {
    let magic: string | undefined;
    try {
      magic = linuxMagic().get(statfsSync(path).type >>> 0);
    } catch {
      magic = undefined;
    }
    if (magic) return { type: magic, method: 'statfs' };
    try {
      const type = mountInfoType(realpathSync(path), readFileSync('/proc/self/mountinfo', 'utf8'));
      return { type, method: type ? 'mountinfo' : 'none' };
    } catch {
      return { type: undefined, method: 'none' };
    }
  }
  return { type: undefined, method: 'none' };
}

/** Refuse FAT (4 GiB file limit, Architecture 4.1 and A-20). An undetected type is allowed and reported. */
export function checkFileSystem(report: FileSystemReport): FileSystemReport {
  if (report.type !== undefined && fatFileSystems().has(report.type)) throw new SecondCopyError('FILESYSTEM_UNSUPPORTED', 'fat');
  return report;
}

// ---------------------------------------------------------------------------------------------------------------
// Product 5 step 4: both copies on one physical disk.

export type DiskRelation = 'same-volume' | 'same-disk' | 'different-disk' | 'unknown';

function linuxDisk(dev: bigint): string | undefined {
  const major = ((dev >> 8n) & 0xfffn) | ((dev >> 32n) & ~0xfffn);
  const minor = (dev & 0xffn) | ((dev >> 12n) & ~0xffn);
  try {
    const device = realpathSync(`/sys/dev/block/${major}:${minor}`);
    return statIfPresent(join(device, 'partition')) ? dirname(device) : device;
  } catch {
    return undefined;
  }
}

export interface DiskRelationOptions {
  platform?: string;
  run?: CommandRunner;
  env?: Readonly<Record<string, string | undefined>>;
  snapshot?: WindowsStorageSnapshot;
  resolveRealPath?: boolean;
}

/**
 * Whether two paths are on the same volume or physical disk, where the platform tells (A-65).
 * Equal device numbers mean one volume on both platforms. On Linux the partition's parent block
 * device names the disk; on Windows the shared CIM storage resolver compares `DiskNumber` and
 * returns `'different-disk'` only when both disks are verified physical hardware.
 */
export function diskRelation(a: string, b: string, platformOrOptions: string | DiskRelationOptions = hostPlatform): DiskRelation {
  const options: DiskRelationOptions = typeof platformOrOptions === 'string'
    ? { platform: platformOrOptions }
    : platformOrOptions;
  const platform = options.platform ?? hostPlatform;
  if (platform === 'win32') {
    if (!isValidLocalWindowsPath(a) || !isValidLocalWindowsPath(b)) return 'unknown';
    const rel = windowsDiskRelation(a, b, {
      ...(options.run !== undefined ? { run: options.run } : {}),
      ...(options.env !== undefined ? { env: options.env } : {}),
      ...(options.snapshot !== undefined ? { snapshot: options.snapshot } : {}),
      resolveRealPath: options.resolveRealPath ?? (platform === hostPlatform),
    });
    if (rel === 'same-disk' && options.run === undefined && options.snapshot === undefined && platform === hostPlatform) {
      try {
        const devA = statSync(nearestExisting(a), { bigint: true }).dev;
        const devB = statSync(nearestExisting(b), { bigint: true }).dev;
        if (devA === devB) return 'same-volume';
      } catch {
        // Keep 'same-disk' from CIM if statSync cannot read an ancestor.
      }
    }
    return rel;
  }
  let devA: bigint;
  let devB: bigint;
  try {
    devA = statSync(nearestExisting(a), { bigint: true }).dev;
    devB = statSync(nearestExisting(b), { bigint: true }).dev;
  } catch {
    return 'unknown';
  }
  if (devA === devB) return 'same-volume';
  if (platform !== 'linux') return 'unknown';
  const diskA = linuxDisk(devA);
  const diskB = linuxDisk(devB);
  if (!diskA || !diskB) return 'unknown';
  return diskA === diskB ? 'same-disk' : 'different-disk';
}

// ---------------------------------------------------------------------------------------------------------------
// Bounded reads of files that may come from an untrusted drive.

// P-4a fix r2 (m5): defined beside `scanSealed`, which an in-place read bounds with it; re-exported unchanged.
export { MAX_MANIFEST_BYTES };
const MAX_COPY_IDENTITY_BYTES = 256;

/**
 * The bytes of a regular file of at most `limit` bytes, or undefined when nothing is there. A link, folder or other
 * entry, or a larger file, fails `INVENTORY` before it is opened; the size is checked again on the open descriptor.
 */
function readRegularFile(path: string, limit: number): Buffer | undefined {
  const stat = statIfPresent(path);
  if (!stat) return undefined;
  check(stat.isFile() && stat.size <= limit, 'INVENTORY');
  const fd = openSync(path, 'r');
  try {
    const opened = fstatSync(fd);
    check(opened.isFile() && opened.size <= limit, 'INVENTORY');
    const bytes = Buffer.allocUnsafe(opened.size);
    for (let offset = 0; offset < bytes.length;) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, offset);
      check(count > 0, 'LENGTH');
      offset += count;
    }
    return bytes;
  } finally {
    closeSync(fd);
  }
}

// R20-4 (39): drive folders are listed one entry at a time (`opendirSync`), never as one array, and a folder with
// more entries than a valid one can hold stops the command with a fixed error before the next entry is read.

/** A copy root holds at most its inventory: `keyring/`, `segments/`, `open/` and 11 named files (A-44). */
export const MAX_ROOT_ENTRIES = 14;
/**
 * The smallest canonical `files` entry of a manifest: `{"bytes":89,"name":"pack-0001.fvr","sha256":"<64 hex>"}` is
 * 111 bytes, plus the comma before the next entry (`bytes` is at least 89, a name at least 13 characters).
 */
const MIN_MANIFEST_ENTRY_BYTES = 112;
/**
 * A segment folder holds `MANIFEST.json`, `MANIFEST.json.pending`, `MANIFEST.sig` and one stream file per manifest
 * entry; a manifest within `MAX_MANIFEST_BYTES` lists at most `MAX_MANIFEST_BYTES / 112` entries (9,365 in all).
 * The drive's `keyring/` folder uses the same cap (it holds `keyring.json`, its lock files and temp files).
 */
export const MAX_SEGMENT_ENTRIES = Math.floor(MAX_MANIFEST_BYTES / MIN_MANIFEST_ENTRY_BYTES) + 3;

let segmentEntryCapForTest: number | undefined;
/** TEST ONLY: lower the segment and keyring folder cap (undefined restores `MAX_SEGMENT_ENTRIES`). */
export function setSegmentEntryCapForTest(cap: number | undefined): void {
  segmentEntryCapForTest = cap;
}

type FolderEntry = { name: string; isFile(): boolean; isDirectory(): boolean };

/** Visit each entry of `folder`, at most `cap` of them; one more fails (`tooMany`, else `COPY_VERIFY_FAILED`). */
function eachEntry(folder: string, cap: number, visit: (entry: FolderEntry) => void, tooMany?: () => never): number {
  const dir = opendirSync(folder, { bufferSize: 32 });
  let count = 0;
  try {
    for (let entry = dir.readSync(); entry !== null; entry = dir.readSync()) {
      if (++count > cap) {
        tooMany?.();
        throw new SecondCopyError('COPY_VERIFY_FAILED', 'TOO_MANY_ENTRIES');
      }
      visit(entry);
    }
  } finally {
    dir.closeSync();
  }
  return count;
}

/** The entries of a segment folder or of the drive's keyring folder, bounded (R20-4). */
function eachSegmentEntry(folder: string, visit: (entry: FolderEntry) => void): number {
  return eachEntry(folder, segmentEntryCapForTest ?? MAX_SEGMENT_ENTRIES, visit);
}

/** True when `folder` holds no entry (only the first entry is read). */
function emptyFolder(folder: string): boolean {
  const dir = opendirSync(folder, { bufferSize: 32 });
  try {
    return dir.readSync() === null;
  } finally {
    dir.closeSync();
  }
}

function manifestHash(directory: string, segment: number): string | undefined {
  if (segment === 0) return GENESIS_HASH;
  const bytes = readRegularFile(join(directory, 'segments', segmentName(segment), MANIFEST), MAX_MANIFEST_BYTES);
  return bytes === undefined ? undefined : sha256(bytes);
}

/** Remove `path` when it is a regular file; anything else there fails `INVENTORY`. */
function removeRegularFile(path: string): boolean {
  const stat = statIfPresent(path);
  if (!stat) return false;
  check(stat.isFile(), 'INVENTORY');
  unlinkSync(path);
  return true;
}

// ---------------------------------------------------------------------------------------------------------------
// The working device's register of second copies (Architecture 5.4 keyring-copy register and 8.1 step 8).

export const REGISTER_FORMAT = 'foundry-second-copies/1';
export const CADENCES = ['daily', 'weekly', 'monthly', 'manual'] as const;
export type Cadence = (typeof CADENCES)[number];
/** Days between reminders for each cadence (`manual` never reminds). */
export const CADENCE_DAYS: Readonly<Record<Cadence, number | null>> = { daily: 1, weekly: 7, monthly: 30, manual: null };
/** Product 8 and D-8: a persistent banner after 14 days without a seal. */
export const OVERDUE_DAYS = 14;
export const MAX_REGISTER_BYTES = 1024 * 1024;
const LABEL = /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/u;

export interface CopyHead {
  segment: number;
  manifest_sha256: string;
  sealed_at: string;
}

export interface CopyRecord {
  copy_id: string;
  label: string;
  created_at: string;
  head: CopyHead | null;
  /**
   * The keyring the copy last received. R27-1 (A-48): `sha256` is the SHA-256 of the exact keyring bytes that seal
   * wrote to the drive (optional: a register written before it existed has none, and such a copy is never counted as
   * holding a keyring with an erased key destroyed).
   */
  keyring: { version: number; written_at: string; sha256?: string } | null;
}

/**
 * P-2d (A-57): an ISO image exported with `--include-keyring-irreversible`. It holds the keyring with this SHA-256
 * forever: it is never due, never sealed, and is in N of M only while the working keyring still has that digest.
 */
export interface IsoExportRecord {
  export_id: string;
  exported_at: string;
  keyring_sha256: string;
  keyring_version: number;
}

export interface CopyRegister {
  format: typeof REGISTER_FORMAT;
  vault_id: string;
  cadence: Cadence;
  copies: CopyRecord[];
  last_check: { checked_at: string; verify: 'ok' | 'failed' | 'skipped' } | null;
  /**
   * True when this file may be behind the vault's `copy.*` events: it was created by a keyless command while no
   * register existed, or a keyed command is between appending an event and writing the register. The next keyed
   * second-copy command rebuilds the copies from a replay of the events (R18-2).
   */
  needs_replay: boolean;
  /**
   * R28-1: copies with an in-flight seal (`copy_id -> 16-byte hex seal_id`). Set durably before `publishDriveKeyring`
   * and cleared only after the matching `copy.sealed` event is durable; omitted when empty.
   */
  pending_seals?: Record<string, string>;
  /** P-2d (A-57): ISO exports with the keyring, from `copy.exported` events; omitted when empty. */
  iso_exports?: IsoExportRecord[];
}

function withoutEmptyExports(exports: readonly IsoExportRecord[] | undefined): { iso_exports?: IsoExportRecord[] } {
  return exports === undefined || exports.length === 0 ? {} : { iso_exports: exports.map(entry => ({ ...entry })) };
}

function withoutEmptyPending(pending: Readonly<Record<string, string>> | undefined): { pending_seals?: Record<string, string> } {
  if (!pending) return {};
  const entries = Object.entries(pending);
  return entries.length === 0 ? {} : { pending_seals: Object.fromEntries(entries) };
}

export function assertCadence(value: unknown): Cadence {
  if (typeof value !== 'string' || !(CADENCES as readonly string[]).includes(value)) throw new SecondCopyError('INVALID_CADENCE');
  return value as Cadence;
}

/** A label is a short generic tag (letters, digits, `.`, `_`, `-`), never a personal name or a path. */
export function assertCopyLabel(value: unknown): string {
  if (typeof value !== 'string' || !LABEL.test(value)) throw new SecondCopyError('INVALID_LABEL');
  return value;
}

function validateRegister(value: unknown, vaultId: string): CopyRegister {
  try {
    const withPending = typeof value === 'object' && value !== null && Object.hasOwn(value, 'pending_seals');
    const withExports = typeof value === 'object' && value !== null && Object.hasOwn(value, 'iso_exports');
    object(value, 'format vault_id cadence copies last_check needs_replay'
      + (withPending ? ' pending_seals' : '') + (withExports ? ' iso_exports' : ''));
    check(value.format === REGISTER_FORMAT && value.vault_id === vaultId && typeof value.needs_replay === 'boolean');
    assertCadence(value.cadence);
    check(Array.isArray(value.copies));
    const ids = new Set<string>();
    const labels = new Set<string>();
    const byId = new Map<string, { keyring: { sha256?: string } | null }>();
    for (const copy of value.copies) {
      object(copy, 'copy_id label created_at head keyring');
      hex(copy.copy_id, 16);
      const label = assertCopyLabel(copy.label);
      timestamp(copy.created_at);
      check(!ids.has(copy.copy_id) && !labels.has(label));
      ids.add(copy.copy_id);
      labels.add(label);
      if (copy.head !== null) {
        object(copy.head, 'segment manifest_sha256 sealed_at');
        integer(copy.head.segment);
        hex(copy.head.manifest_sha256, 32);
        timestamp(copy.head.sealed_at);
        if (copy.head.segment === 0) check(copy.head.manifest_sha256 === GENESIS_HASH);
      }
      if (copy.keyring !== null) {
        check(typeof copy.keyring === 'object' && !Array.isArray(copy.keyring));
        // R27-1: `sha256` is optional (a register written before it existed has none).
        const withDigest = Object.hasOwn(copy.keyring, 'sha256');
        object(copy.keyring, withDigest ? 'version written_at sha256' : 'version written_at');
        integer(copy.keyring.version, 1);
        timestamp(copy.keyring.written_at);
        if (withDigest) hex(copy.keyring.sha256, 32);
      }
      byId.set(copy.copy_id, copy as unknown as { keyring: { sha256?: string } | null });
    }
    if (withPending) {
      const pending = (value as { pending_seals: unknown }).pending_seals;
      check(typeof pending === 'object' && pending !== null && !Array.isArray(pending)
        && Object.getPrototypeOf(pending) === Object.prototype);
      const entries = Object.entries(pending as Record<string, unknown>);
      check(entries.length > 0);
      for (const [copyId, sealId] of entries) {
        hex(copyId, 16);
        hex(sealId, 16);
        const target = byId.get(copyId);
        check(target !== undefined && target.keyring?.sha256 === undefined);
      }
    }
    if (withExports) {
      // P-2d (A-57): present only when not empty; one entry per export id.
      const exports = (value as { iso_exports: unknown }).iso_exports;
      check(Array.isArray(exports) && exports.length > 0);
      const exportIds = new Set<string>();
      for (const entry of exports as unknown[]) {
        object(entry, 'export_id exported_at keyring_sha256 keyring_version');
        hex(entry.export_id, 16);
        timestamp(entry.exported_at);
        hex(entry.keyring_sha256, 32);
        integer(entry.keyring_version, 1);
        check(!exportIds.has(entry.export_id as string));
        exportIds.add(entry.export_id as string);
      }
    }
    if (value.last_check !== null) {
      object(value.last_check, 'checked_at verify');
      timestamp(value.last_check.checked_at);
      check(['ok', 'failed', 'skipped'].includes(value.last_check.verify as string));
    }
    return value as unknown as CopyRegister;
  } catch (error) {
    if (error instanceof SecondCopyError || error instanceof VaultFormatError) throw new SecondCopyError('REGISTER');
    throw error;
  }
}

export function emptyRegister(vaultId: string, needsReplay = false): CopyRegister {
  hex(vaultId, 16);
  return { format: REGISTER_FORMAT, vault_id: vaultId, cadence: 'weekly', copies: [], last_check: null, needs_replay: needsReplay };
}

function parseRegister(path: string, vaultId: string): CopyRegister | undefined {
  let bytes: Buffer | undefined;
  let value: Json;
  try {
    bytes = readRegularFile(path, MAX_REGISTER_BYTES);
    if (bytes === undefined) return undefined;
    value = parseCanonical(bytes);
  } catch (error) {
    if (error instanceof VaultFormatError) throw new SecondCopyError('REGISTER');
    throw error;
  }
  return validateRegister(value, vaultId);
}

/**
 * Read the register (keyless). A missing file is an empty register flagged `needs_replay`: this device cannot tell
 * without a key whether the vault's events name a copy. A damaged file fails `REGISTER`.
 */
export function readCopyRegister(path: string, vaultId: string): CopyRegister {
  return parseRegister(path, vaultId) ?? emptyRegister(vaultId, true);
}

export interface RegisterState {
  /** The register as read; for a missing or damaged file, an empty one flagged `needs_replay`. */
  register: CopyRegister;
  /** The file was readable (its cadence and last check are kept by a rebuild). */
  readable: boolean;
  /** A keyed command must rebuild the copies from the events before it uses them. */
  rebuild: boolean;
}

/** For keyed commands: the register and whether it must be rebuilt from the events (missing, damaged or flagged). */
export function loadCopyRegister(path: string, vaultId: string): RegisterState {
  try {
    const register = parseRegister(path, vaultId);
    if (register === undefined) return { register: emptyRegister(vaultId, true), readable: false, rebuild: true };
    return { register, readable: true, rebuild: register.needs_replay };
  } catch (error) {
    if (error instanceof SecondCopyError && error.code === 'REGISTER') {
      return { register: emptyRegister(vaultId, true), readable: false, rebuild: true };
    }
    throw error;
  }
}

/** Replace the register atomically: unique temp file, fsync, rename, folder sync. Larger than the read limit: `REGISTER`. */
export function writeCopyRegister(path: string, register: CopyRegister): void {
  validateRegister(JSON.parse(JSON.stringify(register)), register.vault_id);
  const bytes = Buffer.from(canonical(register as unknown as Json));
  // The reader refuses a file above this size, so a larger one is never written (the last readable one stays).
  if (bytes.length > MAX_REGISTER_BYTES) throw new SecondCopyError('REGISTER', 'too-large');
  const pending = `${path}.pending-${randomBytes(16).toString('hex')}`;
  writePending(pending, bytes);
  try {
    renameWithRetry(pending, path);
  } catch (error) {
    try { unlinkSync(pending); } catch { /* keep the first failure */ }
    throw error;
  }
  syncDirectory(dirname(path));
}

/** A new random copy identity (16 bytes, hex). */
export function newCopyId(): string {
  return randomBytes(16).toString('hex');
}

/** R28-1: a new random seal-attempt identity (16 bytes, hex) binding `copy.unconfirmed` to `copy.sealed`. */
export function newSealId(): string {
  return randomBytes(16).toString('hex');
}

export function addCopyRecord(
  register: CopyRegister, label: string | undefined, now: Date, copyId: string = newCopyId(),
): { register: CopyRegister; copy: CopyRecord } {
  let name = label === undefined ? undefined : assertCopyLabel(label);
  if (name === undefined) {
    for (let n = 1; name === undefined; n++) if (!register.copies.some(copy => copy.label === `copy-${n}`)) name = `copy-${n}`;
  }
  if (register.copies.some(copy => copy.label === name)) throw new SecondCopyError('INVALID_LABEL', 'taken');
  hex(copyId, 16);
  const copy: CopyRecord = { copy_id: copyId, label: name, created_at: nowStamp(now), head: null, keyring: null };
  return { register: { ...register, copies: [...register.copies, copy] }, copy };
}

/** The copy a command acts on: the named one, or the only one. */
export function selectCopy(register: CopyRegister, label?: string): CopyRecord {
  if (label !== undefined) {
    const copy = register.copies.find(entry => entry.label === assertCopyLabel(label));
    if (!copy) throw new SecondCopyError('COPY_UNKNOWN');
    return copy;
  }
  if (register.copies.length === 0) throw new SecondCopyError('COPY_UNKNOWN', 'none');
  if (register.copies.length > 1) throw new SecondCopyError('COPY_AMBIGUOUS');
  return register.copies[0]!;
}

/** R27-1: the keyring digest of a seal result, when it carries one (never written as `undefined`). */
function digestOf(result: Partial<Pick<SealResult, 'keyringSha256'>>): string | undefined {
  return typeof result.keyringSha256 === 'string' ? result.keyringSha256 : undefined;
}

/**
 * R28-1: durably invalidate a copy's keyring confirmation before replacing the drive keyring: strips `sha256` from
 * `copy.keyring` (preserving `head`, `version`, and `written_at`) and records `pending_seals[copyId] = sealId`.
 */
export function beginCopySeal(register: CopyRegister, copyId: string, sealId: string): CopyRegister {
  hex(copyId, 16);
  hex(sealId, 16);
  if (!register.copies.some(copy => copy.copy_id === copyId)) throw new SecondCopyError('COPY_UNKNOWN');
  return {
    ...register,
    copies: register.copies.map(copy => copy.copy_id !== copyId ? copy : {
      ...copy,
      keyring: copy.keyring === null ? null : { version: copy.keyring.version, written_at: copy.keyring.written_at },
    }),
    pending_seals: { ...(register.pending_seals ?? {}), [copyId]: sealId },
  };
}

export function recordSeal(
  register: CopyRegister, copyId: string,
  result: Pick<SealResult, 'head' | 'sealedAt' | 'keyringVersion'> & Partial<Pick<SealResult, 'keyringSha256'>>,
): CopyRegister {
  const digest = digestOf(result);
  const { pending_seals: prevPending, ...rest } = register;
  const nextPending: Record<string, string> = { ...(prevPending ?? {}) };
  delete nextPending[copyId];
  return {
    ...rest,
    copies: register.copies.map(copy => copy.copy_id !== copyId ? copy : {
      ...copy,
      head: { segment: result.head.segment, manifest_sha256: result.head.hash, sealed_at: result.sealedAt },
      keyring: { version: result.keyringVersion, written_at: result.sealedAt, ...(digest === undefined ? {} : { sha256: digest }) },
    }),
    ...withoutEmptyPending(nextPending),
  };
}

/**
 * R28-2: verify before touching the drive that both the pending register shape (`needs_replay: true`, `pending_seals`)
 * and the completed register shape (with `head` and `keyring.sha256`) fit within `MAX_REGISTER_BYTES`.
 */
export function assertSealFitsRegister(
  register: CopyRegister, copyId: string, sealId: string, bounds?: { segment?: number; keyringVersion?: number },
): void {
  const pending: CopyRegister = { ...beginCopySeal(register, copyId, sealId), needs_replay: true };
  const existing = register.copies.find(copy => copy.copy_id === copyId);
  const segment = bounds?.segment ?? Math.max((existing?.head?.segment ?? 0) + 1, 1);
  const keyringVersion = bounds?.keyringVersion ?? Math.max((existing?.keyring?.version ?? 0) + 1, 1);
  const completed: CopyRegister = {
    ...recordSeal(pending, copyId, {
      head: { segment, hash: '0'.repeat(64) }, sealedAt: '9999-12-31T23:59:59Z', keyringVersion,
      keyringSha256: '0'.repeat(64),
    }),
    needs_replay: false,
  };
  if (Buffer.from(canonical(pending as unknown as Json)).length > MAX_REGISTER_BYTES
    || Buffer.from(canonical(completed as unknown as Json)).length > MAX_REGISTER_BYTES) {
    throw new SecondCopyError('REGISTER', 'too-large');
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Events: the register is a projection of `copy.registered`, `copy.unconfirmed` and `copy.sealed` (R18-2, R28-1), and
// of `copy.exported` (P-2d, A-57) for its `iso_exports`.

export const COPY_REGISTERED = 'copy.registered';
export const COPY_UNCONFIRMED = 'copy.unconfirmed';
export const COPY_SEALED = 'copy.sealed';
export const COPY_EXPORTED = 'copy.exported';

/**
 * P-2d (A-57): the body of `copy.exported` for an ISO export with the keyring. No label, no cadence and no path: a new
 * random `export_id` (16 bytes, hex), the SHA-256 of the exact keyring bytes the image takes, and the keyring version.
 */
export function copyExportedBody(exportId: string, keyringSha256: string, keyringVersion: number): Record<string, Json> {
  hex(exportId, 16);
  hex(keyringSha256, 32);
  integer(keyringVersion, 1);
  return { export_id: exportId, format: 'iso', keyring_sha256: keyringSha256, keyring_version: keyringVersion };
}

/** P-2d (A-57): the register with one more ISO export (idempotent by `export_id`). */
export function addIsoExport(register: CopyRegister, record: IsoExportRecord): CopyRegister {
  const existing = register.iso_exports ?? [];
  if (existing.some(entry => entry.export_id === record.export_id)) return register;
  return { ...register, iso_exports: [...existing.map(entry => ({ ...entry })), { ...record }] };
}

/**
 * P-2d fix r1 (B1, A-57): before the replay flag and the event, check that both register states the export writes fit
 * within `MAX_REGISTER_BYTES`: the flagged register (`needs_replay: true`) and the completed register with the new
 * export. Otherwise `REGISTER` (`too-large`) before any write, as `assertSealFitsRegister` does for a seal.
 */
export function assertExportFitsRegister(register: CopyRegister, record: IsoExportRecord): void {
  const flagged: CopyRegister = { ...register, needs_replay: true };
  const completed: CopyRegister = { ...addIsoExport(register, record), needs_replay: false };
  validateRegister(JSON.parse(JSON.stringify(completed)), register.vault_id);
  if (Buffer.from(canonical(flagged as unknown as Json)).length > MAX_REGISTER_BYTES
    || Buffer.from(canonical(completed as unknown as Json)).length > MAX_REGISTER_BYTES) {
    throw new SecondCopyError('REGISTER', 'too-large');
  }
}

/** P-2d (A-57): the export record of a `copy.exported` event, or undefined for a malformed one (it is skipped). */
function isoExportOf(event: CopyEvent): IsoExportRecord | undefined {
  try {
    const body = event.body;
    object(body, 'export_id format keyring_sha256 keyring_version');
    hex(body.export_id, 16);
    check(body.format === 'iso');
    hex(body.keyring_sha256, 32);
    integer(body.keyring_version, 1);
    timestamp(event.ts);
    return {
      export_id: body.export_id, exported_at: event.ts, keyring_sha256: body.keyring_sha256,
      keyring_version: body.keyring_version,
    };
  } catch (error) {
    if (error instanceof VaultFormatError) return undefined;
    throw error;
  }
}

export interface CopyEvent {
  kind: unknown;
  ts: unknown;
  body: unknown;
}

/** The body of `copy.registered` (counts, ids and the label only). */
export function copyRegisteredBody(
  copy: CopyRecord, cadence: Cadence, adoptedFrom: string | null | undefined,
): Record<string, Json> {
  return {
    copy_id: copy.copy_id, label: copy.label, cadence, adopted: adoptedFrom !== undefined,
    previous_copy_id: adoptedFrom ?? null,
  };
}

/** R28-1: the body of `copy.unconfirmed` appended before `publishDriveKeyring`. */
export function copyUnconfirmedBody(copy: CopyRecord, cadence: Cadence, sealId: string): Record<string, Json> {
  hex(sealId, 16);
  return { copy_id: copy.copy_id, label: copy.label, cadence, seal_id: sealId };
}

/**
 * The body of `copy.sealed`: everything the register needs, plus counts and hashes (Architecture 4.3). R27-1: it also
 * carries `keyring_sha256`, the SHA-256 of the exact keyring bytes written to the drive (an optional field). R28-1: it
 * optionally carries `seal_id` binding the receipt to its `copy.unconfirmed` attempt.
 */
export function copySealedBody(
  copy: CopyRecord, cadence: Cadence, result: SealResult & { sealId?: string },
): Record<string, Json> {
  const digest = digestOf(result);
  if (result.sealId !== undefined) hex(result.sealId, 16);
  return {
    copy_id: copy.copy_id, label: copy.label, cadence, previous_segment: result.previous.segment,
    segment: result.head.segment, manifest_sha256: result.head.hash, sealed_at: result.sealedAt,
    keyring_version: result.keyringVersion, segments_copied: result.segmentsCopied, files_copied: result.filesCopied,
    bytes_copied: result.bytesCopied,
    ...(digest === undefined ? {} : { keyring_sha256: digest }),
    ...(result.sealId === undefined ? {} : { seal_id: result.sealId }),
  };
}

/**
 * Build the copies from `copy.*` events in vault order. Idempotent: an event seen twice changes nothing. The cadence
 * and last check come from `base` (a readable register) when given, else the cadence of the last event. A malformed
 * event is skipped.
 */
export function registerFromEvents(vaultId: string, events: Iterable<CopyEvent>, base?: CopyRegister): CopyRegister {
  const copies = new Map<string, CopyRecord>();
  const eventPending = new Map<string, string>();
  const seenAttempts = new Map<string, Set<string>>();
  const markSeen = (id: string, sid: string) => {
    let set = seenAttempts.get(id);
    if (!set) {
      set = new Set();
      seenAttempts.set(id, set);
    }
    set.add(sid);
  };
  let cadence: Cadence | undefined;
  const claim = (id: string, label: string) => {
    for (const [other, record] of copies) {
      if (other !== id && record.label === label) {
        copies.delete(other);
        eventPending.delete(other);
      }
    }
  };
  const exports = new Map<string, IsoExportRecord>();
  for (const event of events) {
    if (event.kind === COPY_EXPORTED) {
      // P-2d (A-57): never touches `copies`, labels (no `claim`) or the cadence; idempotent by `export_id`.
      const record = isoExportOf(event);
      if (record !== undefined && !exports.has(record.export_id)) exports.set(record.export_id, record);
      continue;
    }
    try {
      const body = event.body as Record<string, Json>;
      check(body !== null && typeof body === 'object' && !Array.isArray(body));
      hex(body.copy_id, 16);
      timestamp(event.ts);
      const label = assertCopyLabel(body.label);
      const id = body.copy_id;
      if (event.kind === COPY_REGISTERED) {
        if (!copies.has(id)) {
          claim(id, label);
          copies.set(id, { copy_id: id, label, created_at: event.ts, head: null, keyring: null });
        }
      } else if (event.kind === COPY_UNCONFIRMED) {
        hex(body.seal_id, 16);
        let record = copies.get(id);
        if (!record) {
          claim(id, label);
          record = { copy_id: id, label, created_at: event.ts, head: null, keyring: null };
          copies.set(id, record);
        } else if (record.keyring !== null) {
          record.keyring = { version: record.keyring.version, written_at: record.keyring.written_at };
        }
        markSeen(id, body.seal_id);
        eventPending.set(id, body.seal_id);
      } else if (event.kind === COPY_SEALED) {
        integer(body.segment);
        hex(body.manifest_sha256, 32);
        timestamp(body.sealed_at);
        integer(body.keyring_version, 1);
        // R27-1: absent = no digest (an event written before it existed); present but malformed = a malformed event.
        const withDigest = Object.hasOwn(body, 'keyring_sha256');
        if (withDigest) hex(body.keyring_sha256, 32);
        const withSealId = Object.hasOwn(body, 'seal_id');
        if (withSealId) hex(body.seal_id, 16);
        if (body.segment === 0) check(body.manifest_sha256 === GENESIS_HASH);
        let record = copies.get(id);
        if (!record) {
          claim(id, label);
          record = { copy_id: id, label, created_at: event.ts, head: null, keyring: null };
          copies.set(id, record);
        }
        record.head = { segment: body.segment, manifest_sha256: body.manifest_sha256, sealed_at: body.sealed_at };
        // R28-1: an in-flight `copy.unconfirmed` is cleared only by a matching `seal_id` receipt with a digest.
        const pendingSid = eventPending.get(id);
        const matchesPending = pendingSid === undefined || (withSealId && body.seal_id === pendingSid);
        if (withDigest && matchesPending) {
          if (withSealId) markSeen(id, body.seal_id as string);
          eventPending.delete(id);
          record.keyring = {
            version: body.keyring_version, written_at: body.sealed_at, sha256: body.keyring_sha256 as string,
          };
        } else {
          record.keyring = { version: body.keyring_version, written_at: body.sealed_at };
        }
      } else {
        continue;
      }
      if (typeof body.cadence === 'string' && (CADENCES as readonly string[]).includes(body.cadence)) cadence = body.cadence as Cadence;
    } catch (error) {
      if (error instanceof VaultFormatError || error instanceof SecondCopyError) continue;
      throw error;
    }
  }
  // R28-1 / R29-1: if `base` carried a pending seal attempt whose `seal_id` was never witnessed in `events` (e.g. an
  // older working vault was restored over it, even predating that copy's registration), preserve the copy from `base`
  // with `sha256` stripped and keep that attempt pending. On a label conflict with another replayed copy, fail closed.
  for (const [cid, baseSid] of Object.entries(base?.pending_seals ?? {})) {
    if (seenAttempts.get(cid)?.has(baseSid)) continue;
    if (!copies.has(cid)) {
      const baseCopy = base?.copies.find(entry => entry.copy_id === cid);
      if (!baseCopy || [...copies.values()].some(entry => entry.label === baseCopy.label)) {
        throw new SecondCopyError('REGISTER', 'pending-conflict');
      }
      copies.set(cid, {
        copy_id: baseCopy.copy_id,
        label: baseCopy.label,
        created_at: baseCopy.created_at,
        head: baseCopy.head === null ? null : { ...baseCopy.head },
        keyring: baseCopy.keyring === null ? null : {
          version: baseCopy.keyring.version,
          written_at: baseCopy.keyring.written_at,
        },
      });
    }
    eventPending.set(cid, baseSid);
  }
  // P-2d (A-57): an export is never removed. An export in `base` whose event is not in `events` (older working data
  // restored under this register) is kept, so it stays in M; this can only over-count, the safe side.
  // Fix r1 (m8): only a base register of this same vault.
  for (const entry of base?.vault_id === vaultId ? base.iso_exports ?? [] : []) {
    if (!exports.has(entry.export_id)) exports.set(entry.export_id, { ...entry });
  }
  const pendingObj: Record<string, string> = {};
  for (const [cid, sid] of eventPending) {
    const rec = copies.get(cid);
    if (!rec) continue;
    if (rec.keyring !== null) rec.keyring = { version: rec.keyring.version, written_at: rec.keyring.written_at };
    pendingObj[cid] = sid;
  }
  const register: CopyRegister = {
    format: REGISTER_FORMAT, vault_id: vaultId, cadence: base?.cadence ?? cadence ?? 'weekly',
    copies: [...copies.values()], last_check: base?.last_check ?? null, needs_replay: false,
    ...withoutEmptyPending(pendingObj),
    ...withoutEmptyExports([...exports.values()]),
  };
  return validateRegister(JSON.parse(JSON.stringify(register)), vaultId);
}

/**
 * Rebuild the register from a keyed, read-only replay of the working vault (`me`'s `system` events). The replay
 * refuses a vault with an unfinished write; the caller reports that (it may not recover the vault first, R18-2).
 */
export function replayCopyRegister(vaultDirectory: string, credential: Unlock, base?: CopyRegister): CopyRegister {
  const vaultId = metadata(vaultDirectory).vault_id;
  const source = openVaultReplay(vaultDirectory, credential);
  const events: CopyEvent[] = [];
  try {
    for (const item of source.replay()) {
      if (item.type !== 'event') continue;
      const { kind, profile, collection, ts, body } = item.event;
      if ((kind === COPY_REGISTERED || kind === COPY_UNCONFIRMED || kind === COPY_SEALED || kind === COPY_EXPORTED)
        && profile === 'me' && collection === 'system') {
        events.push({ kind, ts, body });
      }
    }
  } finally {
    source.close();
  }
  return registerFromEvents(vaultId, events, base);
}

export interface CopyStatus {
  copyId: string;
  label: string;
  head: CopyHead | null;
  /** Whole days since the last seal, or since the copy was set up when it was never sealed. */
  daysUnsealed: number;
  due: boolean;
  overdue: boolean;
  keyringVersion: number | null;
  /** False when the copy holds an older keyring than the working device (a key erased since then is still on it). */
  keyringCurrent: boolean | null;
}

export interface RegisterStatus {
  cadence: Cadence;
  copies: CopyStatus[];
  due: boolean;
  overdue: boolean;
  banner: string | undefined;
  /** The register may be behind the vault's events (rebuilt by the next keyed second-copy command). */
  needsReplay: boolean;
  /**
   * P-2d (A-57): ISO exports with the keyring, listed apart from `copies`. They are never due or overdue and cannot be
   * sealed: each keeps the keyring it was exported with.
   */
  isoExports: {
    exportId: string; exportedAt: string; keyringVersion: number;
    /**
     * Fix r1 (B5): true when the export's keyring digest equals the working keyring's (it holds the current keys and
     * counts in N), false when it holds old keys (M only); null when the working keyring digest is not known.
     */
    holdsCurrentKeys: boolean | null;
  }[];
}

const DAY_MS = 86_400_000;

/** Seal age, due and overdue state per copy (Product 8: a persistent banner past 14 days unsealed). */
export function copyRegisterStatus(
  register: CopyRegister, now: Date, currentKeyringVersion?: number, currentKeyringSha256?: string,
): RegisterStatus {
  const interval = CADENCE_DAYS[register.cadence];
  const copies = register.copies.map(copy => {
    const since = new Date(copy.head?.sealed_at ?? copy.created_at).valueOf();
    const daysUnsealed = Math.max(0, Math.floor((now.valueOf() - since) / DAY_MS));
    const neverSealed = copy.head === null;
    return {
      copyId: copy.copy_id, label: copy.label, head: copy.head, daysUnsealed,
      due: neverSealed || (interval !== null && daysUnsealed >= interval),
      overdue: daysUnsealed >= OVERDUE_DAYS,
      keyringVersion: copy.keyring?.version ?? null,
      keyringCurrent: currentKeyringVersion === undefined || copy.keyring === null ? null : copy.keyring.version === currentKeyringVersion,
    };
  });
  const overdue = copies.filter(copy => copy.overdue);
  let banner: string | undefined;
  if (copies.length === 0) {
    banner = register.needs_replay
      ? 'No second copy is recorded on this device. If one was set up, `foundry vault seal <folder>` rebuilds the record '
        + 'from the vault; otherwise run `foundry vault copy init <folder>` on an offline drive.'
      : 'No second copy is set up. Run `foundry vault copy init <folder>` on an offline drive.';
  } else if (overdue.length > 0) {
    const days = Math.max(...overdue.map(copy => copy.daysUnsealed));
    banner = `SECOND COPY OVERDUE: ${overdue.length === 1 ? `copy "${overdue[0]!.label}" was` : `${overdue.length} copies were`} `
      + `last sealed ${days} day(s) ago (limit ${OVERDUE_DAYS}). Connect the drive and run \`foundry vault seal <folder>\`.`;
  }
  return {
    cadence: register.cadence, copies, due: copies.length === 0 || copies.some(copy => copy.due), overdue: overdue.length > 0,
    banner, needsReplay: register.needs_replay,
    isoExports: (register.iso_exports ?? []).map(entry => ({
      exportId: entry.export_id, exportedAt: entry.exported_at, keyringVersion: entry.keyring_version,
      holdsCurrentKeys: currentKeyringSha256 === undefined ? null : entry.keyring_sha256 === currentKeyringSha256,
    })),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Target placement.

export interface TargetOptions {
  platform?: string;
  run?: CommandRunner;
  /** TEST ONLY hook: replaces the file-system probe so FAT refusal is testable on any OS. */
  probe?: FileSystemProbe;
}

/** Path rules of the platform being checked (an injected `win32` on a Linux host still uses Windows rules). */
function pathApi(platform: string): PlatformPath {
  return platform === 'win32' ? win32 : posix;
}

function folded(path: string, platform: string): string {
  return platform === 'win32' ? path.toLowerCase() : path;
}

/**
 * The canonical form of `path`: the real path of its nearest existing ancestor (links, junctions and Windows short
 * names resolved), followed by the components that do not exist yet. Both sides of a containment check go through
 * this, so an existing path and a new one are compared in the same form.
 */
export function canonicalPath(path: string, platform: string = hostPlatform): string {
  const api = pathApi(platform);
  const absolute = api.resolve(path);
  const missing: string[] = [];
  let current = absolute;
  for (;;) {
    try {
      const real = realpathSync.native(current);
      return missing.length === 0 ? real : api.join(real, ...missing.reverse());
    } catch (error) {
      if (!['ENOENT', 'ENOTDIR'].includes(errorCode(error) ?? '') && platform === hostPlatform) throw error;
    }
    const parent = api.dirname(current);
    if (parent === current) return absolute;
    missing.push(api.basename(current));
    current = parent;
  }
}

/** True when `child` is `parent` or below it, compared by whole path components (a name such as `..x` is a child). */
function within(parent: string, child: string, platform: string): boolean {
  const api = pathApi(platform);
  const rel = api.relative(folded(parent, platform), folded(child, platform));
  if (rel === '') return true;
  if (api.isAbsolute(rel)) return false;
  return rel.split(api.sep)[0] !== '..';
}

/** True when `path` is `folder` or below it, after both are canonicalised (links resolved). */
export function pathInside(folder: string, path: string, platform: string = hostPlatform): boolean {
  return within(canonicalPath(folder, platform), canonicalPath(path, platform), platform);
}

/** The copy must be its own folder: not a volume root, not inside the working home's vault and not around it. */
function checkPlacement(workingVault: string, target: string, platform: string): void {
  const api = pathApi(platform);
  const working = canonicalPath(workingVault, platform);
  const real = canonicalPath(target, platform);
  for (const path of [target, real]) {
    if (folded(path, platform) === folded(api.parse(path).root, platform) || path === api.dirname(path)) {
      throw new SecondCopyError('TARGET_UNSUITABLE', 'volume-root');
    }
  }
  if (within(working, real, platform) || within(real, working, platform)) throw new SecondCopyError('TARGET_UNSUITABLE', 'overlaps-vault');
}

function nearestExisting(path: string): string {
  let current = path;
  while (!statIfPresent(current)) {
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return current;
}

function sameVault(target: VaultMetadata, working: VaultMetadata): boolean {
  return target.vault_id === working.vault_id && target.signing_public_key === working.signing_public_key
    && target.created_at === working.created_at;
}

function targetMetadata(target: string, working: VaultMetadata): VaultMetadata {
  if (!statIfPresent(join(target, VAULT_METADATA))?.isFile()) throw new SecondCopyError('NOT_A_COPY');
  let meta: VaultMetadata;
  try {
    meta = metadata(target);
  } catch (error) {
    if (error instanceof VaultFormatError) throw new SecondCopyError('NOT_A_COPY', 'metadata');
    throw error;
  }
  if (!sameVault(meta, working)) throw new SecondCopyError('VAULT_MISMATCH');
  return meta;
}

// ---------------------------------------------------------------------------------------------------------------
// The copy identity on the drive (R18-3).

const COPY_FORMAT = 'foundry-copy/1';

/**
 * The bytes of the identity file `name` (`COPY.json` or its pending file), or undefined when nothing is there. R21-3a:
 * the entry itself must be a regular file (checked with lstat before the open: a link or FIFO there is refused) of at most
 * `MAX_COPY_IDENTITY_BYTES`; anything else fails `INVENTORY`. The size is checked again on the open descriptor.
 */
function readIdentityFile(target: string, name: string): Buffer | undefined {
  const path = join(target, name);
  let stat;
  try {
    stat = lstatSync(path);
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return undefined;
    throw error;
  }
  check(stat.isFile() && stat.size <= MAX_COPY_IDENTITY_BYTES, 'INVENTORY');
  return readRegularFile(path, MAX_COPY_IDENTITY_BYTES);
}

/** The `copy_id` in the drive's `COPY.json`, or undefined when there is none. Bounded, keyless. */
export function readCopyIdentity(target: string, vaultId: string): string | undefined {
  let value: Json;
  try {
    const bytes = readIdentityFile(target, COPY_IDENTITY);
    if (bytes === undefined) return undefined;
    value = parseCanonical(bytes);
    object(value, 'format vault_id copy_id');
    check(value.format === COPY_FORMAT);
    hex(value.copy_id, 16);
    hex(value.vault_id, 16);
  } catch (error) {
    if (error instanceof VaultFormatError) throw new SecondCopyError('COPY_VERIFY_FAILED', 'INVENTORY');
    throw error;
  }
  if (value.vault_id !== vaultId) throw new SecondCopyError('VAULT_MISMATCH');
  return value.copy_id;
}

function identityBytes(vaultId: string, copyId: string): Buffer {
  return Buffer.from(canonical({ format: COPY_FORMAT, vault_id: vaultId, copy_id: copyId }));
}

/**
 * R21-3a (37): what the folder's `COPY.json.pending` is. `ours` only when an unfinished `copy init` of this device
 * expects it (`ownPendingCopyId`, set by the CLI from a live init intent bound to this target) and the file is a
 * regular file whose bytes equal, or are a prefix (empty included) of, that record's identity for this vault. Any
 * other file (another id or vault, other bytes, too large, not a regular file, unreadable) is `foreign`.
 */
function pendingIdentity(target: string, vaultId: string, ownPendingCopyId: string | undefined): 'absent' | 'ours' | 'foreign' {
  let bytes: Buffer | undefined;
  try {
    bytes = readIdentityFile(target, COPY_IDENTITY_PENDING);
  } catch {
    return 'foreign';
  }
  if (bytes === undefined) return 'absent';
  if (ownPendingCopyId === undefined || !/^[0-9a-f]{32}$/u.test(ownPendingCopyId)) return 'foreign';
  const own = identityBytes(vaultId, ownPendingCopyId);
  return bytes.length <= own.length && own.subarray(0, bytes.length).equals(bytes) ? 'ours' : 'foreign';
}

/**
 * R21-3b: immediately before `COPY.json.pending` is removed, it is checked again; a foreign one stays in place.
 * A-45 (37): the id that authorizes the removal is `InitOptions.removablePendingCopyId`, never the classify id.
 */
function removeOwnPendingIdentity(target: string, vaultId: string, removablePendingCopyId: string | undefined): void {
  const state = pendingIdentity(target, vaultId, removablePendingCopyId);
  if (state === 'foreign') throw new SecondCopyError('TARGET_NOT_EMPTY', 'pending-identity');
  if (state === 'ours') removeRegularFile(join(target, COPY_IDENTITY_PENDING));
}

/**
 * Write `COPY.json` atomically: pending name, fsync, rename, folder sync. A pending file already there is removed
 * only when it is this device's own (R21-3b). `fresh` (the empty-folder path): `COPY.json` must still be absent
 * just before the rename, so a second initializer that also saw the folder empty never replaces the first one's id.
 */
function writeCopyIdentity(target: string, vaultId: string, copyId: string, removablePendingCopyId: string | undefined, fresh: boolean): void {
  hex(copyId, 16);
  const bytes = identityBytes(vaultId, copyId);
  const pending = join(target, COPY_IDENTITY_PENDING);
  removeOwnPendingIdentity(target, vaultId, removablePendingCopyId);
  writePending(pending, bytes);
  if (fresh) {
    let present = true;
    try {
      lstatSync(join(target, COPY_IDENTITY));
    } catch (error) {
      if (errorCode(error) !== 'ENOENT') throw error;
      present = false;
    }
    if (present) {
      // Only the file this call just wrote is removed (A-45: its bytes are checked again first); the other
      // initializer's COPY.json, and a pending file that is no longer ours, stay.
      try {
        if (readIdentityFile(target, COPY_IDENTITY_PENDING)?.equals(bytes)) unlinkSync(pending);
      } catch { /* keep the refusal */ }
      throw new SecondCopyError('COPY_MISMATCH', 'interrupted-init');
    }
  }
  renameWithRetry(pending, join(target, COPY_IDENTITY));
  syncDirectory(target);
}

// ---------------------------------------------------------------------------------------------------------------
// The `copy init` transaction on the working device (R19-3).

const INIT_INTENT_FORMAT = 'foundry-copy-init/1';
const MAX_INIT_INTENT_BYTES = 1024;

/**
 * An unfinished `copy init`: the new record and the target it is bound to (the SHA-256 of the target's canonical
 * path, case-folded on Windows; the path itself is never written). It is written before `copy.registered`, so a
 * retry on the same target finishes this record, and it is removed once the folder is done.
 */
export interface CopyInitIntent {
  copy_id: string;
  label: string;
  created_at: string;
  target_sha256: string;
  /** `--adopt`: the folder held a copy of this vault, with `previous_copy_id` (null: it had no `COPY.json`). */
  adopt: boolean;
  previous_copy_id: string | null;
}

/** The identity of a target folder for an init intent: the hash of its canonical path (case-folded on Windows). */
export function copyTargetKey(target: string, platform: string = hostPlatform): string {
  return sha256(Buffer.from(folded(canonicalPath(target, platform), platform)));
}

/** The pending init, or undefined when there is none. An unreadable or malformed file counts as none. */
export function readInitIntent(path: string, vaultId: string): CopyInitIntent | undefined {
  try {
    const bytes = readRegularFile(path, MAX_INIT_INTENT_BYTES);
    if (bytes === undefined) return undefined;
    const value = parseCanonical(bytes);
    object(value, 'format vault_id copy_id label created_at target_sha256 adopt previous_copy_id');
    check(value.format === INIT_INTENT_FORMAT && value.vault_id === vaultId && typeof value.adopt === 'boolean');
    hex(value.copy_id, 16);
    assertCopyLabel(value.label);
    timestamp(value.created_at);
    hex(value.target_sha256, 32);
    if (value.previous_copy_id !== null) hex(value.previous_copy_id, 16);
    const { copy_id, label, created_at, target_sha256, adopt, previous_copy_id } = value as unknown as CopyInitIntent;
    return { copy_id, label, created_at, target_sha256, adopt, previous_copy_id };
  } catch (error) {
    if (error instanceof VaultFormatError || error instanceof SecondCopyError) return undefined;
    throw error;
  }
}

/** Write the init intent atomically (unique temp file, fsync, rename, folder sync). */
export function writeInitIntent(path: string, vaultId: string, intent: CopyInitIntent): void {
  const bytes = Buffer.from(canonical({ format: INIT_INTENT_FORMAT, vault_id: vaultId, ...intent } as unknown as Json));
  const pending = `${path}.pending-${randomBytes(16).toString('hex')}`;
  writePending(pending, bytes);
  try {
    renameWithRetry(pending, path);
  } catch (error) {
    try { unlinkSync(pending); } catch { /* keep the first failure */ }
    throw error;
  }
  syncDirectory(dirname(path));
}

/** Remove a finished init intent (a missing file is fine). */
export function clearInitIntent(path: string): void {
  if (removeRegularFile(path)) syncDirectory(dirname(path));
}

// ---------------------------------------------------------------------------------------------------------------
// `vault copy init`.

/** The drive lock's own files (the session's and, since A-45, `copy init`'s). */
const LOCK_FILES = [LOCK, LOCK + '-journal', LOCK + '-wal', LOCK + '-shm'];

/** What an interrupted `copy init` may leave in the folder before `VAULT.json` exists. */
const INIT_FILES = [COPY_IDENTITY, COPY_IDENTITY_PENDING, HEAD, HEAD_PENDING, VAULT_METADATA + '.pending', ...LOCK_FILES];

export interface CopyTargetState {
  /** `empty`: no folder, or an empty one. `interrupted`: Foundry's own unfinished `copy init`. `copy`: a copy of this vault. */
  state: 'empty' | 'interrupted' | 'copy';
  /** The `copy_id` in the folder's `COPY.json` (undefined when it has none). */
  copyId: string | undefined;
  /** P-3c B1 (A-46): the folder was there (the inspection's own `lstat`); false only for an absent `empty` target. */
  present: boolean;
  fileSystem: FileSystemReport;
}

export interface InspectTargetOptions extends TargetOptions {
  /**
   * R21-3b (37): the copy id of this device's live `copy init` intent bound to this target (the CLI sets it only
   * then). Without it, a `COPY.json.pending` is never this device's own.
   */
  ownPendingCopyId?: string;
}

/** Keyless and read-only: what the folder holds, after the placement and file-system checks. */
export function inspectCopyTarget(workingVault: string, target: string, options: InspectTargetOptions = {}): CopyTargetState {
  const platform = options.platform ?? hostPlatform;
  workingVault = resolve(workingVault);
  target = resolve(target);
  const working = metadata(workingVault);
  checkPlacement(workingVault, target, platform);
  // R19-1: the probe gets the fully resolved path (junctions and links followed to their final volume).
  const fileSystem = checkFileSystem((options.probe ?? (path => probeFileSystem(path, options)))(
    canonicalPath(nearestExisting(target), platform)));
  const stat = statIfPresent(target);
  if (!stat) return { state: 'empty', copyId: undefined, present: false, fileSystem };
  if (!stat.isDirectory()) throw new SecondCopyError('TARGET_UNSUITABLE', 'not-a-folder');
  const present = true;
  // R20-4: no copy root and no init folder holds more than its inventory, so a fuller folder is not empty.
  const entries: FolderEntry[] = [];
  eachEntry(target, MAX_ROOT_ENTRIES, entry => { entries.push(entry); }, () => { throw new SecondCopyError('TARGET_NOT_EMPTY'); });
  if (entries.length === 0) return { state: 'empty', copyId: undefined, present, fileSystem };
  if (entries.some(entry => entry.name === VAULT_METADATA)) {
    targetMetadata(target, working);
    try {
      checkRootInventory(target, true);
    } catch (error) {
      if (error instanceof VaultFormatError) throw new SecondCopyError('COPY_VERIFY_FAILED', error.code);
      throw error;
    }
    return { state: 'copy', copyId: readCopyIdentity(target, working.vault_id), present, fileSystem };
  }
  const own = entries.every(entry => (entry.isFile() && INIT_FILES.includes(entry.name))
    || (entry.isDirectory() && entry.name === 'segments' && emptyFolder(join(target, 'segments'))));
  if (!own) throw new SecondCopyError('TARGET_NOT_EMPTY');
  const copyId = readCopyIdentity(target, working.vault_id);
  if (copyId !== undefined) return { state: 'interrupted', copyId, present, fileSystem };
  // A-45: `copy init` takes the drive lock before `COPY.json` exists, so its lock files (regular files only) can be
  // all that a crash leaves; they do not make the folder non-empty.
  const rest = entries.filter(entry => !(entry.isFile() && LOCK_FILES.includes(entry.name)));
  if (rest.length === 0) return { state: 'empty', copyId: undefined, present, fileSystem };
  // `COPY.json` is written first, so without it only its own pending file can be Foundry's: and only when this
  // device's live init intent for this target expects it (R21-3a, 37). Any other one is left in place.
  if (rest.every(entry => entry.name === COPY_IDENTITY_PENDING)) {
    if (pendingIdentity(target, working.vault_id, options.ownPendingCopyId) === 'ours') {
      return { state: 'empty', copyId: undefined, present, fileSystem };
    }
    throw new SecondCopyError('TARGET_NOT_EMPTY', 'pending-identity');
  }
  throw new SecondCopyError('TARGET_NOT_EMPTY');
}

export interface InitOptions extends InspectTargetOptions {
  /** The id of the register record for this copy; written to `COPY.json`. */
  copyId: string;
  /** Take over a copy of this vault whose `COPY.json` names another (or no) id: it gets `copyId` (R18-3). */
  adopt?: boolean;
  /**
   * A-45: what the caller's own inspection of the folder found (the CLI's, made before it wrote its intent and
   * register). Under the drive lock the folder is inspected again; another state or copy id is `COPY_VERIFY_FAILED
   * CHANGED` before anything is written. Without it, this call's own inspection before the lock is the reference.
   * P-3c B1: `present` (whether that inspection found the folder) is compared once, before the lock and before any
   * folder is created.
   */
  expected?: ExpectedTarget;
  /**
   * A-45 (37): the copy id whose `COPY.json.pending` this call may remove (the CLI sets it only when the record it
   * finishes is its live intent's record). `ownPendingCopyId` only classifies the folder; it never authorizes a
   * removal. Without this field a pending file is never removed.
   */
  removablePendingCopyId?: string;
  /**
   * TEST ONLY crash points: `init-before-create` right before the last presence look (before the lock and any
   * `mkdirSync`), `init-after-lock` right after the drive lock is taken (before the folder is inspected again),
   * `init-after-identity` after `COPY.json` is written, before the vault layout.
   */
  checkpoint?: (point: 'init-before-create' | 'init-after-lock' | 'init-after-identity') => void;
  /** TEST ONLY: runs after the first inspection and before the drive lock is taken (another initializer's gap). */
  afterInspection?: () => void;
}

export interface CopyInitResult {
  /** A new copy was written in an empty folder. */
  created: boolean;
  /** An interrupted `copy init` of this record was completed, or the folder already was this record's copy. */
  resumed: boolean;
  /** `--adopt` only: the id the folder held before (null when it had no `COPY.json`). */
  adoptedFrom: string | null | undefined;
  fileSystem: FileSystemReport;
  disk: DiskRelation;
}

/** What the caller's inspection found: the state, the copy id and (P-3c B1) whether the folder was there. */
export type ExpectedTarget = { state: CopyTargetState['state']; copyId: string | undefined; present: boolean };

/**
 * P-3c B1, R24-2 (A-46): the last presence look, before the drive lock and before any folder is created. `seen` is
 * the OR of every earlier observation (the caller's inspection and, in `initSecondCopy`, the codec's own): a folder
 * that any of them found and that is gone now is `CHANGED`. A folder none of them found that is there now keeps the
 * earlier path (the drive lock, then the locked re-inspection), so another initializer that holds the lock is still
 * `COPY_BUSY`. Returns whether the folder is there.
 */
function samePresence(target: string, seen: boolean): boolean {
  const present = statIfPresent(target) !== undefined;
  if (seen && !present) throw new SecondCopyError('COPY_VERIFY_FAILED', 'CHANGED');
  return present;
}

/**
 * R23-2: errors that keep their own code when the folder is inspected again for `copy init` (they name the medium or
 * the vault, not a change of the folder). Of these, `inspectCopyTarget` can throw only `VAULT_MISMATCH` (through
 * `targetMetadata` and `readCopyIdentity`); the others are listed so that the rule holds if that ever changes.
 */
const INSPECTION_PASS_THROUGH: readonly string[] = ['WRITE_PROTECTED', 'COPY_BUSY', 'ROLLBACK_DETECTED', 'TAMPER_DETECTED', 'VAULT_MISMATCH'];

/**
 * A-45: the folder under the drive lock is still what was decided on; any difference, and any error other than the
 * R23-2 pass-through codes, is `CHANGED`. P-3c B1: `present` is not compared here (under the lock the folder always
 * exists, also after the empty path created it); `samePresence` compared it before the lock.
 */
function lockedInspection(workingVault: string, target: string, options: InspectTargetOptions, expected: ExpectedTarget): CopyTargetState {
  let locked: CopyTargetState;
  try {
    locked = inspectCopyTarget(workingVault, target, options);
  } catch (error) {
    if (error instanceof SecondCopyError && INSPECTION_PASS_THROUGH.includes(error.code)) throw error;
    throw new SecondCopyError('COPY_VERIFY_FAILED', 'CHANGED');
  }
  if (locked.state !== expected.state || locked.copyId !== expected.copyId) {
    throw new SecondCopyError('COPY_VERIFY_FAILED', 'CHANGED');
  }
  return locked;
}

/** R23-3: the target folder is there (`lstat`: a folder, not a link; the inspection refuses links already). */
function targetIsFolder(target: string): boolean {
  return statIfPresent(target)?.isDirectory() === true;
}

let lockErrorHookForTest: (() => void) | undefined;
/** TEST ONLY: runs in `lockExistingTarget` after the lock error, before anything else (undefined removes it). */
export function setLockErrorHookForTest(hook: (() => void) | undefined): void {
  lockErrorHookForTest = hook;
}

/**
 * R23-3: the drive lock in a folder that must already exist. Nothing is created: a missing folder is `CHANGED`
 * (a pulled drive must not get a new folder or lock file on the file system beneath its mount point). The lock
 * open on a folder that vanished after the check reports "unable to open" (`WRITE_PROTECTED`): the folder is
 * checked again then, and its absence is `CHANGED` too. P-3c B2 (A-46): only that ambiguous case is followed by the
 * folder check; `COPY_BUSY` (and every other error) is rethrown unchanged, whether or not the folder is there now.
 */
function lockExistingTarget(target: string) {
  if (!targetIsFolder(target)) throw new SecondCopyError('COPY_VERIFY_FAILED', 'CHANGED');
  try {
    return takeTargetLock(target);
  } catch (error) {
    lockErrorHookForTest?.();
    if (error instanceof SecondCopyError && error.code === 'WRITE_PROTECTED' && !targetIsFolder(target)) {
      throw new SecondCopyError('COPY_VERIFY_FAILED', 'CHANGED');
    }
    throw error;
  }
}

export interface RefusalOptions extends InspectTargetOptions {
  /** What the caller's own inspection found (the state and copy id its refusal was decided on). */
  expected: ExpectedTarget;
  /** The refusal the caller decided on (the CLI's `COPY_MISMATCH` for an existing folder). */
  refusal: SecondCopyError;
  /** TEST ONLY: runs while the drive lock is held, before the folder is inspected again. */
  checkpoint?: (point: 'refusal-after-lock') => void;
}

/**
 * R23-1 (A-45): a `copy init` refusal that the caller decided from its own inspection (`COPY_MISMATCH`
 * `adopt-required`, `interrupted-init`, `label`, `adopt-again`) is decided again under the drive lock before it is
 * returned. Under the lock, in this order: `WRITE_PROTECTED` or `COPY_BUSY` from the lock; then the folder is
 * inspected again (another state or copy id is `CHANGED`); then the refusal is returned for the caller to throw.
 * Nothing is written apart from the lock's own files, and no folder is created: a missing folder is `CHANGED`, except
 * when the caller's inspection found no folder either (`expected.present` false: there is nothing to lock, and
 * nothing changed), where the refusal is returned at once. P-3c B1, R24-2: presence is compared once, before the
 * lock (`samePresence`); the caller's inspection is the only earlier observation here, so the lockless refusal is
 * returned only when it saw no folder and none is there now, and a folder it saw that is gone now is `CHANGED`.
 */
export function copyInitRefusal(workingVault: string, target: string, options: RefusalOptions): SecondCopyError {
  workingVault = resolve(workingVault);
  target = resolve(target);
  const { expected, refusal, checkpoint, ...inspect } = options;
  if (samePresence(target, expected.present)) {
    writeProtected(() => {
      const lock = lockExistingTarget(target);
      try {
        checkpoint?.('refusal-after-lock');
        lockedInspection(workingVault, target, inspect, expected);
      } finally {
        lock.close();
      }
    });
  }
  return refusal;
}

/**
 * Prepare a folder as the Mode B second copy of record `copyId`. Keyless. `COPY.json` is written first, then the
 * vault layout (`initializeVault`'s work, which completes its own interrupted run), so a retry recognises Foundry's
 * own unfinished folder. A copy of this vault with another id is refused (`COPY_MISMATCH`) unless `adopt` is set.
 * A-45: every path that writes takes the drive lock (`LOCK`, as the vault session does) once the folder exists,
 * inspects the folder again under it and holds it through the identity write and the vault layout. The no-op path
 * (the folder already is this record's complete copy) writes nothing and takes no lock. R23-3: only the empty path
 * with no folder creates it; on every other path a missing folder is `CHANGED` and nothing is created.
 */
export function initSecondCopy(workingVault: string, target: string, options: InitOptions): CopyInitResult {
  const platform = options.platform ?? hostPlatform;
  workingVault = resolve(workingVault);
  target = resolve(target);
  const working = metadata(workingVault);
  let first: CopyTargetState;
  try {
    first = inspectCopyTarget(workingVault, target, options);
  } catch (error) {
    // R23-2: with the caller's inspection as the reference, a folder that is no longer empty (or no longer Foundry's
    // own) is a change since that inspection. Every other code (the medium, the vault, the placement) keeps its own.
    if (options.expected !== undefined && error instanceof SecondCopyError
      && (error.code === 'TARGET_NOT_EMPTY' || error.code === 'COPY_MISMATCH')) {
      throw new SecondCopyError('COPY_VERIFY_FAILED', 'CHANGED');
    }
    throw error;
  }
  const expected = options.expected ?? { state: first.state, copyId: first.copyId, present: first.present };
  // P-3c R24-1 (A-46): a folder the caller did not see that is there at this inspection (another initializer created
  // it) takes the lock path at once: no state or copy-id comparison and no no-op before the lock, so an initializer
  // that holds the lock is `COPY_BUSY`; the locked re-inspection compares state and copy id with `expected`.
  const appeared = !expected.present && first.present;
  if (!appeared && (first.state !== expected.state || first.copyId !== expected.copyId)) {
    throw new SecondCopyError('COPY_VERIFY_FAILED', 'CHANGED');
  }
  // R24-2: every observation before the `mkdirSync` (the caller's, this one); any that saw a folder counts.
  const seen = expected.present || first.present;
  const disk = () => diskRelation(workingVault, target, platform);
  if (!appeared && first.state === 'copy' && first.copyId === options.copyId) {
    return { created: false, resumed: true, adoptedFrom: undefined, fileSystem: first.fileSystem, disk: disk() };
  }
  options.afterInspection?.();
  const identity = {
    vaultId: working.vault_id, createdAt: working.created_at, signingPublicKey: Buffer.from(working.signing_public_key, 'base64'),
  };
  let created = false;
  let resumed = false;
  let adoptedFrom: string | null | undefined;
  let inspected = first;
  writeProtected(() => {
    // R23-3: only the empty path with no folder creates it. On every other path the folder must still be there: a
    // missing one is `CHANGED`, and nothing (no folder, no lock file) is created. P-3c B1, R24-2: presence is compared
    // once, here (`samePresence`, the last look before the lock and the `mkdirSync`): a folder that the caller's
    // inspection or this call's own inspection found and that is gone now is `CHANGED`, so only a target that no
    // observation ever found is created.
    options.checkpoint?.('init-before-create');
    if (!samePresence(target, seen) && first.state === 'empty') mkdirSync(target, { recursive: true, mode: 0o700 });
    const lock = lockExistingTarget(target);
    try {
      options.checkpoint?.('init-after-lock');
      inspected = lockedInspection(workingVault, target, options, expected);
      if (inspected.state === 'empty') {
        writeCopyIdentity(target, working.vault_id, options.copyId, options.removablePendingCopyId, true);
        options.checkpoint?.('init-after-identity');
        initializeVaultLocked(target, identity);
        created = true;
      } else if (inspected.state === 'interrupted') {
        if (inspected.copyId !== options.copyId) throw new SecondCopyError('COPY_MISMATCH', 'interrupted-init');
        removeOwnPendingIdentity(target, working.vault_id, options.removablePendingCopyId);
        initializeVaultLocked(target, identity);
        resumed = true;
      } else if (options.adopt) {
        adoptedFrom = inspected.copyId ?? null;
        writeCopyIdentity(target, working.vault_id, options.copyId, options.removablePendingCopyId, false);
      } else {
        throw new SecondCopyError('COPY_MISMATCH', 'adopt-required');
      }
    } finally {
      lock.close();
    }
  });
  return { created, resumed, adoptedFrom, fileSystem: inspected.fileSystem, disk: disk() };
}

// ---------------------------------------------------------------------------------------------------------------
// The vault session.

export type CopyCheckpoint =
  | 'after-stream-files' | 'after-signature' | 'after-manifest-pending' | 'after-manifest-rename'
  | 'after-read-back' | 'after-chmod' | 'after-read-only' | 'after-keyring-rename' | 'after-keyring'
  | 'after-session-end' | 'after-head-update';

/** What a session makes durable on the drive (R20-1), as reported to the TEST ONLY `onSync` observer. */
export type CopySync = 'segment-file' | 'segment-dir' | 'keyring-file' | 'keyring-dir' | 'head-published' | 'session-removed';

export interface SessionOptions extends TargetOptions {
  /** The head recorded on this working device for this copy (null or absent: never sealed). */
  recorded?: { segment: number; hash: string } | null;
  /** The selected record's id: the drive's `COPY.json` must hold it (`COPY_MISMATCH`). Absent: not checked. */
  copyId?: string;
  /** TEST ONLY crash points. A throw here stops the session at that point, like a pulled drive. */
  checkpoint?: (point: CopyCheckpoint, segment: number) => void;
  /**
   * TEST ONLY observer: called, in order, each time the session decides to sync something on the drive, before the
   * platform check (so the decision is visible on Windows too, where folder syncs do nothing).
   */
  onSync?: (event: CopySync, segment: number) => void;
  /** TEST ONLY: runs after phase 1 (read-only) and before phase 2 (lock, recovery). */
  afterInspection?: () => void;
}

export interface SealResult {
  previous: { segment: number; hash: string };
  head: { segment: number; hash: string };
  sealedAt: string;
  segmentsCopied: number;
  filesCopied: number;
  bytesCopied: number;
  keyringVersion: number;
  /** R27-1: SHA-256 (64 lowercase hex) of the exact keyring bytes this seal wrote to (or found on) the drive. */
  keyringSha256: string;
  /** False when the drive already held exactly this keyring. */
  keyringWritten: boolean;
  anchor: VaultAnchor;
}

export interface SessionReport {
  fileSystem: FileSystemReport;
  disk: DiskRelation;
  /** The verified head of the drive before this session. */
  driveHead: { segment: number; hash: string };
  /**
   * The first segment folder an interrupted session left uncommitted (or unfinished), removed after the step-3 check
   * and copied again by this session.
   */
  removedPartialSegment: number | undefined;
  /** `HEAD.json` was behind the verified chain (an interrupted session); `seal` rewrites it last (R19-2). */
  completedHead: boolean;
  /** Committed segments (recorded ones included) that were writable and were made read-only again. */
  protectedSegments: number;
}

const KEYRING_ENTRY = /^keyring\.json(?:\.lock\.sqlite(?:-journal|-wal|-shm)?|\.pending-[0-9a-f]{32})?$/u;

/**
 * Every entry of the drive's `keyring/` folder must be a regular file with a name a keyring writer uses. The count is
 * checked first (39), as for a committed segment, so an over-cap folder is `TOO_MANY_ENTRIES` even when a malformed
 * entry comes before the cap.
 */
function checkDriveKeyring(target: string): void {
  const folder = join(target, 'keyring');
  const stat = statIfPresent(folder);
  if (!stat) return;
  check(stat.isDirectory(), 'INVENTORY');
  eachSegmentEntry(folder, () => {});
  eachSegmentEntry(folder, entry => check(entry.isFile() && KEYRING_ENTRY.test(entry.name), 'INVENTORY'));
}

/**
 * Segment folder numbers on the drive (every entry must be a real folder with a segment name). Listed one entry at
 * a time and kept as numbers only; `segments/` has no format cap (a long history is valid).
 */
function segmentFolders(target: string): number[] {
  const root = join(target, 'segments');
  check(statIfPresent(root)?.isDirectory(), 'INVENTORY');
  const numbers: number[] = [];
  eachEntry(root, Number.MAX_SAFE_INTEGER, entry => {
    const number = Number(entry.name);
    check(entry.isDirectory() && Number.isSafeInteger(number) && number > 0 && entry.name === segmentName(number), 'INVENTORY');
    numbers.push(number);
  });
  return numbers.sort((a, b) => a - b);
}

/**
 * The highest segment folder when it has no manifest. Its contents must be what an interrupted copy leaves. The count
 * is checked first (39), so an over-cap folder is `TOO_MANY_ENTRIES` even when a malformed entry comes before the cap.
 */
function findPartialSegment(target: string, folders: readonly number[]): number | undefined {
  const last = folders.at(-1);
  if (last === undefined) return undefined;
  const folder = join(target, 'segments', segmentName(last));
  if (statIfPresent(join(folder, MANIFEST))) return undefined;
  eachSegmentEntry(folder, () => {});
  eachSegmentEntry(folder, entry => {
    const allowed = entry.isFile() && (entry.name === SIGNATURE || entry.name === MANIFEST_PENDING
      || /^(?:events|pack)-[0-9]{4,16}\.fvr$/u.test(entry.name));
    check(allowed, 'INVENTORY');
  });
  return last;
}

const SEGMENT_ENTRY = /^(?:MANIFEST\.json(?:\.pending)?|MANIFEST\.sig|(?:events|pack)-[0-9]{4,16}\.fvr)$/u;

/**
 * An uncommitted segment folder may hold only regular files with the names a copy writes (it is never read). The
 * count is checked first (39), so an over-cap folder is `TOO_MANY_ENTRIES` even when a malformed entry comes before
 * the cap.
 */
function checkUncommitted(folder: string): void {
  eachSegmentEntry(folder, () => {});
  eachSegmentEntry(folder, entry => check(entry.isFile() && SEGMENT_ENTRY.test(entry.name), 'INVENTORY'));
}

const SESSION_FORMAT = 'foundry-copy-session/1';
const MAX_SESSION_BYTES = 256;

/**
 * R19-2: the drive's durable "session in progress" state (`SESSION.json`): the verified head the session started
 * from. While it exists, every segment folder after that head is uncommitted, and the next session removes and copies
 * it again. Bounded and keyless; undefined when there is none.
 */
function readSessionState(target: string): { segment: number; hash: string } | undefined {
  const bytes = readRegularFile(join(target, COPY_SESSION), MAX_SESSION_BYTES);
  if (bytes === undefined) return undefined;
  const value = parseCanonical(bytes);
  object(value, 'format segment manifest_sha256');
  check(value.format === SESSION_FORMAT, 'INVENTORY');
  integer(value.segment);
  hex(value.manifest_sha256, 32);
  if (value.segment === 0) check(value.manifest_sha256 === GENESIS_HASH, 'INVENTORY');
  return { segment: value.segment, hash: value.manifest_sha256 };
}

/** The largest `HEAD.json` (as `readHead` bounds it). */
const MAX_HEAD_BYTES = 128;

/**
 * R21-1 (55): `HEAD.json` as phase 1 read it, once: whether a file was there, and the bytes read (undefined when it
 * was missing, or was not a regular file of at most `MAX_HEAD_BYTES`). R22-1 (57): this read never throws; any error
 * (a format fault or an OS error such as `EACCES` or `EIO`) gives the fault marker, so step 3 still runs first and
 * the head judgement after it reports a bad head. The re-check under the drive lock compares these exact bytes.
 */
interface HeadRead {
  present: boolean;
  bytes: Buffer | undefined;
  sha256: string | undefined;
}

function readHeadOnce(target: string): HeadRead {
  const path = join(target, HEAD);
  try {
    const bytes = readRegularFile(path, MAX_HEAD_BYTES);
    return { present: bytes !== undefined, bytes, sha256: bytes === undefined ? undefined : sha256(bytes) };
  } catch {
    // R22-1 (57): an unreadable head is a head fault, judged after the rollback check (never `[IO]` before it).
    return { present: true, bytes: undefined, sha256: undefined };
  }
}

/** The head in the bytes phase 1 read; any fault there is `HEAD` (as `readHead` reports it). */
function parseHeadRead(read: HeadRead): { segment: number; hash: string } {
  if (read.bytes === undefined) throw new VaultFormatError('HEAD');
  return parseHead(read.bytes);
}

/**
 * R20-1 (54): the head `HEAD.json` names when it is after `base` (the segment of `SESSION.json`), else undefined. A
 * missing or unreadable `HEAD.json` gives undefined here; the head classification after step 3 reports it.
 */
function publishedBeyond(read: HeadRead, base: number): { segment: number; hash: string } | undefined {
  let head: { segment: number; hash: string };
  try {
    head = parseHeadRead(read);
  } catch (error) {
    if (error instanceof VaultFormatError) return undefined;
    throw error;
  }
  return head.segment > base ? head : undefined;
}

/** Write `SESSION.json` atomically (pending name, fsync, rename, folder sync) before the first change of a session. */
function writeSessionState(target: string, position: ChainPosition): void {
  const pending = join(target, COPY_SESSION_PENDING);
  removeRegularFile(pending);
  writePending(pending, Buffer.from(canonical({ format: SESSION_FORMAT, segment: position.segment, manifest_sha256: position.hash })));
  renameWithRetry(pending, join(target, COPY_SESSION));
  syncDirectory(target);
}

/** The TEST ONLY hooks of one session that the drive-protection steps report to. */
interface SessionHooks {
  point: (name: CopyCheckpoint, segment: number) => void;
  sync: (event: CopySync, segment: number) => void;
}

/**
 * R20-5 (53): file systems whose folders keep their write bits whatever `chmod` asks (Linux exFAT keeps directory
 * write bits and ignores the change). There only the segment FILES carry the read-only state (exFAT's read-only
 * attribute); every other file system also has its segment folders checked. FAT variants never reach this code:
 * they are refused in step 1.
 */
const FILE_MODES_ONLY: ReadonlySet<string> = new Set(['exfat']);

/** True when the probed file system keeps folder write bits, so only file modes are set and checked (R20-5). */
function fileModesOnly(fileSystem: FileSystemReport): boolean {
  return fileSystem.type !== undefined && FILE_MODES_ONLY.has(fileSystem.type);
}

/** Remove the write bits of every file of a segment folder (the folder's own mode is left alone, R20-5). */
function makeFilesReadOnly(folder: string): void {
  eachSegmentEntry(folder, entry => {
    const path = join(folder, entry.name);
    const mode = statIfPresent(path)!.mode & 0o777;
    if (mode & 0o222) chmodSync(path, mode & ~0o222);
  });
}

/**
 * Make a segment folder read-only again when any entry is writable, then make its mode bits durable on POSIX (fsync
 * of every file and of the folder) and check them. R20-1 (46): the sync runs whether or not this call changed a
 * mode, because a mode change of an interrupted session can look right and still be lost by a power cut. With
 * `filesOnly` (R20-5, exFAT) only the files are made read-only and checked; they and the folder are still synced.
 */
function protectSegment(folder: string, segment: number, hooks: SessionHooks, filesOnly: boolean): boolean {
  const changed = writable(folder, filesOnly);
  if (changed) {
    if (filesOnly) makeFilesReadOnly(folder);
    else makeReadOnly(folder);
  }
  hooks.point('after-chmod', segment);
  eachSegmentEntry(folder, entry => {
    check(entry.isFile(), 'INVENTORY');
    hooks.sync('segment-file', segment);
    syncFile(join(folder, entry.name));
  });
  hooks.sync('segment-dir', segment);
  syncDirectory(folder);
  check(!writable(folder, filesOnly), 'INVENTORY');
  return changed;
}

/**
 * Every manifest and signature on the drive is a regular file within its size limit, before any is read. R20-4:
 * each folder's entry count is checked first, so the whole-folder listing of the chain scan stays bounded.
 */
function checkManifestSizes(target: string, folders: readonly number[]): void {
  for (const number of folders) {
    const folder = join(target, 'segments', segmentName(number));
    eachSegmentEntry(folder, () => {});
    for (const [name, limit] of [[MANIFEST, MAX_MANIFEST_BYTES], [SIGNATURE, 64], [MANIFEST_PENDING, MAX_MANIFEST_BYTES]] as const) {
      const stat = statIfPresent(join(folder, name));
      if (stat) check(stat.isFile() && stat.size <= limit, 'INVENTORY');
    }
  }
}

function removeFolder(folder: string): void {
  check(statIfPresent(folder)?.isDirectory(), 'INVENTORY');
  chmodSync(folder, 0o700);
  // The names are collected first (bounded), so no entry is removed while the folder is being listed.
  const names: string[] = [];
  eachSegmentEntry(folder, entry => {
    // Only regular files are ever made writable and removed; a link is never followed by chmod.
    check(entry.isFile(), 'INVENTORY');
    names.push(entry.name);
  });
  for (const name of names) {
    const path = join(folder, name);
    chmodSync(path, 0o600);
    unlinkSync(path);
  }
  syncDirectory(folder);
  rmdirSync(folder);
}

/** Any write bit on the segment's files, or (POSIX, unless `filesOnly`) on the folder itself. */
function writable(folder: string, filesOnly: boolean): boolean {
  if (hostPlatform !== 'win32' && !filesOnly && statSync(folder).mode & 0o222) return true;
  let found = false;
  eachSegmentEntry(folder, entry => {
    if (!found && statIfPresent(join(folder, entry.name))!.mode & 0o222) found = true;
  });
  return found;
}

/** Step 3: the drive against the recorded head and against the working chain. Throws before any change. */
function compareHeads(
  workingVault: string, target: string, drive: ChainPosition, expected: { segment: number; hash: string },
  partial: number | undefined,
): void {
  if (drive.segment < expected.segment) throw new SecondCopyError('ROLLBACK_DETECTED', 'drive-older-than-recorded');
  if (expected.segment > 0 && manifestHash(target, expected.segment) !== expected.hash) {
    throw new SecondCopyError('TAMPER_DETECTED', 'recorded-segment-differs');
  }
  for (let segment = 1; segment <= drive.segment; segment++) {
    const workingHash = manifestHash(workingVault, segment);
    if (workingHash === undefined) throw new SecondCopyError('ROLLBACK_DETECTED', 'working-older-than-drive');
    if (workingHash !== manifestHash(target, segment)) throw new SecondCopyError('TAMPER_DETECTED', 'chains-differ');
  }
  if (partial !== undefined && partial <= expected.segment) throw new SecondCopyError('TAMPER_DETECTED', 'recorded-segment-incomplete');
}

interface Inspection {
  meta: VaultMetadata;
  copyId: string | undefined;
  folders: number[];
  partial: number | undefined;
  /** The drive's "session in progress" state (R19-2), and the uncommitted segment folders after it. */
  session: { segment: number; hash: string } | undefined;
  uncommitted: number[];
  position: ChainPosition;
  previous: ChainPosition;
  expected: { segment: number; hash: string };
  /** `HEAD.json` names the verified head (`current`) or an earlier chain position at or after the recorded head. */
  head: 'current' | 'behind';
  /** R21-1a (55): whether phase 1 found `HEAD.json`, and the SHA-256 of exactly the bytes it judged. */
  headFile: { present: boolean; sha256: string | undefined };
  /** P-4a (A-58): the first segment folder left out of the scan (uncommitted or partial), if any. */
  exclude: number | undefined;
}

/**
 * What the drive is checked against: the working vault (its identity and signing key, its chain, the recorded head
 * and the selected copy id), or only a printed anchor (R19-4: a person with the drive and the anchor, no Foundry home).
 */
type DriveTrust =
  | { workingVault: string; working: VaultMetadata; recorded: { segment: number; hash: string } | null | undefined; copyId: string | undefined }
  | { anchor: VaultAnchor };

function anchoredMetadata(target: string, digest?: (file: ManifestFile) => void): VaultMetadata {
  if (!statIfPresent(join(target, VAULT_METADATA))?.isFile()) throw new SecondCopyError('NOT_A_COPY');
  try {
    return metadata(target, digest);
  } catch (error) {
    if (error instanceof VaultFormatError) throw new SecondCopyError('NOT_A_COPY', 'metadata');
    throw error;
  }
}

/**
 * Phase 1 (steps 1 to 3 and the head classification): keyless, read-only and bounded (every manifest, signature and
 * identity file is size-checked before it is read). With an anchor, the anchor is the trust input: the chain must
 * hold the anchored segment with the anchored hash under the anchored signing key.
 */
function inspectDrive(target: string, trust: DriveTrust, restore?: RestoreInventory): Inspection {
  const anchor = 'anchor' in trust ? trust.anchor : undefined;
  const meta = 'anchor' in trust ? anchoredMetadata(target, restore && (file => { restore.metadata = file; }))
    : targetMetadata(target, trust.working);
  const inspectedManifestHash = (segment: number) => restore === undefined ? manifestHash(target, segment)
    : segment === 0 ? GENESIS_HASH : restore.segments[segment - 1]?.[0]?.sha256;
  const expected = 'anchor' in trust
    ? { segment: trust.anchor.segment, hash: trust.anchor.manifestHash }
    : trust.recorded ?? { segment: 0, hash: GENESIS_HASH };
  integer(expected.segment);
  hex(expected.hash, 32);
  let copyId: string | undefined;
  let folders: number[];
  let partial: number | undefined;
  let session: Inspection['session'];
  let published: { segment: number; hash: string } | undefined;
  let uncommitted: number[] = [];
  let position: ChainPosition;
  let previous: ChainPosition;
  let headRead: HeadRead;
  let exclude: number | undefined;
  // P-3c A2 (A-46): the first OS error from reading COPY.json or SESSION.json, thrown unchanged after step 3.
  let auxiliaryFault: { error: unknown } | undefined;
  const deferred = <T>(read: () => T): { value: T } | undefined => {
    try {
      return { value: read() };
    } catch (error) {
      if (!osReadError(error)) throw error;
      auxiliaryFault ??= { error };
      return undefined;
    }
  };
  try {
    eachEntry(target, MAX_ROOT_ENTRIES, () => {});
    checkRootInventory(target, true);
    const identityRead = deferred(() => readCopyIdentity(target, meta.vault_id));
    copyId = identityRead?.value;
    // P-3c A2: no copy-id decision is made from a COPY.json that could not be read; its fault comes first.
    if (identityRead !== undefined && !('anchor' in trust) && trust.copyId !== undefined && copyId !== trust.copyId) {
      throw new SecondCopyError('COPY_MISMATCH', copyId === undefined ? 'missing' : 'different');
    }
    check(!statIfPresent(join(target, 'open')), 'INVENTORY');
    checkDriveKeyring(target);
    for (const name of [HEAD_PENDING, COPY_IDENTITY_PENDING, COPY_SESSION_PENDING]) {
      const stat = statIfPresent(join(target, name));
      if (stat) check(stat.isFile(), 'INVENTORY');
    }
    // R21-1a (55): HEAD.json is read once, with or without SESSION.json; every head decision below uses these bytes,
    // and the re-check under the drive lock compares them.
    headRead = readHeadOnce(target);
    const sessionRead = deferred(() => readSessionState(target));
    session = sessionRead?.value;
    folders = segmentFolders(target);
    // P-3c A2 (A-46): with SESSION.json unreadable the session state is unknown, so the scan stops at the recorded seal
    // (in anchor mode `expected` is the anchor's segment): the folders up to it are committed by this device's own
    // register, and a session's base is never below it (`writeSessionState` records the verified drive head). There is
    // no partial or uncommitted classification, and the folders above the bound are not read. The fault comes after
    // step 3.
    const bound = sessionRead === undefined ? expected.segment + 1 : undefined;
    if (bound === undefined && session !== undefined) {
      // R19-2: an interrupted session's segments are uncommitted: never read, only type-checked, then removed.
      // R20-1 (54): `SESSION.json` is removed only after `HEAD.json` is durably published, so a head after the
      // session's base means the stop came between the two. The published head then decides: the segments up to it
      // are committed (and must verify, ending exactly at that head), the ones after it are uncommitted.
      published = publishedBeyond(headRead, session.segment);
      const base = published?.segment ?? session.segment;
      uncommitted = folders.filter(number => number > base);
      for (const number of uncommitted) checkUncommitted(join(target, 'segments', segmentName(number)));
    } else if (bound === undefined) {
      partial = findPartialSegment(target, folders);
    }
    checkManifestSizes(target, folders.filter(number => !uncommitted.includes(number) && (bound === undefined || number < bound)));
    exclude = bound ?? uncommitted[0] ?? partial;
    ({ position, previous } = scanSealed(target, meta, new StreamScanner(), undefined, anchor, undefined, undefined,
      exclude, undefined, undefined, restore && { limit: MAX_MANIFEST_BYTES, code: 'INVENTORY' },
      restore && ((_, files, keyIds) => {
        restore.segments.push(files);
        for (const id of keyIds) restore.keyIds.add(id);
      })));
    if (partial !== undefined) check(partial === position.segment + 1, 'INVENTORY');
  } catch (error) {
    if (error instanceof VaultFormatError) {
      if (error.code === 'ANCHOR') throw error;
      throw new SecondCopyError('COPY_VERIFY_FAILED', error.code);
    }
    throw error;
  }
  // Step 3 comes before any judgement of HEAD.json: a lost newest segment with a surviving HEAD is a rollback.
  if (!('anchor' in trust)) compareHeads(trust.workingVault, target, position, expected, partial);
  // P-3c A4 (A-46): after step 3, first the deferred COPY.json/SESSION.json read fault (the same error object as
  // before P-3c), then (A1) a HEAD.json read fault, then the published-head and session checks.
  if (auxiliaryFault !== undefined) throw auxiliaryFault.error;
  if (headRead.present && headRead.bytes === undefined) throw new SecondCopyError('COPY_VERIFY_FAILED', 'HEAD');
  // R21-2 (56): the published head must end the verified chain, judged only after the recorded-seal comparison, so a
  // lost newest segment under a surviving head and an older SESSION.json is still a rollback (before any write).
  if (published !== undefined && (published.segment !== position.segment || published.hash !== position.hash)) {
    throw new SecondCopyError('COPY_VERIFY_FAILED', 'HEAD');
  }
  // The committed chain ends exactly where the interrupted session started, or (R20-1) at its verified published
  // head, which then lies after the session's base on the same chain.
  if (session !== undefined && (published === undefined
    ? session.segment !== position.segment || session.hash !== position.hash
    : inspectedManifestHash(session.segment) !== session.hash)) {
    throw new SecondCopyError('COPY_VERIFY_FAILED', 'INVENTORY');
  }
  let head: Inspection['head'];
  try {
    const recordedHead = parseHeadRead(headRead);
    if (headMatches(recordedHead, position)) {
      head = 'current';
    } else {
      check(recordedHead.segment >= expected.segment && recordedHead.segment < position.segment
        && inspectedManifestHash(recordedHead.segment) === recordedHead.hash, 'HEAD');
      head = 'behind';
    }
  } catch (error) {
    if (error instanceof VaultFormatError) throw new SecondCopyError('COPY_VERIFY_FAILED', error.code === 'INVENTORY' ? 'INVENTORY' : 'HEAD');
    throw error;
  }
  return {
    meta, copyId, folders, partial, session, uncommitted, position, previous, expected, head,
    headFile: { present: headRead.present, sha256: headRead.sha256 }, exclude,
  };
}

/** Before the drive lock, without writing anything: the root and the keyring folder accept writes. */
function writableCheck(target: string): void {
  writeProtected(() => {
    accessSync(target, constants.W_OK);
    const keyring = join(target, 'keyring');
    if (statIfPresent(keyring)) accessSync(keyring, constants.W_OK);
  });
}

/** After the lock and the re-check (R19-7): the medium accepts writes, without leaving anything lasting. */
function writableProbe(target: string): void {
  writeProtected(() => {
    const keyring = join(target, 'keyring');
    if (!statIfPresent(keyring)) mkdirSync(keyring, { mode: 0o700 });
    check(statIfPresent(keyring)?.isDirectory(), 'INVENTORY');
    accessSync(keyring, constants.W_OK);
    // The probe uses the abandoned-temp-file name the session removes, so a crash here leaves nothing lasting.
    const probe = join(keyring, `keyring.json.pending-${randomBytes(16).toString('hex')}`);
    const fd = openSync(probe, 'wx', 0o600);
    try {
      writeSync(fd, Buffer.from('probe'), 0, 5, 0);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    unlinkSync(probe);
  });
}

function takeTargetLock(target: string) {
  try {
    // A-51: the drive lock, rank 2 (also the target's own vault writer lock: same file).
    return rankedLock('drive', () => acquireWriterLock(join(target, LOCK)), 'close');
  } catch (error) {
    if (error instanceof LockOrderError) throw error;
    if (READ_ONLY_CODES.includes(errorCode(error) ?? '')) throw new SecondCopyError('WRITE_PROTECTED');
    const message = error instanceof Error ? error.message : '';
    // node:sqlite reports a read-only medium as ERR_SQLITE_ERROR, not as an errno code.
    if (/readonly|read-only|unable to open/iu.test(message)) throw new SecondCopyError('WRITE_PROTECTED');
    if (/locked|busy/iu.test(message)) throw new SecondCopyError('COPY_BUSY');
    throw error;
  }
}

/**
 * After the lock: the drive is still what phase 1 verified. R22-2 (55): any error here (an OS error, a
 * `SecondCopyError` such as `TOO_MANY_ENTRIES`, or a format fault) is `CHANGED`; it runs before the write probe.
 */
function recheck(target: string, inspection: Inspection, vaultId: string): void {
  try {
    const folders = segmentFolders(target);
    check(folders.length === inspection.folders.length && folders.every((n, i) => n === inspection.folders[i]), 'INVENTORY');
    check(manifestHash(target, inspection.position.segment) === inspection.position.hash, 'CHAIN');
    check(readCopyIdentity(target, vaultId) === inspection.copyId, 'INVENTORY');
    const session = readSessionState(target);
    check(session?.segment === inspection.session?.segment && session?.hash === inspection.session?.hash, 'INVENTORY');
    // R21-1a (55): HEAD.json is still the file phase 1 judged (same bounded reader; a read fault here is a change).
    const head = readRegularFile(join(target, HEAD), MAX_HEAD_BYTES);
    check((head !== undefined) === inspection.headFile.present, 'INVENTORY');
    check(head === undefined || sha256(head) === inspection.headFile.sha256, 'INVENTORY');
  } catch {
    throw new SecondCopyError('COPY_VERIFY_FAILED', 'CHANGED');
  }
}

/**
 * R21-1b (55): under the drive lock, immediately before a folder is removed, it is checked again as phase 1 checked
 * it (an uncommitted folder holds only names a copy writes; a legacy partial folder also still has no manifest).
 * R22-2 (55): any error here (an OS error, `TOO_MANY_ENTRIES` from a folder that grew past its cap, or a format
 * fault) is `CHANGED`, before anything in the folder is removed.
 */
function stillUncommitted(folder: string, partial: boolean): void {
  try {
    checkUncommitted(folder);
    if (partial) check(!statIfPresent(join(folder, MANIFEST)), 'INVENTORY');
  } catch {
    throw new SecondCopyError('COPY_VERIFY_FAILED', 'CHANGED');
  }
}

function copyStream(source: string, destination: string, file: ManifestFile, buffer: Buffer): void {
  const input = openSync(source, 'r');
  try {
    check(fstatSync(input).size === file.bytes, 'FILE_SIZE');
    const output = openSync(destination, 'wx', 0o600);
    try {
      const hash = createHash('sha256');
      let offset = 0;
      while (offset < file.bytes) {
        const count = readSync(input, buffer, 0, Math.min(buffer.length, file.bytes - offset), offset);
        check(count > 0, 'LENGTH');
        const chunk = buffer.subarray(0, count);
        hash.update(chunk);
        let written = 0;
        while (written < count) {
          const step = writeSync(output, chunk, written, count - written, offset + written);
          check(step > 0, 'LENGTH');
          written += step;
        }
        offset += count;
      }
      check(hash.digest('hex') === file.sha256, 'FILE_HASH');
      fsyncSync(output);
    } finally {
      closeSync(output);
    }
  } finally {
    closeSync(input);
  }
}

function keyringVersionOf(bytes: Buffer, vaultId: string): number {
  const value = parseCanonical(bytes);
  check(value !== null && typeof value === 'object' && !Array.isArray(value) && value.vault_id === vaultId, 'KEY');
  integer(value.version, 1);
  return value.version;
}

/** fsync one regular file. POSIX only: a Windows flush needs write access, and Windows folder syncs do nothing. */
function syncFile(path: string): void {
  if (hostPlatform === 'win32') return;
  const fd = openSync(path, 'r');
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/**
 * Write the working keyring to the drive unless the drive holds exactly these bytes. The drive file is read only
 * when its size equals the working keyring's, and then only that many bytes, so a huge planted file costs nothing.
 * R20-1 (35): the keyring file and its folder are synced in both cases, so a rename of an interrupted session that
 * was never synced is durable before any head names the new segments.
 */
function publishDriveKeyring(
  target: string, bytes: Buffer, sync: (event: CopySync) => void, afterRename: () => void,
): boolean {
  const folder = join(target, 'keyring');
  const destination = join(folder, 'keyring.json');
  const stat = statIfPresent(destination);
  if (stat) {
    check(stat.isFile(), 'INVENTORY');
    if (stat.size === bytes.length && readRegularFile(destination, bytes.length)?.equals(bytes)) {
      sync('keyring-file');
      syncFile(destination);
      sync('keyring-dir');
      syncDirectory(folder);
      return false;
    }
  }
  const pending = join(folder, `keyring.json.pending-${randomBytes(16).toString('hex')}`);
  try {
    sync('keyring-file');
    writePending(pending, bytes);
    renameWithRetry(pending, destination);
  } catch (error) {
    try { unlinkSync(pending); } catch { /* keep the first failure */ }
    throw error;
  }
  afterRename();
  sync('keyring-dir');
  syncDirectory(folder);
  // R19-2: the keyring that landed is re-checked before any head names the new segments.
  check(readRegularFile(destination, bytes.length)?.equals(bytes), 'KEY');
  return true;
}

export const COPY_BUFFER_BYTES = 1024 * 1024;

/** Phase 1 of a session (steps 1 to 3): keyless and read-only, nothing written on either side, no lock taken. */
function inspectSession(workingVault: string, target: string, options: SessionOptions) {
  const platform = options.platform ?? hostPlatform;
  const working = metadata(workingVault);
  checkPlacement(workingVault, target, platform);
  if (!statIfPresent(target)?.isDirectory()) throw new SecondCopyError('NOT_A_COPY');
  // R19-1: the probe gets the fully resolved path (junctions and links followed to their final volume).
  const fileSystem = checkFileSystem((options.probe ?? (path => probeFileSystem(path, options)))(canonicalPath(target, platform)));
  const inspection = inspectDrive(target, { workingVault, working, recorded: options.recorded, copyId: options.copyId });
  return { working, fileSystem, inspection };
}

/**
 * Phase 1 only (R19-7): the CLI runs this before it takes the working-home lock, so a rollback, tamper or damaged
 * drive is refused before anything is written on either side. The session repeats it under the locks.
 */
export function checkSecondCopySession(workingVault: string, target: string, options: SessionOptions = {}): void {
  inspectSession(resolve(workingVault), resolve(target), options);
}

/** What `verifySecondCopy` checked: the committed chain head of the drive. */
export interface CopyCheck {
  segment: number;
  hash: string;
  /** Segment folders of an interrupted session that were left out (they are not part of the copy yet). */
  uncommitted: number;
}

/** P-4a (A-58; fix r1 B9: a separate result, so `verifySecondCopy` keeps its exact old shape). */
export interface CopyReadCheck extends CopyCheck {
  /** S4: the last event sequence of the verified chain (from record headers; keyless). */
  lastEventSequence: number;
  /** S1: what an in-place read of this copy is bound to (with the keyring snapshot: `CaptureOptions.secondCopy`). */
  read: SecondCopyRead;
}

interface RestoreInventory {
  metadata?: ManifestFile;
  segments: (readonly ManifestFile[])[];
  keyIds: Set<string>;
}

interface RestoreCopyReadCheck extends CopyReadCheck {
  files: {
    readonly metadata: Readonly<ManifestFile>;
    /** Entry 0 describes segment 1. Only committed segments; each starts with its manifest and signature. */
    readonly segments: readonly (readonly Readonly<ManifestFile>[])[];
  };
  readonly recordKeyIds: ReadonlySet<string>;
  readonly signingPublicKey: string;
}

/**
 * `vault verify-copy` (R19-4): the session's bounded, read-only, keyless inspection, and nothing else. Against the
 * working vault: its identity and signing key, the selected copy id, the recorded head as an ancestor of the drive's
 * chain, and the working chain. Against an anchor alone: the anchor's vault, signing key, segment and hash.
 */
export function verifySecondCopy(
  target: string,
  trust: { workingVault: string; recorded: { segment: number; hash: string }; copyId: string } | { anchor: VaultAnchor },
): CopyCheck {
  const { segment, hash, uncommitted } = inspectSecondCopyRead(target, trust);
  return { segment, hash, uncommitted };
}

/**
 * P-4a (A-58, S1, S4): `verifySecondCopy`'s inspection (the same trust arms, keyless, read-only), plus the verified
 * chain's last event sequence and the bounds an in-place read is held to: the verified head and the first segment
 * folder the inspection left out (an interrupted session's or a partial one). HEAD.json is never trusted: a head that
 * is behind the verified chain is accepted, and the read ends at the verified head.
 */
export function inspectSecondCopyRead(
  target: string, trust: { anchor: VaultAnchor; restore: true },
): RestoreCopyReadCheck;
export function inspectSecondCopyRead(
  target: string,
  trust: { workingVault: string; recorded: { segment: number; hash: string }; copyId: string } | { anchor: VaultAnchor },
): CopyReadCheck;
export function inspectSecondCopyRead(
  target: string,
  trust: { workingVault: string; recorded: { segment: number; hash: string }; copyId: string }
    | { anchor: VaultAnchor; restore?: true },
): CopyReadCheck | RestoreCopyReadCheck {
  target = resolve(target);
  let inspection: Inspection;
  const restore: RestoreInventory | undefined = 'anchor' in trust && trust.restore
    ? { segments: [], keyIds: new Set() } : undefined;
  if ('anchor' in trust) {
    if (!statIfPresent(target)?.isDirectory()) throw new SecondCopyError('NOT_A_COPY');
    inspection = inspectDrive(target, { anchor: trust.anchor }, restore);
  } else {
    const workingVault = resolve(trust.workingVault);
    const working = metadata(workingVault);
    checkPlacement(workingVault, target, hostPlatform);
    if (!statIfPresent(target)?.isDirectory()) throw new SecondCopyError('NOT_A_COPY');
    inspection = inspectDrive(target, { workingVault, working, recorded: trust.recorded, copyId: trust.copyId });
  }
  const { segment, hash, lastEventSequence } = inspection.position;
  const result: CopyReadCheck = {
    segment, hash, uncommitted: inspection.uncommitted.length, lastEventSequence,
    read: { head: { segment, hash }, ...(inspection.exclude === undefined ? {} : { exclude: inspection.exclude }) },
  };
  return restore === undefined ? result : {
    ...result, files: { metadata: restore.metadata!, segments: restore.segments },
    recordKeyIds: restore.keyIds, signingPublicKey: inspection.meta.signing_public_key,
  };
}

/** Fix r1 (B6): the most bytes `readSecondCopyKeyring` reads (a keyring is far smaller; a larger file is INVENTORY). */
export const MAX_COPY_KEYRING_BYTES = 16 * 1024 * 1024;

/**
 * P-4a fix r1 (B6): read the copy's `keyring/keyring.json` ONCE, bounded, as a regular file. Every later decision of
 * an in-place read (the keyring comparison, the throwaway index keyring, unlock, replay, skip counting, projection)
 * uses these bytes, and a restore writes exactly them; the file is never read again. Not parsed here.
 */
export function readSecondCopyKeyring(target: string): Buffer {
  const folder = join(resolve(target), 'keyring');
  check(statIfPresent(folder)?.isDirectory(), 'INVENTORY');
  return readDocument(join(folder, 'keyring.json'), 'INVENTORY', MAX_COPY_KEYRING_BYTES);
}

/**
 * R29-2: bounded, read-only preparation returning the exact closed `segment` and `keyringVersion` that `seal` will
 * publish, before either the working vault or the second-copy drive is written.
 */
export function prospectiveSealBounds(
  workingVault: string, unlocked: UnlockedKeyring,
): { segment: number; keyringVersion: number } {
  workingVault = resolve(workingVault);
  try {
    const meta = metadata(workingVault);
    check(unlocked.keyring.vault_id === meta.vault_id, 'KEY');
    const keyringVersion = collectionKeyId(unlocked, 'me', 'system') !== undefined
      ? unlocked.keyring.version
      : unlocked.keyring.version + 1;
    const segRoot = join(workingVault, 'segments');
    check(statIfPresent(segRoot)?.isDirectory(), 'INVENTORY');
    const segments: number[] = [];
    const dir = opendirSync(segRoot);
    try {
      for (let entry = dir.readSync(); entry !== null; entry = dir.readSync()) {
        const n = Number(entry.name);
        check(entry.isDirectory() && Number.isSafeInteger(n) && n > 0 && entry.name === segmentName(n), 'INVENTORY');
        segments.push(n);
      }
    } finally {
      dir.closeSync();
    }
    segments.sort((a, b) => a - b);
    for (let i = 0; i < segments.length; i++) check(segments[i] === i + 1, 'CHAIN');
    const top = segments.length;
    const head = readHead(workingVault);
    const repaired = head.segment !== top;
    check(!repaired || (top > 0 && head.segment === top - 1
      && !statIfPresent(join(workingVault, 'open'))), 'HEAD');
    const publicKey = Buffer.from(meta.signing_public_key, 'base64');
    let lastEventSeq = 0;
    if (top === 0) check(head.segment === 0 && head.hash === GENESIS_HASH, 'HEAD');
    for (let n = top; n >= 1; n--) {
      const folder = join(segRoot, segmentName(n));
      const bytes = readRegularFile(join(folder, MANIFEST), MAX_MANIFEST_BYTES);
      const sig = readRegularFile(join(folder, SIGNATURE), 64);
      check(bytes !== undefined && sig !== undefined, 'INVENTORY');
      const manifest = decodeManifest(bytes, sig, publicKey);
      check(manifest.vault_id === meta.vault_id && manifest.segment === n, 'CHAIN');
      if (n === top) {
        const topHash = sha256(bytes);
        if (!repaired) {
          check(head.hash === topHash, 'HEAD');
        } else {
          check(head.hash === manifest.prev_manifest_sha256
            && headMatches(readHead(workingVault, HEAD_PENDING), { segment: top, hash: topHash, lastEventSequence: 0 }), 'HEAD');
        }
      }
      if (manifest.last_event_seq !== null) {
        lastEventSeq = manifest.last_event_seq;
        break;
      }
    }
    const open = scanOpen(join(workingVault, 'open'), lastEventSeq, new StreamScanner(), unlocked, true);
    return { segment: open.files.length > 0 ? top + 1 : top, keyringVersion };
  } catch (error) {
    if (error instanceof VaultFormatError && error.code !== 'KEY' && error.code !== 'ERASED') {
      throw new SecondCopyError('WORKING_VAULT_DAMAGED', error.code);
    }
    throw error;
  }
}

/**
 * Steps 1 to 3 (phase 1, keyless and read-only), then phase 2: the drive lock, a re-check, the writability probe and
 * the recovery of an interrupted session (R19-7). On success the drive is verified, consistent with the recorded
 * head and the working chain, and locked for this session; `seal` then runs steps 4 to 7.
 */
export function openSecondCopySession(workingVault: string, target: string, options: SessionOptions = {}) {
  const platform = options.platform ?? hostPlatform;
  workingVault = resolve(workingVault);
  target = resolve(target);
  // Phase 1: steps 1 to 3, nothing written on either side.
  const { working, fileSystem, inspection } = inspectSession(workingVault, target, options);
  options.afterInspection?.();
  const hooks: SessionHooks = {
    point: (name, segment) => options.checkpoint?.(name, segment),
    sync: (event, segment) => options.onSync?.(event, segment),
  };
  // R20-5 (53): on exFAT only the segment files carry the read-only state.
  const filesOnly = fileModesOnly(fileSystem);
  // Phase 2: no write before the lock; the probe file only after the re-check.
  writableCheck(target);
  const lock = takeTargetLock(target);
  try {
    recheck(target, inspection, working.vault_id);
    writableProbe(target);
    const { meta, partial, uncommitted } = inspection;
    const drive = inspection.position;
    let protectedSegments = 0;
    writeProtected(() => {
      try {
        // R19-2: an interrupted session's uncommitted segments (and an older unfinished folder) are removed and are
        // copied again below; the committed segments and their seals are untouched.
        for (const segment of [...uncommitted].reverse()) {
          const folder = join(target, 'segments', segmentName(segment));
          stillUncommitted(folder, false);
          removeFolder(folder);
        }
        if (partial !== undefined) {
          const folder = join(target, 'segments', segmentName(partial));
          stillUncommitted(folder, true);
          removeFolder(folder);
        }
        if (uncommitted.length > 0 || partial !== undefined) syncDirectory(join(target, 'segments'));
        // A pending head is never trusted or read: the verified chain decides what HEAD.json must say.
        removeRegularFile(join(target, HEAD_PENDING));
        removeRegularFile(join(target, COPY_IDENTITY_PENDING));
        removeRegularFile(join(target, COPY_SESSION_PENDING));
        const pendingKeyrings: string[] = [];
        eachSegmentEntry(join(target, 'keyring'), entry => {
          if (/^keyring\.json\.pending-[0-9a-f]{32}$/u.test(entry.name)) pendingKeyrings.push(entry.name);
        });
        for (const name of pendingKeyrings) removeRegularFile(join(target, 'keyring', name));
        // R19-2, R20-1 (46): every committed segment, recorded ones included, is read-only again, synced, and checked.
        for (let segment = 1; segment <= drive.segment; segment++) {
          if (protectSegment(join(target, 'segments', segmentName(segment)), segment, hooks, filesOnly)) protectedSegments++;
        }
        syncDirectory(target);
      } catch (error) {
        if (error instanceof VaultFormatError) throw new SecondCopyError('COPY_VERIFY_FAILED', error.code);
        throw error;
      }
    });
    // HEAD.json is not touched here: a head that is behind is rewritten by `seal`, after the keyring (R19-2, 35).
    const report: SessionReport = {
      fileSystem, disk: diskRelation(workingVault, target, platform),
      driveHead: { segment: drive.segment, hash: drive.hash }, removedPartialSegment: uncommitted[0] ?? partial,
      completedHead: inspection.head === 'behind', protectedSegments,
    };
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      lock.close();
    };

    /** Steps 4 to 7. `unlocked` must belong to the working vault (it signs nothing here; it closes the open segment). */
    const seal = (
      unlocked: UnlockedKeyring,
      { now = () => new Date(), writer, beforeKeyring }: {
        now?: () => Date;
        writer?: string;
        beforeKeyring?: (info: { startedAt: string; segment: number; keyringVersion: number }) => void;
      } = {},
    ): SealResult => {
      check(!released, 'KEY');
      const point = hooks.point;
      // Step 4. Opening the writer verifies the working chain's structure and hashes; damage there stops the session.
      let closed: ChainPosition;
      try {
        const vaultWriter = VaultWriter.open(workingVault, unlocked, writer === undefined ? {} : { writer });
        try {
          closed = vaultWriter.closeSegment();
        } finally {
          vaultWriter.release();
        }
      } catch (error) {
        if (error instanceof VaultFormatError && error.code !== 'KEY') throw new SecondCopyError('WORKING_VAULT_DAMAGED', error.code);
        throw error;
      }
      check(closed.segment >= drive.segment, 'CHAIN');
      // R19-2: one durable "in progress" state before the first change of this session (kept when an interrupted
      // session left it with the verified head as its base, checked in phase 1; R20-1: rewritten with that head when
      // its base is older because the interrupted session stopped after publishing its head).
      const marker = inspection.session;
      if (marker === undefined || marker.segment !== drive.segment || marker.hash !== drive.hash) {
        writeProtected(() => writeSessionState(target, drive));
      }
      const publicKey = Buffer.from(meta.signing_public_key, 'base64');
      const buffer = Buffer.allocUnsafe(COPY_BUFFER_BYTES);
      let position: ChainPosition = drive;
      const copied: { segment: number; files: ManifestFile[]; start: ChainPosition; hash: string }[] = [];
      let filesCopied = 0;
      let bytesCopied = 0;
      // Step 5.
      for (let segment = drive.segment + 1; segment <= closed.segment; segment++) {
        const name = segmentName(segment);
        const source = join(workingVault, 'segments', name);
        const destination = join(target, 'segments', name);
        let bytes: Buffer;
        let signature: Buffer;
        let files: ManifestFile[];
        let next: ChainPosition;
        try {
          bytes = readFileSync(join(source, MANIFEST));
          signature = readFileSync(join(source, SIGNATURE));
          const manifest = decodeManifest(bytes, signature, publicKey);
          checkManifestLink(manifest, meta.vault_id, position);
          const names = streamNames(source, [MANIFEST, SIGNATURE]);
          check(names.length === manifest.files.length
            && [...names].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).every((entry, index) => entry === manifest.files[index]!.name), 'INVENTORY');
          files = manifest.files;
          next = { segment, hash: sha256(bytes), lastEventSequence: manifest.last_event_seq ?? position.lastEventSequence };
        } catch (error) {
          if (error instanceof VaultFormatError) throw new SecondCopyError('WORKING_VAULT_DAMAGED', error.code);
          throw error;
        }
        writeProtected(() => {
          mkdirSync(destination, { mode: 0o700 });
          // The new folder's entry is durable before anything that depends on it is written.
          syncDirectory(join(target, 'segments'));
        });
        for (const file of files) {
          try {
            copyStream(join(source, file.name), join(destination, file.name), file, buffer);
          } catch (error) {
            if (error instanceof VaultFormatError) throw new SecondCopyError('WORKING_VAULT_DAMAGED', error.code);
            throw error;
          }
          filesCopied++;
          bytesCopied += file.bytes;
        }
        point('after-stream-files', segment);
        writePending(join(destination, SIGNATURE), signature);
        point('after-signature', segment);
        writePending(join(destination, MANIFEST_PENDING), bytes);
        syncDirectory(destination);
        point('after-manifest-pending', segment);
        renameWithRetry(join(destination, MANIFEST_PENDING), join(destination, MANIFEST));
        syncDirectory(destination);
        syncDirectory(join(target, 'segments'));
        point('after-manifest-rename', segment);
        filesCopied += 2;
        bytesCopied += bytes.length + signature.length;
        copied.push({ segment, files, start: position, hash: next.hash });
        position = next;
      }
      // Step 6: re-read everything that landed on the drive; the head is derived from those bytes.
      let derived: ChainPosition = drive;
      try {
        const scanner = new StreamScanner();
        for (const { segment, start, hash } of copied) {
          const folder = join(target, 'segments', segmentName(segment));
          const bytes = readRegularFile(join(folder, MANIFEST), MAX_MANIFEST_BYTES);
          check(bytes !== undefined, 'INVENTORY');
          check(sha256(bytes) === hash, 'FILE_HASH');
          const signature = readRegularFile(join(folder, SIGNATURE), 64);
          check(signature !== undefined, 'INVENTORY');
          const manifest = decodeManifest(bytes, signature, publicKey);
          checkManifestLink(manifest, meta.vault_id, derived);
          const names = streamNames(folder, [MANIFEST, SIGNATURE]);
          check(names.length === manifest.files.length
            && [...names].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).every((entry, index) => entry === manifest.files[index]!.name), 'INVENTORY');
          const scanned = scanStreams(folder, names, derived.lastEventSequence, scanner, undefined, manifest.files);
          checkManifestRecords(manifest, scanned.keyIds, scanned.first, scanned.last);
          derived = { segment, hash: sha256(bytes), lastEventSequence: scanned.last };
        }
        check(derived.segment === position.segment && derived.hash === position.hash, 'CHAIN');
      } catch (error) {
        if (error instanceof VaultFormatError) throw new SecondCopyError('COPY_VERIFY_FAILED', error.code);
        throw error;
      }
      point('after-read-back', position.segment);
      // Step 7: read-only (durable and checked), keyring (synced and re-read), HEAD.json, then the end of the session.
      const keyringBytes = readFileSync(join(workingVault, 'keyring', 'keyring.json'));
      const keyringVersion = keyringVersionOf(keyringBytes, meta.vault_id);
      let keyringWritten: boolean;
      try {
        for (const { segment } of copied) protectSegment(join(target, 'segments', segmentName(segment)), segment, hooks, filesOnly);
        point('after-read-only', position.segment);
      } catch (error) {
        if (error instanceof VaultFormatError) throw new SecondCopyError('COPY_VERIFY_FAILED', error.code);
        throw error;
      }
      // R28-1: run after `closeSegment()` and before `publishDriveKeyring` so any confirmation invalidation is durable
      // before the drive keyring can change, without creating an extra segment on a same-head reseal.
      beforeKeyring?.({ startedAt: nowStamp(now()), segment: position.segment, keyringVersion });
      try {
        keyringWritten = writeProtected(() => publishDriveKeyring(target, keyringBytes,
          event => hooks.sync(event, position.segment), () => point('after-keyring-rename', position.segment)));
      } catch (error) {
        if (error instanceof VaultFormatError) throw new SecondCopyError('COPY_VERIFY_FAILED', error.code);
        throw error;
      }
      point('after-keyring', position.segment);
      // R20-1 (54): HEAD.json is published durably first; only then is the session state removed. A stop before the
      // head lands leaves the new segments for the next session to remove; a stop after it leaves a published head
      // after the session's base, and the next session takes that verified head as the end of the committed chain.
      if (copied.length > 0 || inspection.head === 'behind') {
        hooks.sync('head-published', position.segment);
        publishHead(target, position);
      }
      point('after-head-update', position.segment);
      writeProtected(() => {
        hooks.sync('session-removed', position.segment);
        removeRegularFile(join(target, COPY_SESSION));
        syncDirectory(target);
      });
      point('after-session-end', position.segment);
      return {
        previous: { segment: drive.segment, hash: drive.hash },
        head: { segment: position.segment, hash: position.hash },
        sealedAt: nowStamp(now()),
        segmentsCopied: copied.length,
        filesCopied,
        bytesCopied,
        keyringVersion,
        // R27-1: the digest of the same Buffer that `publishDriveKeyring` wrote and re-read, never a re-serialisation.
        keyringSha256: sha256(keyringBytes),
        keyringWritten,
        anchor: chainAnchor(meta.vault_id, meta.signing_public_key, position),
      };
    };
    return { report, seal, release };
  } catch (error) {
    lock.close();
    throw error;
  }
}
