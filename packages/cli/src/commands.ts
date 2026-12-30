/**
 * The six command bodies. They run in the worker thread (or inline in tests); the main thread owns argument parsing,
 * the lock, prompts and the wall-clock limit.
 *
 * Unlock once (design 4.5): every keyed command opens ONE `UnlockSession`, passes `{ session }` to every vault and
 * index call, and disposes it in `finally`. KDF runs: `init` 1, `vault reset-passphrase` 1, keyed commands 1 with a
 * passphrase and 0 with a recovery key. Packages are loaded on demand, so `vault verify` never loads the SQLite addon.
 */
import { Buffer } from 'node:buffer';
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { lstatSync, readFileSync, readdirSync, realpathSync } from 'node:fs';
import { join, resolve as resolvePath } from 'node:path';
import process from 'node:process';
import { setFlagsFromString } from 'node:v8';
import { runInNewContext } from 'node:vm';
import type { IndexStoreOptions, TombstoneSet } from 'foundry-index';
import type { ConsentRecord, ErasureIndex, ProfileId, UserSensitivityRule } from 'foundry-profiles';
import type { ImportResult } from 'importers';
import type { ErasedTargets, KeyringComparison, UnlockSession, UnlockedKeyring, VaultAppend, VaultCredential, VaultRecordLocation } from 'vault';
// Types only (erased): the P-3 modules themselves load through `await import('vault/second-copy')` in their handlers.
import type { CommandRunner, CopyCheckpoint, FileSystemProbe } from 'vault/second-copy';
import { checkPathOperands, RESTORE_EMPTY, SECOND_COPY_COMMANDS } from './args.ts';
import type { CommandName, SearchFilters } from './args.ts';
import {
  CliError, debugText, ERASE_CONSENT_NOTE, ERASE_LIMITS, errorLine, IMPORT_REFUSED_REDACTED_TEXT, isRecoveryFormatError,
  mapError, redactLimitsFor, usage,
} from './errors.ts';
import { errnoCode, fixedFileError, homeSystemError, isSystemError, readSmallRegularFile, withFixedFileErrors, withHomeSystemErrors } from './files.ts';
import { LOCK_NAME as RESTORE_LOCK_NAME } from './lock.ts';

export const PROFILE: ProfileId = 'me';
/** `ensureCollectionKeys` accepts at most this many distinct names per call. */
export const MAX_NAMES_PER_CALL = 4096;

export interface CommandSecrets {
  passphrase?: Uint8Array;
  recoveryKey?: Uint8Array;
  newPassphrase?: Uint8Array;
}

export interface CommandRequest {
  command: CommandName;
  home: string;
  debug: boolean;
  json: boolean;
  path?: string;
  query?: string;
  targetProfile?: string;
  targetCollection?: string;
  importProfile?: string;
  importCollection?: string;
  displayName?: string;
  basis?: string;
  note?: string;
  childPrompts?: boolean;
  /** `profile list` / `consent list` only: print display names and consent notes (P-1 fix round 1, B7). */
  reveal?: boolean;
  filters: SearchFilters;
  /** P-3 second-copy commands (see `args.ts`). */
  target?: string;
  output?: string;
  label?: string;
  copyLabel?: string;
  anchorSvg?: string;
  qrInvert?: boolean;
  includeKeyring?: boolean;
  cadence?: string;
  verifyChain?: boolean;
  /** `vault copy init --adopt`: take over a copy of this vault that holds another copy id (R18-3). */
  adopt?: boolean;
  /** `vault verify-copy --anchor`: the compact anchor text (validated by `parseAnchor`). */
  anchor?: string;
  /** P-2a `erase status`: a profile or a `<profile>/<name>` collection. */
  eraseSubject?: string;
  /** P-2b `redact` / `redact status`: event sequence numbers (validated by the argument parser). */
  redactSeqs?: number[];
  /** P-2c2b `vault rekey <profile>/<name>`: the collection to rekey (undefined for `vault rekey --all`). */
  rekeyCollection?: string;
  /** Keyed commands: which secret unlocks the vault. */
  credential?: 'passphrase' | 'recovery';
  /**
   * R34-3: `redact status` / `erase status` only. The temporary folder the supervisor created outside the home and
   * removes (null: the OS temporary directory lies inside the home, so status reports not done and creates nothing).
   */
  statusScratch?: string | null;
  /**
   * `vault seal` / `vault session` only (R19-7): run the keyless, read-only drive check that comes before the
   * working-home lock and the secrets, instead of the command body. P-2d fix r1 (M7): also `vault export-iso
   * --include-keyring-irreversible`, whose output checks come before the lock and the credential.
   */
  preflight?: boolean;
  secrets: CommandSecrets;
}

export interface CommandIo {
  out(text: string): void;
  err(text: string): void;
  /** Secret-free one-bit notice that `vault rekey --all` published the new keyring (supervisor flag, R37-2). */
  rekeyPublished?: () => void;
  /** Shared one-bit flag; `noteRekeyPublished` stores 1 before the published message (R37-2). */
  rekeyPublishedFlag?: Int32Array;
  /** TEST ONLY: posted from the stall before rebuild so the supervisor can take the SIGINT path. */
  rekeyStalled?: () => void;
}

/** Test hooks reachable only through the programmatic API (never argv or environment). */
export interface TestHooks {
  /** Enter a deliberately stuck synchronous section right before the command's main library call. */
  stallSync?: boolean;
  /**
   * R38-1, transferable: at the same point, block in a synchronous child-process wait for this many milliseconds.
   * Unlike `stallSync`, `worker.terminate()` cannot interrupt it (a stand-in for a slow synchronous system call).
   */
  stallBlockingMs?: number;
  /** Leave a timer running in the body's thread (proves the command does not wait for it). */
  leakHandle?: boolean;
  /** Throw a plain Error whose message quotes every secret (proves crash text never carries a secret). */
  throwWithSecret?: boolean;
  /** AR2-F2, worker only: report the locks the worker thread records as held when it starts (one stderr line). */
  reportHeldLocks?: boolean;
  /** `init`: fail after the vault is built in its temporary folder, before the rename to `H/vault`. */
  failBeforeInitRename?: boolean;
  /**
   * `init`: the staging-marker write fails (after the preflight and the lock) with a Node-style `ENAMETOOLONG` error
   * whose message and `path` quote the marker path.
   */
  failInitMarkerWrite?: boolean;
  /** P-5b (W5), inline only: crash point inside owned `.init-*` leftover cleanup. */
  initCleanupCheckpoint?: (point: 'after-claim' | 'after-entry' | 'after-marker', staging: string) => void;
  /** `import`: the final index update throws an errno-style error whose message quotes every secret. */
  failFinalIndexUpdate?: boolean;
  /** `import`: TEST ONLY inline hook right before final index update (P-5c deterministic interrupt test). */
  beforeFinalIndexUpdate?: () => void | Promise<void>;
  /** `import`: Run B throws an errno-style error at its start (after any archive check, before it stores). */
  failRunB?: boolean;
  /** `import`: the index update between Run A and Run B throws an errno-style error whose message quotes every secret. */
  failBetweenRunsUpdate?: boolean;
  /**
   * `import`: throws an errno-style error after the `collection.created` binding events are appended and before
   * any collection key is created (P-1 fix round 1, B3).
   */
  failAfterCollectionBinding?: boolean;
  /**
   * `import`: called with the archive path after Run A has closed the archive, before Run B (it may change a part).
   * A function: it cannot cross into the worker thread, so only the inline path (`runCli` with `inline`) can use it.
   */
  betweenRuns?: (archivePath: string) => void;
  /** P-3, inline only: replaces the drive's file-system probe (so FAT refusal is testable on any OS). */
  secondCopyProbe?: FileSystemProbe;
  /** P-3, inline only: a crash point inside the copy (`vault seal`), like a pulled drive. */
  copyCheckpoint?: (point: CopyCheckpoint, segment: number) => void;
  /** P-4b, inline only: interrupt or inspect an in-progress drill index rebuild. */
  drillCheckpoint?: (staging: string) => void;
  /** P-4b, inline only: change the source or stop at a restore phase boundary. */
  restoreCheckpoint?: (point: 'stage-entry-removed' | 'before-stage' | 'before-copy' | 'mid-copy' | 'before-rebuild' | 'vault-published',
    staging: string) => void;
  /** P-3, inline only: records scheduler argv instead of running `schtasks`, `systemctl` or `crontab`. */
  schedulerRunner?: CommandRunner;
  /** P-3: the scheduler platform and Linux config folder to use (default: this OS and `$XDG_CONFIG_HOME`). */
  schedulerPlatform?: string;
  schedulerConfigHome?: string;
  /** P-3: the environment and bus-socket check the Linux reminder notification uses (default: this process). */
  reminderEnv?: Readonly<Record<string, string | undefined>>;
  /** P-3: `vault copy init` stops after the register write and before the folder is written (a pulled drive). */
  failCopyInitAfterRegister?: boolean;
  /** P-2d, inline only: fail `vault export-iso --include-keyring-irreversible` after the event, before the image. */
  failExportAfterEvent?: boolean;
  /** P-2d fix r1 (m9), inline only: runs right after the `copy.exported` append, before the register update. */
  exportAfterEvent?: () => void;
  /** P-3b, inline only: runs inside `copy init` after the codec's first inspection, before the drive lock (A-45). */
  copyInitAfterInspection?: () => void;
  /** P-3c, inline only: runs inside `copy init` after the CLI's own inspection, just before `copyInitRefusal` (B1). */
  copyInitBeforeRefusal?: () => void;
  /** P-3: make the `--anchor-svg` write fail after the seal is committed. */
  failAnchorSvgWrite?: boolean;
  reminderBusExists?: (path: string) => boolean;
  /** P-3: the current time as an ISO string (status, reminder). */
  now?: string;
  /**
   * P-2a, inline only: a crash point of `profile erase` / `collection erase`. `after-event` (step 1 durable),
   * `after-keys` (step 2 durable) and `index-before-publish` (inside the step-3 rebuild, before its publish).
   */
  eraseCheckpoint?: (point: 'after-event' | 'before-keys' | 'after-keys' | 'index-before-publish') => void;
  /**
   * P-2b, inline only: a crash point of `foundry redact`. `after-event` (step 1 durable) and `index-before-publish`
   * (inside the step-3 rebuild, before its publish).
   */
  redactCheckpoint?: (point: 'after-event' | 'index-before-publish') => void;
  /**
   * P-2c1b, inline only: a crash point of `vault rekey --all`. `before-publish` runs inside `rekeyAll` before the
   * rename (the old keyring stays); `after-publish` runs after the durable publish and before the index rebuild.
   * The second argument is TEST ONLY (the printed recovery key) and only the inline runner gets function hooks.
   */
  rekeyCheckpoint?: (point: 'before-publish' | 'after-publish', printed?: string) => void;
  /**
   * P-2c1b, transferable: post a TEST-ONLY stalled message then stall at the start of the post-publish rebuild so
   * the supervisor can take the SIGINT stop path.
   */
  rekeyStallRebuild?: boolean;
  /**
   * P-2c2b, inline only: a crash point of `vault rekey <collection>`. `after-begin` (the new generation published, no
   * copy written, no writer held), `after-copy` (every copy durable, no `key.destroyed` event yet), `after-event`
   * (the `key.destroyed` events durable, the old keys still active; these two run inside the vault writer session) and
   * `after-finish` (the old keys destroyed, the writer released, before the index update).
   */
  rekeyCollectionCheckpoint?: (point: 'after-begin' | 'after-copy' | 'after-event' | 'after-finish') => void;
  /**
   * R26-2, inline only: the copy-register read/replay of `profile erase` / `collection erase` / `erase status` fails.
   * `true` throws a `VaultFormatError` (the existing fault); an Error object is thrown as-is (R27-2: a hook that
   * carries an fs `code` such as EACCES exercises the "copies not counted" path, one without a code exercises INTERNAL).
   */
  eraseRegisterFault?: boolean | Error;
  /** R28-1, inline only: runs inside `vault seal` after writing the pending register and before appending `copy.unconfirmed`. */
  sealAfterPendingRegister?: () => void;
  /** R28-1, inline only: runs inside `vault seal` after appending `copy.sealed` and before clearing `pending_seals`. */
  sealAfterReceiptEvent?: () => void;
}

/** An errno-style error (maps to `IO`) whose message quotes the given secrets: test hooks only. */
function hookError(what: string, secrets: readonly string[]): Error {
  return Object.assign(new Error(`test hook: ${what}: ${secrets.join(' | ')}`), { code: 'EIO' });
}

export function homePaths(home: string) {
  const vault = join(home, 'vault');
  return { vault, index: join(home, 'index'), keyring: join(vault, 'keyring', 'keyring.json') };
}

function asBuffer(bytes: Uint8Array | undefined): Buffer | undefined {
  return bytes === undefined ? undefined : Buffer.from(bytes.buffer as ArrayBuffer, bytes.byteOffset, bytes.length);
}

function text(bytes: Uint8Array | undefined, what: string): string {
  const buffer = asBuffer(bytes);
  if (buffer === undefined) throw new CliError('INTERNAL', `the ${what} was not read`);
  return buffer.toString('utf8');
}

function stall(hooks: TestHooks): void {
  if (hooks.stallBlockingMs !== undefined) {
    const ms = Math.max(0, Math.trunc(hooks.stallBlockingMs));
    spawnSync(process.execPath, ['-e', `setTimeout(() => {}, ${ms})`], { stdio: 'ignore', windowsHide: true });
  }
  if (hooks.stallSync) for (;;) { /* deliberately stuck synchronous section (test hook) */ }
}

export type ImportStage = 'before' | 'runA' | 'between' | 'runB' | 'final' | 'done';

class Context {
  readonly paths: ReturnType<typeof homePaths>;
  /** Events this command durably appended (counted when the vault writer's `appendBatch` returns). */
  storedEvents = 0;
  /**
   * Stage of `import`, tracked apart from `storedEvents`: `before` (catch-up, archive resolution), `runA` (from the
   * start of Run A), `between` (collection keys and the index update between the runs), `runB`, `final` (the final
   * index update) and `done` (the final index update finished).
   */
  importStage: ImportStage = 'before';
  /**
   * R32-7: the tombstone set packed by Run A's lookup, reused by Run B's lookup (same command, command lock held) while
   * Run B's own freshness check finds the same generation; packed again otherwise.
   */
  importTombstones: TombstoneSet | undefined = undefined;
  /** `vault reset-passphrase` failed in a way that may follow the atomic keyring replacement. */
  resetMayBeDone = false;
  /** `vault rekey --all` published the new keyring; later failures must not imply the old keys still work. */
  rekeyPublished = false;
  /** P-2c2b: `vault rekey <collection>` destroyed the old collection keys; a later failure must not invite a rerun. */
  collectionRekeyFinished = false;
  /** The new recovery key shown after a rekey; redacted from `--debug` and never printed on an error line. */
  rekeyPrinted: string | undefined;
  /** `init` failed before the rename and left its staging folder (this name, inside H). */
  initLeftover: string | undefined;
  restoreLeftover: string | undefined;
  restorePublished = false;

  constructor(readonly request: CommandRequest, readonly io: CommandIo, readonly hooks: TestHooks) {
    this.paths = homePaths(request.home);
  }

  out(value: string | object): void {
    this.io.out(typeof value === 'string' ? value : JSON.stringify(value) + '\n');
  }
}

async function vaultId(ctx: Context): Promise<string> {
  const { decodeVaultMetadata } = await import('vault');
  return decodeVaultMetadata(withFixedFileErrors(() => readFileSync(join(ctx.paths.vault, 'VAULT.json')))).vault_id;
}

async function openSession(ctx: Context, id: string): Promise<UnlockSession> {
  const { decodeRecoveryKey, unlockVault } = await import('vault');
  if (ctx.request.credential === 'recovery') {
    const raw = decodeRecoveryKey(text(ctx.request.secrets.recoveryKey, 'recovery key'));
    try {
      return unlockVault(ctx.paths.keyring, id, { recoveryKey: raw });
    } finally {
      raw.fill(0);
    }
  }
  return unlockVault(ctx.paths.keyring, id, { passphrase: text(ctx.request.secrets.passphrase, 'passphrase') });
}

async function indexOptions(ctx: Context, session: UnlockSession): Promise<IndexStoreOptions> {
  const { loadProjection } = await import('./derive.ts');
  const base = await loadProjection();
  return {
    directory: ctx.paths.index, vaultDirectory: ctx.paths.vault, credential: { session },
    projection: { ...base, checkpoint: () => maybeCollectGarbage() },
  };
}

/**
 * R34-1 (A-49): refuse an OLDER keyring (a restored backup) FIRST, at the start of every command that writes (search,
 * import, redact, erase, index rebuild), before any vault, keyring or catalog write. The profile commands that can
 * publish the keyring (profile add, consent record, collection prompt-policy) and vault reset-passphrase refuse too:
 * each publish raises the version by one, so otherwise a few of them could lift an older keyring to the floor and
 * around the refusal. R35-1: the second-copy commands (vault copy init, seal, session) refuse only when they would
 * publish, that is when they create `me/system`'s key on first use (`systemKeyId`); otherwise their restore behaviour
 * (P-2a's reseal of a restored keyring) is P-3's and P-4's. Read-only. The index writer paths
 * repeat the same check; status commands do not throw (they report the step as not done).
 */
async function refuseOlderKeyring(ctx: Context, session: UnlockSession): Promise<void> {
  const { assertKeyringNotOlder } = await import('foundry-index');
  assertKeyringNotOlder({ directory: ctx.paths.index, vaultDirectory: ctx.paths.vault, credential: { session } });
}

/** Run `work` with one session that is disposed in `finally`. */
async function keyed<T>(ctx: Context, work: (session: UnlockSession, id: string) => Promise<T>): Promise<T> {
  const id = await vaultId(ctx);
  const session = await openSession(ctx, id);
  try {
    return await work(session, id);
  } finally {
    session.dispose();
  }
}

function requireNewPassphrase(ctx: Context): string {
  const value = text(ctx.request.secrets.newPassphrase, 'new passphrase');
  if (value.length === 0) throw new CliError('EMPTY_PASSPHRASE', 'the new passphrase must not be empty');
  return value;
}

/** R37-1: refuse a new passphrase that is byte-equal to the current stdin credential (0 KDF, before any write). */
function refuseReusedNewPassphrase(ctx: Context): void {
  const current = ctx.request.credential === 'recovery'
    ? asBuffer(ctx.request.secrets.recoveryKey)
    : asBuffer(ctx.request.secrets.passphrase);
  const next = asBuffer(ctx.request.secrets.newPassphrase);
  if (current === undefined || next === undefined) return;
  if (current.equals(next)) {
    throw new CliError('PASSPHRASE_REUSED', 'the new passphrase must not be the current credential');
  }
}

/**
 * Architecture 5.3 printed recovery key (the codec's `formatRecoveryKey` is not a public export). Oracle: public
 * `decodeRecoveryKey` round-trips the result.
 */
function formatRecoveryKeyText(key: Buffer): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const version = '1';
  const base32 = (bytes: Buffer): string => {
    let text = '';
    let held = 0;
    let bits = 0;
    for (const byte of bytes) {
      held = (held << 8) | byte;
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        text += alphabet[(held >> bits) & 31];
      }
      held &= (1 << bits) - 1;
    }
    if (bits > 0) text += alphabet[held << (5 - bits)];
    return text;
  };
  const payload = base32(key);
  const digest = createHash('sha256').update(version + payload).digest();
  try {
    const checksum = base32(digest).slice(0, 4);
    const groups = (payload + checksum).match(/.{4}/gu)!;
    return version + '-' + groups.join('-');
  } finally {
    digest.fill(0);
  }
}

/**
 * R-C6: current collection key first, then every other active lineage ID `erasureKeyIds` reports (historical rekeys).
 * One function; import and the pipeline share it.
 */
function lineageKeyIdsOf(
  vault: typeof import('vault'),
  unlocked: UnlockedKeyring,
  profile: ProfileId,
  collection: string,
  erased: ErasedTargets,
): string[] {
  const current = vault.collectionKeyId(unlocked, profile, collection, erased);
  let rest: string[] = [];
  try {
    rest = vault.erasureKeyIds(unlocked, { profile, collection }).filter(id => unlocked.keys.has(id));
  } catch (error) {
    if (!(error instanceof vault.EraseNotAllowedError)) throw error;
  }
  if (current === undefined) return rest;
  return [current, ...rest.filter(id => id !== current)];
}

/** Names in H that start with this are init staging folders or look-alikes. */
export const INIT_PREFIX = '.init-';
/** The marker `init` writes first into every staging folder it creates (it names the folder as init's own). */
export const INIT_MARKER = '.foundry-init-owner';
const INIT_STAGE_NAME = /^\.init-[0-9a-f]{16}$/u;
const INIT_MARKER_TEXT = 'foundry init staging folder\n';

/**
 * The exact marker content for an init staging folder (W5, A-62): fixed text without the folder name, so
 * claim-before-delete renaming remains valid if interrupted.
 */
export function initMarkerContent(_name?: string): string {
  return INIT_MARKER_TEXT;
}

type InitInspectFs = Pick<typeof import('node:fs'), 'lstatSync' | 'readdirSync' | 'realpathSync'>;

function sameRealPath(a: string, b: string): boolean {
  return process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
}

function isAnchoredRealDir(parent: string, name: string, fs: InitInspectFs): string | undefined {
  const folder = join(parent, name);
  let stat;
  try {
    stat = fs.lstatSync(folder);
  } catch {
    return undefined;
  }
  if (stat.isSymbolicLink() || !stat.isDirectory()) return undefined;
  try {
    const realParent = fs.realpathSync.native(parent);
    const realFolder = fs.realpathSync.native(folder);
    if (!sameRealPath(realFolder, join(realParent, name))) return undefined;
    return realFolder;
  } catch {
    return undefined;
  }
}

/** True when `dir` itself (already verified anchored) and every descendant are real files/dirs with zero links. */
function treeHasNoLinks(dir: string, realDir: string, fs: InitInspectFs): boolean {
  let entries: string[];
  try {
    entries = fs.readdirSync(dir);
  } catch {
    return false;
  }
  for (const entry of entries) {
    const child = join(dir, entry);
    let stat;
    try {
      stat = fs.lstatSync(child);
    } catch {
      return false;
    }
    if (stat.isSymbolicLink()) return false;
    if (stat.isDirectory()) {
      let realChild: string;
      try {
        realChild = fs.realpathSync.native(child);
        if (!sameRealPath(realChild, join(realDir, entry))) return false;
      } catch {
        return false;
      }
      if (!treeHasNoLinks(child, realChild, fs)) return false;
    } else if (!stat.isFile()) {
      return false;
    }
  }
  return true;
}

function matchesInitMarker(folder: string): boolean {
  const current = Buffer.from(INIT_MARKER_TEXT, 'utf8');
  const marker = readSmallRegularFile(join(folder, INIT_MARKER), current.length);
  return typeof marker !== 'string' && marker.equals(current);
}

export interface InitLeftover {
  name: string;
  kind: 'empty' | 'marked';
}

const DEFAULT_INSPECT_FS: InitInspectFs = { lstatSync, readdirSync, realpathSync };

/**
 * Inspect a single `.init-*` entry in `home` for W5 recovery.
 * Returns `{ name, kind }` ONLY when `name` matches `^\.init-[0-9a-f]{16}$`, is a real non-linked directory
 * anchored directly under `home`, and is either empty or holds an exact regular `.foundry-init-owner` marker
 * (fixed text without folder name; pre-P-5b leftovers with folder-name markers stay refused `NOT_EMPTY` for manual
 * removal) with zero symlinks/junctions inside.
 */
export function inspectInitLeftover(
  home: string,
  name: string,
  fs: InitInspectFs = DEFAULT_INSPECT_FS,
): InitLeftover | undefined {
  if (!INIT_STAGE_NAME.test(name)) return undefined;
  const realFolder = isAnchoredRealDir(home, name, fs);
  if (realFolder === undefined) return undefined;
  const folder = join(home, name);
  let entries: string[];
  try {
    entries = fs.readdirSync(folder);
  } catch {
    return undefined;
  }
  if (entries.length === 0) return { name, kind: 'empty' };
  if (!matchesInitMarker(folder)) return undefined;
  if (!treeHasNoLinks(folder, realFolder, fs)) return undefined;
  return { name, kind: 'marked' };
}

/**
 * Claim and remove a verified owned/empty `.init-<16hex>` leftover under `foundry.lock` (W5, A-62).
 * Follows the same threat model and non-following `rmSync` rule as P-4b's `removeRestoreStage` (local processes under
 * the user's own account are trusted; `foundry.lock` serializes concurrent Foundry commands; Node exposes no `unlinkat`
 * dirfd API), plus re-verifies the claimed root's `(dev, ino)` identity and anchored realpath before every deletion.
 */
function removeClaimedInitLeftover(
  home: string,
  leftover: InitLeftover,
  fs: typeof import('node:fs'),
  hooks: TestHooks,
): void {
  const notEmptyLeftover = () => new CliError('NOT_EMPTY',
    'the target folder holds a `.init-*` folder; if it is a leftover of an interrupted `backthought init`, delete it and try again');

  // Re-verify no vault exists before claiming.
  const namesBefore = fs.readdirSync(home);
  if (namesBefore.some(n => n.toLowerCase() === 'vault')) {
    throw new CliError('NOT_EMPTY', 'the target folder exists and is not empty; choose another folder with --vault');
  }
  // Claim before deleting: rename to a fresh `.init-<16hex>`. If rename fails, refuse and delete nothing.
  const claimedName = `${INIT_PREFIX}${randomBytes(8).toString('hex')}`;
  const source = join(home, leftover.name);
  const claimed = join(home, claimedName);
  try {
    fs.renameSync(source, claimed);
  } catch {
    throw notEmptyLeftover();
  }
  hooks.initCleanupCheckpoint?.('after-claim', claimed);

  // Re-check vault absence and verify the claimed root itself is still a real anchored directory under `home`.
  if (fs.readdirSync(home).some(n => n.toLowerCase() === 'vault')) {
    throw new CliError('NOT_EMPTY', 'the target folder exists and is not empty; choose another folder with --vault');
  }
  const claimedReal = isAnchoredRealDir(home, claimedName, fs);
  if (claimedReal === undefined) throw notEmptyLeftover();
  const claimedStat = fs.lstatSync(claimed, { bigint: true });
  if (claimedStat.isSymbolicLink() || !claimedStat.isDirectory()) throw notEmptyLeftover();

  const assertClaimedUnchanged = () => {
    if (isAnchoredRealDir(home, claimedName, fs) === undefined) throw notEmptyLeftover();
    const now = fs.lstatSync(claimed, { bigint: true });
    if (now.isSymbolicLink() || !now.isDirectory()) throw notEmptyLeftover();
    if (claimedStat.ino !== 0n && (now.dev !== claimedStat.dev || now.ino !== claimedStat.ino)) throw notEmptyLeftover();
  };

  if (leftover.kind === 'empty') {
    const entries = fs.readdirSync(claimed);
    if (entries.length !== 0) throw notEmptyLeftover();
    assertClaimedUnchanged();
    fs.rmdirSync(claimed);
    return;
  }

  // Re-verify marker and symlink-free tree inside claimed folder before deleting any entry.
  if (!matchesInitMarker(claimed) || !treeHasNoLinks(claimed, claimedReal, fs)) {
    throw notEmptyLeftover();
  }

  const entries = fs.readdirSync(claimed).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const entry of entries) {
    if (entry === INIT_MARKER) continue;
    assertClaimedUnchanged();
    // Node `rmSync` unlinks symlinks rather than traversing them; root identity and link-free tree were verified above.
    fs.rmSync(join(claimed, entry), { recursive: true });
    hooks.initCleanupCheckpoint?.('after-entry', claimed);
  }
  assertClaimedUnchanged();
  // Confirm no unexpected entries appeared before removing the marker and directory.
  const remaining = fs.readdirSync(claimed);
  if (remaining.length !== 1 || remaining[0] !== INIT_MARKER) throw notEmptyLeftover();
  syncRestoreDirectory(fs, claimed);
  const markerPath = join(claimed, INIT_MARKER);
  const markerStat = fs.lstatSync(markerPath);
  if (markerStat.isSymbolicLink() || !markerStat.isFile()) throw notEmptyLeftover();
  fs.unlinkSync(markerPath);
  hooks.initCleanupCheckpoint?.('after-marker', claimed);
  assertClaimedUnchanged();
  fs.rmdirSync(claimed);
}

/** TEST ONLY: the Node-style error of a failed staging-marker write; its message and `path` quote the marker path. */
function markerWriteHookError(path: string): Error {
  return Object.assign(new Error(`ENAMETOOLONG: name too long, open '${path}'`), {
    code: 'ENAMETOOLONG', errno: -36, syscall: 'open', path,
  });
}

/**
 * After a failure before the rename: remove ONLY what this run created, and only while that is provably all there
 * is. The folder must hold nothing but this run's marker (or nothing, if the marker was never created); then the
 * marker is unlinked and the folder removed with a NON-recursive `rmdir` (which itself fails on anything else).
 * True if the folder is gone. Any doubt or error: false, and everything stays.
 */
function removeOwnStaging(staging: string, markerCreated: boolean, fs: typeof import('node:fs')): boolean {
  try {
    const names = fs.readdirSync(staging);
    const expected = markerCreated ? [INIT_MARKER] : [];
    if (names.length !== expected.length || names.some((name, i) => name !== expected[i])) return false;
    if (markerCreated) {
      const marker = join(staging, INIT_MARKER);
      if (!fs.lstatSync(marker).isFile()) return false;
      fs.unlinkSync(marker);
    }
    fs.rmdirSync(staging);
    return true;
  } catch {
    return false;
  }
}

/**
 * `init` never deletes a folder it did not just create, and never deletes recursively. Under the lock (any `.init-*`
 * folder in H was refused by the preflight in `cli.ts`):
 * 1. create `H/.init-<random>` and write the marker into it FIRST;
 * 2. build the vault in `H/.init-<random>/vault`;
 * 3. rename that to `H/vault` as the last step;
 * 4. unlink the marker and `rmdir` the then-empty staging folder (best effort: a notice if it stays), then print the
 *    recovery key.
 * On a failure before the rename, only this run's marker and empty folder are removed (`removeOwnStaging`); if the
 * folder holds anything else (for example the partly built vault), it stays and the error line names it.
 * Every file-system call here gives fixed text on failure (`files.ts`): no path, no Node message, also for `--debug`.
 */
async function init(ctx: Context): Promise<void> {
  const passphrase = requireNewPassphrase(ctx);
  const { createVault } = await import('vault');
  const { randomBytes } = await import('node:crypto');
  const fs = await import('node:fs');
  // P-5b (W5, A-62): fail-closed re-check under the lock and remove a single verified owned/empty `.init-<16hex>` leftover.
  withFixedFileErrors(() => {
    const existing = fs.readdirSync(ctx.request.home);
    const hasVault = existing.some(entry => entry.toLowerCase() === 'vault');
    if (hasVault) {
      throw new CliError('NOT_EMPTY', 'the target folder exists and is not empty; choose another folder with --vault');
    }
    const candidates = existing.filter(entry => entry.startsWith(INIT_PREFIX));
    if (candidates.length > 1) {
      throw new CliError('NOT_EMPTY',
        'the target folder holds a `.init-*` folder; if it is a leftover of an interrupted `backthought init`, delete it and try again');
    }
    if (candidates.length === 1) {
      const leftover = inspectInitLeftover(ctx.request.home, candidates[0]!, fs);
      if (leftover === undefined) {
        throw new CliError('NOT_EMPTY',
          'the target folder holds a `.init-*` folder; if it is a leftover of an interrupted `backthought init`, delete it and try again');
      }
      removeClaimedInitLeftover(ctx.request.home, leftover, fs, ctx.hooks);
    }
  });
  const name = `${INIT_PREFIX}${randomBytes(8).toString('hex')}`;
  const staging = join(ctx.request.home, name);
  const marker = join(staging, INIT_MARKER);
  const temporary = join(staging, 'vault');
  let folderCreated = false;
  let markerCreated = false;
  let identity: ReturnType<typeof createVault>;
  try {
    withFixedFileErrors(() => {
      fs.mkdirSync(staging, { mode: 0o700 });
      folderCreated = true;
      const fd = fs.openSync(marker, 'wx', 0o600);
      markerCreated = true;
      try {
        if (ctx.hooks.failInitMarkerWrite) throw markerWriteHookError(marker);
        fs.writeSync(fd, initMarkerContent(name));
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
    });
    stall(ctx.hooks);
    identity = withHomeSystemErrors(() => createVault(temporary, { passphrase }));
    if (ctx.hooks.failBeforeInitRename) throw new Error('test hook: init stopped before the rename');
    withFixedFileErrors(() => fs.renameSync(temporary, ctx.paths.vault));
  } catch (error) {
    if (folderCreated && !removeOwnStaging(staging, markerCreated, fs)) ctx.initLeftover = name;
    throw error;
  }
  if (!removeOwnStaging(staging, true, fs)) {
    // The vault exists now, so the recovery key must still be shown; say which empty folder stays.
    ctx.io.err(`backthought: notice: the staging folder "${name}" stays in the BackThought folder; delete it\n`);
  }
  // Fixed text: never echo the home path (a secret may have been pasted into --vault or FOUNDRY_HOME).
  // W4 (P-5b): reveal the recovery key ONLY after `H/vault` is published.
  if (ctx.request.json) {
    ctx.out({ ok: true, recoveryKey: identity.recoveryKey });
    return;
  }
  ctx.out('Created a new BackThought vault.\n\n'
    + 'RECOVERY KEY. Write this down now and keep it somewhere safe. It is shown only this once:\n\n'
    + `    ${identity.recoveryKey}\n\n`
    + 'You need the recovery key to set a new passphrase if you forget the current one.\n');
}

/**
 * P-5b (W4, A-62): `foundry vault verify-recovery [--recovery-key-stdin] [--json]`.
 * Strictly read-only, 0 KDF: verifies the recovery key opens the vault keyring, zeroes all key buffers in `finally`,
 * and maps wrong/malformed keys to `RECOVERY_KEY_INVALID` while keeping missing/corrupt vault errors distinct.
 */
async function verifyRecovery(ctx: Context): Promise<void> {
  const { compareKeyrings, createUnlockSession, decodeRecoveryKey, readVaultMetadata, VaultFormatError } = await import('vault');
  const raw = asBuffer(ctx.request.secrets.recoveryKey);
  const recoveryText = raw?.toString('utf8') ?? '';
  // Validate vault metadata AND keyring structure BEFORE decoding the supplied recovery key, so a corrupt keyring
  // is always reported as its distinct vault error even when combined with malformed recovery input (A-62).
  const meta = withHomeSystemErrors(() => readVaultMetadata(ctx.paths.vault));
  const keyringBytes = withFixedFileErrors(() => readFileSync(ctx.paths.keyring));
  compareKeyrings(keyringBytes, keyringBytes, meta.vault_id);
  let recoveryBytes: Buffer | undefined;
  let session: UnlockSession | undefined;
  try {
    try {
      recoveryBytes = decodeRecoveryKey(recoveryText);
    } catch {
      throw new CliError('RECOVERY_KEY_INVALID', 'the recovery key is invalid or does not match this vault', 2);
    }
    try {
      session = createUnlockSession(keyringBytes, meta.vault_id, { recoveryKey: recoveryBytes });
    } catch (error) {
      if (error instanceof VaultFormatError && error.code === 'AUTH') {
        throw new CliError('RECOVERY_KEY_INVALID', 'the recovery key is invalid or does not match this vault', 2);
      }
      throw error;
    }
  } finally {
    recoveryBytes?.fill(0);
    session?.dispose();
  }
  if (ctx.request.json) ctx.out({ ok: true });
  else ctx.out('Recovery key OK.\n');
}

async function verify(ctx: Context): Promise<void> {
  const { verifyVault } = await import('vault');
  stall(ctx.hooks);
  const result = verifyVault(ctx.paths.vault);
  const summary = {
    ok: true, sealedSegments: result.position.segment, lastSealedEvent: result.position.lastEventSequence,
    openFiles: result.open.files, openBytes: result.open.bytes, lastEvent: result.open.lastEventSequence,
  };
  if (ctx.request.json) ctx.out(summary);
  else {
    ctx.out(`Vault OK: ${summary.sealedSegments} sealed segment(s), ${summary.openFiles} open file(s), `
      + `last event ${summary.lastEvent}.\n`);
  }
}

async function rebuild(ctx: Context): Promise<void> {
  await keyed(ctx, async session => {
    await refuseOlderKeyring(ctx, session);
    const options = await indexOptions(ctx, session);
    const { rebuildIndex } = await import('foundry-index');
    stall(ctx.hooks);
    const result = rebuildIndex(options);
    if (ctx.request.json) ctx.out({ ok: true, lastEvent: result.lastEventSeq, skippedRecords: result.skipped });
    else ctx.out(`Index rebuilt: last event ${result.lastEventSeq}, ${result.skipped} record(s) skipped.\n`);
  });
}

async function search(ctx: Context): Promise<void> {
  const query = ctx.request.query ?? '';
  await keyed(ctx, async session => {
    await refuseOlderKeyring(ctx, session);
    const options = await indexOptions(ctx, session);
    const { searchIndex, updateIndex } = await import('foundry-index');
    stall(ctx.hooks);
    let hits;
    try {
      hits = searchIndex(options, query, ctx.request.filters);
    } catch (error) {
      // A stale index is a PROJECTION error: bring it up to date in the same session, then search once more.
      if (!(error instanceof Error && (error as { code?: string }).code === 'PROJECTION')) throw error;
      updateIndex(options);
      hits = searchIndex(options, query, ctx.request.filters);
    }
    const results = hits.map(hit => ({
      date: hit.imported_at, source: hit.source, snippet: hit.snippet.replace(/\s+/gu, ' ').trim(),
      itemId: hit.item_id, eventSeq: hit.event_seq, score: hit.score,
    }));
    if (ctx.request.json) ctx.out({ results });
    else if (results.length === 0) ctx.out('No results.\n');
    // A-49: each line names its event sequence number, so a redaction target can be picked without --json.
    else ctx.out(results.map(r => `${r.date}  ${r.source}  event ${r.eventSeq}  ${r.snippet}\n`).join(''));
  });
}

async function resetPassphraseCommand(ctx: Context): Promise<void> {
  const passphrase = requireNewPassphrase(ctx);
  const recovery = text(ctx.request.secrets.recoveryKey, 'recovery key');
  const id = await vaultId(ctx);
  const { decodeRecoveryKey, resetPassphrase } = await import('vault');
  // R34-1: a passphrase reset publishes the keyring (next version), so an older keyring is refused first here too.
  const { assertKeyringNotOlder } = await import('foundry-index');
  const recoveryKey = decodeRecoveryKey(recovery);
  try {
    assertKeyringNotOlder({ directory: ctx.paths.index, vaultDirectory: ctx.paths.vault, credential: { recoveryKey } });
  } finally {
    recoveryKey.fill(0);
  }
  stall(ctx.hooks);
  try {
    resetPassphrase(ctx.paths.keyring, id, recovery, { passphrase });
  } catch (error) {
    const code = (error as { code?: string }).code;
    const typed = error instanceof Error && error.name === 'VaultFormatError'
      && (code === 'AUTH' || code === 'KEY' || code === 'MAC' || code === 'KDF');
    if (!typed && !isRecoveryFormatError(error)) ctx.resetMayBeDone = true;
    throw error;
  }
  ctx.out('The passphrase is changed. The master key and the recovery key were NOT rotated: '
    + 'your recovery key stays valid.\n');
}

const REKEY_RECOVERY_BLOCK = 'RECOVERY KEY. Write this down now and keep it somewhere safe. It is shown only this once:\n\n';

/** Post-publish failure guidance (worker catch and supervisor timeout / SIGINT / abnormal exit). */
export const REKEY_POST_PUBLISH_GUIDANCE = 'the keys are already rotated; unlock with the NEW passphrase; run `backthought index rebuild`; '
  + 'run `vault rekey --all` again to get a new recovery key if it was not shown';

function noteRekeyPublished(ctx: Context): void {
  ctx.rekeyPublished = true;
  if (ctx.io.rekeyPublishedFlag !== undefined) Atomics.store(ctx.io.rekeyPublishedFlag, 0, 1);
  ctx.io.rekeyPublished?.();
}

/** R37-4: step-6 unlock from the printed recovery key (0 KDF). True when the new keyring is already installed. */
function recoveryUnlocksKeyring(
  vault: typeof import('vault'), printed: string, keyringPath: string, id: string,
): boolean {
  let raw: Buffer;
  try {
    raw = vault.decodeRecoveryKey(printed);
  } catch {
    return false;
  }
  try {
    const probe = vault.unlockVault(keyringPath, id, { recoveryKey: raw });
    probe.dispose();
    return true;
  } catch {
    return false;
  } finally {
    raw.fill(0);
  }
}

async function rekeyCommand(ctx: Context): Promise<void> {
  if (ctx.request.rekeyCollection !== undefined) return rekeyCollectionCommand(ctx, ctx.request.rekeyCollection);
  const passphrase = requireNewPassphrase(ctx);
  refuseReusedNewPassphrase(ctx);
  const id = await vaultId(ctx);
  const vault = await import('vault');
  const profiles = await import('foundry-profiles');
  const { rebuildIndex } = await import('foundry-index');
  const secondCopy = await import('vault/second-copy');
  const session = await openSession(ctx, id);
  let printed!: string;
  try {
    await refuseOlderKeyring(ctx, session);
    const unlocked = vault.decodeKeyring(readKeyring(ctx), { session }, id);
    let writer: ReturnType<typeof vault.VaultWriter.open> | undefined;
    try {
      // P-2c2b (R-D1b): the codec refuses an unfinished collection rekey with a plain KEY; say what to do instead.
      if (collectionRekeyInProgress(vault, unlocked)) throw new CliError('REKEY_IN_PROGRESS', REKEY_IN_PROGRESS_TEXT);
      writer = vault.VaultWriter.open(ctx.paths.vault, unlocked);
      const recovery = randomBytes(32);
      try {
        printed = formatRecoveryKeyText(recovery);
        ctx.rekeyPrinted = printed;
        const profileState = profiles.loadVaultProfileState(ctx.paths.vault, { session });
        const erased = profiles.erasedTargetsOf(profileState);
        stall(ctx.hooks);
        try {
          vault.rekeyAll(ctx.paths.keyring, id, { session }, {
            passphrase,
            recoveryKey: recovery,
            erased,
            beforePublish: ctx.hooks.rekeyCheckpoint === undefined ? undefined : () => {
              ctx.hooks.rekeyCheckpoint!('before-publish');
            },
          });
        } catch (error) {
          const code = (error as { code?: string }).code;
          if (code === 'ERASED') {
            throw new CliError('ERASED', 'an erasure is recorded but not finished; finish it before you rekey');
          }
          if (recoveryUnlocksKeyring(vault, printed, ctx.paths.keyring, id)) noteRekeyPublished(ctx);
          throw error;
        }
        noteRekeyPublished(ctx);
        ctx.hooks.rekeyCheckpoint?.('after-publish', printed);
      } finally {
        recovery.fill(0);
      }
    } finally {
      try {
        writer?.release();
      } finally {
        unlocked.masterKey.fill(0);
        for (const key of unlocked.keys.values()) key.fill(0);
      }
    }
  } finally {
    session.dispose();
  }

  const raw = vault.decodeRecoveryKey(printed);
  let next: UnlockSession;
  try {
    next = vault.unlockVault(ctx.paths.keyring, id, { recoveryKey: raw });
  } finally {
    raw.fill(0);
  }
  try {
    if (ctx.hooks.rekeyStallRebuild) {
      ctx.io.rekeyStalled?.();
      stall({ stallSync: true });
    }
    const options = await indexOptions(ctx, next);
    rebuildIndex(options);
    const listed = erasureCopiesOf(secondCopy, ctx, next, id);
    const copies = listed === undefined ? undefined : countRekeyCopies(ctx, listed);
    if (ctx.request.json) {
      ctx.out({
        ok: true,
        recoveryKey: printed,
        indexRebuilt: true,
        copies: copies === undefined
          ? { confirmed: null, total: null }
          : { confirmed: copies.confirmed, total: copies.total },
      });
      return;
    }
    ctx.out('The master key, profile keys, collection keys and index key are rotated.\n\n'
      + REKEY_RECOVERY_BLOCK
      + `    ${printed}\n\n`
      + 'You need the recovery key to set a new passphrase if you forget the current one.\n'
      + 'The index is rebuilt.\n'
      + rekeyCopyLine(copies));
  } finally {
    next.dispose();
  }
}

function countRekeyCopies(
  ctx: Context, copies: readonly { label: string; keyringSha256: string | null; isoExport?: boolean }[],
): { confirmed: number; total: number; isoOld: number } {
  const digest = createHash('sha256').update(readKeyring(ctx)).digest('hex');
  const confirmed = copies.filter(copy => copy.keyringSha256 === digest).length;
  // P-2d (A-57): ISO exports with the keyring that do not hold the new keyring keep the old keys forever.
  const isoOld = copies.filter(copy => copy.isoExport === true && copy.keyringSha256 !== digest).length;
  return { confirmed, total: copies.length, isoOld };
}

function rekeyCopyLine(copies: { confirmed: number; total: number; isoOld: number } | undefined): string {
  if (copies === undefined) return 'second copies: not counted\n';
  const head = `${copies.confirmed} of ${copies.total} second copies hold the new keys. `;
  const later = 'until their next `backthought vault seal`.\n';
  if (copies.isoOld === 0) return `${head}The others keep the old keys ${later}`;
  // P-2d (A-57): ISO exports with the keyring keep the old keys forever.
  const iso = copies.isoOld === 1
    ? '1 ISO export with the keyring still holds the old keys forever (it cannot be resealed).'
    : `${copies.isoOld} ISO exports with the keyring still hold the old keys forever (they cannot be resealed).`;
  const drives = copies.total - copies.confirmed - copies.isoOld;
  return `${head}${iso}${drives === 0 ? '\n' : ` The other copies keep the old keys ${later}`}`;
}

// ---------------------------------------------------------------------------------------------------------------
// P-2c2b (A-56): `foundry vault rekey <profile>/<name>`. Copy every kept item of one collection forward to a new
// collection key generation, record `key.destroyed { key_id }` for each old key, destroy the old keys, update the index.
// Every step's done-check is derived from the vault (A-52): a copy carries `body.rekeyed_from = <source seq>`, a
// recorded old key has its `key.destroyed` event, a finished rekey has no active generation below the current one.

/** P-2c2b: guidance on a failure after the old collection keys are destroyed (worker catch and supervisor stop). */
export const COLLECTION_REKEY_FINISHED_GUIDANCE = 'the collection key is already rotated; run `backthought index rebuild`; '
  + 'do not run the rekey again';

/** R-D1b: `vault rekey --all` while a collection rekey is unfinished. The name is never printed (user text, R14). */
const REKEY_IN_PROGRESS_TEXT = 'a collection rekey is not finished; run `backthought vault rekey <collection>` for that '
  + 'collection first (`backthought collection list --reveal` shows the names); nothing was changed';

/** A source record that is not an imported item: copying would drop it, so the rekey refuses before any write. */
const REKEY_UNCOPYABLE_TEXT = 'this collection holds a record the rekey cannot copy; nothing was changed';

/** B1 (fix r1): a copy event under the new key whose blob record is missing. Old keys stay active; nothing destroyed. */
const REKEY_DAMAGED_TEXT = 'the vault is damaged: a copied item of this collection has no stored original under the new key; '
  + 'the old key is kept and nothing was destroyed; run `backthought vault verify`';

/** B4 (fix r1): run a garbage collection after this many copied items (one plaintext is live at a time). */
const REKEY_GC_EVERY_ITEMS = 64;

/** R-D1b: true when any collection has an active generation below its current one (the codec's own rule). */
function collectionRekeyInProgress(vault: typeof import('vault'), unlocked: UnlockedKeyring): boolean {
  const seen = new Set<string>();
  for (const entry of unlocked.keyring.keys) {
    if (entry.kind !== 'collection' || entry.state !== 'active') continue;
    const profile = unlocked.labels.get(entry.parent);
    const name = unlocked.collectionLabels.get(entry.key_id);
    if (profile === undefined || name === undefined) continue;
    const pair = JSON.stringify([profile, name]);
    if (seen.has(pair)) continue;
    seen.add(pair);
    let generations;
    try {
      generations = vault.collectionGenerations(unlocked, profile, name);
    } catch {
      continue; // A name the codec refuses (reserved, erased) is the codec's own refusal later.
    }
    if (generations !== undefined && generations.activeBelow.length > 0) return true;
  }
  return false;
}

/** One kept source item: its event sequence and the places of its event and blob records (B4: nothing else). */
interface RekeyWorkItem {
  readonly seq: number;
  readonly event: VaultRecordLocation;
  blob: VaultRecordLocation | undefined;
}

interface RekeyWorkList {
  /** Kept source items not copied yet, in sequence order. */
  readonly work: RekeyWorkItem[];
  /** Source sequences that already have a copy under the new key (an interrupted earlier run). */
  readonly copiedBefore: number;
  /** Key IDs that already have a `key.destroyed` event under `me`/`system`. */
  readonly recorded: ReadonlySet<string>;
}

function plainBody(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

function locationOf(location: VaultRecordLocation): VaultRecordLocation {
  return { segment: location.segment, stream: location.stream, offset: location.offset };
}

const BLOB_ID = /^[0-9a-f]{64}$/u;

/** M6 (fix r1): every field copy-forward needs, checked in the read-only pass (no refusal after `begin`). */
function copyable(event: Record<string, unknown>, profile: string, collection: string): boolean {
  const body = plainBody(event.body);
  return event.kind === 'item.imported' && event.profile === profile && event.collection === collection
    && typeof event.source === 'string' && typeof body?.blob === 'string' && BLOB_ID.test(body.blob)
    && typeof body.path === 'string';
}

/**
 * R-D3, R-D3c, fix r1 (read only, one replay, closed before any write): the kept items of `sources`.
 * - A source event that is not a copyable `item.imported` of this collection refuses the rekey (fail closed: destroying
 *   its key would lose it). M6: every field copying needs is checked here.
 * - Kept = not redacted (`redaction.applied` `target_ref`) and not copied yet. B1: a copy is done when an
 *   `item.imported` under `newKeyId` names it in `body.rekeyed_from` (its blob was made durable in an earlier
 *   `appendBatch`). A copy event whose blob record is missing under `newKeyId` refuses as a damaged vault.
 * - B4: only the blob locations of kept candidates are held (event streams replay before blob streams), never an
 *   orphan's, and never a full event.
 */
function rekeyWorkList(
  vault: typeof import('vault'), directory: string, session: UnlockSession, profile: string, collection: string,
  sources: ReadonlySet<string>, newKeyId: string | undefined,
): RekeyWorkList {
  const replay = vault.openVaultReplay(directory, { session });
  try {
    const work: RekeyWorkItem[] = [];
    /** `${keyId}:${blobId}` of each candidate -> the candidates that need its location. */
    const wanted = new Map<string, RekeyWorkItem[]>();
    const redacted = new Set<number>();
    const copied = new Set<number>();
    /** Blob IDs that copy events under `newKeyId` name; each must exist as a blob record under `newKeyId`. */
    const copyBlobs = new Set<string>();
    const recorded = new Set<string>();
    const filter = (keyId: string) => sources.has(keyId) || keyId === newKeyId;
    for (const entry of replay.replay({ blobFilter: filter })) {
      if (entry.type === 'skipped') {
        if (sources.has(entry.keyId)) throw new CliError('INTERNAL', 'a source key of this rekey is already destroyed');
        continue;
      }
      if (entry.type === 'blob') {
        if (entry.keyId === newKeyId) {
          copyBlobs.delete(entry.blobId);
          continue;
        }
        const key = `${entry.keyId}:${entry.blobId}`;
        const waiting = wanted.get(key);
        if (waiting === undefined) continue;
        const location = locationOf(entry.location);
        for (const item of waiting) item.blob = location;
        wanted.delete(key);
        continue;
      }
      const { event, seq, keyId } = entry;
      const body = plainBody(event.body);
      if (sources.has(keyId)) {
        if (!copyable(event as Record<string, unknown>, profile, collection)) {
          throw new CliError('REKEY_REFUSED', REKEY_UNCOPYABLE_TEXT);
        }
        const item: RekeyWorkItem = { seq, event: locationOf(entry.location), blob: undefined };
        work.push(item);
        const key = `${keyId}:${body!.blob as string}`;
        const waiting = wanted.get(key);
        if (waiting === undefined) wanted.set(key, [item]);
        else waiting.push(item);
      } else if (keyId === newKeyId) {
        const from = body?.rekeyed_from;
        if (event.kind === 'item.imported' && typeof from === 'number' && Number.isSafeInteger(from)) {
          if (typeof body?.blob !== 'string') throw new CliError('VAULT_DAMAGED', REKEY_DAMAGED_TEXT);
          copied.add(from);
          copyBlobs.add(body.blob);
        }
      } else if (event.profile === PROFILE && event.collection === 'system') {
        if (event.kind === 'redaction.applied' && typeof body?.target_ref === 'number') redacted.add(body.target_ref);
        if (event.kind === 'key.destroyed' && typeof body?.key_id === 'string') recorded.add(body.key_id);
      }
    }
    // Every blob record of `newKeyId` came after every event, so a name still listed has no blob record.
    if (copyBlobs.size > 0) throw new CliError('VAULT_DAMAGED', REKEY_DAMAGED_TEXT);
    let copiedBefore = 0;
    const kept: RekeyWorkItem[] = [];
    for (const item of work) {
      if (copied.has(item.seq)) {
        copiedBefore++;
        continue;
      }
      if (redacted.has(item.seq)) continue;
      if (item.blob === undefined) throw new CliError('INTERNAL', 'an item of this collection has no stored original');
      kept.push(item);
    }
    return { work: kept, copiedBefore, recorded };
  } finally {
    replay.close();
  }
}

/**
 * Fix r2 (M3): wipe an item's plaintext and, when it owns its whole backing store of 64 KiB or more (the codec's rule
 * for its own large buffers), detach that store at once, so no large allocation waits for a collection. Used on the
 * copy path and the tombstone-skip path alike.
 */
function releasePlaintext(plaintext: Buffer): void {
  plaintext.fill(0);
  if (plaintext.length >= 64 * 1024 && plaintext.byteOffset === 0 && plaintext.length === plaintext.buffer.byteLength) {
    plaintext.buffer.transfer(0);
  }
}

/** B2 (fix r1): the importer's A-49 redaction check, reused (`tombstoneDigest` over the index's tombstone set). */
interface RekeyTombstones {
  readonly key: Uint8Array;
  readonly set: { readonly size: number; has(tombstone: string): boolean };
}

/**
 * R-D3, fix r1: copy each work item forward under `newKeyId`, ONE item at a time (B4: one plaintext live). Read its
 * event and blob by location (each read opens and closes its file, so no read is open while the writer appends or
 * seals). B2: an item whose bytes match a redaction tombstone is not copied (the importer's own check). B1: the blob is
 * appended in its own `appendBatch` (durable when it returns, vault-writer.ts `#syncDirty`), then the event with its
 * original fields, the new `body.blob`, the recomputed `body.item_key` and `body.rekeyed_from` in the next one. A blob
 * that an interrupted earlier run already wrote (an orphan) or that two kept items share is found by the writer's
 * vault-wide blob lookup and not written again. Every plaintext is zeroed after its item.
 */
function copyForward(
  vault: typeof import('vault'), importers: typeof import('importers'), writer: ReturnType<typeof import('vault').VaultWriter.open>,
  directory: string, unlocked: UnlockedKeyring, vaultIdText: string, newKeyId: string, work: readonly RekeyWorkItem[],
  tombstones: RekeyTombstones,
): number {
  const newKey = unlocked.keys.get(newKeyId);
  if (newKey === undefined) throw new CliError('INTERNAL', 'the new collection key is not in the keyring');
  const idKey = vault.collectionIdKey(newKey, vaultIdText);
  let copied = 0;
  let sinceCollect = 0;
  try {
    for (const item of work) {
      const eventRecord = vault.readVaultRecord(directory, item.event, unlocked);
      let event: Record<string, unknown>;
      try {
        if (eventRecord.context !== BigInt(item.seq)) throw new CliError('INTERNAL', 'a source event moved during the rekey');
        event = JSON.parse(eventRecord.plaintext.toString('utf8')) as Record<string, unknown>;
      } finally {
        eventRecord.plaintext.fill(0);
      }
      // Checked in the read-only pass (M6); the same authenticated record, so a failure here is internal.
      const body = plainBody(event.body);
      if (body === undefined || typeof body.path !== 'string' || typeof event.source !== 'string'
        || typeof event.profile !== 'string' || typeof event.collection !== 'string') {
        throw new CliError('INTERNAL', 'a source event changed during the rekey');
      }
      const plaintext = vault.readVaultRecord(directory, item.blob!, unlocked).plaintext;
      const large = plaintext.length >= 1024 * 1024;
      try {
        // B2: the importer's A-49 check; a match is skipped, and its buffer is released like a copied one (fix r2, M3).
        const redacted = tombstones.set.size > 0 && tombstones.set.has(importers.tombstoneDigest(tombstones.key, plaintext));
        if (!redacted) {
          const blob = vault.blobId(idKey, plaintext);
          writer.appendBatch([{ type: 'blob', keyId: newKeyId, plaintext }]);
          writer.appendBatch([{
            type: 'event', keyId: newKeyId,
            event: {
              ...event,
              body: {
                ...body, blob,
                item_key: importers.computeItemKey(event.profile, event.collection, event.source, body.path, blob),
                rekeyed_from: item.seq,
              },
            },
          }]);
          copied++;
        }
      } finally {
        releasePlaintext(plaintext);
      }
      if (++sinceCollect >= REKEY_GC_EVERY_ITEMS || large) {
        sinceCollect = 0;
        maybeCollectGarbage();
      }
    }
  } finally {
    idKey.fill(0);
  }
  return copied;
}

function zeroKeyring(unlocked: UnlockedKeyring): void {
  unlocked.masterKey.fill(0);
  for (const key of unlocked.keys.values()) key.fill(0);
}

function noteCollectionRekeyFinished(ctx: Context): void {
  ctx.collectionRekeyFinished = true;
  if (ctx.io.rekeyPublishedFlag !== undefined) Atomics.store(ctx.io.rekeyPublishedFlag, 0, 2);
}

/** B3 (fix r1): true when the published keyring shows the rekey finished (no active generation below `newKeyId`). */
function rekeyFinishedOnDisk(
  vault: typeof import('vault'), ctx: Context, session: UnlockSession, id: string, profile: string, collection: string,
  newKeyId: string,
): boolean {
  let unlocked: UnlockedKeyring | undefined;
  try {
    unlocked = vault.decodeKeyring(readKeyring(ctx), { session }, id);
    const generations = vault.collectionGenerations(unlocked, profile, collection);
    return generations !== undefined && generations.currentKeyId === newKeyId && generations.activeBelow.length === 0;
  } catch {
    return false;
  } finally {
    if (unlocked !== undefined) zeroKeyring(unlocked);
  }
}

/** Map the codec's refusals of a rekey target (before any write) to fixed lines without the name (R14). */
function rekeyTargetRefusal(error: unknown): never {
  const code = (error as { code?: unknown } | null)?.code;
  if (error instanceof Error && error.name === 'VaultFormatError') {
    if (code === 'ERASED') throw new CliError('ERASED', 'this collection was erased; nothing was changed');
    if (code === 'KEY') throw new CliError('REKEY_REFUSED', 'this collection cannot be rekeyed; nothing was changed');
  }
  throw error;
}

async function rekeyCollectionCommand(ctx: Context, name: string): Promise<void> {
  const vault = await import('vault');
  const profiles = await import('foundry-profiles');
  const importers = await import('importers');
  const { openItemKeyLookup, updateIndex } = await import('foundry-index');
  const secondCopy = await import('vault/second-copy');
  // Refused before the credential is used: a name outside `<profile>/...` (bare `system` included).
  if (!name.includes('/')) throw new CliError('REKEY_REFUSED', 'give the collection as `<profile>/<name>`; nothing was changed');
  const { profile, collection } = profiles.assertProfileCollectionName(name);
  await keyed(ctx, async (session, id) => {
    await refuseOlderKeyring(ctx, session);
    const dir = ctx.paths.vault;
    stall(ctx.hooks);
    // Session 1 (vault writer, rank 3): recover, refuse, build the work list (read only), then the keyring steps
    // (rank 5, inside rank 3 as A-51 allows). Nothing is written to the vault in this session.
    const first = vault.decodeKeyring(readKeyring(ctx), { session }, id);
    let planned: { list: RekeyWorkList; sources: string[]; tombstones: RekeyTombstones['set'] };
    let writer: ReturnType<typeof vault.VaultWriter.open> | undefined;
    try {
      writer = vault.VaultWriter.open(dir, first);
      const erased = profiles.erasedTargetsOf(profiles.loadVaultProfileState(dir, { session }));
      let generations;
      try {
        generations = vault.collectionGenerations(first, profile, collection, erased);
      } catch (error) {
        rekeyTargetRefusal(error);
      }
      if (generations === undefined) {
        throw new CliError('UNKNOWN_COLLECTION', 'this collection has no key in the vault; nothing was changed');
      }
      const current = first.keyring.keys.find(entry => entry.key_id === generations.currentKeyId);
      if (current?.state !== 'active') throw new CliError('ERASED', 'this collection was erased; nothing was changed');
      const active = new Set(first.keyring.keys.filter(entry => entry.state === 'active').map(entry => entry.key_id));
      const lineage = vault.erasureKeyIds(first, { profile, collection }).filter(keyId => active.has(keyId));
      const resuming = generations.activeBelow.length > 0;
      // A rekey in progress copies from everything below the current generation into it; a new one from the whole
      // active lineage into the generation `beginCollectionRekey` adds (no copy can exist under it yet).
      const sources = (resuming ? lineage.filter(keyId => keyId !== generations.currentKeyId) : lineage).sort();
      const list = rekeyWorkList(vault, dir, session, profile, collection, new Set(sources),
        resuming ? generations.currentKeyId : undefined);
      // B2 (fix r1): the importer's A-49 source of redaction tombstones (CLI import does the same): bring the index up
      // to date (rank 4 inside rank 3, A-51), open the item-key lookup, keep its packed tombstone set, close it.
      const options = await indexOptions(ctx, session);
      updateIndex(options);
      const lookup = openItemKeyLookup(options);
      const tombstones = lookup.tombstones;
      lookup.close();
      // Every refusal is decided; now the keyring steps. `me`/`system` holds the `key.destroyed` events.
      vault.ensureCollectionKeys(ctx.paths.keyring, id, { session }, PROFILE, ['system'], erased);
      try {
        const begun = vault.beginCollectionRekey(ctx.paths.keyring, id, { session }, profile, collection, erased);
        if (JSON.stringify([...begun.oldKeyIds].sort()) !== JSON.stringify(sources)) {
          throw new CliError('INTERNAL', 'the collection keys changed while the rekey was planned; run the same command again');
        }
      } catch (error) {
        rekeyTargetRefusal(error);
      }
      planned = { list, sources, tombstones };
    } finally {
      try {
        writer?.release();
      } finally {
        zeroKeyring(first);
      }
    }

    ctx.hooks.rekeyCollectionCheckpoint?.('after-begin');
    // Session 2 (vault writer on the keyring that holds the new generation): copy, `key.destroyed`, finish.
    const second = vault.decodeKeyring(readKeyring(ctx), { session }, id);
    let copied = 0;
    let newKeyId: string;
    writer = undefined;
    try {
      const generations = vault.collectionGenerations(second, profile, collection);
      if (generations === undefined || generations.activeBelow.length === 0) {
        throw new CliError('INTERNAL', 'the collection rekey did not start; run the same command again');
      }
      newKeyId = generations.currentKeyId;
      const systemKeyId = vault.collectionKeyId(second, PROFILE, 'system', { profiles: new Set<string>() });
      if (systemKeyId === undefined) throw new CliError('INTERNAL', 'the owner profile has no system key');
      const opened = writer = vault.VaultWriter.open(dir, second);
      // Fix r2 (B1): the writer's recovery fsyncs only the open tails it truncates, so a complete blob an interrupted
      // run wrote may not be durable yet, and the writer reuses it without syncing (its dirty set stays empty). Make
      // every record of the open segment durable once, before any copy event can rely on such a blob.
      opened.syncOpen();
      const tombstoneKey = vault.tombstoneKey(second);
      try {
        copied = copyForward(vault, importers, opened, dir, second, id, newKeyId, planned.list.work,
          { key: tombstoneKey, set: planned.tombstones });
      } finally {
        tombstoneKey.fill(0);
      }
      // A-52 rule 2: copies an interrupted run wrote are made durable before the next step relies on them.
      opened.syncOpen();
      ctx.hooks.rekeyCollectionCheckpoint?.('after-copy');
      const ts = importers.formatUtcTimestamp(new Date());
      const missing = planned.sources.filter(keyId => !planned.list.recorded.has(keyId));
      if (missing.length > 0) {
        opened.appendBatch(missing.map(keyId => ({
          type: 'event' as const, keyId: systemKeyId,
          event: { ts, kind: 'key.destroyed', profile: PROFILE, collection: 'system', sensitivity: 'personal', body: { key_id: keyId } },
        })));
      } else {
        opened.syncOpen();
      }
      ctx.hooks.rekeyCollectionCheckpoint?.('after-event');
      // A-48 order: the events are durable before the keys are destroyed (one keyring publish, rank 5).
      try {
        vault.finishCollectionRekey(ctx.paths.keyring, id, { session }, profile, collection);
      } catch (error) {
        // B3 (fix r1): a failure after the keyring rename (for example its folder sync) still finished the rekey.
        if (rekeyFinishedOnDisk(vault, ctx, session, id, profile, collection, newKeyId)) noteCollectionRekeyFinished(ctx);
        throw error;
      }
      noteCollectionRekeyFinished(ctx);
    } finally {
      try {
        writer?.release();
      } finally {
        zeroKeyring(second);
      }
    }

    ctx.hooks.rekeyCollectionCheckpoint?.('after-finish');
    // The index (rank 4, after the vault writer is released). The destroyed keys fail the index's prefix proof, so
    // `updateIndex` builds a new generation; the next search would do the same after a stop here.
    updateIndex(await indexOptions(ctx, session));
    const listed = erasureCopiesOf(secondCopy, ctx, session, id);
    const copies = listed === undefined ? undefined : countRekeyCopies(ctx, listed);
    const total = planned.list.copiedBefore + copied;
    if (ctx.request.json) {
      ctx.out({
        ok: true, collection: name, copied: total, indexRebuilt: true,
        copies: copies === undefined ? { confirmed: null, total: null } : { confirmed: copies.confirmed, total: copies.total },
      });
      return;
    }
    ctx.out(`Collection ${name} now uses a new key. ${total} items copied; the old key is destroyed.\n`
      + 'The index is rebuilt.\n'
      + rekeyCopyLine(copies));
  });
}

/** Split collection names into slices of at most `size` (design 4a.3: at most 4,096 names per call). */
export function nameSlices(names: readonly string[], size = MAX_NAMES_PER_CALL): string[][] {
  const slices: string[][] = [];
  for (let start = 0; start < names.length; start += size) slices.push(names.slice(start, start + size));
  return slices;
}

export interface ImportSummary {
  itemsAdded: number;
  itemsAlreadyPresent: number;
  itemsSkipped: number;
  /** A-49: items whose bytes match a redaction tombstone, refused before anything else (Run A: every archive item once). */
  itemsRefusedRedacted: number;
  skippedByReason: Record<string, number>;
  partsCount: number;
  parts: string[];
  unrecognisedEntries: number;
  collectionsCreated: number;
  runs: 1 | 2;
}

/** Design 4a.3 step 5: every archive item counted once. Skips, parts and entries come from the LAST run. */
export function summarise(runA: ImportResult, runB: ImportResult | undefined, collectionsCreated: number): ImportSummary {
  const last = runB ?? runA;
  const skippedByReason: Record<string, number> = {};
  for (const error of last.itemErrors) skippedByReason[error.code] = (skippedByReason[error.code] ?? 0) + 1;
  return {
    itemsAdded: runA.totalItemsImported + (runB?.totalItemsImported ?? 0),
    itemsAlreadyPresent: runA.totalItemsSkipped - runA.totalItemsErrored,
    itemsSkipped: last.totalItemsErrored,
    // A-49: Run B reads the whole archive again and refuses the same items again, so the count comes from Run A only.
    itemsRefusedRedacted: runA.totalItemsRefusedRedacted ?? 0,
    skippedByReason,
    partsCount: last.partsCount,
    parts: last.parts,
    unrecognisedEntries: last.unrecognisedEntries.length,
    collectionsCreated,
    runs: runB ? 2 : 1,
  };
}

/**
 * The archive parts an import reads, resolved from the path the user gave:
 * - `file`: one zip (also the first part of a "set" whose other parts are absent);
 * - `set`: the first part of a multi-part export; ONLY the parts of that export (same name prefix, part numbering) are
 *   read, not every zip in its folder;
 * - `folder`: a folder; the importers' `openArchive` reads every `.zip` file in it (the same filter is used here).
 */
export interface ArchiveParts {
  kind: 'file' | 'set' | 'folder';
  path: string;
  /** Absolute paths of the parts, in order. */
  files: string[];
}

export async function resolveArchiveParts(path: string): Promise<ArchiveParts> {
  const { comparePartNames, parsePartName } = await import('importers');
  const { readdirSync, statSync } = await import('node:fs');
  const { basename, dirname } = await import('node:path');
  const info = statSync(path);
  if (info.isDirectory()) {
    const names = readdirSync(path, { withFileTypes: true })
      .filter(entry => entry.isFile() && entry.name.toLowerCase().endsWith('.zip'))
      .map(entry => entry.name)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return { kind: 'folder', path, files: names.map(name => join(path, name)) };
  }
  const part = info.isFile() ? parsePartName(basename(path)) : undefined;
  if (part && part.ordinal === 1) {
    const folder = dirname(path);
    const names = readdirSync(folder, { withFileTypes: true })
      .filter(entry => entry.isFile() && parsePartName(entry.name)?.prefix === part.prefix)
      .map(entry => entry.name)
      .sort(comparePartNames);
    if (names.length > 1) return { kind: 'set', path, files: names.map(name => join(folder, name)) };
  }
  return { kind: 'file', path, files: [path] };
}

/** Size and modification time (nanoseconds) of every part, taken before Run A and checked before Run B (4a.3). */
export interface PartStamp {
  file: string;
  size: bigint;
  mtimeNs: bigint;
}

export async function stampParts(parts: ArchiveParts): Promise<PartStamp[]> {
  const { statSync } = await import('node:fs');
  return parts.files.map(file => {
    const info = statSync(file, { bigint: true });
    return { file, size: info.size, mtimeNs: info.mtimeNs };
  });
}

export function sameStamps(before: readonly PartStamp[], after: readonly PartStamp[]): boolean {
  return before.length === after.length && before.every((stamp, i) => {
    const other = after[i]!;
    return other.file === stamp.file && other.size === stamp.size && other.mtimeNs === stamp.mtimeNs;
  });
}

/** Design 4a.3: before Run B, the parts must be exactly the ones Run A read (no change, no part added or removed). */
async function checkArchiveUnchanged(path: string, before: readonly PartStamp[]): Promise<void> {
  let after: PartStamp[] | undefined;
  try {
    after = await stampParts(await resolveArchiveParts(path));
  } catch {
    after = undefined; // a part (or the path) is gone or unreadable
  }
  if (!after || !sameStamps(before, after)) {
    throw new CliError('ARCHIVE_CHANGED', 'the archive changed during the import (a part was changed, added or removed)');
  }
}

/**
 * Open the resolved parts as one archive. A `set` is combined here from its parts only (the importers' `openArchive`
 * opens every zip of a folder), with the same rules as `openArchive` for a folder: one prefix, part numbers 1..N
 * without a gap or a duplicate, entries sorted by path, no entry path in two parts. (The importers compare raw entry
 * name bytes for that last rule; their helper is not exported, so this compares the decoded path, which is stricter.)
 */
async function openParts(parts: ArchiveParts) {
  const { ArchiveError, openArchive, openZipFile, parsePartName } = await import('importers');
  if (parts.kind !== 'set') return openArchive(parts.path);
  const { basename } = await import('node:path');
  const names = parts.files.map(file => basename(file));
  names.forEach((name, i) => {
    if (parsePartName(name)?.ordinal !== i + 1) {
      throw new ArchiveError('INVALID_MULTIPART', `Archive parts are not numbered 1 to ${names.length} (${name}).`);
    }
  });
  const opened: Awaited<ReturnType<typeof openZipFile>>[] = [];
  const entries: (typeof opened)[number]['entries'][number][] = [];
  const seen = new Set<string>();
  try {
    for (const file of parts.files) {
      const part = await openZipFile(file, { partName: basename(file) });
      opened.push(part);
      for (const entry of part.entries) {
        if (seen.has(entry.path)) throw new ArchiveError('DUPLICATE_ENTRY', `Duplicate entry path across parts: ${entry.path}.`);
        seen.add(entry.path);
        entries.push(entry);
      }
    }
  } catch (error) {
    await Promise.allSettled(opened.map(part => part.close()));
    throw error;
  }
  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return {
    entries, parts: names,
    async close() {
      const results = await Promise.allSettled(opened.map(part => part.close()));
      const rejected = results.find((r): r is PromiseRejectedResult => r.status === 'rejected');
      if (rejected) throw rejected.reason;
    },
  };
}

/** The keyring file's bytes (a home-folder read: fixed text on failure). */
function readKeyring(ctx: Context): Buffer {
  return withFixedFileErrors(() => readFileSync(ctx.paths.keyring));
}

/** Let the vault writer recover an interrupted append or seal (for example a pending HEAD), then release it. */
async function recoverVaultWriter(ctx: Context, session: UnlockSession, id: string): Promise<void> {
  const vault = await import('vault');
  const unlocked = vault.decodeKeyring(readKeyring(ctx), { session }, id);
  try {
    vault.VaultWriter.open(ctx.paths.vault, unlocked).release();
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
}

let gcFn: (() => void) | null | undefined;

/** Best-effort V8 GC between heavy import batches and before index update (v7-design section 5; no-ops if refused). */
function maybeCollectGarbage(): void {
  if (gcFn === undefined) {
    try {
      setFlagsFromString('--expose-gc');
      const fn = runInNewContext('gc') as unknown;
      gcFn = typeof fn === 'function' ? (fn as () => void) : null;
    } catch {
      gcFn = null;
    }
  }
  gcFn?.();
}

const IMPORT_BATCH_MAX_BYTES = 1024 * 1024;
const IMPORT_BATCH_MAX_ITEMS = 8;
const IMPORT_GC_EVERY_BATCHES = 32;

async function importRun(
  ctx: Context,
  session: UnlockSession,
  id: string,
  options: IndexStoreOptions,
  parts: ArchiveParts,
  profile: ProfileId,
  explicitCollection: string | undefined,
  sensitivityRules: readonly UserSensitivityRule[],
  erased: ErasedTargets,
) {
  const vault = await import('vault');
  const importers = await import('importers');
  const profiles = await import('foundry-profiles');
  const { openItemKeyLookup } = await import('foundry-index');
  const { classifyImportItem } = await import('./classify.ts');
  const { itemTextOfPlaintext, loadParsers } = await import('./derive.ts');
  const parsers = await loadParsers();
  const deriveText = (mime: string | null, plaintext: Uint8Array) => itemTextOfPlaintext(parsers, mime, plaintext);
  const unlocked = vault.decodeKeyring(readKeyring(ctx), { session }, id);
  let writer: ReturnType<typeof vault.VaultWriter.open> | undefined;
  let lookup: ReturnType<typeof openItemKeyLookup> | undefined;
  let archive: Awaited<ReturnType<typeof openParts>> | undefined;
  let tombstoneKey: Buffer | undefined;
  let batches = 0;
  try {
    // A-49, A-50, A-53: the vault-wide tombstone key, derived with the codec's `tombstoneKey` (the only derivation of
    // it, from the keyring's signing seed), and zeroed in `finally`.
    tombstoneKey = vault.tombstoneKey(unlocked);
    archive = await openParts(parts);
    const opened = writer = vault.VaultWriter.open(ctx.paths.vault, unlocked);
    // Counts the events this command durably stored: a batch counts once `appendBatch` has returned.
    const counting = {
      appendBatch(items: Parameters<typeof opened.appendBatch>[0]) {
        const results = opened.appendBatch(items);
        ctx.storedEvents += results.filter(result => result.type === 'event').length;
        if (++batches % IMPORT_GC_EVERY_BATCHES === 0) maybeCollectGarbage();
        return results;
      },
      closeSegment: () => opened.closeSegment(),
    };
    lookup = openItemKeyLookup(options, { tombstones: ctx.importTombstones });
    ctx.importTombstones = lookup.tombstones;
    stall(ctx.hooks);
    return await importers.importArchive({
      archive,
      writer: counting,
      importers: importers.DEFAULT_IMPORTERS,
      profile,
      // P-1 fix round 1 (B1): every name, explicit or default, must be `<profile>/...`.
      resolveCollection: ({ profile: itemProfile, source, sourceTs }) =>
        profiles.assertCollectionForProfile(
          itemProfile,
          explicitCollection ?? profiles.defaultCollectionForItem(itemProfile as ProfileId, source, sourceTs),
        ),
      // A-48: an erased profile or collection is ERASED here, also while its key is still active (step-1 window).
      resolveCollectionKeyId: name => vault.collectionKeyId(unlocked, profile, name, erased),
      lineageKeyIds: name => lineageKeyIdsOf(vault, unlocked, profile, name, erased),
      // P-1 fix round 1 (items 6 and B0): the raw bytes AND the search text the index stores are classified.
      resolveSensitivity: (source, itemPath, item) => {
        const input = {
          profile,
          collection:
            item?.collection ??
            explicitCollection ??
            profiles.defaultCollectionForItem(profile, source, item?.sourceTs),
          source,
          path: itemPath,
          userRules: sensitivityRules,
        };
        if (item === undefined) return profiles.classifySensitivity(input).sensitivity;
        return classifyImportItem(profiles.classifySensitivity, deriveText, input, item).sensitivity;
      },
      vaultDir: ctx.paths.vault,
      unlocked,
      itemKeys: lookup,
      // A-49, R31-6: the tombstone set comes from the same lookup (one freshness check, no vault scan of its own).
      tombstones: { key: tombstoneKey, set: lookup.tombstones },
      batchMaxBytes: IMPORT_BATCH_MAX_BYTES,
      batchMaxItems: IMPORT_BATCH_MAX_ITEMS,
      // Not called while `itemKeys` is given; bound to this run's unlocked keyring for type safety.
      readVaultRecord: (directory, location) => vault.readVaultRecord(directory, location, unlocked),
    });
  } finally {
    // The lookup holds the index writer lock: close it before any index update.
    try {
      lookup?.close();
    } finally {
      try {
        writer?.release();
      } finally {
        try {
          await archive?.close();
        } finally {
          tombstoneKey?.fill(0);
          unlocked.masterKey.fill(0);
          for (const key of unlocked.keys.values()) key.fill(0);
        }
      }
    }
  }
}

async function importCommand(ctx: Context): Promise<void> {
  const profiles = await import('foundry-profiles');
  const profile: ProfileId =
    ctx.request.importProfile === undefined
      ? PROFILE
      : profiles.assertProfileId(ctx.request.importProfile);
  // P-1 fix round 1 (B1): a custom collection must be `<profile>/...` (checked before any key derivation).
  const explicitCollection =
    ctx.request.importCollection === undefined
      ? undefined
      : profiles.assertCollectionForProfile(profile, ctx.request.importCollection);
  // R26-6: `<profile>/system` is a reserved name. A new import into it is refused before anything is read or written.
  if (explicitCollection !== undefined && explicitCollection === `${profile}/system`) {
    throw usage('the collection name <profile>/system is reserved; choose another --collection');
  }

  await keyed(ctx, async (session, id) => {
    await refuseOlderKeyring(ctx, session);
    // An earlier command may have stopped inside a segment seal (a pending HEAD). The read-only replay of the index
    // update or profile state refuses that state; only the vault writer recovers it. So: writer first. (It completes
    // or rolls back an EARLIER command's seal and stores no imported item.)
    await recoverVaultWriter(ctx, session, id);
    // One replay for both checks, before any write of this import.
    const profileState = profiles.loadVaultProfileState(ctx.paths.vault, { session });
    profiles.assertProfileVault(profileState); // B5: PRE_PROFILE_VAULT
    // A-48: an erased profile or collection is refused BEFORE the consent check (its erasure withdrew the consent, so
    // that check would give CONSENT_REQUIRED instead) and before any write. R26-1: the one withdrawn check decides.
    if (profiles.isTargetWithdrawn(profileState, { profile })
      || (explicitCollection !== undefined && profiles.isTargetWithdrawn(profileState, { collection: explicitCollection }))) {
      throw new CliError('ERASED', 'this profile or collection was erased; its data is not imported again');
    }
    const erased = profiles.erasedTargetsOf(profileState);
    profiles.assertImportConsent(profileState, profile);

    const options = await indexOptions(ctx, session);
    const { updateIndex } = await import('foundry-index');
    const { ensureCollectionKeys } = await import('vault');
    // Catch-up after an earlier crash: the item-key lookup (which also reads the A-49 tombstone set) needs a current
    // index.
    updateIndex(options);
    const path = ctx.request.path!;
    const parts = await resolveArchiveParts(path);
    const stamps = await stampParts(parts);
    ctx.importStage = 'runA';
    ctx.importTombstones = undefined; // R32-7: one set per import command
    const runA = await importRun(
      ctx,
      session,
      id,
      options,
      parts,
      profile,
      explicitCollection,
      profileState.sensitivityRules,
      erased,
    );
    let runB: ImportResult | undefined;
    let collectionsCreated = 0;
    if (runA.missingCollections.length > 0) {
      ctx.importStage = 'between';
      // B3 (A-41 limits 1 and 5): record each new name's owner profile durably BEFORE its key exists. Event first,
      // key second: a crash between them leaves an event without a key (harmless; the next import creates the key
      // with the same derived ID).
      const bindings = profiles.recordCollectionBindings(ctx.paths.vault, { session }, profile, runA.missingCollections);
      // The first binding of a vault creates `me`'s `system` key: it is a new collection key too.
      if (bindings.createdSystemKey) collectionsCreated++;
      if (ctx.hooks.failAfterCollectionBinding) {
        throw hookError('after the collection binding', secretTexts(ctx.request.secrets));
      }
      for (const slice of nameSlices(runA.missingCollections)) {
        collectionsCreated += ensureCollectionKeys(ctx.paths.keyring, id, { session }, profile, slice, erased).created;
      }
      if (ctx.hooks.failBetweenRunsUpdate) throw hookError('index update between runs', secretTexts(ctx.request.secrets));
      updateIndex(options);
      ctx.hooks.betweenRuns?.(path);
      await checkArchiveUnchanged(path, stamps); // before Run B opens or stores anything
      ctx.importStage = 'runB';
      if (ctx.hooks.failRunB) throw hookError('run B', secretTexts(ctx.request.secrets));
      runB = await importRun(
        ctx,
        session,
        id,
        options,
        parts,
        profile,
        explicitCollection,
        profileState.sensitivityRules,
        erased,
      );
      if (runB.missingCollections.length > 0) {
        throw new CliError('INTERNAL', 'internal error: the second import run still found collections without a key');
      }
    }
    const summary = summarise(runA, runB, collectionsCreated);
    // A failure here keeps its own code; `executeCommand` adds the "index is behind" guidance to the same line and
    // prints `--debug` text through the same redacting handler as every other error.
    ctx.importStage = 'final';
    await ctx.hooks.beforeFinalIndexUpdate?.();
    if (ctx.hooks.failFinalIndexUpdate) throw hookError('final index update', secretTexts(ctx.request.secrets));
    maybeCollectGarbage();
    updateIndex(options);
    ctx.importStage = 'done';
    if (ctx.request.json) {
      ctx.out(summary);
      return;
    }
    const reasons = Object.entries(summary.skippedByReason).map(([code, count]) => `${code} ${count}`).join(', ');
    ctx.out(`Imported ${summary.itemsAdded} new item(s); ${summary.itemsAlreadyPresent} item(s) were already stored.\n`
      + `Skipped: ${summary.itemsSkipped}${reasons ? ` (${reasons})` : ''}.\n`
      + `${IMPORT_REFUSED_REDACTED_TEXT}: ${summary.itemsRefusedRedacted}.\n`
      + `Parts seen: ${summary.partsCount}. Unrecognised entries: ${summary.unrecognisedEntries}.\n`
      + (summary.collectionsCreated > 0 ? `New collection keys: ${summary.collectionsCreated}.\n` : ''));
  });
}

async function profileAddCommand(ctx: Context): Promise<void> {
  const profiles = await import('foundry-profiles');
  const profile = profiles.assertProfileId(ctx.request.targetProfile);
  const displayName =
    ctx.request.displayName === undefined
      ? undefined
      : profiles.assertDisplayName(ctx.request.displayName);

  await keyed(ctx, async (session, id) => {
    await refuseOlderKeyring(ctx, session);
    await recoverVaultWriter(ctx, session, id);
    stall(ctx.hooks);
    const result = profiles.addProfile(ctx.paths.vault, { session }, { profile, displayName });
    // B7: a mutation command never prints decrypted user text (and takes no --reveal).
    if (ctx.request.json) {
      ctx.out({
        ok: true,
        profile: result.profile,
        displayNameSet: result.displayName !== undefined,
        ts: result.ts,
        eventSeq: result.eventSeq,
      });
    } else {
      ctx.out(`Profile "${result.profile}" saved (event ${result.eventSeq}).\n`);
    }
  });
}

/** The matcher fields of a sensitivity rule; their values are user-written text. */
const RULE_MATCHER_FIELDS = ['sourcePrefix', 'pathContains', 'tag', 'keyword'] as const;

/**
 * C1: a sensitivity rule without its user-written text: its position (`rule 1`, `rule 2`, in replay order), `tier`,
 * scope (`profile`, when set) and the names of the matcher fields that are set. Round 2 (G2): the rule `id` is free
 * text too, so it is printed only with --reveal.
 */
function redactRule(rule: UserSensitivityRule, index: number): {
  rule: string;
  tier: UserSensitivityRule['tier'];
  profile?: ProfileId;
  matchers: string[];
} {
  return {
    rule: `rule ${index + 1}`,
    tier: rule.tier,
    ...(rule.profile !== undefined ? { profile: rule.profile } : {}),
    matchers: RULE_MATCHER_FIELDS.filter(field => rule[field] !== undefined),
  };
}

async function profileListCommand(ctx: Context): Promise<void> {
  const profiles = await import('foundry-profiles');
  await keyed(ctx, async (session, id) => {
    await recoverVaultWriter(ctx, session, id);
    stall(ctx.hooks);
    const { profiles: items, destroyedProfileCount } = profiles.listProfiles(ctx.paths.vault, { session });
    // B7: the display name is decrypted user text; it is printed only with --reveal.
    // C1: so is the matcher text of a sensitivity rule (keyword, pathContains, tag, sourcePrefix); round 2 (G2): and
    // its `id`.
    const reveal = ctx.request.reveal === true;
    if (ctx.request.json) {
      const shown = items.map(({ displayName, sensitivityRules, ...rest }) => ({
        ...rest,
        displayNameSet: displayName !== undefined,
        ...(reveal && displayName !== undefined ? { displayName } : {}),
        sensitivityRules: reveal ? sensitivityRules : sensitivityRules.map(redactRule),
      }));
      ctx.out({ profiles: shown, erasedProfileKeys: destroyedProfileCount });
      return;
    }
    if (items.length === 0) {
      ctx.out('No profiles recorded.\n');
      return;
    }
    const lines = items.map(p => {
      const label = p.displayName === undefined ? '' : reveal ? ` (${p.displayName})` : ' (name set)';
      const consent =
        p.profile === 'me'
          ? 'owner'
          : p.consentRecorded
            ? `consent:${p.consentBasis ?? 'recorded'}`
            : 'consent:missing';
      return `${p.profile}${label}  [${consent}]\n`;
    });
    ctx.out(lines.join(''));
  });
}

async function consentRecordCommand(ctx: Context): Promise<void> {
  const profiles = await import('foundry-profiles');
  const profile = profiles.assertConsentSubjectProfile(ctx.request.targetProfile);
  const basis = profiles.assertConsentBasis(ctx.request.basis);
  // Item 13: basis `other` needs a nonempty --note (checked before any key derivation).
  const note = profiles.assertConsentNoteForBasis(basis, ctx.request.note);

  await keyed(ctx, async (session, id) => {
    await refuseOlderKeyring(ctx, session);
    await recoverVaultWriter(ctx, session, id);
    stall(ctx.hooks);
    const result = profiles.recordConsent(ctx.paths.vault, { session }, { profile, basis, note });
    // B7: a mutation command never prints the note.
    if (ctx.request.json) {
      ctx.out({
        ok: true,
        profile: result.profile,
        basis: result.basis,
        noteSet: result.note !== undefined,
        ts: result.ts,
        eventSeq: result.eventSeq,
      });
    } else {
      ctx.out(`Recorded consent for profile "${result.profile}" (${result.basis}, event ${result.eventSeq}).\n`);
    }
  });
}

async function consentListCommand(ctx: Context): Promise<void> {
  const profiles = await import('foundry-profiles');
  await keyed(ctx, async (session, id) => {
    await recoverVaultWriter(ctx, session, id);
    stall(ctx.hooks);
    const result = profiles.listConsents(ctx.paths.vault, { session });
    // B7: the note is decrypted user text; it is printed only with --reveal.
    const reveal = ctx.request.reveal === true;
    const shown = (records: readonly ConsentRecord[]) =>
      records.map(({ note, ...rest }) => ({
        ...rest,
        noteSet: note !== undefined,
        ...(reveal && note !== undefined ? { note } : {}),
      }));
    if (ctx.request.json) {
      ctx.out({ consents: shown(result.consents), history: shown(result.history) });
      return;
    }
    if (result.consents.length === 0) {
      ctx.out('No consent records.\n');
      return;
    }
    const noteText = (note: string | undefined) => (note === undefined ? '' : reveal ? `  ${note}` : '  (note set)');
    const lines = result.consents.map(c =>
      `${c.ts}  ${c.profile}  ${c.basis}${noteText(c.note)}  (event ${c.eventSeq})\n`,
    );
    ctx.out(lines.join(''));
  });
}

async function collectionPromptPolicyCommand(ctx: Context): Promise<void> {
  const profiles = await import('foundry-profiles');
  // B1: only a name with a valid profile prefix; that prefix is the policy's owner profile.
  const { collection } = profiles.assertProfileCollectionName(ctx.request.targetCollection);
  const allowChildModelPrompts = Boolean(ctx.request.childPrompts);

  await keyed(ctx, async (session, id) => {
    await refuseOlderKeyring(ctx, session);
    await recoverVaultWriter(ctx, session, id);
    stall(ctx.hooks);
    const result = profiles.setCollectionPromptPolicy(ctx.paths.vault, { session }, {
      collection,
      allowChildModelPrompts,
    });
    // Fix round 3 (blocker 6): a custom collection name is user text; the output never echoes it. A default name
    // (`<profile>/<shipped source>/<year|undated>`) is generic and is echoed.
    const isDefault = profiles.isDefaultCollectionName(result.collection);
    const onOff = result.allowChildModelPrompts ? 'on' : 'off';
    if (ctx.request.json) {
      ctx.out({
        ok: true,
        ...(isDefault ? { collection: result.collection } : { customCollection: true }),
        allowChildModelPrompts: result.allowChildModelPrompts,
        kind: result.kind,
        ts: result.ts,
        eventSeq: result.eventSeq,
      });
    } else if (isDefault) {
      ctx.out(`Collection "${result.collection}" child model prompts: ${onOff} (event ${result.eventSeq}).\n`);
    } else {
      ctx.out(`Collection (custom) child model prompts: ${onOff} (event ${result.eventSeq}).\n`);
    }
  });
}

async function collectionListCommand(ctx: Context): Promise<void> {
  const profiles = await import('foundry-profiles');
  await keyed(ctx, async (session, id) => {
    await recoverVaultWriter(ctx, session, id);
    stall(ctx.hooks);
    const { collections } = profiles.listCollections(ctx.paths.vault, { session });
    // Fix round 3 (blocker 6, rule R14): a custom collection name is user text, printed only with --reveal.
    // Without it, a custom name is `custom collection N` (N = its 1-based position in the listed order); a
    // default name (`<profile>/<shipped source>/<year|undated>`) is generic and prints as before.
    const reveal = ctx.request.reveal === true;
    const hidden = (name: string) => !reveal && !profiles.isDefaultCollectionName(name);
    if (ctx.request.json) {
      ctx.out({
        collections: collections.map(({ collection, ...rest }, index) =>
          hidden(collection) ? { customCollection: index + 1, ...rest } : { collection, ...rest },
        ),
      });
      return;
    }
    if (collections.length === 0) {
      ctx.out('No collections.\n');
      return;
    }
    const lines = collections.map((c, index) =>
      `${hidden(c.collection) ? `custom collection ${index + 1}` : c.collection}  profile=${c.profile ?? 'unknown'}  items=${c.itemCount}  child-prompts=${c.allowChildModelPrompts ? 'on' : 'off'}\n`,
    );
    ctx.out(lines.join(''));
  });
}

// ---------------------------------------------------------------------------------------------------------------
// P-2a: erase a profile or one collection by key destruction (Architecture 5.7, A-48).
// The output never echoes the target (a custom collection name is user text, R14) and never merges the three states
// into one word.

type ErasureTargetValue = { profile: ProfileId; collection?: string };

/** The erasure target of the request, validated before any key is read. */
async function erasureTargetOf(ctx: Context): Promise<ErasureTargetValue> {
  const profiles = await import('foundry-profiles');
  const { command, targetProfile, targetCollection, eraseSubject } = ctx.request;
  if (command === 'profile erase') return profiles.assertErasureTarget({ profile: targetProfile });
  const name = command === 'collection erase' ? targetCollection : eraseSubject;
  if (command === 'erase status' && name !== undefined && !name.includes('/')) {
    return profiles.assertErasureTarget({ profile: name });
  }
  const { collection, profile } = profiles.assertProfileCollectionName(name);
  return profiles.assertErasureTarget({ profile, collection });
}

/**
 * The registered second copies with the keyring digest each last received (A-48: N of M). R26-2: called only after
 * the erasure steps, and never fails the erase: a register that cannot be read or rebuilt from the vault gives
 * undefined ("copies not counted"). Nothing is written here.
 */
function erasureCopiesOf(vault: VaultModule, ctx: Context, session: UnlockSession, id: string) {
  try {
    const fault = ctx.hooks.eraseRegisterFault;
    if (fault) throw fault instanceof Error ? fault : new vault.VaultFormatError('HEAD', 'TEST ONLY register replay fault');
    const state = vault.loadCopyRegister(registerPath(ctx), id);
    const register = state.rebuild
      ? vault.replayCopyRegister(ctx.paths.vault, { session }, state.readable ? state.register : undefined)
      : state.register;
    // R27-1: a copy is matched by the digest of the keyring its last seal wrote (absent in an older register: null).
    // R28-1: any copy with an in-flight seal in `pending_seals` is unconfirmed until its matching receipt lands.
    const pending = register.pending_seals ?? {};
    // P-2d (A-57): an ISO export with the keyring is in M forever, and in N only while the working keyring still has
    // the digest recorded at the export (any later key destruction or rekey publishes other keyring bytes).
    // Fix r1 (M6): the copy type travels in the label as a token no drive label can hold (`printErasureState` maps it
    // back to the display name), so a drive labelled like an export's display name is still shown as a drive copy.
    const exports = (register.iso_exports ?? []).map(entry => ({
      label: `${ISO_EXPORT_TOKEN}${isoExportName(entry.export_id)}`, keyringSha256: entry.keyring_sha256, isoExport: true,
    }));
    return [
      ...register.copies.map(copy => ({
        label: copy.label,
        keyringSha256: Object.hasOwn(pending, copy.copy_id) ? null : (copy.keyring?.sha256 ?? null),
        isoExport: false,
      })),
      ...exports,
    ];
  } catch (error) {
    // R27-2: a file-system error at the register read/replay boundary (an error with a string fs `code`, e.g.
    // EACCES, EPERM, EIO) gives "copies not counted"; the erase never fails for an unreadable register. Anything
    // else still goes to the fixed INTERNAL line.
    // Node's own programming errors (`ERR_*` codes, e.g. ERR_INVALID_ARG_TYPE) are not fs errors: INTERNAL.
    if (!(error instanceof Error)) throw error;
    if (error.name === 'VaultFormatError' || error.name === 'SecondCopyError') return undefined;
    const code = (error as { code?: unknown }).code;
    if (typeof code === 'string' && /^E[A-Z0-9]+$/u.test(code)) return undefined;
    throw error;
  }
}

type RecoveryValue = 'recovery-needed';
/** R32-2: step 3 from a read-only status when the vault does not provably extend what the index generation covers. */
type RebuildValue = 'rebuild-needed';
const REBUILD_TEXT = 'not yet (index must be rebuilt)';

interface ErasureStateValue {
  hidden: boolean | RecoveryValue;
  removedFromIndex: boolean | RecoveryValue | RebuildValue;
  keyDestroyed:
    | { onCopies: number; ofCopies: number; stillHolding: readonly string[] }
    | { copiesCounted: false; onWorkingKeyring: boolean }
    | RecoveryValue;
}

/** R26-2: the fixed text of a state that only the matching writer can recover (the erase command recovers it). */
const RECOVERY_TEXT = 'recovery needed (run the same erase again to finish it)';

function yesNo(value: boolean | RecoveryValue | RebuildValue): string {
  return value === 'recovery-needed' ? RECOVERY_TEXT : value === 'rebuild-needed' ? REBUILD_TEXT : value ? 'yes' : 'no';
}

/** P-2d fix r1 (M6): marks an ISO export's label inside the CLI; a drive label (letters, digits, `._-`) never has it. */
const ISO_EXPORT_TOKEN = '\u0001iso-export\u0001';

/** The display name of an erasure copy label (an ISO export's token removed). */
function copyDisplayName(label: string): string {
  return label.startsWith(ISO_EXPORT_TOKEN) ? label.slice(ISO_EXPORT_TOKEN.length) : label;
}

function keyLine(keyDestroyed: ErasureStateValue['keyDestroyed']): string {
  if (keyDestroyed === 'recovery-needed') return `Key destroyed: ${RECOVERY_TEXT}`;
  if ('copiesCounted' in keyDestroyed) {
    return `Key destroyed: in the working keyring: ${keyDestroyed.onWorkingKeyring ? 'yes' : 'no'}; second copies not `
      + 'counted (the second-copy register could not be read)';
  }
  // P-2d (A-57): an ISO export with the keyring is never confirmed by a seal: it still holds the old key.
  const drives = keyDestroyed.stillHolding.filter(label => !label.startsWith(ISO_EXPORT_TOKEN));
  const exports = keyDestroyed.stillHolding.filter(label => label.startsWith(ISO_EXPORT_TOKEN)).map(copyDisplayName);
  const holding = drives.length === 0 ? ''
    : `; not confirmed: ${drives.join(', ')} (a copy is confirmed after a \`backthought vault seal\``
      + ' that follows the erasure and every later key change)';
  const old = exports.length === 0 ? ''
    : `; still holds the old key: ${exports.join(', ')} (an ISO export with the keyring cannot be resealed)`;
  return `Key destroyed: on ${keyDestroyed.onCopies} of ${keyDestroyed.ofCopies} copies${holding}${old}`;
}

/** The three states, on three lines (text) or as three fields (`--json`). */
function printErasureState(ctx: Context, state: ErasureStateValue, limits: boolean): void {
  const { hidden, removedFromIndex, keyDestroyed } = state;
  if (ctx.request.json) {
    ctx.out({
      hidden,
      removedFromIndex,
      keyDestroyed: typeof keyDestroyed === 'string' || 'copiesCounted' in keyDestroyed ? keyDestroyed
        : { ...keyDestroyed, stillHolding: keyDestroyed.stillHolding.map(copyDisplayName) },
      // R26-7: an erase (not `erase status`) also carries the disclosure sentence, as its own field.
      ...(limits ? { disclosure: ERASE_CONSENT_NOTE } : {}),
    });
    return;
  }
  ctx.out(`Hidden: ${yesNo(hidden)}\n`
    + `Removed from the index: ${yesNo(removedFromIndex)}\n`
    + `${keyLine(keyDestroyed)}\n`);
  if (limits) {
    ctx.out(`\n${ERASE_CONSENT_NOTE}\n\n${ERASE_LIMITS.join('\n')}\n`);
  }
}

/**
 * A-48/A-49 (AR-3): the step-3 index port of `foundry profile erase`, `collection erase` and `redact`. The caller
 * loads `options` with `indexOptions` and only then reads its TEST ONLY hook (the order before AR-3). With a `hook`,
 * the projection checkpoint also fires `index-before-publish` (inside the rebuild, before its publish). `generation`
 * reads the published generation (read-only); `ensure` runs `rebuildIndexUnlessCurrent` under the index writer lock
 * (A-52 rule 1).
 */
function erasureIndexPort(
  ctx: Context, id: string, index: typeof import('foundry-index'), options: IndexStoreOptions,
  hook: ((point: 'index-before-publish') => void) | undefined,
): ErasureIndex {
  const base = options.projection ?? {};
  const rebuildOptions: IndexStoreOptions = hook === undefined ? options : {
    ...options,
    projection: { ...base, checkpoint: (phase, position) => {
      base.checkpoint?.(phase, position);
      hook('index-before-publish');
    } },
  };
  return {
    generation: () => index.readIndexGeneration(ctx.paths.index, id),
    ensure: isCurrent => index.rebuildIndexUnlessCurrent(rebuildOptions, isCurrent),
  };
}

async function eraseCommand(ctx: Context): Promise<void> {
  const target = await erasureTargetOf(ctx);
  const profiles = await import('foundry-profiles');
  const index = await import('foundry-index');
  const secondCopy = await import('vault/second-copy');
  await keyed(ctx, async (session, id) => {
    await refuseOlderKeyring(ctx, session);
    const options = await indexOptions(ctx, session);
    const checkpoint = ctx.hooks.eraseCheckpoint;
    const port = erasureIndexPort(ctx, id, index, options, checkpoint);
    stall(ctx.hooks);
    // R26-2: no read-only replay before the steps. The vault writer recovers inside step 1, the index writer inside
    // step 3, and the copies are counted afterwards.
    const result = profiles.eraseTarget(ctx.paths.vault, { session }, target, {
      index: port,
      copies: () => erasureCopiesOf(secondCopy, ctx, session, id),
      ...(checkpoint === undefined ? {} : { checkpoint }),
    });
    printErasureState(ctx, result, true);
  });
}

/** R26-2: read-only. No writer is opened; a state that needs a writer's recovery prints "recovery needed". */
async function eraseStatusCommand(ctx: Context): Promise<void> {
  const target = await erasureTargetOf(ctx);
  const profiles = await import('foundry-profiles');
  const index = await import('foundry-index');
  const secondCopy = await import('vault/second-copy');
  await keyed(ctx, async (session, id) => {
    stall(ctx.hooks);
    // R32-2: the status runs the index's prefix proof, read-only (it never rebuilds).
    const options = { ...await indexOptions(ctx, session), statusScratch: ctx.request.statusScratch };
    const state = profiles.erasureStatus(ctx.paths.vault, { session }, target, {
      index: { generation: () => index.readProvenIndexGeneration(options) },
      copies: () => erasureCopiesOf(secondCopy, ctx, session, id),
    });
    printErasureState(ctx, state, false);
  });
}

// ---------------------------------------------------------------------------------------------------------------
// P-2b: erase one item by redaction (Architecture 5.7, A-49). Three states per target on three lines (text) or three
// fields (`--json`), never one word; the key state is the fixed "not yet" until `foundry vault rekey` (P-2c). A
// redaction never reads the second-copy register: no key is destroyed, so there is nothing to count.

interface RedactionStateValue {
  seq: number;
  hidden: boolean | RecoveryValue;
  removedFromIndex: boolean | RecoveryValue | RebuildValue;
  keyDestroyed: 'not-yet';
  itemsHidden: number | null;
  /** F1: hidden only because its bytes match the redaction of this other event. */
  sameBytesAs: number | null;
}

const REDACT_RECOVERY_TEXT = 'recovery needed (run the same redact again to finish it)';
const KEY_NOT_YET_TEXT = 'not yet (a redaction destroys no key)';

function redactYesNo(value: boolean | RecoveryValue | RebuildValue): string {
  return value === 'recovery-needed' ? REDACT_RECOVERY_TEXT : value === 'rebuild-needed' ? REBUILD_TEXT : value ? 'yes' : 'no';
}

function itemsHiddenText(count: number | null): string {
  return count === null ? 'not counted (the original can no longer be read)' : String(count);
}

/**
 * The three state fields of one target (`--json`), plus its sequence and count. F1: `sameBytesAs` is added only when
 * the target is hidden because its bytes match another event's redaction.
 */
function redactionJson(state: RedactionStateValue) {
  return {
    seq: state.seq, hidden: state.hidden, removedFromIndex: state.removedFromIndex, keyDestroyed: state.keyDestroyed,
    itemsHidden: state.itemsHidden,
    ...(state.sameBytesAs === null ? {} : { sameBytesAs: state.sameBytesAs }),
  };
}

function redactionLines(state: RedactionStateValue): string {
  return `Event ${state.seq}:\n`
    + `  Hidden: ${redactYesNo(state.hidden)}${state.sameBytesAs === null ? '' : ` (same bytes as redacted event ${state.sameBytesAs})`}\n`
    + `  Removed from the index: ${redactYesNo(state.removedFromIndex)}\n`
    + `  Key destroyed: ${KEY_NOT_YET_TEXT}\n`
    + `  Items hidden: ${itemsHiddenText(state.itemsHidden)}\n`;
}

async function redactCommand(ctx: Context): Promise<void> {
  const seqs = ctx.request.redactSeqs;
  if (seqs === undefined || seqs.length === 0) throw usage('give one or more event sequence numbers');
  const profiles = await import('foundry-profiles');
  const index = await import('foundry-index');
  const vault = await import('vault');
  await keyed(ctx, async (session, id) => {
    await refuseOlderKeyring(ctx, session);
    // P-2c2b fix r1: no redaction while any collection rekey is unfinished (read only; the same check as `--all`), so a
    // redaction never lands after its item's copy within one rotation.
    const unlocked = vault.decodeKeyring(readKeyring(ctx), { session }, id);
    try {
      if (collectionRekeyInProgress(vault, unlocked)) throw new CliError('REKEY_IN_PROGRESS', REKEY_IN_PROGRESS_TEXT);
    } finally {
      zeroKeyring(unlocked);
    }
    const options = await indexOptions(ctx, session);
    const checkpoint = ctx.hooks.redactCheckpoint;
    const port = erasureIndexPort(ctx, id, index, options, checkpoint);
    stall(ctx.hooks);
    // A fresh credential was just read (never a key cache). The vault writer recovers inside step 1, the index writer
    // inside step 3.
    const result = profiles.redactEvents(ctx.paths.vault, { session }, seqs, {
      index: port,
      ...(checkpoint === undefined ? {} : { checkpoint }),
    });
    // R31-10: the disclosure follows the target kinds (byte refusal is promised only for item targets).
    const limits = redactLimitsFor(result.redactions.map(state => state.target));
    if (ctx.request.json) {
      ctx.out({
        redactions: result.redactions.map(redactionJson), itemsHiddenTotal: result.itemsHiddenTotal,
        limits: limits.slice(1),
      });
      return;
    }
    ctx.out(result.redactions.map(redactionLines).join('')
      + `Items hidden in total: ${itemsHiddenText(result.itemsHiddenTotal)}\n`
      + `\n${limits.join('\n')}\n`);
  });
}

/**
 * F2: the redactable consent records and custom bindings of an erased subject. A custom collection name is user text,
 * printed only with --reveal (R14); a consent note is never printed. The vault writer recovers first, as `consent list`.
 */
async function redactCandidatesCommand(ctx: Context): Promise<void> {
  const profiles = await import('foundry-profiles');
  await keyed(ctx, async (session, id) => {
    await recoverVaultWriter(ctx, session, id);
    stall(ctx.hooks);
    const result = profiles.redactionCandidates(ctx.paths.vault, { session }, ctx.request.targetProfile);
    const reveal = ctx.request.reveal === true;
    const shown = result.candidates.map(c => ({
      seq: c.seq, kind: c.kind,
      ...(c.collection === null ? {} : reveal ? { collection: c.collection } : { collectionNameHidden: true }),
    }));
    if (ctx.request.json) {
      ctx.out({ profile: result.profile, erased: result.erased, candidates: shown });
      return;
    }
    if (!result.erased) {
      ctx.out(`Nothing to redact: ${result.profile} is not erased and has no erased collection.\n`);
      return;
    }
    if (result.candidates.length === 0) {
      ctx.out(`Nothing left to redact for ${result.profile}.\n`);
      return;
    }
    const what = (c: { collection: string | null }) => c.collection === null ? 'consent record'
      : reveal ? `collection name ${c.collection}` : 'custom collection name (add --reveal to show it)';
    ctx.out(result.candidates.map(c => `event ${c.seq}  ${c.kind}  ${what(c)}\n`).join('')
      + `Redact them with: backthought redact <event> [<event> ...] --confirm <the same numbers, comma-separated>\n`);
  });
}

/** Read-only: no writer is opened; a state that needs the vault writer's recovery prints "recovery needed". */
async function redactStatusCommand(ctx: Context): Promise<void> {
  const seq = ctx.request.redactSeqs?.[0];
  if (seq === undefined) throw usage('give one event sequence number');
  const profiles = await import('foundry-profiles');
  const index = await import('foundry-index');
  await keyed(ctx, async (session, id) => {
    stall(ctx.hooks);
    // R32-2: the status runs the index's prefix proof, read-only (it never rebuilds).
    const options = { ...await indexOptions(ctx, session), statusScratch: ctx.request.statusScratch };
    const state = profiles.redactionStatus(ctx.paths.vault, { session }, seq, {
      index: { generation: () => index.readProvenIndexGeneration(options) },
    });
    if (ctx.request.json) ctx.out(redactionJson(state));
    else ctx.out(redactionLines(state));
  });
}

// ---------------------------------------------------------------------------------------------------------------
// P-3: Mode B second copy, write-once export and reminders (Architecture 8.1, A-44).
// Output never echoes the drive path or the home path (either could hold a pasted secret).

/** The working-device register of second copies, in the Foundry home next to `vault/` and `index/`. */
export const REGISTER_NAME = 'second-copies.json';
/** R19-3: the unfinished `copy init` (its record and the hash of its target), next to the register. */
export const INIT_INTENT_NAME = 'second-copy-init.json';

function registerPath(ctx: Context): string {
  return join(ctx.request.home, REGISTER_NAME);
}

function nowOf(ctx: Context): Date {
  return ctx.hooks.now === undefined ? new Date() : new Date(ctx.hooks.now);
}

function targetOptions(ctx: Context): { probe?: FileSystemProbe } {
  return ctx.hooks.secondCopyProbe ? { probe: ctx.hooks.secondCopyProbe } : {};
}

function keyringVersionOf(ctx: Context): number | undefined {
  try {
    const value = (JSON.parse(readKeyring(ctx).toString('utf8')) as { version?: unknown }).version;
    return typeof value === 'number' && Number.isSafeInteger(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

function fileSystemNotice(ctx: Context, report: { type?: string }): void {
  if (report.type === undefined) {
    ctx.io.err('backthought: notice: the file system of the drive could not be detected; FAT32 drives cannot hold a second copy\n');
  }
}

/** Architecture 8.1: a second copy on the same disk does not survive that disk. */
function diskWarning(ctx: Context, relation: string): void {
  if (relation === 'same-volume' || relation === 'same-disk') {
    ctx.io.err('backthought: warning: the second copy is on the same disk as this vault, so one disk failure loses both; '
      + 'use an external drive\n');
  } else if (relation === 'unknown') {
    ctx.io.err('backthought: notice: BackThought cannot tell whether the second copy is on another physical disk; '
      + 'make sure it is an external drive\n');
  }
}

type VaultModule = typeof import('vault/second-copy');
type CopyRegisterValue = ReturnType<VaultModule['readCopyRegister']>;

/** P-2d (A-57): the name shown for an ISO export with the keyring. */
function isoExportName(exportId: string): string {
  return `iso-${exportId.slice(0, 8)}`;
}

/**
 * Keyed commands: the register, rebuilt from a read-only replay of the `copy.*` events when it is missing, damaged
 * or flagged (R18-2). Nothing is written here; the caller writes the register after its event.
 */
async function keyedRegister(ctx: Context, session: UnlockSession, id: string): Promise<CopyRegisterValue> {
  const vault = await import('vault/second-copy');
  const state = vault.loadCopyRegister(registerPath(ctx), id);
  if (!state.rebuild) return state.register;
  try {
    return vault.replayCopyRegister(ctx.paths.vault, { session }, state.readable ? state.register : undefined);
  } catch (error) {
    if (error instanceof Error && error.name === 'VaultFormatError') {
      throw new CliError('REGISTER', 'the second-copy register must be rebuilt from the vault, and the vault could not be '
        + 'read (an unfinished write is finished by `backthought profile list`); then repeat this command');
    }
    throw error;
  }
}

/** Append one `copy.*` event synchronously under `me`'s `system` key (counts, ids and hashes only). */
function appendCopyEventSync(
  vault: VaultModule, ctx: Context, session: UnlockSession, id: string, keyId: string, kind: string, ts: string,
  body: Record<string, unknown>,
): void {
  const unlocked = vault.decodeKeyring(readKeyring(ctx), { session }, id);
  try {
    const writer = vault.VaultWriter.open(ctx.paths.vault, unlocked);
    try {
      writer.appendBatch([{ type: 'event', keyId, event: { ts, kind, profile: PROFILE, collection: 'system', sensitivity: 'personal', body } }]);
    } finally {
      writer.release();
    }
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
  }
}

/** Append one `copy.*` event under `me`'s `system` key (counts, ids and hashes only). */
async function appendCopyEvent(
  ctx: Context, session: UnlockSession, id: string, keyId: string, kind: string, ts: string, body: Record<string, unknown>,
): Promise<void> {
  const vault = await import('vault/second-copy');
  appendCopyEventSync(vault, ctx, session, id, keyId, kind, ts, body);
}

/** `me`'s `system` collection key (created on first use), for the `copy.*` events. */
async function systemKeyId(ctx: Context, session: UnlockSession, id: string): Promise<string> {
  const vault = await import('vault/second-copy');
  // R35-1 (A-49): creating the key publishes the keyring (one version up), so an older keyring is refused first, and
  // only then: a keyring that already holds the key publishes nothing (the P-2a reseal of a restored keyring).
  const unlocked = vault.decodeKeyring(readKeyring(ctx), { session }, id);
  let existing: string | undefined;
  try {
    existing = vault.collectionKeyId(unlocked, PROFILE, 'system');
  } finally {
    unlocked.masterKey.fill(0);
    for (const key of unlocked.keys.values()) key.fill(0);
    unlocked.labels.clear();
  }
  if (existing === undefined) await refuseOlderKeyring(ctx, session);
  const keyId = vault.ensureCollectionKeys(ctx.paths.keyring, id, { session }, PROFILE, ['system']).keyIds.get('system');
  if (keyId === undefined) throw new CliError('INTERNAL', 'internal error: the system collection key is missing');
  return keyId;
}

/** P-5c (A-64): keyless, read-only pre-check of a second-copy target (file system, physical disk, existing copy). */
async function copyCheckTargetCommand(ctx: Context): Promise<void> {
  const vault = await import('vault/second-copy');
  const target = ctx.request.target!;
  const opts = targetOptions(ctx);
  let probed: ReturnType<VaultModule['probeFileSystem']> | undefined;
  const capturingProbe = (p: string): ReturnType<VaultModule['probeFileSystem']> => {
    probed = opts.probe ? opts.probe(p) : vault.probeFileSystem(p);
    return probed;
  };
  let inspected: ReturnType<VaultModule['inspectCopyTarget']> | undefined;
  let fileSystemRefused = false;
  try {
    inspected = vault.inspectCopyTarget(ctx.paths.vault, target, { ...opts, probe: capturingProbe });
  } catch (error) {
    if (error instanceof vault.SecondCopyError && error.code === 'FILESYSTEM_UNSUPPORTED') {
      fileSystemRefused = true;
    } else {
      throw error;
    }
  }
  const disk = vault.diskRelation(ctx.paths.vault, target, process.platform);
  const summary = {
    ok: true,
    eligible: !fileSystemRefused,
    fileSystem: probed?.type ?? inspected?.fileSystem.type ?? null,
    fileSystemRefused,
    disk,
    existingCopy: fileSystemRefused ? null : inspected?.state === 'copy',
    state: fileSystemRefused ? 'fat-refused' : (inspected?.state ?? 'empty'),
    copyId: fileSystemRefused ? null : (inspected?.copyId ?? null),
  };
  if (ctx.request.json) {
    ctx.out(summary);
    return;
  }
  ctx.out(`File system: ${summary.fileSystem ?? 'unknown'}${summary.fileSystemRefused ? ' (FAT refused)' : ''}.\n`
    + `Disk relation: ${summary.disk}.\n`
    + `Folder state: ${summary.state}.\n`);
}

async function copyInitCommand(ctx: Context): Promise<void> {
  const vault = await import('vault/second-copy');
  const target = ctx.request.target!;
  const label = ctx.request.label;
  await keyed(ctx, async (session, id) => {
    // `copy init` compares no chain head, so the working vault may finish an earlier interrupted write first.
    await recoverVaultWriter(ctx, session, id);
    const path = registerPath(ctx);
    let register = await keyedRegister(ctx, session, id);
    // R19-3: `copy init` is a transaction bound to its target. An intent recorded for THIS target (and a record that
    // was never sealed) is finished by a retry; another target never inherits it.
    const intentPath = join(ctx.request.home, INIT_INTENT_NAME);
    const targetKey = vault.copyTargetKey(target);
    const intent = vault.readInitIntent(intentPath, id);
    const bound = intent?.target_sha256 === targetKey ? intent : undefined;
    const boundRecord = bound && register.copies.find(entry => entry.copy_id === bound.copy_id);
    const live = bound && !(boundRecord && boundRecord.head !== null) ? bound : undefined;
    // R21-3b (37): only a live intent's record can own a `COPY.json.pending` in the folder (checked in the codec).
    // This id only CLASSIFIES the folder (here and again under the drive lock); removal is authorized below.
    const ownPending = live === undefined ? {} : { ownPendingCopyId: live.copy_id };
    // Keyless and read-only: placement, file system, and what the folder holds.
    const inspected = vault.inspectCopyTarget(ctx.paths.vault, target, { ...targetOptions(ctx), ...ownPending });
    // R23-1 (A-45): a refusal for an existing folder is decided again under the drive lock before it is returned
    // (`WRITE_PROTECTED` or `COPY_BUSY` first, then `CHANGED`); nothing is registered or written. P-3c B1: the
    // inspection's folder presence goes with it (a folder seen here and gone now is `CHANGED`; the lockless refusal
    // is only for a folder absent at both checks).
    const expected = { state: inspected.state, copyId: inspected.copyId, present: inspected.present };
    const refuse = (reason: 'label' | 'adopt-again' | 'adopt-required' | 'interrupted-init') => {
      ctx.hooks.copyInitBeforeRefusal?.();
      return vault.copyInitRefusal(ctx.paths.vault, target, {
        ...targetOptions(ctx), ...ownPending, expected, refusal: new vault.SecondCopyError('COPY_MISMATCH', reason),
      });
    };
    let copy: CopyRegisterValue['copies'][number];
    let adoptedFrom: string | null | undefined;
    let registered = false;
    const known = inspected.copyId === undefined ? undefined : register.copies.find(entry => entry.copy_id === inspected.copyId);
    const resumable = live !== undefined && (live.adopt
      ? inspected.state === 'copy' && (inspected.copyId ?? null) === live.previous_copy_id
      : inspected.state === 'empty');
    if (known) {
      // This record's own folder (complete, or an interrupted init): finish it, no new record.
      if (label !== undefined && vault.assertCopyLabel(label) !== known.label) throw refuse('label');
      copy = known;
      if (live?.copy_id === known.copy_id && live.adopt) adoptedFrom = live.previous_copy_id;
    } else if (live && resumable) {
      // The intent's record (registered, or not yet) for this target: finish it with the same id and label.
      if (label !== undefined && vault.assertCopyLabel(label) !== live.label) throw refuse('label');
      // R20-2 (37): a pending adoption of a folder without `COPY.json` is bound only to the path, and another
      // identity-less copy of this vault could be mounted there now, so finishing it needs `--adopt` again.
      if (live.adopt && live.previous_copy_id === null && !ctx.request.adopt) {
        throw refuse('adopt-again');
      }
      if (live.adopt) adoptedFrom = live.previous_copy_id;
      if (boundRecord) {
        copy = boundRecord;
      } else {
        ({ register, copy } = vault.addCopyRecord(register, live.label, new Date(live.created_at), live.copy_id));
        registered = true;
      }
    } else if (inspected.state === 'copy') {
      if (!ctx.request.adopt) throw refuse('adopt-required');
      adoptedFrom = inspected.copyId ?? null;
      ({ register, copy } = vault.addCopyRecord(register, label, nowOf(ctx)));
      registered = true;
    } else if (inspected.state === 'interrupted') {
      // Another record's (or device's) unfinished init: not this device's to finish.
      throw refuse('interrupted-init');
    } else {
      // A new drive always gets a new record: a label already in the register is refused (INVALID_LABEL).
      ({ register, copy } = vault.addCopyRecord(register, label, nowOf(ctx)));
      registered = true;
    }
    stall(ctx.hooks);
    if (registered) {
      // The intent first (bound to this target), then events, then the register (R18-2): flag the register,
      // append `copy.registered`, then write it.
      vault.writeInitIntent(intentPath, id, {
        copy_id: copy.copy_id, label: copy.label, created_at: copy.created_at, target_sha256: targetKey,
        adopt: adoptedFrom !== undefined, previous_copy_id: adoptedFrom ?? null,
      });
      const keyId = await systemKeyId(ctx, session, id);
      const previous = { ...register, copies: register.copies.filter(entry => entry.copy_id !== copy.copy_id) };
      vault.writeCopyRegister(path, { ...previous, needs_replay: true });
      await appendCopyEvent(ctx, session, id, keyId, vault.COPY_REGISTERED, copy.created_at,
        vault.copyRegisteredBody(copy, register.cadence, adoptedFrom));
    }
    vault.writeCopyRegister(path, { ...register, needs_replay: false });
    if (ctx.hooks.failCopyInitAfterRegister) throw Object.assign(new Error('TEST ONLY drive pulled'), { code: 'EIO', syscall: 'open' });
    // A-45 (37): a pending file may be removed only for the live intent's own record. When a new record replaced the
    // intent above (`addCopyRecord` with a new id: a new drive or `--adopt` of a foreign copy), nothing is removed.
    const removable = live !== undefined && live.copy_id === copy.copy_id ? { removablePendingCopyId: live.copy_id } : {};
    // A-45: under the drive lock the codec checks that the folder is still what this inspection found.
    const result = vault.initSecondCopy(ctx.paths.vault, target, {
      ...targetOptions(ctx), ...ownPending, ...removable, copyId: copy.copy_id, adopt: adoptedFrom !== undefined,
      expected,
      ...(ctx.hooks.copyInitAfterInspection ? { afterInspection: ctx.hooks.copyInitAfterInspection } : {}),
    });
    // The folder is done: the intent for this record is finished.
    if (registered || intent?.copy_id === copy.copy_id) vault.clearInitIntent(intentPath);
    fileSystemNotice(ctx, result.fileSystem);
    diskWarning(ctx, result.disk);
    const summary = {
      ok: true, label: copy.label, copyId: copy.copy_id, created: result.created, resumed: result.resumed,
      adoptedFrom: adoptedFrom ?? null, adopted: adoptedFrom !== undefined,
      fileSystem: result.fileSystem.type ?? null, disk: result.disk,
    };
    if (ctx.request.json) {
      ctx.out(summary);
      return;
    }
    const state = adoptedFrom !== undefined
      ? `adopted: the folder's copy id ${adoptedFrom ?? '(none)'} is replaced by ${copy.copy_id}`
      : result.created ? 'ready' : 'ready (an earlier copy init of this record was finished)';
    ctx.out(`Second copy "${summary.label}" is ${state}.\n`
      + `Next: run \`backthought vault seal <folder>\` to copy the vault to it.\n`);
  });
}

/** The record a session acts on: `--copy`, else the one whose id the drive's `COPY.json` names, else the only one. */
function selectSessionCopy(vault: VaultModule, register: CopyRegisterValue, ctx: Context, id: string) {
  if (ctx.request.copyLabel !== undefined) return vault.selectCopy(register, ctx.request.copyLabel);
  let driveId: string | undefined;
  try {
    driveId = vault.readCopyIdentity(ctx.request.target!, id);
  } catch {
    driveId = undefined; // The session's own phase 1 reports what is wrong with the drive.
  }
  return register.copies.find(entry => entry.copy_id === driveId) ?? vault.selectCopy(register);
}

/**
 * R19-7: before the working-home lock, the secrets and any probe file on the drive, the session's phase 1 runs
 * keyless and read-only against the register as it is on disk (a register to rebuild, or no matching record, leaves
 * only the drive's own checks here). The session repeats every check under the locks with the keyed register.
 */
async function sealPreflight(ctx: Context): Promise<void> {
  const vault = await import('vault/second-copy');
  const id = await vaultId(ctx);
  let recorded: { segment: number; hash: string } | null = null;
  let copyId: string | undefined;
  try {
    const copy = selectSessionCopy(vault, vault.readCopyRegister(registerPath(ctx), id), ctx, id);
    recorded = copy.head === null ? null : { segment: copy.head.segment, hash: copy.head.manifest_sha256 };
    copyId = copy.copy_id;
  } catch (error) {
    if (!(error instanceof vault.SecondCopyError)) throw error;
  }
  stall(ctx.hooks);
  vault.checkSecondCopySession(ctx.paths.vault, ctx.request.target!, {
    recorded, ...(copyId === undefined ? {} : { copyId }), ...targetOptions(ctx),
  });
}

/**
 * Check a new output file before any work (findings 17, 18 and 40): not inside the working vault or the copy (strict
 * verification would reject the extra entry), not existing, and its parent an existing folder. Fixed texts only.
 * R19-5: returns the checked path, with its folder resolved by the file system as an open would resolve it (a link
 * followed by `..` included), so the caller writes exactly the path that was checked.
 */
async function checkNewOutput(path: string, inside: readonly string[]): Promise<string> {
  const vault = await import('vault/second-copy');
  const { lstatSync, realpathSync } = await import('node:fs');
  const { basename, dirname, join: joinPath } = await import('node:path');
  const folder = withFixedFileErrors(() => {
    try {
      return realpathSync.native(dirname(path));
    } catch (error) {
      if (['ENOENT', 'ENOTDIR'].includes((error as { code?: string }).code ?? '')) return undefined;
      throw error;
    }
  });
  const parent = folder === undefined ? undefined : withFixedFileErrors(() => lstatSync(folder, { throwIfNoEntry: false }));
  if (folder === undefined || parent === undefined || !parent.isDirectory()) {
    throw new CliError('IO', 'the folder for the output file does not exist or is not a folder');
  }
  const absolute = joinPath(folder, basename(path));
  if (inside.some(other => vault.pathInside(other, absolute))) throw new vault.SecondCopyError('OUTPUT_UNSUITABLE');
  if (withFixedFileErrors(() => lstatSync(absolute, { throwIfNoEntry: false })) !== undefined) {
    throw new vault.SecondCopyError('OUTPUT_EXISTS');
  }
  return absolute;
}

/**
 * R19-5 (52): write the anchor SVG to a temporary file in the same folder, every byte written and checked, fsync,
 * then rename it to the checked name (never over an existing file); the temporary file is removed on a failure.
 */
async function writeAnchorSvg(ctx: Context, path: string, text: string): Promise<void> {
  const fs = await import('node:fs');
  const { randomBytes } = await import('node:crypto');
  const { dirname } = await import('node:path');
  const bytes = Buffer.from(text, 'utf8');
  const temp = `${path}.pending-${randomBytes(8).toString('hex')}`;
  const fd = fs.openSync(temp, 'wx', 0o644);
  try {
    try {
      for (let offset = 0; offset < bytes.length;) {
        const count = fs.writeSync(fd, bytes, offset, bytes.length - offset);
        if (count <= 0) throw Object.assign(new Error('short write'), { code: 'EIO', syscall: 'write' });
        offset += count;
      }
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    if (ctx.hooks.failAnchorSvgWrite) throw Object.assign(new Error('TEST ONLY write failed'), { code: 'EIO', syscall: 'write' });
    if (fs.lstatSync(path, { throwIfNoEntry: false }) !== undefined) throw Object.assign(new Error('exists'), { code: 'EEXIST', syscall: 'rename' });
    fs.renameSync(temp, path);
  } catch (error) {
    try { fs.unlinkSync(temp); } catch { /* keep the first failure */ }
    throw error;
  }
  if (process.platform !== 'win32') {
    const dir = fs.openSync(dirname(path), 'r');
    try {
      fs.fsyncSync(dir);
    } finally {
      fs.closeSync(dir);
    }
  }
}

async function sealCommand(ctx: Context): Promise<void> {
  const vault = await import('vault/second-copy');
  const target = ctx.request.target!;
  // The SVG destination is checked before the seal: a seal is committed once it is written (finding 18). The checked
  // path is the one written (R19-5).
  const svg = ctx.request.anchorSvg === undefined ? undefined : await checkNewOutput(ctx.request.anchorSvg, [ctx.paths.vault, target]);
  await keyed(ctx, async (session, id) => {
    const path = registerPath(ctx);
    // Read-only so far: the register (or its replay) and the selected record.
    let register = await keyedRegister(ctx, session, id);
    const copy = selectSessionCopy(vault, register, ctx, id);
    const sealId = vault.newSealId();
    const recorded = copy.head === null ? null : { segment: copy.head.segment, hash: copy.head.manifest_sha256 };
    // R29-2: run keyless phase-1 drive checks first, then bounded read-only working-vault preparation for exact
    // prospective `segment` and `keyringVersion` before `assertSealFitsRegister` and before any write on either side.
    vault.checkSecondCopySession(ctx.paths.vault, target, {
      recorded, copyId: copy.copy_id, ...targetOptions(ctx),
    });
    const prepUnlocked = vault.decodeKeyring(readKeyring(ctx), { session }, id);
    let bounds: { segment: number; keyringVersion: number };
    try {
      bounds = vault.prospectiveSealBounds(ctx.paths.vault, prepUnlocked);
    } finally {
      prepUnlocked.masterKey.fill(0);
      for (const key of prepUnlocked.keys.values()) key.fill(0);
    }
    vault.assertSealFitsRegister(register, copy.copy_id, sealId, bounds);
    // Steps 1 to 3 (keyless, read-only), then the drive's lock and its recovery (R18-2).
    const copySession = vault.openSecondCopySession(ctx.paths.vault, target, {
      recorded, copyId: copy.copy_id, ...targetOptions(ctx),
      ...(ctx.hooks.copyCheckpoint ? { checkpoint: ctx.hooks.copyCheckpoint } : {}),
    });
    let result: ReturnType<typeof copySession.seal>;
    let keyId: string;
    try {
      fileSystemNotice(ctx, copySession.report.fileSystem);
      diskWarning(ctx, copySession.report.disk);
      // Working-device writes start only now, after the drive passed steps 1 to 3: an earlier command may have
      // stopped inside a segment seal, and the writer completes or rolls it back.
      await recoverVaultWriter(ctx, session, id);
      // Before the keyring copy (step 7): `me`'s `system` key for the `copy.unconfirmed`/`copy.sealed` events exists,
      // so the keyring on the drive already holds it.
      keyId = await systemKeyId(ctx, session, id);
      const unlocked = vault.decodeKeyring(readKeyring(ctx), { session }, id);
      try {
        stall(ctx.hooks);
        result = copySession.seal(unlocked, {
          now: () => nowOf(ctx),
          beforeKeyring: ({ startedAt, segment, keyringVersion }) => {
            vault.assertSealFitsRegister(register, copy.copy_id, sealId, { segment, keyringVersion });
            // R28-1: durably invalidate confirmation in both the register and vault events before `publishDriveKeyring`.
            register = vault.beginCopySeal(register, copy.copy_id, sealId);
            vault.writeCopyRegister(path, { ...register, needs_replay: true });
            ctx.hooks.sealAfterPendingRegister?.();
            appendCopyEventSync(vault, ctx, session, id, keyId, vault.COPY_UNCONFIRMED, startedAt,
              vault.copyUnconfirmedBody(copy, register.cadence, sealId));
          },
        });
      } finally {
        unlocked.masterKey.fill(0);
        for (const key of unlocked.keys.values()) key.fill(0);
      }
      // Step 8 under the drive lock (R18-2, R28-1): append `copy.sealed` carrying `seal_id` first, then clear
      // `pending_seals` and `needs_replay` in the final register write.
      appendCopyEventSync(vault, ctx, session, id, keyId, vault.COPY_SEALED, result.sealedAt,
        vault.copySealedBody(copy, register.cadence, { ...result, sealId }));
      ctx.hooks.sealAfterReceiptEvent?.();
      register = vault.recordSeal(register, copy.copy_id, result);
      vault.writeCopyRegister(path, { ...register, needs_replay: false });
    } finally {
      copySession.release();
    }
    // The seal is committed. An optional SVG that cannot be written is a warning: the anchor text and step 9 below are
    // still printed (finding 18).
    let anchorSvgWritten = false;
    if (svg !== undefined) {
      try {
        await writeAnchorSvg(ctx, svg, vault.anchorQrSvg(result.anchor));
        anchorSvgWritten = true;
      } catch {
        ctx.io.err('backthought: warning: the seal is complete, but the anchor SVG file could not be written; '
          + 'copy the anchor text below instead\n');
      }
    }
    const report = copySession.report;
    if (ctx.request.json) {
      ctx.out({
        ok: true, label: copy.label, copyId: copy.copy_id, previousSegment: result.previous.segment,
        segment: result.head.segment, manifestSha256: result.head.hash, sealedAt: result.sealedAt,
        segmentsCopied: result.segmentsCopied, filesCopied: result.filesCopied, bytesCopied: result.bytesCopied,
        keyringVersion: result.keyringVersion, removedPartialSegment: report.removedPartialSegment ?? null,
        completedHead: report.completedHead, protectedSegments: report.protectedSegments,
        anchor: vault.anchorPayload(result.anchor), anchorSvgWritten,
        nextSteps: [AFTER_SEAL],
      });
      return;
    }
    const notes = [
      report.removedPartialSegment === undefined ? '' : `An unfinished segment ${report.removedPartialSegment} from an interrupted session was removed first.\n`,
      report.completedHead ? 'An interrupted session\'s head update was completed first.\n' : '',
    ].join('');
    ctx.out(`${notes}Second copy "${copy.label}" sealed: segment ${result.previous.segment} -> ${result.head.segment}, `
      + `${result.segmentsCopied} segment(s), ${result.filesCopied} file(s), ${result.bytesCopied} byte(s) copied; `
      + `keyring version ${result.keyringVersion}.\n\n`
      + `${vault.anchorText(result.anchor)}\n`
      + `${vault.anchorQrText(result.anchor, { invert: ctx.request.qrInvert === true })}\n`
      + 'Write the anchor down or print it, and keep it away from the drive. It makes a swapped or rolled-back copy\n'
      + 'tamper-evident: `backthought vault verify-copy <folder> --anchor <compact anchor>` checks a copy against it.\n\n'
      + `${AFTER_SEAL}\n`);
  });
}

const AFTER_SEAL = 'Now switch on the drive\'s write-protect (if it has one) and disconnect the drive.';
const FINALISE_DISC = 'Burn it as a single, finalised (closed) session, so nothing can be appended to the disc later.';

/**
 * `foundry vault verify-copy <folder> [--anchor <text>] [--copy <label>]` (findings 32, 38, 39, 44; ruling R19-4).
 * Keyless, and the same bounded, read-only inspection as a session's phase 1 (no generic full read of a manifest).
 * With `--anchor`, the anchor is the only trust input and no Foundry home is used (the main thread skips the home
 * preflight and the lock): the chain must hold the anchored segment with the anchored hash under the anchored
 * signing key. Without it, the selected copy (by `--copy`, else by the drive's `COPY.json`) must have a recorded seal:
 * the drive's identity, the working vault's identity and signing key, the recorded manifest hash as an ancestor of
 * the drive's chain, and the working chain are all checked. A comparison that cannot be done fails
 * (`COPY_UNVERIFIABLE`), never `ok: true`.
 */
async function verifyCopyCommand(ctx: Context): Promise<void> {
  const vault = await import('vault/second-copy');
  const target = ctx.request.target!;
  const anchor = ctx.request.anchor === undefined ? undefined : vault.parseAnchor(ctx.request.anchor);
  stall(ctx.hooks);
  let checked: ReturnType<typeof vault.verifySecondCopy>;
  let recorded: 'match' | 'newer' | 'none' = 'none';
  if (anchor !== undefined) {
    checked = withHomeSystemErrors(() => vault.verifySecondCopy(target, { anchor }));
  } else {
    const id = await vaultId(ctx);
    const state = vault.loadCopyRegister(registerPath(ctx), id);
    if (!state.readable) throw new vault.SecondCopyError('COPY_UNVERIFIABLE', 'register');
    // R20-3 (38): a register flagged `needs_replay` may be behind the events (a `copy.sealed` whose projection was
    // never written), so its recorded head is not a seal this command may compare against.
    if (state.rebuild) throw new vault.SecondCopyError('COPY_UNVERIFIABLE', 'needs-replay');
    let driveId: string | undefined;
    try {
      driveId = vault.readCopyIdentity(target, id);
    } catch {
      driveId = undefined; // The inspection below reports what is wrong with the drive's identity.
    }
    const copy = ctx.request.copyLabel !== undefined
      ? vault.selectCopy(state.register, ctx.request.copyLabel)
      : state.register.copies.find(entry => entry.copy_id === driveId);
    if (copy === undefined) throw new vault.SecondCopyError('COPY_UNVERIFIABLE', 'no-record');
    if (copy.head === null) throw new vault.SecondCopyError('COPY_UNVERIFIABLE', 'never-sealed');
    const head = copy.head;
    checked = withHomeSystemErrors(() => vault.verifySecondCopy(target, {
      workingVault: ctx.paths.vault, recorded: { segment: head.segment, hash: head.manifest_sha256 }, copyId: copy.copy_id,
    }));
    recorded = checked.segment === head.segment ? 'match' : 'newer';
  }
  if (ctx.request.json) {
    ctx.out({ ok: true, segment: checked.segment, manifestSha256: checked.hash, anchorChecked: anchor !== undefined, recorded });
    return;
  }
  const against = anchor !== undefined ? 'it holds the anchored segment with the anchored hash'
    : recorded === 'match' ? 'its head is the seal recorded on this device'
      : 'its head is newer than the seal recorded on this device, and holds that seal';
  ctx.out(`Second copy OK: segment ${checked.segment}; ${against}.\n`);
}

const RESTORE_STAGE_PREFIX = '.restore-';
const RESTORE_MARKER = 'restore-stage';
const RESTORE_STAGE_NAME = /^\.restore-[0-9a-f]{16}$/u;
const restoreMarker = (name: string) => `foundry-restore/1 ${name}\n`;

function restoreStageEntries(home: string, name: string): string[] | undefined {
  if (!RESTORE_STAGE_NAME.test(name)) return undefined;
  const folder = join(home, name);
  if (!lstatSync(folder, { throwIfNoEntry: false })?.isDirectory()) return undefined;
  const expected = Buffer.from(restoreMarker(name));
  const marker = readSmallRegularFile(join(folder, RESTORE_MARKER), expected.length);
  // Crashes before marker creation or after marker deletion can leave an empty folder. A torn write
  // is recoverable only if its bytes match a prefix of our marker and there is nothing else to delete.
  const entries = readdirSync(folder);
  if (marker === 'missing' && entries.length === 0) return entries;
  if (typeof marker !== 'string' && marker.equals(expected.subarray(0, marker.length))
    && (marker.length === expected.length || (entries.length === 1 && entries[0] === RESTORE_MARKER))) return entries;
  return undefined;
}

/** Let acquireLock handle an earlier restore's lock, even if it never made a staging folder. */
export function checkRestoreHome(home: string, lockHeld: boolean): string | undefined {
  const info = lstatSync(home, { throwIfNoEntry: false });
  if (!info) return undefined;
  if (!info.isDirectory()) throw new CliError('NOT_EMPTY', `restore needs ${RESTORE_EMPTY}`);
  const names = readdirSync(home);
  const stages = names.filter(name => RESTORE_STAGE_NAME.test(name));
  const candidate = stages.length === 1 ? stages[0] : undefined;
  const stage = candidate !== undefined && restoreStageEntries(home, candidate) !== undefined ? candidate : undefined;
  const hasVault = names.some(name => name.toLowerCase() === 'vault');
  const earlierLock = () => {
    const raw = readSmallRegularFile(join(home, RESTORE_LOCK_NAME), 4096);
    if (typeof raw === 'string') return false;
    try { return JSON.parse(raw.toString('utf8'))?.command === 'vault restore'; } catch { return false; }
  };
  if (hasVault || names.some(name => name !== stage
    && !(name === RESTORE_LOCK_NAME && (lockHeld || earlierLock())))) {
    const leftover = hasVault && stage !== undefined
      ? `; the unfinished staging folder "${stage}" stays in the BackThought folder; delete it manually`
      : stage === undefined && stages.length > 0 ? `; check staging candidate "${stages[0]}" in the BackThought folder` : '';
    throw new CliError('NOT_EMPTY', `restore needs ${RESTORE_EMPTY}${leftover}`);
  }
  return stage;
}

export async function parseRestoreAnchor(value: string | undefined) {
  const { parseAnchor } = await import('vault/second-copy');
  if (!value?.trim()) throw usage('vault restore requires --anchor <text>');
  try { return parseAnchor(value); } catch { throw usage('--anchor needs the compact text of a BackThought chain-head anchor'); }
}

type RestoreFs = typeof import('node:fs');
type RestoreDigest = { bytes: number; sha256: string };

function restoreChanged(): CliError {
  return new CliError('CHANGED', 'the copy changed after inspection; nothing was published');
}

function restoreRead<T>(read: () => T): T {
  try { return read(); } catch (error) {
    if (isSystemError(error)) throw restoreChanged();
    throw error;
  }
}

function openRestoreFile(fs: RestoreFs, path: string): number {
  return fs.openSync(path,
    fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
}

/** Transfer only inspected bytes, then hash the staged file, never reparse the source's manifest. */
function copyRestoreFile(fs: RestoreFs, source: string, dest: string, expected: RestoreDigest, buffer: Buffer): void {
  if (!restoreRead(() => fs.lstatSync(source)).isFile()) throw restoreChanged();
  const input = restoreRead(() => openRestoreFile(fs, source));
  try {
    const stat = restoreRead(() => fs.fstatSync(input));
    if (!stat.isFile() || stat.size !== expected.bytes) throw restoreChanged();
    const output = fs.openSync(dest, 'wx', 0o600);
    try {
      for (let left = expected.bytes; left > 0;) {
        const n = restoreRead(() => fs.readSync(input, buffer, 0, Math.min(left, buffer.length), null));
        if (n === 0) throw restoreChanged();
        for (let at = 0; at < n;) {
          const written = fs.writeSync(output, buffer, at, n - at);
          if (written === 0) throw new CliError('IO', 'could not write the staged vault');
          at += written;
        }
        left -= n;
      }
      if (restoreRead(() => fs.fstatSync(input)).size !== expected.bytes) throw restoreChanged();
      fs.fsyncSync(output);
    } finally { fs.closeSync(output); }
  } finally { fs.closeSync(input); }
  verifyRestoreFile(fs, dest, expected, buffer);
}

function verifyRestoreFile(fs: RestoreFs, path: string, expected: RestoreDigest, buffer: Buffer): void {
  const staged = openRestoreFile(fs, path);
  try {
    const hash = createHash('sha256');
    let size = 0;
    for (let n = fs.readSync(staged, buffer, 0, buffer.length, null); n > 0;
      n = fs.readSync(staged, buffer, 0, buffer.length, null)) {
      size += n;
      if (size > expected.bytes) throw restoreChanged();
      hash.update(buffer.subarray(0, n));
    }
    if (size !== expected.bytes || hash.digest('hex') !== expected.sha256) throw restoreChanged();
  } finally { fs.closeSync(staged); }
}

function syncRestoreDirectory(fs: RestoreFs, dir: string): void {
  if (process.platform === 'win32') return; // As in the codec, Windows does not expose a syncable directory fd.
  const fd = fs.openSync(dir, 'r');
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function removeRestoreStage(fs: RestoreFs, home: string, name: string, hooks: TestHooks): void {
  const entries = restoreStageEntries(home, name);
  if (entries === undefined) throw new CliError('NOT_EMPTY', `restore needs ${RESTORE_EMPTY}`);
  const staging = join(home, name);
  for (const entry of entries) {
    if (entry === RESTORE_MARKER) continue;
    // rm unlinks symlinks rather than traversing them; the staging root itself must be a real directory.
    fs.rmSync(join(staging, entry), { recursive: true });
    hooks.restoreCheckpoint?.('stage-entry-removed', staging);
  }
  syncRestoreDirectory(fs, staging);
  if (entries.includes(RESTORE_MARKER)) fs.unlinkSync(join(staging, RESTORE_MARKER));
  fs.rmdirSync(staging);
}

function writeRestoreFile(fs: RestoreFs, path: string, data: string | Buffer): void {
  const fd = fs.openSync(path, 'wx', 0o600);
  try {
    const bytes = typeof data === 'string' ? Buffer.from(data) : data;
    for (let at = 0; at < bytes.length;) {
      const n = fs.writeSync(fd, bytes, at, bytes.length - at);
      if (n === 0) throw new CliError('IO', 'could not write the staged vault');
      at += n;
    }
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
}

async function restoreCommand(ctx: Context): Promise<void> {
  const anchor = await parseRestoreAnchor(ctx.request.anchor);
  const copy = await import('vault/second-copy');
  const vault = await import('vault');
  const fs = await import('node:fs');
  const { home, target } = ctx.request;
  if (!target) throw usage('vault restore needs a copy folder');
  if (!vault.heldLockNames().includes('home')) throw new CliError('CONFIG', 'restore requires the BackThought home lock');
  const leftover = checkRestoreHome(home, true);
  const oldStage = leftover === undefined ? undefined : join(home, leftover);
  if (vault.insideCopy(target, home) || (oldStage !== undefined
    && (vault.insideCopy(target, oldStage) || vault.insideCopy(oldStage, target)))) {
    throw new CliError('INSIDE_COPY', 'the copy and restore staging must not overlap');
  }
  const checked = copy.inspectSecondCopyRead(target, { anchor, restore: true });
  if (!fs.lstatSync(join(target, 'keyring', 'keyring.json'), { throwIfNoEntry: false })) {
    throw new CliError('COPY_NO_KEYRING', 'this copy holds no keyring; a restore needs one');
  }
  const snapshot = copy.readSecondCopyKeyring(target);
  const kind = ctx.request.credential === 'recovery' ? 'recovery' : 'passphrase';
  const recovery = kind === 'recovery' ? vault.decodeRecoveryKey(text(ctx.request.secrets.recoveryKey, 'recovery key')) : undefined;
  let session: UnlockSession | undefined;
  try {
    const credential = recovery === undefined
      ? { passphrase: text(ctx.request.secrets.passphrase, 'passphrase') } : { recoveryKey: recovery };
    try {
      session = vault.createUnlockSession(snapshot, anchor.vaultId, credential);
    } catch (error) {
      if (error instanceof vault.VaultFormatError && (error.code === 'AUTH' || error.code === 'MAC')) {
        throw new CliError(error.code, 'wrong credential, or the copy’s keyring is damaged');
      }
      throw error;
    }
    const ring = vault.decodeKeyring(snapshot, { session }, anchor.vaultId);
    try {
      vault.checkSigningKey(ring, checked.signingPublicKey);
      const known = new Set(ring.keyring.keys.filter(key => key.kind === 'collection').map(key => key.key_id));
      for (const id of checked.recordKeyIds) {
        if (!known.has(id)) throw new CliError('KEY_MISSING', 'a record uses a key that is missing from the copy’s keyring');
      }
    } finally {
      for (const key of ring.keys.values()) key.fill(0);
      ring.masterKey.fill(0);
      ring.labels.clear();
    }

    const { rebuildIndex } = await import('foundry-index');
    const { loadProjection } = await import('./derive.ts');
    const base = await loadProjection();
    maybeCollectGarbage();
    if (checkRestoreHome(home, true) !== leftover) throw new CliError('NOT_EMPTY', `restore needs ${RESTORE_EMPTY}`);
    if (leftover !== undefined) {
      ctx.restoreLeftover = leftover;
      removeRestoreStage(fs, home, leftover, ctx.hooks);
      ctx.restoreLeftover = undefined;
    }
    const name = RESTORE_STAGE_PREFIX + randomBytes(8).toString('hex');
    const staging = join(home, name);
    const stagedVault = join(staging, 'vault');
    const stagedIndex = join(staging, 'index');
    const verifiedAnchor = { ...anchor, segment: checked.segment, manifestHash: checked.hash };
    const anchorText = copy.anchorPayload(verifiedAnchor);
    ctx.hooks.restoreCheckpoint?.('before-stage', staging);
    fs.mkdirSync(staging, { mode: 0o700 });
    let indexPublished = false;
    try {
      writeRestoreFile(fs, join(staging, RESTORE_MARKER), restoreMarker(name));
      syncRestoreDirectory(fs, staging);
      syncRestoreDirectory(fs, home);
      ctx.hooks.restoreCheckpoint?.('before-copy', staging);
      const keyringDir = join(stagedVault, 'keyring');
      const segments = join(stagedVault, 'segments');
      fs.mkdirSync(segments, { recursive: true, mode: 0o700 });
      fs.mkdirSync(keyringDir, { mode: 0o700 });
      const buffer = Buffer.alloc(256 * 1024);
      const transfer = (subdir: string, file: RestoreDigest & { name: string }) =>
        copyRestoreFile(fs, join(target, subdir, file.name), join(stagedVault, subdir, file.name), file, buffer);
      transfer('', checked.files.metadata);
      for (const [i, files] of checked.files.segments.entries()) {
        const subdir = join('segments', String(i + 1).padStart(6, '0'));
        fs.mkdirSync(join(stagedVault, subdir), { mode: 0o700 });
        for (const file of files) transfer(subdir, file);
        syncRestoreDirectory(fs, join(stagedVault, subdir));
        ctx.hooks.restoreCheckpoint?.('mid-copy', staging);
      }
      const stagedKeyring = join(keyringDir, 'keyring.json');
      writeRestoreFile(fs, stagedKeyring, snapshot);
      verifyRestoreFile(fs, stagedKeyring, { bytes: snapshot.length, sha256: vault.sha256(snapshot) }, buffer);
      // The codec's canonical HEAD field order is lexicographic.
      writeRestoreFile(fs, join(stagedVault, 'HEAD.json'), JSON.stringify({ manifest_sha256: checked.hash, segment: checked.segment }));
      syncRestoreDirectory(fs, keyringDir);
      syncRestoreDirectory(fs, segments);
      syncRestoreDirectory(fs, stagedVault);
      ctx.hooks.restoreCheckpoint?.('before-rebuild', staging);
      const result = rebuildIndex({
        directory: stagedIndex, vaultDirectory: stagedVault, credential: { session }, verify: { anchor: verifiedAnchor },
        projection: { ...base, checkpoint: () => maybeCollectGarbage() },
      });
      if (result.lastEventSeq !== checked.lastEventSequence) throw restoreChanged();
      if (checkRestoreHome(home, true) !== name) throw new CliError('NOT_EMPTY', `restore needs ${RESTORE_EMPTY}`);
      syncRestoreDirectory(fs, staging);
      fs.renameSync(stagedVault, ctx.paths.vault);
      ctx.restorePublished = true;
      syncRestoreDirectory(fs, home);
      ctx.hooks.restoreCheckpoint?.('vault-published', staging);
      fs.renameSync(stagedIndex, ctx.paths.index);
      syncRestoreDirectory(fs, home);
      indexPublished = true;
      const suggestion = kind === 'recovery' ? 'Run `backthought vault reset-passphrase` to set a new passphrase.' : null;
      const state = `Restored state as of the verified copy anchor (segment ${checked.segment}).`;
      const passphrase = 'The restored keyring opens with the passphrase current at the copy’s last seal.';
      if (ctx.request.json) {
        ctx.out({ ok: true, credential: kind, anchor: anchorText, segment: checked.segment,
          lastEventSequence: checked.lastEventSequence, state, passphrase, suggestion });
      } else ctx.out(`${state}\n${passphrase}\n${suggestion ? `${suggestion}\n` : ''}`);
    } finally {
      // Never recursively remove staging once a vault is present. When both renames succeed, only our marker remains.
      try {
        if (indexPublished) {
          fs.unlinkSync(join(staging, RESTORE_MARKER));
          fs.rmdirSync(staging);
        } else if (!ctx.restorePublished && !fs.lstatSync(ctx.paths.vault, { throwIfNoEntry: false })) {
          removeRestoreStage(fs, home, name, ctx.hooks);
        } else ctx.restoreLeftover = name;
      } catch { ctx.restoreLeftover = name; }
      if (indexPublished && ctx.restoreLeftover) {
        ctx.io.err(`backthought: notice: the staging folder "${name}" stays in the BackThought folder; delete it manually\n`);
      }
    }
  } finally {
    session?.dispose();
    recovery?.fill(0);
    snapshot.fill(0);
  }
}

const DRILL_COMPLETED = 'drill.completed';
const DRILL_STAGE_MARKER = 'copy-drill-stage';
const DRILL_STAGE_FORMAT = 'foundry-drill/1\n';
const DRILL_INDEX_FILE = /^(?:generations|writer-lock|generation-[0-9a-f]{32})\.sqlite(?:-journal|-wal|-shm)?$/u;
const DRILL_KEYRING_FILE = /^index-keyring\.json(?:\.pending-[0-9a-f]{32}|\.lock\.sqlite(?:-journal|-wal|-shm)?)?$/u;

/** Reclaim only a dead invocation's marked directory, and only known regular files. Never share a stage. */
function clearStoppedDrills(home: string, target: string, fs: typeof import('node:fs'), insideCopy: (a: string, b: string) => boolean): void {
  for (const name of fs.readdirSync(home)) {
    const match = /^\.drill-([1-9][0-9]{0,9})-[A-Za-z0-9]{6}$/u.exec(name);
    if (!match || Number(match[1]) > 0x7fff_ffff) continue;
    try {
      process.kill(Number(match[1]), 0);
      continue;
    } catch (error) {
      if (errnoCode(error) !== 'ESRCH') continue;
    }
    const stage = join(home, name);
    const index = join(stage, 'index');
    const marker = join(stage, DRILL_STAGE_MARKER);
    try {
      if (!fs.lstatSync(stage, { throwIfNoEntry: false })?.isDirectory() || insideCopy(target, stage)) continue;
      const stamp = fs.lstatSync(marker, { throwIfNoEntry: false });
      if (!stamp?.isFile() || stamp.size !== DRILL_STAGE_FORMAT.length || fs.readFileSync(marker, 'utf8') !== DRILL_STAGE_FORMAT) continue;
      const files = fs.readdirSync(stage).filter(file => file !== 'index' && file !== DRILL_STAGE_MARKER);
      if (!files.every(file => DRILL_KEYRING_FILE.test(file) && fs.lstatSync(join(stage, file)).isFile())) continue;
      const folder = fs.lstatSync(index, { throwIfNoEntry: false });
      if (folder !== undefined && !folder.isDirectory()) continue;
      const indexFiles = folder === undefined ? [] : fs.readdirSync(index);
      if (!indexFiles.every(file => DRILL_INDEX_FILE.test(file) && fs.lstatSync(join(index, file)).isFile())) continue;
      for (const file of indexFiles) fs.unlinkSync(join(index, file));
      if (folder !== undefined) fs.rmdirSync(index);
      for (const file of files) fs.unlinkSync(join(stage, file));
      fs.unlinkSync(marker);
      fs.rmdirSync(stage);
    } catch (error) {
      // Another drill may already be clearing this same dead invocation. Leave anything else untouched.
      if (!['ENOENT', 'ENOTEMPTY'].includes(errnoCode(error) ?? '')) throw error;
    }
  }
}

/** Only called on schema-checked keyring bytes. Hash the raw recovery wrap, not the whole keyring. */
function recoverySlotHash(bytes: Buffer): string {
  const ring = JSON.parse(bytes.toString('utf8')) as { master: { by_recovery: string } };
  return createHash('sha256').update(Buffer.from(ring.master.by_recovery, 'base64')).digest('hex');
}

function drillCopyRecord(vault: VaultModule, ctx: Context, id: string, copyId: string | undefined) {
  const state = vault.loadCopyRegister(registerPath(ctx), id);
  if (!state.readable) throw new vault.SecondCopyError('COPY_UNVERIFIABLE', 'register');
  if (state.rebuild) throw new vault.SecondCopyError('COPY_UNVERIFIABLE', 'needs-replay');
  const copy = state.register.copies.find(entry => entry.copy_id === copyId);
  if (copy === undefined) throw new vault.SecondCopyError('COPY_UNVERIFIABLE', 'no-record');
  if (copy.head === null) throw new vault.SecondCopyError('COPY_UNVERIFIABLE', 'never-sealed');
  return { copyId: copy.copy_id, recorded: { segment: copy.head.segment, hash: copy.head.manifest_sha256 } };
}

const DRILL_WITHDRAWALS = new Set(['consent.withdrawn', 'redaction.applied', 'key.destroyed']);

function checkDrillWithdrawals(
  vault: VaultModule, ctx: Context, session: UnlockSession, comparison: KeyringComparison, copySeq: number,
  recoveryHash?: string,
): boolean {
  let newest = 0;
  let recoveryDrillPassed = false;
  const scan = vault.openVaultReplay(ctx.paths.vault, { session });
  try {
    // The default capture includes the open segment. Never decrypt blobs on this working-vault check.
    for (const item of scan.replay(recoveryHash === undefined ? { withdrawalsOnly: true } : { blobFilter: () => false })) {
      if (item.type !== 'event') continue;
      const { event } = item;
      if (typeof event.kind === 'string' && DRILL_WITHDRAWALS.has(event.kind)) newest = Math.max(newest, item.seq);
      if (recoveryHash !== undefined && event.kind === DRILL_COMPLETED && event.profile === PROFILE &&
          event.collection === 'system') {
        const body = event.body as { credential?: unknown; recovery_slot_sha256?: unknown } | null | undefined;
        recoveryDrillPassed ||= body?.credential === 'recovery' && body.recovery_slot_sha256 === recoveryHash;
      }
    }
  } finally {
    scan.close();
  }
  const advice = '; run `backthought vault session` before drilling again';
  if (comparison.destroyedHereStillWrapped.length > 0) {
    throw new CliError('COPY_OLDER_THAN_WITHDRAWAL', 'the copy holds a key destroyed on this device' + advice);
  }
  if (copySeq < newest) {
    throw new CliError('COPY_OLDER_THAN_WITHDRAWAL', 'the copy is older than the newest withdrawal on this device' + advice);
  }
  return recoveryDrillPassed;
}

async function drillCommand(ctx: Context): Promise<void> {
  const vault = await import('vault/second-copy');
  const { compareKeyrings, createUnlockSession, decodeRecoveryKey, insideCopy } = await import('vault');
  const id = await vaultId(ctx);
  const target = ctx.request.target!;
  const selected = ctx.request.copyLabel ?? vault.readCopyIdentity(target, id);
  const trust = drillCopyRecord(vault, ctx, id, selected);
  const checked = vault.inspectSecondCopyRead(target, { workingVault: ctx.paths.vault, ...trust });
  if (insideCopy(target, ctx.request.home)) throw new CliError('INSIDE_COPY', 'the staging home must be outside the copy');
  const snapshot = vault.readSecondCopyKeyring(target);
  const working = readKeyring(ctx);
  let comparison: KeyringComparison;
  try {
    comparison = compareKeyrings(snapshot, working, id);
  } catch (error) {
    if (!(error instanceof vault.VaultFormatError)) throw error;
    compareKeyrings(working, working, id); // Preserve the working-keyring error if it, too, is malformed.
    throw new CliError('COPY_KEYRING_DAMAGED', 'the copy’s keyring is damaged');
  }
  const kind = ctx.request.credential === 'recovery' ? 'recovery' : 'passphrase';
  const recovery = kind === 'recovery' ? decodeRecoveryKey(text(ctx.request.secrets.recoveryKey, 'recovery key')) : undefined;
  const credential: VaultCredential = recovery === undefined
    ? { passphrase: text(ctx.request.secrets.passphrase, 'passphrase') } : { recoveryKey: recovery };
  let session: UnlockSession | undefined;
  try {
    session = createUnlockSession(working, id, credential);
    checkDrillWithdrawals(vault, ctx, session, comparison, checked.lastEventSequence);
    const { authenticateCopyKeyring, rebuildIndex } = await import('foundry-index');
    maybeCollectGarbage();
    const authenticated = (() => {
      try {
        return authenticateCopyKeyring(snapshot, id, credential);
      } catch (error) {
        if (!(error instanceof vault.VaultFormatError)) throw error;
        const same = kind === 'recovery' ? comparison.recoverySlotSame : comparison.passphraseSlotSame;
        if (error.code === 'MAC' || (error.code === 'AUTH' && same)) {
          throw new CliError('COPY_KEYRING_DAMAGED', 'the copy’s keyring is damaged');
        }
        if (error.code !== 'AUTH') throw error;
        const needed = kind === 'recovery' ? 'recovery key' : 'passphrase';
        const other = kind === 'recovery' ? 'passphrase' : 'recovery key';
        const otherMatches = kind === 'recovery' ? comparison.passphraseSlotSame : comparison.recoverySlotSame;
        throw new CliError('COPY_CREDENTIAL', `the copy needs the ${needed} that was current at its last seal; `
          + (otherMatches ? `use the current ${other}, or ` : '') + 'run `backthought vault session` and try again');
      }
    })();

    let copy;
    try {
      const fs = await import('node:fs');
      const { loadProjection } = await import('./derive.ts');
      const base = await loadProjection();
      maybeCollectGarbage();
      clearStoppedDrills(ctx.request.home, target, fs, insideCopy);
      const staging = fs.mkdtempSync(join(ctx.request.home, `.drill-${process.pid}-`));
      try {
        const marker = fs.openSync(join(staging, DRILL_STAGE_MARKER), 'wx', 0o600);
        try { fs.writeSync(marker, DRILL_STAGE_FORMAT); } finally { fs.closeSync(marker); }
        ({ copy } = rebuildIndex({
          directory: join(staging, 'index'), vaultDirectory: target, credential,
          projection: { ...base, checkpoint: () => { ctx.hooks.drillCheckpoint?.(staging); maybeCollectGarbage(); } },
          secondCopy: { read: checked.read, keyring: snapshot, indexKeyring: join(staging, 'index-keyring.json'), authenticated },
        }));
      } finally {
        // This invocation's private staging only. Never reset or remove another running drill's directory.
        fs.rmSync(staging, { recursive: true, force: true });
      }
    } finally {
      authenticated.dispose();
    }
    if (!copy || copy.segment !== checked.segment || copy.hash !== checked.hash || copy.lastEventSequence !== checked.lastEventSequence) {
      throw new CliError('CHANGED', 'the copy changed during the drill');
    }

    // A-51: index writer already released; take home, then working vault writer. Never take the drive lock.
    const { acquireLock, LOCK_NAME } = await import('./lock.ts');
    const body = {
      copy_id: trust.copyId, segment: copy.segment, head_hash: copy.hash, last_event_seq: copy.lastEventSequence,
      credential: kind, records_checked: copy.recordsChecked, records_skipped: copy.recordsSkipped,
      keys_without_records: copy.activeKeysWithoutRecords, recovery_slot_sha256: recoverySlotHash(snapshot),
    };
    const lock = acquireLock(join(ctx.request.home, LOCK_NAME), 'vault drill', ctx.io.err);
    let recoveryDrillPassed: boolean;
    try {
      const current = readKeyring(ctx);
      const currentComparison = compareKeyrings(snapshot, current, id);
      const currentHash = recoverySlotHash(current);
      recoveryDrillPassed = checkDrillWithdrawals(vault, ctx, session, currentComparison, checked.lastEventSequence, currentHash);
      const still = drillCopyRecord(vault, ctx, id, trust.copyId);
      const workingSlots = compareKeyrings(working, current, id);
      if (still.recorded.segment !== trust.recorded.segment || still.recorded.hash !== trust.recorded.hash ||
          !(kind === 'recovery' ? workingSlots.recoverySlotSame : workingSlots.passphraseSlotSame)) {
        throw new CliError('CHANGED', 'the recorded seal or working credential changed during the drill; try again');
      }
      await refuseOlderKeyring(ctx, session);
      await recoverVaultWriter(ctx, session, id);
      const keyId = await systemKeyId(ctx, session, id);
      appendCopyEventSync(vault, ctx, session, id, keyId, DRILL_COMPLETED, nowOf(ctx).toISOString(), body);
      recoveryDrillPassed ||= kind === 'recovery' && currentHash === body.recovery_slot_sha256;
    } finally {
      lock.release();
    }
    const suggestion = recoveryDrillPassed ? null : 'Run a drill with the current recovery key.';
    if (ctx.request.json) {
      ctx.out({ ok: true, copyId: trust.copyId, segment: copy.segment, headHash: copy.hash, lastEventSequence: copy.lastEventSequence,
        credential: kind, recordsChecked: copy.recordsChecked, recordsSkipped: copy.recordsSkipped,
        keysWithoutRecords: copy.activeKeysWithoutRecords, recoveryDrillPassed, suggestion });
    } else {
      ctx.out(`Vault drill passed using the ${kind === 'recovery' ? 'recovery key' : kind}.\n`
        + `${copy.recordsChecked} records checked; ${copy.recordsSkipped} skipped; ${copy.activeKeysWithoutRecords} active keys with no records.\n`
        + (suggestion ? `No drill has passed with the current recovery key. ${suggestion}\n` : 'A drill has passed with the current recovery key.\n'));
    }
  } finally {
    session?.dispose();
    recovery?.fill(0);
  }
}

async function statusCommand(ctx: Context): Promise<void> {
  const vault = await import('vault/second-copy');
  const id = await vaultId(ctx);
  stall(ctx.hooks);
  // Keyless: a missing or damaged register cannot be replayed here, so it is reported as "rebuild needed" (R18-2).
  const { register } = vault.loadCopyRegister(registerPath(ctx), id);
  // Fix r1 (B5): one hash of the working keyring file (no key needed) tells which ISO export holds the current keys.
  let keyringSha256: string | undefined;
  try {
    keyringSha256 = createHash('sha256').update(readKeyring(ctx)).digest('hex');
  } catch {
    keyringSha256 = undefined;
  }
  const status = vault.copyRegisterStatus(register, nowOf(ctx), keyringVersionOf(ctx), keyringSha256);
  if (ctx.request.json) {
    ctx.out({ ...status, lastCheck: register.last_check });
    return;
  }
  const lines = status.copies.map(copy => {
    const sealed = copy.head === null ? 'never sealed' : `segment ${copy.head.segment}, sealed ${copy.head.sealed_at}`;
    const keyring = copy.keyringCurrent === false ? '  keyring copy is OLDER (seal again)' : '';
    return `${copy.label}  ${sealed}  ${copy.daysUnsealed} day(s) ago${copy.overdue ? '  OVERDUE' : copy.due ? '  due' : ''}${keyring}\n`;
  });
  const check = register.last_check === null ? '' : `Last reminder check: ${register.last_check.checked_at} (keyless check: ${register.last_check.verify}).\n`;
  // P-2d (A-57): ISO exports with the keyring, apart from the copies: never due, never sealable.
  const keyState = (holds: boolean | null) => holds === null ? 'keys not checked'
    : holds ? 'holds the current keys' : 'holds a different keyring (older keys may be on it)';
  const exports = status.isoExports.length === 0 ? ''
    : 'ISO exports with the keyring (they cannot be resealed; after a later erase or rekey each still holds the old key):\n'
      + status.isoExports.map(entry => `${isoExportName(entry.exportId)}  exported ${entry.exportedAt}  keyring version `
        + `${entry.keyringVersion}  ${keyState(entry.holdsCurrentKeys)}\n`).join('');
  ctx.out(`Cadence: ${status.cadence}.\n${lines.join('')}${exports}${check}${status.banner ? `${status.banner}\n` : ''}`);
}

async function reminderCommand(ctx: Context): Promise<void> {
  const { notifyDesktop, runReminder } = await import('vault/second-copy');
  stall(ctx.hooks);
  const result = runReminder(ctx.paths.vault, registerPath(ctx), { verify: ctx.request.verifyChain === true, now: nowOf(ctx) });
  const message = result.status.banner ?? (result.status.due ? 'A second-copy session is due.' : 'The second copy is up to date.');
  const check = result.verify === 'skipped' ? '' : `Keyless vault check: ${result.verify}${result.verifyError ? ` (${result.verifyError})` : ''}.`;
  // Linux: a desktop notification when a session bus is reachable (R18-4). The printed line always goes out too:
  // the systemd user service writes it to the journal, and the Windows task shows it in its console window.
  const platform = ctx.hooks.schedulerPlatform ?? process.platform;
  const delivered = platform === 'linux'
    ? notifyDesktop(check === '' ? message : `${message} ${check}`, {
      env: process.env, ...(ctx.hooks.schedulerRunner ? { run: ctx.hooks.schedulerRunner } : {}),
      ...(ctx.hooks.reminderBusExists ? { exists: ctx.hooks.reminderBusExists } : {}),
      ...(ctx.hooks.reminderEnv ? { env: ctx.hooks.reminderEnv } : {}),
    })
    : 'none';
  if (ctx.request.json) ctx.out({ ...result.status, verify: result.verify, verifyError: result.verifyError ?? null, delivered });
  else ctx.out(`${message}\n${check === '' ? '' : `${check}\n`}`);
  if (result.verify === 'failed') {
    throw new CliError('VERIFY_FAILED', 'the keyless vault check failed; run `backthought vault verify`');
  }
}

/**
 * P-2d fix r1 (B3, M7): the destination of `vault export-iso --include-keyring-irreversible`. The existing checks
 * (folder exists, not inside the vault, not an existing file) plus: not inside the Foundry home folder (the register,
 * lock and index files live there; a fresh home has no register yet, so `OUTPUT_EXISTS` alone would not catch it).
 * It runs in the preflight, before the lock and before any credential is read, and again in the body under the lock.
 */
async function keyringExportOutput(ctx: Context): Promise<string> {
  const vault = await import('vault/second-copy');
  const { realpathSync } = await import('node:fs');
  const output = await checkNewOutput(ctx.request.output!, [ctx.paths.vault]);
  const home = withFixedFileErrors(() => realpathSync.native(ctx.request.home));
  if (vault.pathInside(home, output)) {
    throw usage('with --include-keyring-irreversible the image must be written outside the BackThought folder');
  }
  return output;
}

/** P-2d fix r1 (M7): the keyring export's output preflight (keyless, read-only), before the lock and the credential. */
async function exportIsoPreflight(ctx: Context): Promise<void> {
  await keyringExportOutput(ctx);
}

/**
 * P-2d fix r1 (B2): what the image holds of the open segment, from the sealed head and open-segment file count before
 * this export's own event (`before`) and the export result after it (`after`). Appending the event can seal a
 * segment (vault writer: before the append when the event does not fit, after it when the segment is full):
 * - no seal: the image holds the sealed chain of before; every open file (others' and the event's) is missing;
 * - a seal before the append: the earlier open files are on the image; only the event's file is open;
 * - a seal after the append: the event itself is on the image and nothing is open.
 */
export function keyringExportOpenState(
  before: { segment: number; openFiles: number }, after: { segment: number; openFiles: number },
): { openFilesNotExported: number; ownRecordOnImage: boolean; otherOpenFilesNotExported: boolean } {
  const sealed = after.segment > before.segment;
  return {
    openFilesNotExported: after.openFiles,
    ownRecordOnImage: sealed && after.openFiles === 0,
    otherOpenFilesNotExported: !sealed && before.openFiles > 0,
  };
}

async function exportIsoCommand(ctx: Context): Promise<void> {
  const vault = await import('vault/second-copy');
  const includeKeyring = ctx.request.includeKeyring === true;
  if (includeKeyring) {
    ctx.io.err('backthought: warning: --include-keyring-irreversible puts the keyring on the image. A key on a write-once disc '
      + 'can never be destroyed: erasing a person or collection later cannot reach that disc.\n');
  }
  const output = includeKeyring ? await keyringExportOutput(ctx) : await checkNewOutput(ctx.request.output!, [ctx.paths.vault]);
  stall(ctx.hooks);
  // Without the flag: keyless and unchanged. With it (P-2d, A-57): keyed, and recorded before the image is written.
  const recorded = includeKeyring ? await recordedKeyringExport(ctx, vault, output) : undefined;
  const result = recorded?.result ?? vault.exportVaultIso(ctx.paths.vault, output, { includeKeyring });
  const open = recorded?.open;
  if (ctx.request.json) {
    ctx.out({
      ok: true, segment: result.head.segment, manifestSha256: result.head.hash, segments: result.segments, files: result.files,
      imageBytes: result.imageBytes, keyringIncluded: result.keyringIncluded, openFilesNotExported: result.openFiles,
      anchor: vault.anchorPayload(result.anchor),
      // The single-session finalisation instruction is part of the machine-readable result too (finding 33).
      nextSteps: [FINALISE_DISC],
      ...(recorded === undefined || open === undefined ? {} : {
        isoExport: isoExportName(recorded.exportId), ownRecordOnImage: open.ownRecordOnImage,
        otherOpenFilesNotExported: open.otherOpenFilesNotExported,
      }),
    });
    return;
  }
  // Without the flag every open file is someone else's; with it, the hint is only for files other than this export's
  // own record (fix r1, B2), and the count is always what the image leaves out.
  const others = open === undefined ? result.openFiles > 0 : open.otherOpenFilesNotExported;
  ctx.out(`Image written: ${result.segments} sealed segment(s), ${result.files} file(s), ${result.imageBytes} byte(s); `
    + `keyring ${result.keyringIncluded ? 'INCLUDED' : 'not included'}.\n`
    + (recorded === undefined || open === undefined ? ''
      : `Recorded as ISO export ${isoExportName(recorded.exportId)}: after a later erase or rekey it still holds the old `
        + 'key, because it cannot be resealed. '
        + (open.ownRecordOnImage
          ? 'Its own record was sealed onto this image (its segment became full).\n'
          : 'Its own record is in the open segment, so it is not on this image.\n'))
    // Without the flag: the text of before P-2d, byte for byte (fix r3, r3-2). With it (fix r2, m3): the count on its
    // own line whenever it is non-zero; the seal hint only for other records.
    + (open === undefined
      ? (others ? `${result.openFiles} file(s) of the open segment are not on the image; run \`backthought vault seal\` first to include them.\n` : '')
      : (result.openFiles > 0 ? `${result.openFiles} file(s) of the open segment are not on the image.\n` : '')
        + (others ? 'Run `backthought vault seal` first to include them.\n' : ''))
    + `${FINALISE_DISC}\n\n`
    + `${vault.anchorText(result.anchor)}\n`);
}

/**
 * P-2d (A-57): `vault export-iso --include-keyring-irreversible`. A fresh credential (no key cache) and, all under the
 * home lock that every keyring publisher also takes: refuse an older keyring (R34-1); finish an interrupted write;
 * check that both register states fit with the prospective keyring version (fix r1 B1, fix r2 B1: before any write);
 * `me/system`'s key (it may publish the keyring, so before the digest); decode and hash the keyring, verify the vault,
 * and check the register size again with the real record: every refusal before any record; register flagged, one `copy.exported` event,
 * register updated (R18-2, the `copy init` order); then the image; then the keyring is hashed once more and must be
 * unchanged. A failure after the event leaves the export recorded and counted (the safe side); a rerun adds a second
 * record.
 */
async function recordedKeyringExport(
  ctx: Context, vault: VaultModule, output: string,
): Promise<{
  result: ReturnType<VaultModule['exportVaultIso']>; exportId: string; open: ReturnType<typeof keyringExportOpenState>;
}> {
  return keyed(ctx, async (session, id) => {
    await refuseOlderKeyring(ctx, session);
    // The vault writer finishes an interrupted earlier write first, so the register and the keyless check below see a
    // finished vault (the `copy init` order: recovery, then the system key).
    await recoverVaultWriter(ctx, session, id);
    const path = registerPath(ctx);
    let register = await keyedRegister(ctx, session, id);
    // Fix r2 (B1): the register size refusal comes before any write, also before `systemKeyId`, which can publish the
    // keyring (one version up) to create `me/system`'s key. The prospective record uses that version; the digest is
    // fixed-length hex, so its value does not change the size.
    const before = vault.decodeKeyring(readKeyring(ctx), { session }, id);
    let prospectiveVersion: number;
    try {
      prospectiveVersion = before.keyring.version
        + (vault.collectionKeyId(before, PROFILE, 'system') === undefined ? 1 : 0);
    } finally {
      before.masterKey.fill(0);
      for (const key of before.keys.values()) key.fill(0);
      before.labels.clear();
    }
    const exportId = vault.newCopyId();
    const exportedAt = nowOf(ctx).toISOString().replace(/\.\d{3}Z$/u, 'Z');
    vault.assertExportFitsRegister(register, {
      export_id: exportId, exported_at: exportedAt, keyring_sha256: '0'.repeat(64), keyring_version: prospectiveVersion,
    });
    const keyId = await systemKeyId(ctx, session, id);
    const keyringBytes = readKeyring(ctx);
    const unlocked = vault.decodeKeyring(keyringBytes, { session }, id);
    let keyringVersion: number;
    try {
      keyringVersion = unlocked.keyring.version;
    } finally {
      unlocked.masterKey.fill(0);
      for (const key of unlocked.keys.values()) key.fill(0);
      unlocked.labels.clear();
    }
    const keyringSha256 = createHash('sha256').update(keyringBytes).digest('hex');
    const verified = withHomeSystemErrors(() => vault.verifyVault(ctx.paths.vault));
    const record = { export_id: exportId, exported_at: exportedAt, keyring_sha256: keyringSha256, keyring_version: keyringVersion };
    // The same check with the real record, in case the keyring version differs from the prospective one.
    vault.assertExportFitsRegister(register, record);
    vault.writeCopyRegister(path, { ...register, needs_replay: true });
    appendCopyEventSync(vault, ctx, session, id, keyId, vault.COPY_EXPORTED, record.exported_at,
      vault.copyExportedBody(record.export_id, keyringSha256, keyringVersion));
    ctx.hooks.exportAfterEvent?.();
    register = vault.addIsoExport(register, record);
    vault.writeCopyRegister(path, { ...register, needs_replay: false });
    if (ctx.hooks.failExportAfterEvent) throw Object.assign(new Error('TEST ONLY disc image write failed'), { code: 'EIO', syscall: 'write' });
    const result = vault.exportVaultIso(ctx.paths.vault, output, { includeKeyring: true });
    if (createHash('sha256').update(readKeyring(ctx)).digest('hex') !== keyringSha256) {
      throw new CliError('KEYRING_CHANGED', 'the keyring changed during the export; the image may hold another keyring '
        + 'than the one recorded');
    }
    const open = keyringExportOpenState(
      { segment: verified.position.segment, openFiles: verified.open.files },
      { segment: result.head.segment, openFiles: result.openFiles },
    );
    return { result, exportId: record.export_id, open };
  });
}

function schedulerEnvironment(ctx: Context, env: Readonly<Record<string, string | undefined>>, home: () => string) {
  const xdg = env.XDG_CONFIG_HOME;
  return {
    platform: ctx.hooks.schedulerPlatform ?? process.platform,
    ...(ctx.hooks.schedulerRunner ? { run: ctx.hooks.schedulerRunner } : {}),
    configHome: ctx.hooks.schedulerConfigHome ?? (xdg && xdg.startsWith('/') ? xdg : join(home(), '.config')),
    scratch: ctx.request.home,
    now: nowOf(ctx),
  };
}

async function scheduleCommand(ctx: Context): Promise<void> {
  const vault = await import('vault/second-copy');
  const { homedir } = await import('node:os');
  const { fileURLToPath } = await import('node:url');
  const env = schedulerEnvironment(ctx, process.env, homedir);
  const command = ctx.request.command;
  stall(ctx.hooks);
  if (command === 'vault schedule status') {
    const id = await vaultId(ctx);
    const status = vault.reminderStatus(ctx.request.home, env);
    const cadence = vault.readCopyRegister(registerPath(ctx), id).cadence;
    if (ctx.request.json) ctx.out({ ...status, cadence });
    else ctx.out(`Cadence: ${cadence}. Reminder job: ${status.installed.length === 0 ? 'none' : status.installed.join(', ')}.\n`);
    return;
  }
  if (command === 'vault schedule remove') {
    const removed = vault.removeReminder(ctx.request.home, env);
    if (ctx.request.json) ctx.out({ ok: true, name: removed.name, removed: removed.removed });
    else ctx.out(removed.removed.length === 0 ? 'No reminder job was installed.\n' : `Reminder removed (${removed.removed.join(', ')}).\n`);
    return;
  }
  const id = await vaultId(ctx);
  const cadence = vault.assertCadence(ctx.request.cadence);
  const path = registerPath(ctx);
  const register = vault.readCopyRegister(path, id);
  // The register is written first and restored if the scheduler change fails, so the two never disagree (finding 28).
  // One exception (R25-2): for `--cadence manual`, a `ReminderRemovalError` in which no method `remains` (the job is
  // gone or at least one method could not be confirmed) keeps `manual`, because the old cadence's job may be gone.
  // When any method `remains`, and for every other error, the old cadence is restored. Either way the error is rethrown.
  vault.writeCopyRegister(path, { ...register, cadence });
  let method: string;
  try {
    if (cadence === 'manual') {
      method = vault.removeReminder(ctx.request.home, env).removed.length > 0 ? 'removed' : 'none';
    } else {
      const installed = vault.installReminder({
        home: ctx.request.home, node: process.execPath, cli: fileURLToPath(new URL('../bin/backthought.mjs', import.meta.url)),
        cadence, verify: ctx.request.verifyChain === true,
      }, env);
      method = installed.method;
    }
  } catch (error) {
    const keepManual = cadence === 'manual' && error instanceof vault.ReminderRemovalError
      && error.removal.systemd !== 'remains' && error.removal.cron !== 'remains';
    if (!keepManual) vault.writeCopyRegister(path, register);
    throw error;
  }
  if (ctx.request.json) ctx.out({ ok: true, cadence, method });
  else if (cadence === 'manual') {
    ctx.out('Cadence: manual. No reminder job is installed; `backthought vault status` still shows the overdue banner after 14 days.\n');
  } else {
    ctx.out(`Reminder installed (${method}, ${cadence}). It never reads a key: it checks the seal age`
      + `${ctx.request.verifyChain ? ' and runs the keyless vault check' : ''} and records the result for \`backthought vault status\`.\n`);
  }
}

const BODIES: Readonly<Record<CommandName, (ctx: Context) => Promise<void>>> = {
  'vault copy init': copyInitCommand,
  'vault copy check-target': copyCheckTargetCommand,
  'vault seal': sealCommand,
  'vault drill': drillCommand,
  'vault restore': restoreCommand,
  'vault session': sealCommand,
  'vault status': statusCommand,
  'vault reminder': reminderCommand,
  'vault export-iso': exportIsoCommand,
  'vault verify-copy': verifyCopyCommand,
  'vault schedule set': scheduleCommand,
  'vault schedule status': scheduleCommand,
  'vault schedule remove': scheduleCommand,
  'init': init,
  'import': importCommand,
  'search': search,
  'vault verify': verify,
  'vault verify-recovery': verifyRecovery,
  'index rebuild': rebuild,
  'vault reset-passphrase': resetPassphraseCommand,
  'vault rekey': rekeyCommand,
  'profile add': profileAddCommand,
  'profile list': profileListCommand,
  'consent record': consentRecordCommand,
  'consent list': consentListCommand,
  'collection prompt-policy': collectionPromptPolicyCommand,
  'collection list': collectionListCommand,
  'profile erase': eraseCommand,
  'collection erase': eraseCommand,
  'erase status': eraseStatusCommand,
  'redact': redactCommand,
  'redact status': redactStatusCommand,
  'redact candidates': redactCandidatesCommand,
};

/** The P-3 path operands as typed and as resolved, for removal from `--debug` text (finding 16). */
function operandTexts(request: CommandRequest): string[] {
  const out: string[] = [];
  for (const value of [request.target, request.output, request.anchorSvg]) {
    if (value === undefined || value.length === 0) continue;
    out.push(value);
    try {
      out.push(resolvePath(value));
    } catch {
      // The typed form is enough.
    }
  }
  return out;
}

function secretTexts(secrets: CommandSecrets): string[] {
  return [secrets.passphrase, secrets.recoveryKey, secrets.newPassphrase]
    .map(bytes => asBuffer(bytes)?.toString('utf8') ?? '')
    .filter(value => value.length > 0);
}

/**
 * Guidance added to the ONE failure line (design 4.6), after the message and before the code, in this order:
 * - `import`, "the index is behind": a failure in the final index update, or any failure after this command stored
 *   at least one item and before the final index update finished (this includes the update between the runs);
 * - `import`, "items stored so far stay stored": only when this command durably stored at least one item;
 * - `import`, "repeating the import is safe": every failure after Run A started;
 * - `vault reset-passphrase`, failure that may follow the keyring replacement (design 4.4; same line, not an extra one).
 */
function failureGuidance(ctx: Context): string[] {
  const guidance: string[] = [];
  if (ctx.request.command === 'import') {
    const stage = ctx.importStage;
    if (stage === 'final' || (ctx.storedEvents > 0 && stage !== 'done')) {
      guidance.push('the index is behind; run `backthought index rebuild`');
    }
    if (ctx.storedEvents > 0) guidance.push('items stored so far stay stored');
    if (stage !== 'before') guidance.push('repeating the import is safe');
  }
  if (ctx.resetMayBeDone) guidance.push('the passphrase may already be changed; try the new passphrase before you repeat the reset');
  if (ctx.rekeyPublished) guidance.push(REKEY_POST_PUBLISH_GUIDANCE);
  if (ctx.collectionRekeyFinished) guidance.push(COLLECTION_REKEY_FINISHED_GUIDANCE);
  if (ctx.initLeftover !== undefined) {
    guidance.push(`the unfinished staging folder "${ctx.initLeftover}" stays in the BackThought folder; `
      + 'delete it before you run `backthought init` again');
  }
  if (ctx.restoreLeftover !== undefined) {
    guidance.push(ctx.restorePublished
      ? `the vault was restored; run \`backthought index rebuild\` and delete the unfinished staging folder "${ctx.restoreLeftover}" in the BackThought folder`
      : `the unfinished staging folder "${ctx.restoreLeftover}" stays in the BackThought folder`);
  }
  return guidance;
}

/** Run one command body. Writes its own output and error line; returns the exit code. Zeroes every secret. */
export async function executeCommand(request: CommandRequest, io: CommandIo, hooks: TestHooks = {}): Promise<number> {
  const ctx = new Context(request, io, hooks);
  try {
    if (hooks.leakHandle) setInterval(() => {}, 1000);
    if (hooks.throwWithSecret) throw new Error(`test hook: ${secretTexts(request.secrets).join(' | ')}`);
    // R19-6: also for a request built without the argument parser (the programmatic API).
    if (SECOND_COPY_COMMANDS.includes(request.command)) checkPathOperands([request.target, request.output, request.anchorSvg]);
    const body = request.preflight && (request.command === 'vault seal' || request.command === 'vault session')
      ? sealPreflight
      : request.preflight && request.command === 'vault export-iso' ? exportIsoPreflight : BODIES[request.command];
    await body(ctx);
    return 0;
  } catch (thrown) {
    // Last line of defence: a Node system error about the home folder (from a library call) becomes fixed text, so
    // neither the line nor the `--debug` text can quote the path.
    // P-3 commands take new path operands (a drive folder, an SVG or ISO file): any Node system error there becomes
    // fixed text too, and the operands are removed from the `--debug` text (finding 16).
    const p3 = SECOND_COPY_COMMANDS.includes(request.command);
    const error = homeSystemError(thrown, request.home) ?? (p3 && isSystemError(thrown) ? fixedFileError(thrown) : thrown);
    const mapped = mapError(error, {
      erasedInImport: request.command === 'import',
      erasedTarget: request.command === 'profile add' || request.command === 'collection prompt-policy',
    });
    if (request.debug) {
      const operands = p3 ? operandTexts(request) : [];
      io.err(debugText(error, [...secretTexts(request.secrets), ...operands,
        ...(ctx.rekeyPrinted !== undefined ? [ctx.rekeyPrinted] : [])]));
    }
    if ((request.command === 'vault drill' || request.command === 'vault restore') && request.json) {
      ctx.out({ ok: false, code: mapped.code, reason: mapped.message });
    }
    io.err(errorLine(mapped, failureGuidance(ctx)));
    return mapped.exit;
  } finally {
    for (const bytes of [request.secrets.passphrase, request.secrets.recoveryKey, request.secrets.newPassphrase]) {
      if (bytes && bytes.byteLength > 0) bytes.fill(0);
    }
  }
}
