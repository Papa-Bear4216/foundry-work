import { Buffer } from 'node:buffer';
import { createHash, randomBytes } from 'node:crypto';
import {
  closeSync, copyFileSync, existsSync, fsyncSync, lstatSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, realpathSync,
  rmSync, unlinkSync, writeSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { platform } from 'node:process';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import {
  createUnlockSession, decodeKeyring, decodeVaultMetadata, insideCopy, isIndexOnlyKeyring, openVaultReplay, rankedLock,
  readVaultMetadata, retireIndexKey, snapshotCredential, stageIndexKey, tombstoneKey, unlockVault, writeIndexKeyring,
} from 'vault';
import type { CopyReadReport, SecondCopyRead, Unlock, UnlockSession, VaultCredential, VerifyOptions } from 'vault';
import { assertIndexPolicy, IndexError, openSqlDriver, transaction } from './driver.ts';
import type { IndexPolicy, SqlDriver, SqlStatement } from './driver.ts';
import {
  applyIncremental, applyRebuild, assertSchema, INDEXED_VAULT_META, initializeSchema, OutdatedSchemaError, validateVersion,
} from './projection.ts';
import type { ProjectionOptions, ProjectionResult } from './projection.ts';
import { search } from './search.ts';
import type { SearchOptions } from './search.ts';

export interface IndexStoreOptions {
  directory: string;
  vaultDirectory: string;
  credential: Unlock;
  verify?: VerifyOptions;
  policy?: IndexPolicy;
  projection?: ProjectionOptions;
  /** Test hook called after publication and before retirement. */
  afterPublish?: () => void;
  /** TEST ONLY (R34-2): called by status after its first read (fingerprint and keyring), before the checkpoint read. */
  afterStatusFirstRead?: () => void;
  /**
   * R34-3: status only. A folder the caller (the CLI supervisor) created outside the home and owns: status writes its
   * temporary copy there, wipes its files, and leaves the folder for the caller to remove. Null: the caller refused a
   * temporary directory inside the home, so status reports not done and creates nothing. Undefined: status creates
   * and removes its own folder under the OS temporary directory, refusing one inside the index or vault directory.
   */
  statusScratch?: string | null;
  /** TEST ONLY (R34-3): called before status wipes each temporary file; throwing from it simulates a failed wipe. */
  beforeStatusWipe?: (path: string) => void;
  /**
   * TEST ONLY (R26-2, finding 9): called while a stale staged generation is discarded, after its files are deleted
   * and synced (`files-removed`) and after its catalog entry is cleared (`pointer-cleared`).
   */
  staleCheckpoint?: (point: 'files-removed' | 'pointer-cleared') => void;
  /**
   * TEST ONLY (R32-1): called after an incremental update committed the generation's projection transaction and
   * before the catalog transaction (snapshot, last sequence); throwing from it simulates a crash between the two.
   */
  afterProjectionCommit?: () => void;
  /**
   * P-4a (A-58, S1, A2): `rebuildIndex` only (every other entry point refuses it with CONFIG). Off by default.
   * `vaultDirectory` is a Mode B second copy, read in place and read-only (`read` comes from the keyless
   * `inspectSecondCopyRead`); nothing is written on it. The index keys are staged into and retired from
   * `indexKeyring`, a throwaway keyring outside the copy that this rebuild writes (no collection, profile or signing
   * key; see fix r2 below). The copy's collection keys stay in memory.
   * Fix r1: `keyring` is the ONE snapshot of the copy's keyring bytes (`readSecondCopyKeyring`, B6): unlock, replay,
   * skip counting and projection use it and the copy's keyring file is never read. The index folder and
   * `indexKeyring` must be outside the copy, also through a link, a junction or another name of the same folder (B1,
   * B2, M1); the plain adapter is refused (B4). All before any write.
   * Fix r2: `read` comes from `inspectSecondCopyRead` (m9). `indexKeyring` is where THIS rebuild writes its throwaway
   * keyring: its own fresh master key under a random ephemeral key held only in memory and wiped after the rebuild
   * (M2), so the file is useless afterwards. The credential must be typed (a passphrase or a recovery key), never a
   * session (m7). The index folder must be absent, empty, or marked by an earlier copy-mode rebuild (m8); a marked
   * folder and an index-only keyring at `indexKeyring` are an earlier drill's useless leftovers and are removed first.
   * Anything else there is refused (CONFIG), never touched.
   * P-4b (D2): `authenticated` is an optional proof from `authenticateCopyKeyring` for these exact bytes.
   * With it, reuse that proof's separate copy session instead of deriving again. Never pass a working session.
   */
  secondCopy?: { read: SecondCopyRead; keyring: Buffer; indexKeyring: string; authenticated?: AuthenticatedCopyKeyring };
  /** TEST ONLY (P-4a fix r2 m6): runs just before each throwaway-keyring write, stage or retire of a second-copy read. */
  indexKeyringCheckpoint?: (step: 'write' | 'stage' | 'retire') => void;
}

export interface AuthenticatedCopyKeyring {
  dispose(): void;
}

const copyUnlocks = new WeakMap<AuthenticatedCopyKeyring, { session: UnlockSession; sha256: string }>();

/** Prove a typed credential on this exact copy snapshot before a drill creates staging. Caller owns disposal. */
export function authenticateCopyKeyring(bytes: Buffer, vaultId: string, credential: VaultCredential): AuthenticatedCopyKeyring {
  const snapshot = Buffer.from(bytes);
  const sha256 = hash(snapshot);
  const session = createUnlockSession(snapshot, vaultId, credential);
  const unlock = Object.freeze({ dispose: () => session.dispose() });
  copyUnlocks.set(unlock, { session, sha256 });
  return unlock;
}

/** P-4a (A-58): what `rebuildIndex` returns; `copy` only with the `secondCopy` option. */
export type RebuildResult = ProjectionResult & { copy?: CopyReadReport };

interface Catalog {
  vault_id: string;
  adapter: 'sqlcipher' | 'plain';
  active: string | null;
  snapshot: string | null;
  staged: string | null;
  staged_snapshot: string | null;
  staged_version: number | null;
  retiring: string | null;
  last_seq: number;
  keyring_floor: number;
}

interface Context {
  directory: string;
  vault: string;
  vaultId: string;
  keyring: string;
  /** P-4a: the keyring that holds the index keys: `keyring`, or the throwaway one of a second-copy read. */
  indexKeyring: string;
  /** P-4a fix r1 (B6): a second-copy read's keyring snapshot, used instead of reading `keyring`. */
  copyKeyring?: Buffer;
  /** P-4a fix r2 (M2): opens `indexKeyring`: `credential`, or the ephemeral key of a second-copy read. */
  indexCredential: Unlock;
  policy: IndexPolicy;
  catalog: SqlDriver;
  options: IndexStoreOptions;
  /** The credential for every vault call in this public call: the caller's session, or the call's own session. */
  credential: Unlock;
}

const hash = (value: string | Uint8Array): string => createHash('sha256').update(value).digest('hex');
const nested = (parent: string, child: string): boolean => {
  const path = relative(parent, child);
  return !isAbsolute(path) && path !== '..' && !path.startsWith(`..${sep}`);
};
const requiresRebuild = new Error('Projection requires a new generation.');

function readCatalog(db: SqlDriver): Catalog {
  const state = db.prepare('SELECT * FROM catalog WHERE singleton=1').get() as unknown as Catalog;
  for (const id of [state.active, state.staged, state.retiring]) {
    if (id !== null && !/^[0-9a-f]{32}$/u.test(id)) {
      throw new IndexError('FORMAT', 'The index generation catalog contains an invalid key ID.');
    }
  }
  return state;
}

interface Store {
  directory: string;
  vault: string;
  vaultId: string;
  policy: IndexPolicy;
  /** P-4a fix r1 (B6): a second-copy read's keyring snapshot (copied once from the option). */
  copyKeyring?: Buffer;
  copySession?: UnlockSession | undefined;
  /** P-4a fix r2 (M2): the ephemeral credential of this rebuild's throwaway keyring (memory only, wiped after). */
  indexCredential?: { recoveryKey: Buffer };
}

function prepareStore(opts: IndexStoreOptions): Store {
  const directory = resolve(opts.directory);
  const vault = resolve(opts.vaultDirectory);
  if (nested(vault, directory) || nested(directory, vault)) {
    throw new IndexError('CONFIG', 'The index and vault must use separate directory trees.');
  }
  const policy = opts.policy ?? {};
  assertIndexPolicy(directory, policy);
  if (opts.secondCopy === undefined) {
    const { vault_id: vaultId } = decodeVaultMetadata(readFileSync(join(vault, 'VAULT.json')));
    const created = mkdirSync(directory, { recursive: true, mode: 0o700 });
    if (created) syncDirectory(dirname(created));
    return { directory, vault, vaultId, policy };
  }
  return prepareCopyStore(opts, opts.secondCopy, directory, vault, policy);
}

const COPY_MARK = 'copy_read';
const COPY_MARK_DDL = `CREATE TABLE IF NOT EXISTS ${COPY_MARK} (singleton INTEGER PRIMARY KEY CHECK (singleton=1)) STRICT;
  INSERT OR IGNORE INTO ${COPY_MARK} VALUES (1);`;
/** P-4a fix r2 (m8): the only names a copy-mode rebuild creates in its index folder (and may therefore reset). */
const STORE_FILE = /^(?:generations|writer-lock|generation-[0-9a-f]{32})\.sqlite(?:-journal|-wal|-shm)?$/u;

/** Check ownership without recovering or changing a potentially unrelated database. */
function copyMarked(path: string): boolean {
  const journal = lstatSync(`${path}-journal`, { throwIfNoEntry: false });
  const url = pathToFileURL(path);
  // A hot journal prevents a normal read-only open. Only read the ownership marker, never catalog state, from the
  // unrecovered image. No later catalog transaction changes the marker.
  if (journal?.isFile() && journal.size > 0) url.searchParams.set('immutable', '1');
  let db: InstanceType<typeof DatabaseSync> | undefined;
  try {
    db = new DatabaseSync(url.href, { readOnly: true, timeout: 5000 });
    return db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?").get(COPY_MARK) !== undefined;
  } catch {
    return false;
  } finally {
    db?.close();
  }
}

/**
 * P-4a (A-58): after the typed credential check (m7), the remaining checks come before any write: the plain
 * adapter (B4), both staging paths outside the copy (B1, B2, M1), the keyring snapshot (B6), the bounded VAULT.json
 * (m5), the index folder (m8) and the throwaway keyring path (M2, B3). Then an earlier drill's marked folder and
 * index-only keyring are removed (their keys died with that drill's ephemeral key), the folder is created, and this
 * rebuild's throwaway keyring is written under a fresh ephemeral key.
 */
function prepareCopyStore(
  opts: IndexStoreOptions, secondCopy: NonNullable<IndexStoreOptions['secondCopy']>, directory: string, vault: string,
  policy: IndexPolicy,
): Store {
  if (policy.adapter === 'plain') {
    throw new IndexError('CONFIG', 'A second copy is indexed only with the encrypted adapter.');
  }
  const indexKeyring = resolve(secondCopy.indexKeyring);
  if (insideCopy(vault, directory) || insideCopy(vault, indexKeyring)) {
    throw new IndexError('CONFIG', 'A second copy needs its index folder and index keyring outside the copy.');
  }
  if (nested(directory, indexKeyring)) {
    throw new IndexError('CONFIG', 'A second copy needs its index keyring outside its index folder.');
  }
  if (!(secondCopy.keyring instanceof Uint8Array)) {
    throw new IndexError('CONFIG', 'A second copy needs the snapshot of its keyring.');
  }
  const copyKeyring = Buffer.from(secondCopy.keyring);
  const { vault_id: vaultId } = readVaultMetadata(vault);
  let copySession: UnlockSession | undefined;
  const authenticated = secondCopy.authenticated;
  if (authenticated !== undefined) {
    const proof = copyUnlocks.get(authenticated);
    if (!proof || proof.session.disposed || proof.session.vaultId !== vaultId || proof.sha256 !== hash(copyKeyring)) {
      throw new IndexError('CONFIG', 'The authenticated copy keyring must match this copy snapshot.');
    }
    copySession = proof.session;
  }
  const folder = lstatSync(directory, { throwIfNoEntry: false });
  let reset: string[] = [];
  if (folder !== undefined) {
    if (!folder.isDirectory()) throw new IndexError('CONFIG', 'The index folder of a second-copy read is not a folder.');
    const names = readdirSync(directory);
    // Only the store's own regular files are reset; refuse foreign entries before inspecting or deleting anything.
    if (!names.every(name => STORE_FILE.test(name) && lstatSync(join(directory, name)).isFile())) {
      throw new IndexError('CONFIG', 'The index folder of a second-copy read holds files the index did not create.');
    }
    const catalog = join(directory, 'generations.sqlite');
    if (names.includes('generations.sqlite')) {
      if (!copyMarked(catalog) && !copyMarked(join(directory, 'writer-lock.sqlite'))) {
        throw new IndexError('CONFIG', 'The index folder holds an index that a second-copy read did not create.');
      }
    } else if (!names.every(name => /^writer-lock\.sqlite(?:-journal|-wal|-shm)?$/u.test(name))) {
      throw new IndexError('CONFIG', 'The index folder of a second-copy read must be empty or new.');
    }
    // Keep ownership evidence until the generation files and journals have been removed.
    reset = names.filter(name => name !== 'generations.sqlite' && name !== 'writer-lock.sqlite');
    for (const name of ['generations.sqlite', 'writer-lock.sqlite']) if (names.includes(name)) reset.push(name);
  }
  const existing = lstatSync(indexKeyring, { throwIfNoEntry: false });
  if (existing !== undefined && !(existing.isFile() && isIndexOnlyKeyring(readFileSync(indexKeyring), vaultId))) {
    throw new IndexError('CONFIG', 'The index keyring path holds a file that is not a throwaway index keyring.');
  }
  // M2, m8: an earlier drill's files are useless (their keys died with its ephemeral key): reset only the store's own
  // files and the index-only keyring. Not under any lock: drills must not share a staging folder at the same time.
  for (const name of reset) removeFile(join(directory, name));
  if (reset.length > 0) syncDirectory(directory);
  if (existing !== undefined) unlinkSync(indexKeyring);
  const created = mkdirSync(directory, { recursive: true, mode: 0o700 });
  if (created) syncDirectory(dirname(created));
  const ephemeral = randomBytes(32);
  try {
    opts.indexKeyringCheckpoint?.('write');
    writeIndexKeyring(vault, indexKeyring, vaultId, ephemeral);
  } catch (error) {
    ephemeral.fill(0);
    if ((error as { code?: string }).code === 'INSIDE_COPY') {
      throw new IndexError('CONFIG', 'A second copy needs its index keyring outside the copy.');
    }
    throw error;
  }
  return { directory, vault, vaultId, policy, copyKeyring, copySession, indexCredential: { recoveryKey: ephemeral } };
}

// The serialization lock lives in a separate file. Catalog transactions must
// commit independently while the lock stays held across stage, publish and retire.
// A-51: the index writer lock, rank 4 (after the vault writer, before a keyring publish).
function openWriterLock(store: Store): SqlDriver {
  return rankedLock('index writer', () => new DatabaseSync(join(store.directory, 'writer-lock.sqlite'), { timeout: 5000 }),
    'close');
}

/**
 * A-42: the index unlocks once per public call. A caller's `{ session }` is used unchanged and never disposed.
 * A passphrase or recovery key opens ONE `UnlockSession` (one KDF run with a passphrase, none with a recovery key);
 * every vault call in `work` gets `{ session }`, and the session is disposed in `finally` on every path.
 * The caller's credential object is read once here; `unlockVault` takes its own snapshot of the secret field.
 */
function withUnlock<T>(store: Store, opts: IndexStoreOptions, work: (credential: Unlock) => T, copyCredential?: VaultCredential): T {
  if (store.copySession !== undefined) return work({ session: store.copySession });
  const credential = copyCredential ?? opts.credential;
  if (credential !== null && typeof credential === 'object' &&
      (credential as { session?: unknown }).session !== undefined) {
    return work(credential);
  }
  // P-4a fix r1 (B6): a second-copy read unlocks with its keyring snapshot, never the copy's file.
  const session = store.copyKeyring === undefined
    ? unlockVault(join(store.vault, 'keyring', 'keyring.json'), store.vaultId, credential as VaultCredential)
    : createUnlockSession(store.copyKeyring, store.vaultId, credential as VaultCredential);
  try {
    return work({ session });
  } finally {
    session.dispose();
  }
}

function withCatalog<T>(opts: IndexStoreOptions, work: (ctx: Context) => T): T {
  let copyCredential: VaultCredential | undefined;
  let recoverySnapshot: Buffer | undefined;
  if (opts.secondCopy !== undefined) {
    // Observe the caller's fields once, before any staging callback or filesystem write. Keep CONFIG for a session.
    const snapshot = snapshotCredential(opts.credential, true);
    if ('session' in snapshot) {
      throw new IndexError('CONFIG', 'A second-copy read needs the typed passphrase or recovery key, not a session.');
    }
    if ('recoveryKey' in snapshot && Buffer.isBuffer(snapshot.recoveryKey)) {
      recoverySnapshot = Buffer.from(snapshot.recoveryKey);
      snapshot.recoveryKey = recoverySnapshot;
    }
    copyCredential = snapshot as VaultCredential; // createUnlockSession validates the selected field's type.
  }
  let store: Store | undefined;
  try {
    const prepared = store = prepareStore(opts);
    return withUnlock(prepared, opts, credential => {
      if (opts.secondCopy !== undefined) refuseNonIndexKeyring(prepared, opts.secondCopy.indexKeyring);
      // Copy mode always starts with a fresh catalog; there is no prior keyring floor.
      if (opts.secondCopy === undefined) refuseOlderKeyring(prepared, credential);
      const lock = openWriterLock(prepared);
      try {
        // Commit ownership before touching the catalog so a stop during its first DDL can also be reset.
        if (opts.secondCopy !== undefined) lock.exec(COPY_MARK_DDL);
        return transaction(lock, () => openCatalog(prepared, opts, credential, work));
      } finally {
        lock.close();
      }
    }, copyCredential);
  } finally {
    // P-4a fix r2 (M2): the ephemeral key exists only for this rebuild.
    store?.indexCredential?.recoveryKey.fill(0);
    recoverySnapshot?.fill(0);
  }
}

/** Runs `work` with the catalog open. The caller holds the writer lock. */
function openCatalog<T>(store: Store, opts: IndexStoreOptions, credential: Unlock, work: (ctx: Context) => T): T {
  const { directory, vault, vaultId, policy } = store;
  const catalog = new DatabaseSync(join(directory, 'generations.sqlite'), { timeout: 5000 });
  try {
    const copyMode = opts.secondCopy !== undefined;
    catalog.exec(`
      PRAGMA synchronous = FULL;
      ${copyMode ? 'BEGIN;\n' + COPY_MARK_DDL : ''}
      CREATE TABLE IF NOT EXISTS catalog (
        singleton INTEGER PRIMARY KEY CHECK (singleton=1),
        vault_id TEXT NOT NULL, adapter TEXT NOT NULL,
        active TEXT, snapshot TEXT, staged TEXT, staged_snapshot TEXT, staged_version INTEGER,
        retiring TEXT, last_seq INTEGER NOT NULL DEFAULT 0, keyring_floor INTEGER NOT NULL DEFAULT 0
      ) STRICT;
      CREATE TABLE IF NOT EXISTS generation_evidence (
        generation TEXT PRIMARY KEY, destroyed_keys TEXT NOT NULL
      ) STRICT;
      -- R34-4: the SHA-256 of each generation's full checkpoint record (its \`indexed_vault\` meta value), written after
      -- the generation commits; status accepts only a record with this digest.
      CREATE TABLE IF NOT EXISTS generation_checkpoint (
        generation TEXT PRIMARY KEY, digest TEXT NOT NULL
      ) STRICT;
      -- R33-3: the R32-2 status copy is gone; status reads the generation's own checkpoint.
      DROP TABLE IF EXISTS generation_prefix;
      ${copyMode ? 'COMMIT;' : ''}
    `);
    const adapter = policy.adapter ?? 'sqlcipher';
    catalog.prepare('INSERT OR IGNORE INTO catalog (singleton, vault_id, adapter) VALUES (1, ?, ?)')
      .run(vaultId, adapter);
    syncDirectory(directory);
    const state = readCatalog(catalog);
    if (state.vault_id !== vaultId || state.adapter !== adapter) {
      throw new IndexError('CONFIG', 'Index directory belongs to a different vault or adapter.');
    }
    const keyring = join(vault, 'keyring', 'keyring.json');
    const indexKeyring = opts.secondCopy === undefined ? keyring : resolve(opts.secondCopy.indexKeyring);
    return work({ directory, vault, vaultId, keyring, indexKeyring, policy, catalog, options: opts, credential,
      indexCredential: store.indexCredential ?? credential,
      ...(store.copyKeyring === undefined ? {} : { copyKeyring: store.copyKeyring }) });
  } finally {
    catalog.close();
  }
}

function indexPath(ctx: Context, id: string): string {
  return join(ctx.directory, `generation-${id}.sqlite`);
}

function removeFile(path: string): void {
  try {
    unlinkSync(path);
  } catch (error) {
    if ((error as { code?: string }).code !== 'ENOENT') throw error;
  }
}

function syncPath(path: string, mode: 'r' | 'r+'): void {
  const fd = openSync(path, mode);
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function syncDirectory(path: string): void {
  // Node cannot open a directory as an ordinary file descriptor on Windows.
  if (platform !== 'win32') syncPath(path, 'r');
}

function removeGeneration(ctx: Context, id: string): void {
  const path = indexPath(ctx, id);
  for (const suffix of ['-journal', '-wal', '-shm', '']) removeFile(path + suffix);
  syncDirectory(ctx.directory);
}

function retirePending(ctx: Context): void {
  const { retiring } = readCatalog(ctx.catalog);
  if (!retiring) return;
  retireIndexKey(indexKeyringPath(ctx, 'retire'), ctx.vaultId, ctx.indexCredential, retiring);
  removeGeneration(ctx, retiring);
  ctx.catalog.prepare('DELETE FROM generation_evidence WHERE generation=?').run(retiring);
  ctx.catalog.prepare('DELETE FROM generation_checkpoint WHERE generation=?').run(retiring);
  ctx.catalog.exec('UPDATE catalog SET retiring=NULL WHERE singleton=1');
}

// Catalog stamps bind staged progress to an append-only replay boundary, the
// relevant keyring entries and the deriver. Index-only key updates do not move it.
function policyHash(bytes: Buffer): string {
  const ring = JSON.parse(bytes.toString()) as {
    keys: { kind: string }[]; master: unknown; kdf: unknown;
  };
  return hash(JSON.stringify([ring.kdf, ring.master,
    ring.keys.filter(entry => entry.kind !== 'index')]));
}

/**
 * R31-1, R32-1 (A-49): the exact vault prefix a generation's projection covers: the sealed chain position (its manifest
 * hash binds every sealed byte), per open stream its segment, name, authenticated byte count and the SHA-256 of those
 * bytes, and the vault's last event sequence. R32-1: the record lives in the generation's own `meta` table
 * (`INDEXED_VAULT_META`), written in the SAME SQLite transaction as the projection progress (rebuild and every
 * incremental checkpoint), so no projection cursor is ever trusted without the prefix it was computed against.
 */
interface IndexedPrefix {
  sealed: { segment: number; hash: string; lastEventSequence: number };
  open: { segment: number; name: string; bytes: number; sha256: string }[];
  lastEventSequence: number;
  /** R32-3: the non-index key IDs already destroyed when the capture this projection state came from was taken. */
  destroyedKeys: string[];
}

/**
 * R31-1: version tag of the catalog stamp. Version 2 binds the open streams' contents (SHA-256), so a stamp written
 * before it never matches and every older generation is rebuilt once (it has no recorded prefix either).
 */
const STAMP_VERSION = 'foundry-index-stamp/2';
const HEX64 = /^[0-9a-f]{64}$/u;
const KEY_ID = /^[0-9a-f]{32}$/u;

function isSafeCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

/** R32-1: the record in `text`, or undefined when it is missing or malformed (nothing is proven then: rebuild). */
function parseIndexed(text: unknown): IndexedPrefix | undefined {
  if (typeof text !== 'string') return undefined;
  let prefix: IndexedPrefix;
  try {
    prefix = JSON.parse(text) as IndexedPrefix;
  } catch {
    return undefined;
  }
  const valid = prefix !== null && typeof prefix === 'object' && prefix.sealed !== null && typeof prefix.sealed === 'object'
    && isSafeCount(prefix.sealed.segment) && typeof prefix.sealed.hash === 'string' && HEX64.test(prefix.sealed.hash)
    && isSafeCount(prefix.sealed.lastEventSequence) && isSafeCount(prefix.lastEventSequence) && Array.isArray(prefix.open)
    && Array.isArray(prefix.destroyedKeys) && prefix.destroyedKeys.every(id => typeof id === 'string' && KEY_ID.test(id))
    && prefix.open.every(stream => stream !== null && typeof stream === 'object' && isSafeCount(stream.segment)
      && typeof stream.name === 'string' && isSafeCount(stream.bytes) && stream.bytes > 0
      && typeof stream.sha256 === 'string' && HEX64.test(stream.sha256));
  return valid ? prefix : undefined;
}

type Ring = ReturnType<typeof decodeKeyring>;
type Replay = ReturnType<typeof openVaultReplay>;

/**
 * R32-1: the indexed-vault record of generation `id`, through a read-only connection (it writes no data and runs no
 * recovery). Undefined when it cannot be read for ANY reason (no generation, its key not active, an older schema, no
 * or a malformed record): the proof then fails, and a writer rebuilds while a status reports "index must be rebuilt".
 */
function readIndexed(directory: string, policy: IndexPolicy, ring: Ring, id: string | null): IndexedPrefix | undefined {
  if (id === null) return undefined;
  const entry = ring.keyring.keys.find(key => key.key_id === id);
  if (entry?.kind !== 'index' || entry.state !== 'active') return undefined;
  const key = policy.adapter === 'plain' ? undefined : ring.keys.get(id);
  let db: SqlDriver | undefined;
  try {
    db = openSqlDriver(join(directory, `generation-${id}.sqlite`), { ...policy, key, readOnly: true });
    assertSchema(db);
    return parseIndexed(db.prepare('SELECT value FROM meta WHERE key=?').get(INDEXED_VAULT_META)?.value);
  } catch {
    return undefined;
  } finally {
    db?.close();
  }
}

/** The open-stream byte counts of `indexed`, for the capture to digest in its own scan (no second read). */
function prefixesOf(indexed: IndexedPrefix | undefined): Map<string, number> {
  return new Map((indexed?.open ?? []).map(stream => [`${stream.segment}/${stream.name}`, stream.bytes]));
}

/** R32-1, R32-3: the record of what a capture covers, as stored in a generation's `meta` table. */
function indexedRecord(input: Capture): string {
  const { sealed, openStreams, lastEventSequence } = input.replay.boundary;
  const record: IndexedPrefix = {
    sealed: { segment: sealed.segment, hash: sealed.hash, lastEventSequence: sealed.lastEventSequence },
    open: openStreams.map(({ segment, name, bytes, sha256 }) => ({ segment, name, bytes, sha256 })),
    lastEventSequence,
    destroyedKeys: [...input.destroyedKeys],
  };
  return JSON.stringify(record);
}

/**
 * R31-1, R32-1 (A-49): THE proof that the current vault EXTENDS the exact prefix a generation's projection covers (the
 * one predicate for the incremental update, search, the importer's item-key and tombstone lookup, the step-3 done check
 * of an erasure and a redaction, and both read-only status paths). The vault's last event is not before the recorded
 * one (a restored shorter history fails here and is rebuilt). The sealed chain is the same or longer, with the
 * recorded chain position on it (manifest hash at that segment). Every recorded open stream still holds at least its
 * recorded bytes with an equal SHA-256 of that prefix, either still open or sealed since into `segments/<its segment>/`
 * (then the digest is of the manifest-verified sealed file). No readable record proves nothing: false. False means a
 * full rebuild, never an incremental update and never "done": an incremental update applies events by sequence number,
 * and two histories ending at the same sequence would apply nothing.
 */
function provenBy(indexed: IndexedPrefix | undefined, replay: Replay, destroyedKeys: readonly string[]): boolean {
  if (indexed === undefined) return false;
  // R32-3, R33-4: a non-index key destroyed since the checkpoint's capture (erase step 2 after a rebuild or refresh in
  // the step-1 window) fails the proof, so rows written while that key was live (a custom collection name) can never
  // be certified: the writers rebuild, and both status paths report "index must be rebuilt".
  const recordedDestroyed = new Set(indexed.destroyedKeys);
  if (!destroyedKeys.every(id => recordedDestroyed.has(id))) return false;
  if (replay.boundary.lastEventSequence < indexed.lastEventSequence) return false;
  if (replay.chain[indexed.sealed.segment] !== indexed.sealed.hash) return false;
  if (replay.boundary.sealed.segment < indexed.sealed.segment) return false;
  return indexed.open.every(stream => stream.segment <= replay.boundary.openSegment
    && replay.prefixDigests.get(`${stream.segment}/${stream.name}`) === stream.sha256);
}

function capture(ctx: Context) {
  // P-4a fix r1 (B6): a second-copy read uses its snapshot and never reads the copy's keyring file.
  const raw = ctx.copyKeyring ?? readFileSync(ctx.keyring);
  const ring = decodeKeyring(raw, ctx.credential, ctx.vaultId);
  // P-4a: the index keys live in `indexRing`: the same ring by default, the throwaway keyring for a second copy.
  let indexRing: Ring = ring;
  let replay: Replay | undefined;
  try {
    const secondCopy = ctx.options.secondCopy;
    if (secondCopy !== undefined) indexRing = decodeKeyring(readFileSync(ctx.indexKeyring), ctx.indexCredential, ctx.vaultId);
    const state = readCatalog(ctx.catalog);
    // R34-1: never reached with an older keyring (`refuseOlderKeyring` runs first); kept as the last line of defence.
    if (ring.keyring.version < state.keyring_floor) throw olderKeyring();
    // R31-1, R32-1: the capture also digests the prefix the published generation's projection covers (its own record,
    // same pass, no second read).
    const indexed = readIndexed(ctx.directory, ctx.policy, indexRing, state.active);
    replay = openVaultReplay(ctx.vault, ctx.credential, ctx.options.verify, secondCopy === undefined
      ? { prefixes: prefixesOf(indexed) }
      : { prefixes: prefixesOf(indexed), secondCopy: { ...secondCopy.read, keyring: raw } });
    if (ctx.copyKeyring === undefined && hash(raw) !== hash(readFileSync(ctx.keyring))) {
      throw new IndexError('PROJECTION', 'Vault keys changed during replay capture. Retry the index update.');
    }
    const policy = policyHash(raw);
    const stamp = hash(JSON.stringify([STAMP_VERSION, replay.boundary, policy]));
    // R26-3: the non-index keys already destroyed when this capture (and a build from it) started.
    const destroyedKeys = ring.keyring.keys.filter(entry => entry.kind !== 'index' && entry.state === 'destroyed')
      .map(entry => entry.key_id).sort();
    // A-50, A-53: the codec's `tombstoneKey` is the only derivation of the tombstone key (from the keyring's signing
    // seed). The returned Buffer (a Uint8Array) is kept as it is, with no copy, and zeroed in `close`.
    const tombstone = tombstoneKey(ring);
    return {
      replay, ring, indexRing, stamp, tombstone, destroyedKeys, indexed,
      checkKeys() {
        if (ctx.copyKeyring === undefined && policyHash(readFileSync(ctx.keyring)) !== policy) {
          throw new IndexError('PROJECTION', 'Vault erasure or key rotation changed during indexing. Retry.');
        }
      },
      close() {
        tombstone.fill(0);
        replay?.close();
        for (const key of ring.keys.values()) key.fill(0);
        if (indexRing !== ring) for (const key of indexRing.keys.values()) key.fill(0);
      },
    };
  } catch (error) {
    replay?.close();
    for (const key of ring.keys.values()) key.fill(0);
    if (indexRing !== ring) for (const key of indexRing.keys.values()) key.fill(0);
    throw error;
  } finally {
    ring.masterKey.fill(0);
    ring.labels.clear();
    if (indexRing !== ring) indexRing.masterKey.fill(0);
  }
}

type Capture = ReturnType<typeof capture>;

/**
 * R31-1, R32-1, R32-3, R33-4: the proof for a capture under the index writer lock. The same predicate (`provenBy`:
 * prefix AND destroyed keys) is what both read-only status paths run (`readProvenIndexGeneration`).
 */
function vaultExtendsIndexed(input: Capture): boolean {
  return provenBy(input.indexed, input.replay, input.destroyedKeys);
}

function openPublished(ctx: Context, input: Capture, id: string): SqlDriver {
  const entry = input.indexRing.keyring.keys.find(key => key.key_id === id);
  if (entry?.kind !== 'index' || entry.state !== 'active') {
    throw new IndexError('KEY', 'The published index generation key is unavailable. Rebuild the working index.');
  }
  const key = ctx.policy.adapter === 'plain' ? undefined : input.indexRing.keys.get(id);
  const db = openSqlDriver(indexPath(ctx, id), { ...ctx.policy, key });
  try {
    assertSchema(db);
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

/** R32-1: true when the lookup wrote item keys after the generation's last checkpoint. */
function hasPendingKeys(db: SqlDriver): boolean {
  return db.prepare('SELECT 1 FROM item_keys_pending LIMIT 1').get() !== undefined;
}

function hasCheckpointDigest(ctx: Context, id: string): boolean {
  return ctx.catalog.prepare('SELECT 1 FROM generation_checkpoint WHERE generation=?').get(id) !== undefined;
}

/**
 * R34-4, R35-2: store the digest of generation `id`'s checkpoint record when the catalog has none (a catalog written
 * before R34-4). Callers run it only right after `vaultExtendsIndexed` proved that record.
 */
function storeMissingCheckpointDigest(ctx: Context, id: string, db: SqlDriver): void {
  if (hasCheckpointDigest(ctx, id)) return;
  const stored = db.prepare('SELECT value FROM meta WHERE key=?').get(INDEXED_VAULT_META)?.value;
  if (typeof stored === 'string') ctx.catalog.prepare('INSERT INTO generation_checkpoint VALUES (?, ?)').run(id, hash(stored));
}

function published<T>(ctx: Context, input: Capture, id: string, work: (db: SqlDriver) => T): T {
  const db = openPublished(ctx, input, id);
  try {
    return work(db);
  } finally {
    db.close();
  }
}

function rebuildLocked(ctx: Context, input: Capture, hiddenChanged = false): ProjectionResult {
  const version = validateVersion(ctx.options.projection ?? {});
  const state = readCatalog(ctx.catalog);
  // R32-1: no "vault older than the index" error here: a rebuild starts a new generation from this vault (a staged one
  // resumes only with the same stamp), so a restored shorter history is simply rebuilt.
  let id = state.staged;
  let discarded: string | null = null;
  const stagedKey = input.indexRing.keyring.keys.find(key => key.key_id === id);
  if (id && (state.staged_snapshot !== input.stamp || state.staged_version !== version ||
      (stagedKey ? stagedKey.state !== 'active' : existsSync(indexPath(ctx, id))))) {
    // R26-2 (finding 9): the files go first (deleted, folder synced), so a stop after the catalog entry is cleared
    // cannot strand them. Then the key is retired (a repeat retire is a no-op), then the entry is cleared.
    removeGeneration(ctx, id);
    ctx.options.staleCheckpoint?.('files-removed');
    // If the process stopped before staging a key, no entry exists to retire.
    if (stagedKey) retireIndexKey(indexKeyringPath(ctx, 'retire'), ctx.vaultId, ctx.indexCredential, id);
    // R27-5: also delete any evidence row of the stale generation.
    ctx.catalog.prepare('DELETE FROM generation_evidence WHERE generation=?').run(id);
    ctx.catalog.prepare('DELETE FROM generation_checkpoint WHERE generation=?').run(id);
    ctx.catalog.exec('UPDATE catalog SET staged=NULL, staged_snapshot=NULL, staged_version=NULL WHERE singleton=1');
    ctx.options.staleCheckpoint?.('pointer-cleared');
    discarded = id;
    id = null;
  }
  // A5: a restored vault may arrive before its index. Without a published catalog generation, any active index
  // key not owned by this catalog's staged generation is an orphan. This also covers the staged restore itself.
  // Retire before allocating another key, so a stop anywhere here is retryable even without the restore marker.
  // A catalog that names a published generation retains the existing rekeyAll spare-key reuse rule.
  if (state.active === null && ctx.options.secondCopy === undefined) {
    for (const key of input.indexRing.keyring.keys) {
      if (key.kind === 'index' && key.state === 'active' && key.key_id !== id && key.key_id !== discarded) {
        retireIndexKey(indexKeyringPath(ctx, 'retire'), ctx.vaultId, ctx.indexCredential, key.key_id);
      }
    }
  }
  if (!id) {
    // P-2c1b: after rekeyAll the catalog still names the old generation whose index key is destroyed, and
    // the keyring holds exactly one new active index key. Reuse that id so stageIndexKey unwraps it instead
    // of appending a second active key (generationCovers would stay false). `input.ring` is the capture from
    // before this call retired a stale staged key, so that id must not be reused (staging a destroyed id is KEY).
    const indexKeys = input.indexRing.keyring.keys.filter(key => key.kind === 'index');
    const catalogLive = indexKeys.some(key => key.key_id === state.active && key.state === 'active');
    const spare = indexKeys.filter(key => key.state === 'active'
      && key.key_id !== state.retiring && key.key_id !== discarded);
    id = state.active !== null && !catalogLive && spare.length === 1 ? spare[0]!.key_id : randomBytes(16).toString('hex');
    ctx.catalog.prepare('UPDATE catalog SET staged=?, staged_snapshot=?, staged_version=? WHERE singleton=1')
      .run(id, input.stamp, version);
  }
  const path = indexPath(ctx, id);
  const record = indexedRecord(input);
  const key = stageIndexKey(indexKeyringPath(ctx, 'stage'), ctx.vaultId, ctx.indexCredential, id);
  let result: ProjectionResult;
  try {
    const stagedFile = lstatSync(path, { throwIfNoEntry: false });
    const empty = stagedFile?.isFile() && stagedFile.size === 0;
    if (empty) removeGeneration(ctx, id);
    const open = (create: boolean) => openSqlDriver(path, { ...ctx.policy,
      key: ctx.policy.adapter === 'plain' ? undefined : key, create });
    let db: SqlDriver | undefined = open(!stagedFile || !!empty);
    try {
      try {
        initializeSchema(db);
      } catch (error) {
        // A staged generation left by an older schema cannot resume: start this generation again.
        if (!(error instanceof OutdatedSchemaError)) throw error;
        const stale: SqlDriver = db;
        db = undefined;
        stale.close();
        removeGeneration(ctx, id);
        db = open(true);
        initializeSchema(db);
      }
      result = applyRebuild(db, input.replay, ctx.options.projection, input.tombstone, new Set(input.destroyedKeys), record);
      const checkpoint = db.prepare('PRAGMA wal_checkpoint(TRUNCATE)').get();
      if (checkpoint?.busy !== 0) throw new IndexError('PROJECTION', 'Could not checkpoint the rebuilt index.');
    } finally {
      db?.close();
    }
  } finally {
    key.fill(0);
  }
  syncPath(path, 'r+');
  syncDirectory(ctx.directory);
  input.checkKeys();
  // R26-3: record, before publishing, which keys were destroyed when this generation's build started.
  // R27-5: the evidence row and the publication are written in the same catalog transaction.
  transaction(ctx.catalog, () => {
    ctx.catalog.prepare('INSERT OR REPLACE INTO generation_evidence VALUES (?, ?)')
      .run(id, JSON.stringify(input.destroyedKeys));
    ctx.catalog.prepare('INSERT OR REPLACE INTO generation_checkpoint VALUES (?, ?)').run(id, hash(record));
    ctx.catalog.prepare(`
      UPDATE catalog SET active=?, snapshot=?, last_seq=?, retiring=active,
        staged=NULL, staged_snapshot=NULL, staged_version=NULL, keyring_floor=? WHERE singleton=1
    `).run(id, input.stamp, result.lastEventSeq, input.ring.keyring.version);
  });
  input.close();
  ctx.options.afterPublish?.();
  retirePending(ctx);
  return { ...result, hiddenChanged };
}

function updateLocked(ctx: Context, input: Capture): ProjectionResult {
  const { active, staged, snapshot, last_seq: last } = readCatalog(ctx.catalog);
  if (staged || !active) return rebuildLocked(ctx, input);
  // R31-1, R32-1: a vault that does not provably extend the prefix the generation's projection covers is rebuilt,
  // never updated incrementally and never an error (a restored shorter or different history included).
  if (!vaultExtendsIndexed(input)) return rebuildLocked(ctx, input);

  let hiddenChanged = false;
  try {
    return published(ctx, input, active, db => {
      const version = validateVersion(ctx.options.projection ?? {});
      const current = db.prepare("SELECT deriver_version, last_event_seq FROM projection_state WHERE projection='complete'").get();
      if (current?.deriver_version !== version) throw requiresRebuild;
      // R32-1: keys an import wrote ahead of the checkpoint are reconciled by the incremental pass, never kept by
      // this shortcut (a restored exact pre-import history has the same stamp).
      if (snapshot === input.stamp && current.last_event_seq === last && !hasPendingKeys(db)) {
        input.checkKeys();
        // R34-4: a catalog written before the checkpoint digest existed gets it here (the record was just proven).
        storeMissingCheckpointDigest(ctx, active, db);
        return { lastEventSeq: last, skipped: input.replay.skipped, hiddenChanged: false };
      }
      const record = indexedRecord(input);
      const result = applyIncremental(db, input.replay, ctx.options.projection, input.tombstone, changed => {
        hiddenChanged = changed;
        if (changed) throw requiresRebuild;
      }, input.checkKeys, new Set(input.destroyedKeys), record);
      ctx.options.afterProjectionCommit?.();
      // R33-3: a stop before this commit leaves the generation's checkpoint ahead of the catalog's `last_seq`: a status
      // then fails closed (the checkpoint is not the catalog's), and the next update proves the checkpoint and commits.
      transaction(ctx.catalog, () => {
        ctx.catalog.prepare('UPDATE catalog SET snapshot=?, last_seq=?, keyring_floor=? WHERE singleton=1')
          .run(input.stamp, result.lastEventSeq, input.ring.keyring.version);
        ctx.catalog.prepare('INSERT OR REPLACE INTO generation_checkpoint VALUES (?, ?)').run(active, hash(record));
      });
      return result;
    });
  } catch (error) {
    // An active generation at an older schema version is replaced by a new generation.
    if (error !== requiresRebuild && !(error instanceof OutdatedSchemaError)) throw error;
    return rebuildLocked(ctx, input, hiddenChanged);
  }
}

function withCapture<T>(opts: IndexStoreOptions, work: (ctx: Context, input: Capture) => T): T {
  return withCatalog(opts, ctx => {
    retirePending(ctx);
    const input = capture(ctx);
    try {
      return work(ctx, input);
    } finally {
      input.close();
    }
  });
}

/** The published state of an index folder's generation catalog (opaque key IDs and the replay stamp's last event). */
export interface IndexGeneration {
  active: string | null;
  staged: string | null;
  retiring: string | null;
  lastSeq: number;
  /**
   * R26-3: the non-index key IDs that were destroyed when the active generation's build started (sorted). Null when the
   * catalog holds no record for it (no active generation, or a catalog written before the record existed).
   */
  destroyedKeys: readonly string[] | null;
}

function evidenceOf(catalog: SqlDriver, active: string | null): readonly string[] | null {
  if (active === null) return null;
  if (!catalog.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='generation_evidence'").get()) return null;
  const row = catalog.prepare('SELECT destroyed_keys FROM generation_evidence WHERE generation=?').get(active);
  if (row === undefined) return null;
  const ids = JSON.parse(String(row.destroyed_keys)) as unknown;
  if (!Array.isArray(ids) || !ids.every(id => typeof id === 'string' && /^[0-9a-f]{32}$/u.test(id))) {
    throw new IndexError('FORMAT', 'The index generation catalog contains an invalid key record.');
  }
  return ids as string[];
}

function generationOf(state: Catalog, catalog: SqlDriver): IndexGeneration {
  return {
    active: state.active, staged: state.staged, retiring: state.retiring, lastSeq: state.last_seq,
    destroyedKeys: evidenceOf(catalog, state.active),
  };
}

/** SQLITE_READONLY_ROLLBACK: a read-only connection met a hot journal that only a writer may roll back. */
const READONLY_ROLLBACK = 776;

/**
 * A-48 (P-2a): read the generation catalog of `directory` read-only, without a key and without the writer lock, for
 * `foundry erase status`. Undefined when the folder or its catalog does not exist yet. A catalog of another vault is
 * CONFIG. R26-2: it never recovers or writes anything. A rollback journal beside the catalog (a writer stopped inside a
 * catalog transaction) gives `'recovery-needed'`: only the index writer may roll it back (`rebuildIndexUnlessCurrent`).
 */
export function readIndexGeneration(directory: string, vaultId: string): IndexGeneration | 'recovery-needed' | undefined {
  const path = join(resolve(directory), 'generations.sqlite');
  if (!existsSync(path)) return undefined;
  const journal = lstatSync(`${path}-journal`, { throwIfNoEntry: false });
  if (journal !== undefined && (!journal.isFile() || journal.size > 0)) return 'recovery-needed';
  const catalog = new DatabaseSync(path, { readOnly: true, timeout: 5000 });
  try {
    if (!catalog.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='catalog'").get()) return undefined;
    const row = catalog.prepare('SELECT 1 FROM catalog WHERE singleton=1').get();
    if (!row) return undefined;
    const state = readCatalog(catalog);
    if (state.vault_id !== vaultId) throw new IndexError('CONFIG', 'Index directory belongs to a different vault or adapter.');
    return generationOf(state, catalog);
  } catch (error) {
    if ((error as { errcode?: unknown }).errcode === READONLY_ROLLBACK) return 'recovery-needed';
    throw error;
  } finally {
    catalog.close();
  }
}

/** The published generation of a read-only status, with the result of the R31-1/R32-1 proof (R32-2). */
export interface ProvenIndexGeneration extends IndexGeneration {
  /**
   * R32-2: false when the vault does not provably extend the prefix the active generation's projection covers (or no
   * record of it is readable, or the last incremental checkpoint stopped before its catalog commit). A status then
   * reports step 3 as "not yet (index must be rebuilt)", never done.
   */
  readonly proven: boolean;
}

/**
 * R32-2, R33-3 (A-49): `readIndexGeneration` plus the proof, read-only, for `foundry erase status` and `foundry redact
 * status`. It writes nothing in the home and recovers nothing: the catalog is opened read-only (a hot journal gives
 * `'recovery-needed'`) and the vault is read through the read-only replay. The record it proves is the active
 * generation's OWN checkpoint (`meta` row `indexed_vault`, committed with the projection progress), read from a
 * snapshot copy of the generation file in a private OS temporary folder (`readGenerationSnapshot`), never from the
 * home. The checkpoint must also be the catalog's: the same last event sequence and the same destroyed-key set as the
 * catalog's publication evidence, so a missing, unreadable or foreign generation file fails closed (proven: false).
 */
export function readProvenIndexGeneration(options: IndexStoreOptions): ProvenIndexGeneration | 'recovery-needed' | undefined {
  refuseSecondCopy(options);
  const directory = resolve(options.directory);
  const vault = resolve(options.vaultDirectory);
  const policy = options.policy ?? {};
  assertIndexPolicy(directory, policy);
  const { vault_id: vaultId } = decodeVaultMetadata(readFileSync(join(vault, 'VAULT.json')));
  // R34-2: a fingerprint of everything status reads, taken at its start and again at its end; a writer that ran in
  // between (status takes no lock) makes the answer not done.
  const start = statusFingerprint(directory, vault, vaultId);
  const generation = readIndexGeneration(directory, vaultId);
  if (generation === undefined || generation === 'recovery-needed') return generation;
  if (generation.active === null || generation.destroyedKeys === null) return { ...generation, proven: false };
  const floor = keyringFloor(directory);
  const answer = withUnlock({ directory, vault, vaultId, policy }, options, credential =>
    provenNow(directory, vault, vaultId, policy, options, credential, generation, floor));
  return statusFingerprint(directory, vault, vaultId) === start ? answer : { ...generation, proven: false };
}

function provenNow(
  directory: string, vault: string, vaultId: string, policy: IndexPolicy, options: IndexStoreOptions, credential: Unlock,
  generation: IndexGeneration, floor: number,
): ProvenIndexGeneration {
  const { active, lastSeq, destroyedKeys: evidence } = generation;
  if (active === null || evidence === null) return { ...generation, proven: false };
  const ring = decodeKeyring(readFileSync(join(vault, 'keyring', 'keyring.json')), credential, vaultId);
  options.afterStatusFirstRead?.();
  let recorded: IndexedPrefix | undefined;
  let destroyedKeys: string[];
  try {
    // R33-4: the current keyring's destroyed non-index keys, for the writers' destroyed-key condition.
    destroyedKeys = ring.keyring.keys.filter(entry => entry.kind !== 'index' && entry.state === 'destroyed')
      .map(entry => entry.key_id);
    // R34-1: a keyring older than the one the index last saw is never reconciled; status reports not done.
    recorded = ring.keyring.version < floor ? undefined : readGenerationSnapshot(directory, vault, policy, options, ring, active);
  } finally {
    ring.masterKey.fill(0);
    for (const key of ring.keys.values()) key.fill(0);
    ring.labels.clear();
  }
  if (recorded === undefined || recorded.lastEventSequence !== lastSeq
    || !sameKeys(recorded.destroyedKeys, evidence)) return { ...generation, proven: false };
  const replay = openVaultReplay(vault, credential, options.verify, { prefixes: prefixesOf(recorded) });
  try {
    return { ...generation, proven: provenBy(recorded, replay, destroyedKeys) };
  } finally {
    replay.close();
  }
}

/**
 * R34-2: the status fingerprint: the keyring file's digest, the catalog's last event sequence and active generation,
 * and the vault tail position (the sealed head file's digest and every open stream file's name and size). Read-only.
 */
function statusFingerprint(directory: string, vault: string, vaultId: string): string {
  const generation = readIndexGeneration(directory, vaultId);
  const catalog = typeof generation === 'object' ? [generation.active, generation.lastSeq] : [String(generation)];
  const head = join(vault, 'HEAD.json');
  const open = join(vault, 'open');
  return hash(JSON.stringify([
    hash(readFileSync(join(vault, 'keyring', 'keyring.json'))),
    catalog,
    existsSync(head) ? hash(readFileSync(head)) : null,
    existsSync(open) ? readdirSync(open).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).map(name => [name, lstatSync(join(open, name)).size]) : null,
  ]));
}

/** R33-1, R34-1: the catalog's keyring floor (the keyring version the index last saw), read-only; 0 when unknown. */
function keyringFloor(directory: string): number {
  const catalog = new DatabaseSync(join(directory, 'generations.sqlite'), { readOnly: true, timeout: 5000 });
  try {
    if (!catalog.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='catalog'").get()) return 0;
    return Number(catalog.prepare('SELECT keyring_floor FROM catalog WHERE singleton=1').get()?.keyring_floor ?? 0);
  } finally {
    catalog.close();
  }
}

function sameKeys(a: readonly string[], b: readonly string[]): boolean {
  const cmp = (x: string, y: string) => (x < y ? -1 : x > y ? 1 : 0);
  const left = [...a].sort(cmp);
  const right = [...b].sort(cmp);
  return left.length === right.length && left.every((id, i) => id === right[i]);
}

/**
 * R33-3 (option b): the indexed-vault record of generation `id` WITHOUT opening any file of the home for writing. A
 * read-only SQLite open of a WAL database creates `-wal`/`-shm` side files beside it, and this driver rejects URI
 * filenames (`immutable`), so the generation file is copied into a new private folder under the OS temporary
 * directory and opened there; the copy and every side file are then overwritten with zeros and removed. Undefined
 * (fail closed) when the generation's key is not active, the file is missing, it holds committed WAL frames not yet in
 * the main file, it changed while it was copied, or its record is unreadable or malformed.
 */
function readGenerationSnapshot(
  directory: string, vault: string, policy: IndexPolicy, options: IndexStoreOptions, ring: Ring, id: string,
): IndexedPrefix | undefined {
  const entry = ring.keyring.keys.find(key => key.key_id === id);
  if (entry?.kind !== 'index' || entry.state !== 'active') return undefined;
  const path = join(directory, `generation-${id}.sqlite`);
  const walOf = () => lstatSync(`${path}-wal`, { throwIfNoEntry: false });
  const before = lstatSync(path, { throwIfNoEntry: false });
  const walBefore = walOf();
  if (before === undefined || !before.isFile()
    || (walBefore !== undefined && (!walBefore.isFile() || walBefore.size > 0))) return undefined;
  const { size, mtimeMs } = before;
  // R34-3 (c): the caller's folder, or a new one under the OS temporary directory only when that directory (resolved)
  // lies outside the index and vault directories; otherwise not done, nothing created.
  const owned = options.statusScratch === undefined;
  if (options.statusScratch === null) return undefined;
  if (owned && (inside(directory, tmpdir()) || inside(vault, tmpdir()))) return undefined;
  const folder = options.statusScratch ?? mkdtempSync(join(tmpdir(), 'foundry-status-'));
  const copy = join(folder, 'generation.sqlite');
  let recorded: IndexedPrefix | undefined;
  try {
    recorded = readCopy();
  } catch {
    recorded = undefined;
  }
  // R34-3 (b): every file is attempted even when one wipe fails, and then the folder when status created it; a failed
  // cleanup makes the answer not done.
  let cleaned = true;
  try {
    attemptAll(['', '-wal', '-shm', '-journal'].map(suffix => () => wipeFile(copy + suffix, options.beforeStatusWipe)));
  } catch {
    cleaned = false;
  }
  if (owned) {
    try {
      rmSync(folder, { recursive: true, force: true });
    } catch {
      cleaned = false;
    }
  }
  return cleaned ? recorded : undefined;

  function readCopy(): IndexedPrefix | undefined {
    copyFileSync(path, copy);
    const after = lstatSync(path, { throwIfNoEntry: false });
    const walAfter = walOf();
    if (!after?.isFile() || after.size !== size || after.mtimeMs !== mtimeMs
      || (walAfter !== undefined && (!walAfter.isFile() || walAfter.size > 0))) return undefined;
    const key = policy.adapter === 'plain' ? undefined : ring.keys.get(id);
    let db: SqlDriver | undefined;
    try {
      db = openSqlDriver(copy, { ...policy, key, readOnly: true });
      assertSchema(db);
      const stored = db.prepare('SELECT value FROM meta WHERE key=?').get(INDEXED_VAULT_META)?.value;
      // R34-4: only the record whose digest the catalog stored for this generation is accepted.
      const expected = checkpointDigest(directory, id);
      if (typeof stored !== 'string' || expected === undefined || hash(stored) !== expected) return undefined;
      return parseIndexed(stored);
    } catch {
      return undefined;
    } finally {
      db?.close();
    }
  }
}

/** R34-4: the catalog's digest of generation `id`'s checkpoint record, read-only; undefined when none is stored. */
function checkpointDigest(directory: string, id: string): string | undefined {
  const catalog = new DatabaseSync(join(directory, 'generations.sqlite'), { readOnly: true, timeout: 5000 });
  try {
    if (!catalog.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='generation_checkpoint'").get()) return undefined;
    const digest = catalog.prepare('SELECT digest FROM generation_checkpoint WHERE generation=?').get(id)?.digest;
    return typeof digest === 'string' ? digest : undefined;
  } finally {
    catalog.close();
  }
}

/** R34-3 (c): whether `path` (resolved through links) is `root` or lies inside it (resolved through links too). */
function inside(root: string, path: string): boolean {
  const real = (value: string) => { try { return realpathSync(value); } catch { return resolve(value); } };
  const rel = relative(real(root), real(path));
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

/** Run every step; a failing step does not stop the later ones. The first failure is thrown at the end. */
function attemptAll(steps: readonly (() => void)[]): void {
  let first: unknown;
  let failed = false;
  for (const step of steps) {
    try {
      step();
    } catch (error) {
      if (!failed) first = error;
      failed = true;
    }
  }
  if (failed) throw first;
}

/**
 * R34-3 (a): the supervisor's cleanup of a status scratch folder: every file in it is overwritten with zeros and
 * removed (each attempted even when another fails), then the folder is removed. Missing: nothing to do.
 */
export function removeStatusScratch(folder: string): void {
  if (lstatSync(folder, { throwIfNoEntry: false }) === undefined) return;
  attemptAll([
    ...readdirSync(folder).map(name => () => wipeFile(join(folder, name))),
    () => rmSync(folder, { recursive: true, force: true }),
  ]);
}

/**
 * Overwrite a temporary file with zeros (1 MiB at a time, short writes continued), then remove it. Missing: nothing
 * to do. R34-3 (b): the file is removed even when its wipe fails.
 */
function wipeFile(path: string, beforeWipe?: (path: string) => void): void {
  const stat = lstatSync(path, { throwIfNoEntry: false });
  if (stat === undefined) return;
  try {
    beforeWipe?.(path);
    if (stat.isFile() && stat.size > 0) {
      const zeros = new Uint8Array(Math.min(stat.size, 1 << 20));
      const fd = openSync(path, 'r+');
      try {
        let offset = 0;
        while (offset < stat.size) {
          const written = writeSync(fd, zeros, 0, Math.min(zeros.length, stat.size - offset), offset);
          if (written <= 0) throw new IndexError('FORMAT', 'A temporary file could not be overwritten.');
          offset += written;
        }
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
    }
  } finally {
    rmSync(path, { force: true });
  }
}

/**
 * A-48, R26-2: an erasure's step 3. Under the index writer lock, with the catalog opened for writing (so SQLite first
 * rolls back a hot journal left by a stopped writer), `isCurrent` decides from the published generation whether step 3
 * is done. When it is not, the existing rebuild path builds and publishes a new generation (withdrawals first) and
 * retires the old index key. True when it rebuilt. `isCurrent` runs under the lock and must not take it again.
 */
export function rebuildIndexUnlessCurrent(
  options: IndexStoreOptions, isCurrent: (generation: IndexGeneration) => boolean,
): boolean {
  refuseSecondCopy(options);
  return withCatalog(options, ctx => {
    // R27-4: finish a pending retiring generation BEFORE evaluating the step-3 done check. A retry after a stop
    // between publication and retirement must finish retirement and then find the published generation current,
    // without building another generation.
    retirePending(ctx);
    const input = capture(ctx);
    try {
      // R31-1: step 3 is done only when the vault provably extends what the published generation indexed.
      const state = readCatalog(ctx.catalog);
      if (vaultExtendsIndexed(input) && isCurrent(generationOf(state, ctx.catalog))) {
        // R35-2: the record was just proven; a catalog written before R34-4 gets its digest here, so both statuses
        // can report done after this resume without a search.
        if (state.active !== null && !hasCheckpointDigest(ctx, state.active)) {
          const active = state.active;
          published(ctx, input, active, db => storeMissingCheckpointDigest(ctx, active, db));
        }
        return false;
      }
      rebuildLocked(ctx, input);
    } finally {
      input.close();
    }
    return true;
  });
}

/** P-4a (A-58): the `secondCopy` option is for `rebuildIndex` only; every other entry point refuses it. */
function refuseSecondCopy(options: IndexStoreOptions): void {
  if (options.secondCopy !== undefined) throw new IndexError('CONFIG', 'A second copy is read only by an index rebuild.');
}

export function updateIndex(options: IndexStoreOptions): ProjectionResult {
  refuseSecondCopy(options);
  return withCapture(options, updateLocked);
}

/** With the `secondCopy` option (P-4a) the result also carries the copy's `CopyReadReport` (counts only). */
export function rebuildIndex(options: IndexStoreOptions): RebuildResult {
  return withCapture(options, (ctx, input) => {
    const result = rebuildLocked(ctx, input);
    const copy = input.replay.copy;
    return copy === undefined ? result : { ...result, copy };
  });
}

/** Search only a current generation. Updating or rebuilding has a separate memory budget. */
export function searchIndex(options: IndexStoreOptions, query: string, filters?: SearchOptions) {
  refuseSecondCopy(options);
  return withCatalog(options, ctx => {
    const { active, snapshot, last_seq: last, staged, retiring } = readCatalog(ctx.catalog);
    const stale = () => new IndexError('PROJECTION', 'Working index is stale. Update or rebuild it before searching.');
    if (!active || staged || retiring) throw stale();
    // R34-4: a generation without its checkpoint digest (a catalog written before it) is brought up to date first.
    if (!hasCheckpointDigest(ctx, active)) throw stale();
    const input = capture(ctx);
    try {
      if (snapshot !== input.stamp || !vaultExtendsIndexed(input)) throw stale();
      return published(ctx, input, active, db => {
        const current = db.prepare("SELECT deriver_version, last_event_seq FROM projection_state WHERE projection='complete'").get();
        if (current?.deriver_version !== validateVersion(options.projection ?? {}) || current.last_event_seq !== last) {
          throw stale();
        }
        const hits = search(db, query, filters);
        input.checkKeys();
        return hits;
      });
    } finally {
      input.close();
    }
  });
}

/**
 * Structural mirror of the importers' `ItemKeyLookup` (this package does not depend on importers).
 * `close` must be called in `finally`.
 */
export interface IndexItemKeyLookup {
  has(itemKey: string): boolean;
  add(itemKey: string): void;
  close(): void;
  /**
   * A-49, R31-6: every redaction tombstone of the same current generation, read once when the lookup opens (the one
   * freshness check, `vaultExtendsIndexed` included). 32 bytes per tombstone; no vault scan of its own. R32-7: the
   * set given in `reuse` is returned as is when it was packed from this same current generation.
   */
  readonly tombstones: TombstoneSet;
}

/**
 * Opens a durable item-key lookup over the current working index generation (`item_keys` table), with the
 * generation's redaction tombstones (`tombstones`, A-49).
 *
 * - The index must be current: run `updateIndex` first. A stale or missing index is a PROJECTION error.
 * - Memory does not grow with the vault: every `has` is one primary-key lookup in the open index.
 * - `add` writes the key with `INSERT OR IGNORE` into the open generation's `item_keys_pending` (R32-1): it is
 *   ahead of the index checkpoint. The caller adds a key only after its event is durably in the vault; the next
 *   incremental checkpoint (which first proves the vault extends the indexed prefix) projects that event into
 *   `item_keys` and deletes every pending row, so a key of another (restored) history never survives, and a rebuild
 *   never has pending rows. The connection uses `synchronous = NORMAL`: a power loss can drop recent rows, never
 *   corrupt the file (projection progress is not moved by `add`).
 * - The writer lock is held until `close`. Close the lookup before the next update, rebuild or search.
 */
export function openItemKeyLookup(options: IndexStoreOptions, reuse?: { tombstones?: TombstoneSet }): IndexItemKeyLookup {
  refuseSecondCopy(options);
  const store = prepareStore(options);
  // The lookup uses the vault only while it opens, so the call's own session is disposed before it returns.
  return withUnlock(store, options, credential => {
    refuseOlderKeyring(store, credential);
    return openLookup(store, options, credential, reuse?.tombstones);
  });
}

/**
 * R34-1 (A-49): the dedicated refusal of a keyring OLDER than the one the index last saw (its version below the
 * catalog's keyring floor), for example a restored backup. The index never reconciles an older keyring (restoring one
 * is P-4's job). Read-only: the catalog is opened read-only and nothing is written. Every index writer path runs it
 * FIRST, before any key retirement, keyring write or catalog write; the CLI also runs it at the start of every command
 * that writes (search, import, redact, erase, index rebuild). No catalog yet: nothing to compare, no refusal.
 */
export function assertKeyringNotOlder(options: IndexStoreOptions): void {
  refuseSecondCopy(options);
  const directory = resolve(options.directory);
  const vault = resolve(options.vaultDirectory);
  const { vault_id: vaultId } = decodeVaultMetadata(readFileSync(join(vault, 'VAULT.json')));
  withUnlock({ directory, vault, vaultId, policy: options.policy ?? {} }, options, credential =>
    refuseOlderKeyring({ directory, vault, vaultId }, credential));
}

/**
 * P-4a fix r1 (B3): before any catalog recovery, retirement or staging, the throwaway keyring of a second-copy read
 * must open with the credential (MAC) and hold index keys only; a keyring with any collection, profile or signing
 * entry (a full keyring copy) is refused.
 */
function refuseNonIndexKeyring(store: Store, indexKeyring: string): void {
  const path = resolve(indexKeyring);
  if (insideCopy(store.vault, path)) throw new IndexError('CONFIG', 'A second copy needs its index keyring outside the copy.');
  // Fix r2 (M2): opened with this rebuild's ephemeral key, never the copy's credential.
  const ring = decodeKeyring(readFileSync(path), store.indexCredential!, store.vaultId);
  try {
    if (ring.keyring.keys.some(entry => entry.kind !== 'index')) {
      throw new IndexError('CONFIG', 'The index keyring of a second-copy read must hold index keys only.');
    }
  } finally {
    ring.masterKey.fill(0);
    for (const key of ring.keys.values()) key.fill(0);
    ring.labels.clear();
  }
}

/** P-4a fix r1 (B1, B2): every throwaway-keyring publish of a second-copy read refuses a path inside the copy first. */
function indexKeyringPath(ctx: Context, step: 'stage' | 'retire'): string {
  if (ctx.options.secondCopy !== undefined) ctx.options.indexKeyringCheckpoint?.(step);
  if (ctx.options.secondCopy !== undefined && insideCopy(ctx.vault, ctx.indexKeyring)) {
    throw new IndexError('CONFIG', 'A second copy needs its index keyring outside the copy.');
  }
  return ctx.indexKeyring;
}

function refuseOlderKeyring(store: { directory: string; vault: string; vaultId: string }, credential: Unlock): void {
  const catalogPath = join(store.directory, 'generations.sqlite');
  if (!existsSync(catalogPath)) return;
  // A stopped index writer can leave a hot rollback journal, which a read-only open cannot read (R26-2). Only then is
  // the catalog opened for writing, to roll the journal back to its committed state (the recovery every writer does
  // first) and read the floor; nothing else is written before the check.
  const journal = lstatSync(`${catalogPath}-journal`, { throwIfNoEntry: false });
  const floor = journal !== undefined && journal.size > 0 ? recoveredKeyringFloor(catalogPath) : keyringFloor(store.directory);
  const ring = decodeKeyring(readFileSync(join(store.vault, 'keyring', 'keyring.json')), credential,
    store.vaultId);
  try {
    if (ring.keyring.version < floor) throw olderKeyring();
  } finally {
    ring.masterKey.fill(0);
    for (const key of ring.keys.values()) key.fill(0);
    ring.labels.clear();
  }
}

/** R34-1: the keyring floor of a catalog with a hot journal: the open rolls the journal back, then reads. */
function recoveredKeyringFloor(catalogPath: string): number {
  const catalog = new DatabaseSync(catalogPath, { timeout: 5000 });
  try {
    if (!catalog.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='catalog'").get()) return 0;
    return Number(catalog.prepare('SELECT keyring_floor FROM catalog WHERE singleton=1').get()?.keyring_floor ?? 0);
  } finally {
    catalog.close();
  }
}

function olderKeyring(): IndexError {
  return new IndexError('KEYRING_OLDER', 'The vault keyring is older than the one this index last saw. Restore the current keyring.');
}

/**
 * The importer's freshness rule (V-7, A-36 (d); A-49 reuses it for the tombstone set): the published generation, open,
 * only when it is current (nothing staged or retiring, the replay stamp and the projection progress match the vault,
 * the keys unchanged). Otherwise PROJECTION: run `updateIndex` first. The caller holds the writer lock and closes it.
 */
function openCurrentGeneration(ctx: Context, options: IndexStoreOptions): SqlDriver {
  const { active, snapshot, last_seq: last, staged, retiring } = readCatalog(ctx.catalog);
  const stale = () => new IndexError('PROJECTION', 'Working index is stale. Update it before importing.');
  if (!active || staged || retiring) throw stale();
  const input = capture(ctx);
  try {
    if (snapshot !== input.stamp || !vaultExtendsIndexed(input)) throw stale();
    const opened = openPublished(ctx, input, active);
    try {
      // R32-1: keys written ahead of the last checkpoint must be reconciled by an update first.
      if (hasPendingKeys(opened)) throw stale();
      const current = opened.prepare("SELECT deriver_version, last_event_seq FROM projection_state WHERE projection='complete'").get();
      if (current?.deriver_version !== validateVersion(options.projection ?? {}) || current.last_event_seq !== last) {
        throw stale();
      }
      input.checkKeys();
      return opened;
    } catch (error) {
      opened.close();
      throw error;
    }
  } finally {
    input.close();
  }
}

/** A-49 (P-2b): the redaction tombstones of the current index generation, 32 bytes each in memory. */
export interface TombstoneSet {
  readonly size: number;
  /**
   * R32-7: the opaque ID of the generation the set was packed from. A later lookup of the same command reuses the set
   * while that generation is still the current one: an incremental update that changes any hidden row (tombstones are
   * hidden rows) throws to a rebuild, which publishes a new generation, so the same ID means the same tombstones.
   */
  readonly generation: string;
  /** True when `tombstone` (64 lowercase hex) is a recorded redaction tombstone. */
  has(tombstone: string): boolean;
}

const TOMBSTONE_HEX = /^[0-9a-f]{64}$/u;

/** 32 raw bytes of a 64-character lowercase hex tombstone, written at `offset`. */
function writeTombstone(hex: string, target: Uint8Array, offset: number): void {
  for (let i = 0; i < 32; i++) target[offset + i] = Number.parseInt(hex.slice(2 * i, 2 * i + 2), 16);
}

/**
 * R31-6: the tombstones of an open generation, packed straight from the rows (no intermediate array of hex strings).
 * Lowercase hex sorts in byte order, so `ORDER BY target` gives a binary-searchable array.
 */
function readTombstones(db: SqlDriver, generation: string): TombstoneSet {
  const count = Number(db.prepare("SELECT count(*) AS n FROM hidden WHERE scope='tombstone'").get()?.n ?? 0);
  const bytes = new Uint8Array(count * 32);
  let size = 0;
  for (const row of db.prepare("SELECT target FROM hidden WHERE scope='tombstone' ORDER BY target").iterate()) {
    const hex = row.target;
    if (size >= count || typeof hex !== 'string' || !TOMBSTONE_HEX.test(hex)) {
      throw new IndexError('FORMAT', 'The index holds an invalid tombstone.');
    }
    writeTombstone(hex, bytes, size++ * 32);
  }
  if (size !== count) throw new IndexError('FORMAT', 'The index holds an invalid tombstone.');
  const probe = new Uint8Array(32);
  const compare = (position: number): number => {
    for (let i = 0; i < 32; i++) {
      const difference = bytes[position * 32 + i]! - probe[i]!;
      if (difference !== 0) return difference;
    }
    return 0;
  };
  return {
    size,
    generation,
    has(tombstone) {
      if (typeof tombstone !== 'string' || !TOMBSTONE_HEX.test(tombstone)) return false;
      writeTombstone(tombstone, probe, 0);
      let low = 0;
      let high = size - 1;
      while (low <= high) {
        const middle = (low + high) >>> 1;
        const order = compare(middle);
        if (order === 0) return true;
        if (order < 0) low = middle + 1;
        else high = middle - 1;
      }
      return false;
    },
  };
}

function openLookup(
  store: Store, options: IndexStoreOptions, credential: Unlock, reuse: TombstoneSet | undefined,
): IndexItemKeyLookup {
  const lock = openWriterLock(store);
  let db: SqlDriver | undefined;
  let generation = '';
  let locked = false;
  try {
    lock.exec('BEGIN IMMEDIATE');
    locked = true;
    db = openCatalog(store, options, credential, ctx => {
      // Every lookup runs its own freshness check (a stale index is a PROJECTION error here).
      const opened = openCurrentGeneration(ctx, options);
      try {
        generation = readCatalog(ctx.catalog).active!;
        opened.exec('PRAGMA synchronous = NORMAL');
        return opened;
      } catch (error) {
        opened.close();
        throw error;
      }
    });
  } catch (error) {
    try {
      if (locked) lock.exec('ROLLBACK');
    } finally {
      lock.close();
    }
    throw error;
  }

  const index = db;
  let closed = false;
  const release = () => {
    if (closed) return;
    closed = true;
    try {
      index.close();
    } finally {
      try {
        lock.exec('COMMIT');
      } finally {
        lock.close();
      }
    }
  };
  let hasKey: SqlStatement;
  let addKey: SqlStatement;
  let tombstones: TombstoneSet;
  try {
    // R32-1: a key added now is ahead of the index checkpoint: it goes to `item_keys_pending`, which the next
    // incremental checkpoint reconciles (and a rebuild never has).
    hasKey = index.prepare(
      'SELECT 1 AS found FROM item_keys WHERE item_key = ? UNION ALL SELECT 1 FROM item_keys_pending WHERE item_key = ? LIMIT 1');
    addKey = index.prepare('INSERT OR IGNORE INTO item_keys_pending VALUES (?)');
    // R32-7: the set packed by an earlier lookup of the same command is reused while its generation is still current
    // (checked just above); otherwise it is packed again from this generation.
    tombstones = reuse?.generation === generation ? reuse : readTombstones(index, generation);
  } catch (error) {
    release();
    throw error;
  }
  const usable = (itemKey: unknown): string => {
    if (closed) throw new IndexError('CONFIG', 'The item-key lookup is closed.');
    // Same rule as the projection, so a rebuild reproduces every added row.
    if (typeof itemKey !== 'string' || itemKey.length !== 64) {
      throw new IndexError('PROJECTION', 'An item key must be a 64-character string.');
    }
    return itemKey;
  };
  return {
    has(itemKey) {
      const key = usable(itemKey);
      return hasKey.get(key, key) !== undefined;
    },
    add(itemKey) {
      addKey.run(usable(itemKey));
    },
    close: release,
    tombstones,
  };
}
