import { Buffer } from 'node:buffer';
import { createHmac } from 'node:crypto';
import {
  closeSync, fsyncSync, ftruncateSync, lstatSync, mkdirSync, openSync, readdirSync, rmdirSync, unlinkSync, writeSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { canonical, check, integer, sha256 } from './bytes.ts';
import { acquireWriterLock, renameWithRetry, syncDirectory } from './keyring-file.ts';
import { LockOrderError, rankedLock } from './lock-order.ts';
import { blobId, collectionIdKey } from './keyring.ts';
import { create } from './keys.ts';
import { decodeVaultMetadata, encodeManifest, signingPublicKey, streamOrdinal } from './manifest.ts';
import type { ChainPosition, Manifest } from './manifest.ts';
import { diskRecord, StreamScanner, streamFile } from './record-file.ts';
import type { UnlockedKeyring } from './record-file.ts';
import { encodeRecord, HEADER_BYTES, recordLength } from './record.ts';
import type { VaultRecordLocation } from './vault-reader.ts';
import {
  GENESIS, HEAD, HEAD_PENDING, headBytes, headMatches, LOCK, makeReadOnly, MANIFEST, MANIFEST_PENDING, metadata, OPEN_ARTIFACTS,
  publishHead, readHead, removePending, replaceHead, scanOpen, scanSealed, segmentName, SIGNATURE, SIGNATURE_PENDING,
  statIfPresent, streamNames, streamType, VAULT_METADATA, writePending,
} from './vault-directory.ts';

const FILE_CAP = 64 * 1024 * 1024;
const SEGMENT_CAP = 512 * 1024 * 1024;

type VaultIdentity = Pick<ReturnType<typeof create>, 'vaultId' | 'createdAt' | 'signingPublicKey'>;

function prepareEmptyLayout(directory: string): void {
  const segments = join(directory, 'segments');
  // R23-3: not recursive, so a vanished `directory` is an error here and is never created again beneath it.
  try {
    mkdirSync(segments, { mode: 0o700 });
  } catch (error) {
    if ((error as { code?: unknown } | null)?.code !== 'EEXIST') throw error;
  }
  check(statIfPresent(segments)?.isDirectory() && readdirSync(segments, { withFileTypes: true }).length === 0
    && !statIfPresent(join(directory, 'open')), 'INVENTORY');
  if (statIfPresent(join(directory, HEAD))) check(headMatches(readHead(directory), GENESIS), 'HEAD');
}

function initialize(directory: string, identity: VaultIdentity): void {
  const destination = join(directory, VAULT_METADATA);
  const pending = destination + '.pending';
  const bytes = Buffer.from(canonical({
    format: 'foundry-vault/1', vault_id: identity.vaultId, created_at: identity.createdAt,
    signing_public_key: identity.signingPublicKey.toString('base64'),
  }));
  const wanted = decodeVaultMetadata(bytes);
  if (statIfPresent(destination)) {
    const actual = metadata(directory);
    check(actual.vault_id === wanted.vault_id && actual.created_at === wanted.created_at
      && actual.signing_public_key === wanted.signing_public_key, 'KEY');
    return;
  }
  prepareEmptyLayout(directory);
  removePending(join(directory, HEAD_PENDING));
  if (!statIfPresent(join(directory, HEAD))) publishHead(directory, GENESIS);
  removePending(pending);
  writePending(pending, bytes);
  renameWithRetry(pending, destination);
  syncDirectory(directory);
}

/** A-51: the working vault's writer lock, rank 3 (a second-copy target's lock is the drive lock instead). */
function vaultWriterLock(directory: string) {
  return rankedLock('vault writer', () => acquireWriterLock(join(directory, LOCK)), 'close');
}

/** Initialize the directory with an identity returned by V-2 key creation. */
export function initializeVault(directory: string, identity: VaultIdentity): void {
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const lock = vaultWriterLock(directory);
  try {
    initialize(directory, identity);
  } finally {
    lock.close();
  }
}

/**
 * `initializeVault` for a caller that already holds the directory's writer lock (`LOCK`), as `copy init` does from
 * the drive lock through the identity write (A-45). Not part of the package's public entry points.
 */
export function initializeVaultLocked(directory: string, identity: VaultIdentity): void {
  // R23-3: the caller's folder already exists (it holds the lock file); nothing above it is created here.
  initialize(directory, identity);
}

/** The folders from `directory` upward that do not exist yet, deepest first (the ones `mkdirSync` recursive would make). */
function missingFolders(directory: string): string[] {
  // Any error other than "not found" ends the walk: `mkdirSync` then reports it exactly as before.
  const missing: string[] = [];
  for (let current = resolve(directory); ; current = dirname(current)) {
    try {
      lstatSync(current);
      return missing;
    } catch (error) {
      if ((error as { code?: string }).code !== 'ENOENT') return missing;
    }
    missing.push(current);
    if (dirname(current) === current) return missing;
  }
}

/** Remove the folders in `created`, deepest first, each only while empty; stop at the first failure. */
function removeCreatedFolders(created: readonly string[]): void {
  for (const folder of created) {
    try {
      rmdirSync(folder);
    } catch {
      return;
    }
  }
}

/** Create the V-2 keyring and vault metadata. The returned recovery key is shown once by the caller. */
export function createVault(directory: string, options: Parameters<typeof create>[1]) {
  // The folders this call makes, recorded before it makes them (AR-2 r3: never compare paths mkdirSync returns).
  const created = missingFolders(directory);
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  let lock: ReturnType<typeof vaultWriterLock>;
  try {
    lock = vaultWriterLock(directory);
  } catch (error) {
    // A-51 / AR2-F5: a refused lock (a programming mistake) leaves no folder this call made. Only empty folders go.
    if (error instanceof LockOrderError) removeCreatedFolders(created);
    throw error;
  }
  try {
    check(!statIfPresent(join(directory, VAULT_METADATA)), 'INVENTORY');
    prepareEmptyLayout(directory);
    const keyring = join(directory, 'keyring');
    mkdirSync(keyring, { recursive: true, mode: 0o700 });
    check(statIfPresent(keyring)?.isDirectory(), 'INVENTORY');
    const identity = create(join(keyring, 'keyring.json'), options);
    initialize(directory, identity);
    return identity;
  } finally {
    lock.close();
  }
}

export type VaultAppend =
  | { type: 'event'; keyId: string; event: Readonly<Record<string, unknown>> }
  | { type: 'blob'; keyId: string; plaintext: Buffer };

export type VaultAppendResult =
  | { type: 'event'; sequence: number; location: VaultRecordLocation }
  | { type: 'blob'; id: string; duplicate: boolean; location: VaultRecordLocation };

export type VaultCrashPoint =
  | 'before-write' | 'after-write'
  | 'before-batch-fsync' | 'after-batch-fsync' | 'before-close-fsync' | 'after-close-fsync'
  | 'before-manifest-fsync' | 'after-manifest-fsync'
  | 'before-signature-fsync' | 'after-signature-fsync'
  | 'before-signature-rename' | 'after-signature-rename' | 'before-manifest-rename' | 'after-manifest-rename'
  | 'before-head-fsync' | 'after-head-fsync'
  | 'before-segment-rename' | 'after-segment-rename' | 'before-head-update' | 'after-head-update'
  | 'before-open-sync' | 'after-open-sync';

export interface VaultWriterOptions {
  writer?: string;
  /** Synchronous process-kill checkpoints used by the crash suite. */
  checkpoint?: (point: VaultCrashPoint) => void;
  /** Called for each sealed blob header encountered during startup indexing. */
  onSealedBlobHeader?: () => void;
}

interface OpenStream {
  name: string;
  bytes: number;
}

export class VaultWriter {
  readonly #directory: string;
  readonly #open: string;
  readonly #unlocked: UnlockedKeyring;
  readonly #options: VaultWriterOptions;
  readonly #lock: DatabaseSync;
  readonly #signingSeed: Buffer;
  readonly #scanner = new StreamScanner();
  readonly #streams = new Map<1 | 2, OpenStream>();
  readonly #dirty = new Set<string>();
  readonly #blobCandidates = new Map<string, VaultRecordLocation[]>();
  #position: ChainPosition = GENESIS;
  #last = 0;
  #totalBytes = 0;
  #state: 'ready' | 'running' | 'failed' | 'released' = 'ready';
  readonly repairs: { stream: string; offset: number; removedBytes: number }[] = [];
  readonly repairedHead: boolean;

  private constructor(directory: string, unlocked: UnlockedKeyring, options: VaultWriterOptions, lock: DatabaseSync) {
    this.#directory = directory;
    this.#open = join(directory, 'open');
    this.#unlocked = unlocked;
    this.#options = options;
    this.#lock = lock;
    const vault = metadata(directory);
    const signingEntry = unlocked.keyring.keys.find(entry => entry.kind === 'signing' && entry.state === 'active');
    const seed = signingEntry && unlocked.keys.get(signingEntry.key_id);
    check(unlocked.keyring.vault_id === vault.vault_id && seed
      && signingPublicKey(seed).toString('base64') === vault.signing_public_key, 'KEY');
    check(options.writer === undefined || (typeof options.writer === 'string' && options.writer.length > 0));
    this.#signingSeed = seed;
    const { position, previous } = scanSealed(directory, vault, this.#scanner, undefined, undefined,
      (segment, stream, record) => {
        if (record.type !== 2) return;
        options.onSealedBlobHeader?.();
        this.#indexBlob(record.keyId, record.end - record.offset, { segment, stream, offset: record.offset });
      });
    this.#position = position;
    const head = readHead(directory);
    this.repairedHead = !headMatches(head, position);
    check(!this.repairedHead || (position.segment > 0 && headMatches(head, previous)
      && headMatches(readHead(directory, HEAD_PENDING), position)), 'HEAD');
    check(!this.repairedHead || !statIfPresent(this.#open), 'INVENTORY');
    const recovered = scanOpen(this.#open, position.lastEventSequence, this.#scanner, unlocked, true, (stream, record) => {
      if (record.type === 2) this.#indexBlob(record.keyId, record.end - record.offset,
        { segment: position.segment + 1, stream, offset: record.offset });
    });
    for (const tail of recovered.incomplete) {
      const path = join(this.#open, tail.name);
      if (tail.bytes === 0) {
        unlinkSync(path);
      } else {
        const fd = openSync(path, 'r+');
        try {
          ftruncateSync(fd, tail.bytes);
          fsyncSync(fd);
        } finally {
          closeSync(fd);
        }
      }
      this.repairs.push({ stream: tail.name, offset: tail.bytes, removedBytes: tail.removedBytes });
    }
    if (statIfPresent(this.#open)) {
      for (const name of OPEN_ARTIFACTS) removePending(join(this.#open, name));
      syncDirectory(this.#open);
    }
    if (this.repairedHead) {
      syncDirectory(join(directory, 'segments'));
      replaceHead(directory);
    } else if (removePending(join(directory, HEAD_PENDING))) {
      syncDirectory(directory);
    }
    if (position.segment > 0) makeReadOnly(this.#segmentPath(position.segment));
    for (const file of recovered.files.sort((a, b) => streamOrdinal(a.name) - streamOrdinal(b.name))) {
      this.#streams.set(streamType(file.name), file);
    }
    this.#last = recovered.last;
    this.#totalBytes = recovered.totalBytes;
    if (this.#totalBytes >= SEGMENT_CAP) this.#seal();
  }

  static open(directory: string, unlocked: UnlockedKeyring, options: VaultWriterOptions = {}): VaultWriter {
    const lock = vaultWriterLock(directory);
    try {
      return new VaultWriter(directory, unlocked, options, lock);
    } catch (error) {
      lock.close();
      throw error;
    }
  }

  /** Durably append one batch. A batch can span segments and a crash can retain a prefix. */
  appendBatch(items: Iterable<VaultAppend>): VaultAppendResult[] {
    return this.#run(() => {
      const results: VaultAppendResult[] = [];
      for (const item of items) {
        if (item.type === 'blob') {
          results.push(this.#appendBlob(item));
        } else {
          check(item.type === 'event');
          const sequence = this.#last + 1;
          integer(sequence, 1);
          const plaintext = Buffer.from(JSON.stringify({ ...item.event, seq: sequence }));
          try {
            const result = this.#append(1, item.keyId, sequence, plaintext);
            results.push({ type: 'event', sequence, location: result });
          } finally {
            plaintext.fill(0);
          }
        }
      }
      this.#syncDirty();
      return results;
    });
  }

  /**
   * R26-2 (A-48): make every record already in the open segment durable: fsync each open stream file, then `open/`
   * and the vault folder. For a record that an earlier, interrupted writer wrote but did not sync (for example a
   * reused `key.destroyed` event), so the caller can rely on it before its next step. Sealed segments are durable
   * already. Checkpoints `before-open-sync` and `after-open-sync`.
   */
  syncOpen(): void {
    this.#run(() => {
      this.#point('before-open-sync');
      if (statIfPresent(this.#open)) {
        for (const name of streamNames(this.#open, [])) this.#syncFile(join(this.#open, name));
        syncDirectory(this.#open);
      }
      syncDirectory(this.#directory);
      this.#point('after-open-sync');
    });
  }

  /** Seal a nonempty open segment and return its chain position. */
  closeSegment(): ChainPosition {
    return this.#run(() => {
      this.#seal();
      return { ...this.#position };
    });
  }

  /** Release the OS-held lock, leaving any successfully appended open records in place. */
  release(): void {
    if (this.#state === 'released') return;
    check(this.#state !== 'running');
    this.#lock.close();
    this.#state = 'released';
  }

  #run<T>(work: () => T): T {
    if (this.#state !== 'ready') throw new Error('Vault writer must be reopened.');
    this.#state = 'running';
    try {
      const result = work();
      this.#state = 'ready';
      return result;
    } catch (error) {
      this.#state = 'failed';
      throw error;
    }
  }

  #segmentPath(segment: number): string {
    return join(this.#directory, 'segments', segmentName(segment));
  }

  #point(point: VaultCrashPoint): void {
    this.#options.checkpoint?.(point);
  }

  #appendBlob(item: Extract<VaultAppend, { type: 'blob' }>): VaultAppendResult {
    const encryptionKey = this.#unlocked.collectionEncryptionKey(item.keyId);
    const identityKey = collectionIdKey(this.#unlocked.keys.get(item.keyId)!, this.#unlocked.keyring.vault_id);
    try {
      const id = blobId(identityKey, item.plaintext);
      const duplicate = this.#findBlob(item.keyId, id, recordLength(item.plaintext.length), identityKey, encryptionKey);
      const location = duplicate ?? this.#append(2, item.keyId, 0, item.plaintext);
      return { type: 'blob', id, duplicate: duplicate !== undefined, location };
    } finally {
      encryptionKey.fill(0);
      identityKey.fill(0);
    }
  }

  #indexBlob(keyId: string, length: number, location: VaultRecordLocation): void {
    const indexKey = `${keyId}:${length}`;
    const candidates = this.#blobCandidates.get(indexKey);
    const candidate = { ...location };
    if (candidates) candidates.push(candidate);
    else this.#blobCandidates.set(indexKey, [candidate]);
  }

  #findBlob(keyId: string, id: string, length: number, identityKey: Buffer, key: Buffer): VaultRecordLocation | undefined {
    const candidates = this.#blobCandidates.get(`${keyId}:${length}`);
    if (!candidates) return undefined;
    const header = Buffer.alloc(HEADER_BYTES);
    for (const location of candidates) {
      const directory = location.segment > this.#position.segment ? this.#open : this.#segmentPath(location.segment);
      const matches = streamFile(join(directory, location.stream), (fd, size) => {
        check(location.offset < size, 'LENGTH');
        const record = diskRecord(fd, location.offset, size, header);
        check(record && record.end - record.offset === length, 'LENGTH');
        check(record.type === 2 && record.keyId === keyId, 'SCHEMA');
        const hash = createHmac('sha256', identityKey);
        this.#scanner.frames(fd, record, undefined, {
          vaultId: this.#unlocked.keyring.vault_id, key, consume: bytes => { hash.update(bytes); },
        });
        return hash.digest('hex') === id;
      });
      if (matches) return { ...location };
    }
    return undefined;
  }

  #append(type: 1 | 2, keyId: string, sequence: number, plaintext: Buffer): VaultRecordLocation {
    const length = recordLength(plaintext.length);
    const key = this.#unlocked.collectionEncryptionKey(keyId);
    let encoded: Buffer;
    try {
      if (this.#totalBytes > 0 && this.#totalBytes + length > SEGMENT_CAP) this.#seal();
      encoded = encodeRecord({ type, keyId, context: BigInt(sequence) }, plaintext, this.#unlocked.keyring.vault_id, key);
    } finally {
      key.fill(0);
    }
    const segment = this.#position.segment + 1;
    const existing = this.#streams.get(type);
    const newFile = !existing || existing.bytes + length > FILE_CAP;
    const ordinal = existing ? streamOrdinal(existing.name) + 1 : 1;
    if (newFile) integer(ordinal, 1);
    const stream = newFile
      ? { name: (type === 1 ? 'events-' : 'pack-') + String(ordinal).padStart(4, '0') + '.fvr', bytes: 0 }
      : existing;
    mkdirSync(this.#open, { recursive: true, mode: 0o700 });
    const path = join(this.#open, stream.name);
    const fd = newFile ? openSync(path, 'wx', 0o600) : openSync(path, 'r+');
    const offset = stream.bytes;
    try {
      try {
        this.#point('before-write');
        check(writeSync(fd, encoded, 0, length, offset) === length, 'LENGTH');
      } finally {
        if (encoded.length >= 64 * 1024 && encoded.byteOffset === 0 && encoded.length === encoded.buffer.byteLength) {
          encoded.buffer.transfer(0);
        }
      }
      this.#point('after-write');
    } finally {
      closeSync(fd);
    }
    stream.bytes += length;
    this.#streams.set(type, stream);
    this.#dirty.add(path);
    this.#totalBytes += length;
    const location = { segment, stream: stream.name, offset };
    if (type === 1) this.#last = sequence;
    else this.#indexBlob(keyId, length, location);
    if (this.#totalBytes >= SEGMENT_CAP) this.#seal();
    return location;
  }

  #syncDirty(): void {
    if (!this.#dirty.size) return;
    this.#point('before-batch-fsync');
    for (const path of this.#dirty) this.#syncFile(path);
    syncDirectory(this.#open);
    syncDirectory(this.#directory);
    this.#dirty.clear();
    this.#point('after-batch-fsync');
  }

  #syncFile(path: string): void {
    const fd = openSync(path, 'r+');
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  }

  #seal(): void {
    if (!this.#totalBytes) return;
    const names = streamNames(this.#open, []);
    this.#point('before-close-fsync');
    for (const name of names) this.#syncFile(join(this.#open, name));
    syncDirectory(this.#open);
    // Make the old directory entry durable before publishing the rename.
    syncDirectory(this.#directory);
    this.#point('after-close-fsync');
    const scanned = scanOpen(this.#open, this.#position.lastEventSequence, this.#scanner, this.#unlocked);
    check('first' in scanned && scanned.totalBytes === this.#totalBytes && scanned.last === this.#last, 'LENGTH');
    const manifest: Manifest = {
      format: 'foundry-segment/1', vault_id: this.#unlocked.keyring.vault_id, epoch: 1,
      segment: this.#position.segment + 1, prev_manifest_sha256: this.#position.hash,
      first_event_seq: scanned.first, last_event_seq: scanned.first === null ? null : scanned.last,
      files: scanned.files, key_ids: [...scanned.keyIds].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
      closed_at: new Date().toISOString().replace(/\.\d{3}Z$/u, 'Z'), writer: this.#options.writer ?? 'foundry 0.1.0',
    };
    const { bytes, signature } = encodeManifest(manifest, this.#signingSeed);
    writePending(join(this.#open, MANIFEST_PENDING), bytes, () => this.#point('before-manifest-fsync'));
    this.#point('after-manifest-fsync');
    writePending(join(this.#open, SIGNATURE_PENDING), signature, () => this.#point('before-signature-fsync'));
    this.#point('after-signature-fsync');
    this.#point('before-signature-rename');
    renameWithRetry(join(this.#open, SIGNATURE_PENDING), join(this.#open, SIGNATURE));
    this.#point('after-signature-rename');
    this.#point('before-manifest-rename');
    renameWithRetry(join(this.#open, MANIFEST_PENDING), join(this.#open, MANIFEST));
    this.#point('after-manifest-rename');
    syncDirectory(this.#open);
    const position = { segment: manifest.segment, hash: sha256(bytes), lastEventSequence: scanned.last };
    writePending(join(this.#directory, HEAD_PENDING), headBytes(position), () => this.#point('before-head-fsync'));
    syncDirectory(this.#directory);
    this.#point('after-head-fsync');
    const target = this.#segmentPath(manifest.segment);
    check(!statIfPresent(target), 'CHAIN');
    this.#point('before-segment-rename');
    renameWithRetry(this.#open, target);
    this.#point('after-segment-rename');
    syncDirectory(join(this.#directory, 'segments'));
    syncDirectory(this.#directory);
    this.#point('before-head-update');
    replaceHead(this.#directory);
    this.#point('after-head-update');
    makeReadOnly(target);
    this.#position = position;
    this.#totalBytes = 0;
    this.#streams.clear();
    this.#dirty.clear();
  }
}
