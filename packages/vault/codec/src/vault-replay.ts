import { Buffer } from 'node:buffer';
import { createHash, createHmac } from 'node:crypto';
import { closeSync, fstatSync, openSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { check, clearPlaintext, hex, integer, sha256, VaultFormatError } from './bytes.ts';
import { collectionIdKey, decodeKeyring } from './keyring.ts';
import type { Unlock } from './keyring.ts';
import { signingPublicKey, streamOrdinal } from './manifest.ts';
import type { ManifestFile } from './manifest.ts';
import { diskRecord, StreamScanner } from './record-file.ts';
import type { UnlockedKeyring } from './record-file.ts';
import { FRAME_OVERHEAD, HEADER_BYTES } from './record.ts';
import {
  checkRootInventory, checkVerifiedHead, GENESIS, MAX_MANIFEST_BYTES, metadata, OPEN_ARTIFACTS, readHead, scanOpen, scanSealed,
  segmentName,
  statIfPresent, streamNames, streamType,
} from './vault-directory.ts';
import type { VerifyOptions } from './vault-directory.ts';
import type { VaultRecordLocation } from './vault-reader.ts';

export interface ReplayLocation extends VaultRecordLocation {
  encodedLength: number;
  /** Binds a located read to the record header observed during replay. */
  headerSha256: string;
}

interface ReplayRecord {
  location: ReplayLocation;
  keyId: string;
}

export type VaultReplayItem = ReplayRecord & (
  | { type: 'event'; seq: number; event: Record<string, unknown> }
  | { type: 'blob'; blobId: string }
  | { type: 'skipped'; recordType: 'event'; seq: number }
  | { type: 'skipped'; recordType: 'blob' }
);

export interface ReplayOptions {
  /** Yields only restore-rule events and explicit destroyed-key skips. */
  withdrawalsOnly?: boolean;
  /**
   * A-49 (P-2b): asked once per blob record under a live key, when the replay reaches it (every event has been yielded
   * by then). False: the record is framed and hashed like a withdrawals-only pack record, never decrypted, and not
   * yielded. Absent: every blob is yielded as before.
   */
  blobFilter?: (keyId: string) => boolean;
}

/**
 * R31-1 (A-49): what the capture also proves about an earlier indexed prefix. `prefixes` maps `<segment>/<stream name>`
 * to a byte count; the capture computes the SHA-256 of that stream's first so many bytes in the pass that already
 * reads and authenticates it (sealed streams under their manifest chain, open streams in the open scan). No byte is
 * read twice.
 */
export interface CaptureOptions {
  prefixes?: ReadonlyMap<string, number>;
  /** P-4a (A-58): read a Mode B second copy in place, read-only. Off by default. */
  secondCopy?: SecondCopyCapture;
}

/**
 * P-4a fix r1 (B6): the read bounds plus the ONE snapshot of the copy's keyring bytes (`readSecondCopyKeyring`). The
 * capture unlocks, checks key ids, counts skips and replays with this snapshot only (copied on entry); the copy's
 * keyring file is never read. Its SHA-256 is in the report, so a restore can write exactly these bytes.
 */
export interface SecondCopyCapture extends SecondCopyRead {
  keyring: Buffer;
}

/**
 * P-4a (A-58, S1, A4): what the keyless inspection (`inspectSecondCopyRead(...).read`) verified, passed in so HEAD.json is
 * never trusted. The capture accepts the second-copy root inventory (`COPY.json`, `SESSION.json`, a drive lock file),
 * refuses an `open/` folder (INVENTORY), leaves out every segment folder from `exclude` on (an interrupted session's
 * or a partial one, exactly as the inspection did), and must end EXACTLY at `head`: otherwise CHANGED. Nothing is
 * written on the copy. Later passes over a sealed stream whose size or hash differs from the capture also fail
 * CHANGED (the copy changed between passes).
 */
export interface SecondCopyRead {
  head: { segment: number; hash: string };
  exclude?: number;
}

/** P-4a (A-58, S2): counts only, from the capture of a second copy read in place. */
export interface CopyReadReport {
  segment: number;
  hash: string;
  lastEventSequence: number;
  /** Records authenticated under a live key. */
  recordsChecked: number;
  /** Records under a key that is destroyed (`wrapped: null`) in the copy's keyring. */
  recordsSkipped: number;
  /** Active collection keys of the copy's keyring with no record on the copy (reported, never a failure). */
  activeKeysWithoutRecords: number;
  /** Fix r1 (B6): SHA-256 (hex) of the keyring snapshot every decision of this read used. */
  keyringSha256: string;
}

/**
 * P-4a (A-58, S2): the copy's keyring holds exactly one active signing entry, and its seed gives the vault's signing
 * public key (VAULT.json). SIGNING_KEY otherwise.
 */
export function checkSigningKey(unlocked: UnlockedKeyring, signingPublicKeyBase64: string): void {
  const signing = unlocked.keyring.keys.filter(entry => entry.kind === 'signing' && entry.state === 'active');
  check(signing.length === 1, 'SIGNING_KEY');
  const seed = unlocked.keys.get(signing[0]!.key_id);
  check(seed !== undefined && seed.length === 32 && signingPublicKey(seed).toString('base64') === signingPublicKeyBase64,
    'SIGNING_KEY');
}

function checkSecondCopyRead(read: SecondCopyCapture): void {
  check(read !== null && typeof read === 'object' && read.head !== null && typeof read.head === 'object');
  check(read.keyring instanceof Uint8Array);
  integer(read.head.segment);
  hex(read.head.hash, 32);
  if (read.head.segment === 0) check(read.head.hash === GENESIS.hash);
  if (read.exclude !== undefined) integer(read.exclude, 1);
}

interface CapturedStream extends ManifestFile {
  segment: number;
  type: 1 | 2;
}

const withdrawalKinds = new Set<unknown>(['consent.withdrawn', 'redaction.applied', 'key.destroyed']);

const activeIterators = new WeakMap<object, ReadonlySet<unknown>>();

/** TEST ONLY: the number of started, unfinished iterators a replay source tracks for close(). */
export function activeReplayIteratorCountForTest(source: object): number {
  return activeIterators.get(source)?.size ?? 0;
}

function openCapturedStream(directory: string, stream: CapturedStream, openSegment: number): number {
  const sealed = join(directory, 'segments', segmentName(stream.segment));
  const openPath = join(directory, 'open', stream.name);
  if (stream.segment === openSegment && !statIfPresent(sealed)) {
    try {
      if (statIfPresent(openPath)?.isFile()) {
        const fd = openSync(openPath, 'r');
        let useOpen = false;
        try {
          useOpen = !statIfPresent(sealed);
          if (useOpen) return fd;
        } finally {
          if (!useOpen) closeSync(fd);
        }
      }
    } catch (error) {
      if ((error as { code?: string }).code !== 'ENOENT') throw error;
    }
  }
  const path = join(sealed, stream.name);
  check(statIfPresent(sealed)?.isDirectory() && statIfPresent(path)?.isFile(), 'INVENTORY');
  return openSync(path, 'r');
}

function openStreamLengths(directory: string): Map<string, number> {
  const lengths = new Map<string, number>();
  if (statIfPresent(directory)) {
    for (const name of streamNames(directory, OPEN_ARTIFACTS)) {
      const stat = statIfPresent(join(directory, name));
      check(stat && stat.isFile() && Number.isSafeInteger(stat.size), 'INVENTORY');
      lengths.set(name, stat.size);
    }
  }
  return lengths;
}

function clearKeys(unlocked: UnlockedKeyring): void {
  unlocked.masterKey.fill(0);
  for (const key of unlocked.keys.values()) key.fill(0);
  unlocked.labels.clear();
}

/**
 * Capture and verify the append-only prefix before opening either rebuild pass.
 *
 * R26-1 (A-48): this replay is RAW. It yields every authenticated record under a live key, also the records of a
 * profile or collection whose `key.destroyed` event exists while its keys are still active (an erasure stopped after
 * step 1). Its callers are the index projection, the profiles policy replay, the importer duplicate scan, the erasure
 * scan and verify. A product path must not show or use what it yields directly: it goes through the index (which
 * hides withdrawn targets) or through the profiles withdrawn check (`isTargetWithdrawn`).
 */
export function openVaultReplay(
  directory: string, credential: Unlock, { anchor }: VerifyOptions = {}, { prefixes, secondCopy }: CaptureOptions = {},
) {
  directory = resolve(directory);
  const vault = metadata(directory);
  let sealedAtStart: number;
  if (secondCopy === undefined) {
    checkRootInventory(directory);
    const head = readHead(directory);
    const next = join(directory, 'segments', segmentName(head.segment + 1));
    sealedAtStart = head.segment + Number(statIfPresent(next)?.isDirectory() ?? false);
  } else {
    // P-4a (A-58): a second copy in place. HEAD.json is not read; the verified head is the bound.
    checkSecondCopyRead(secondCopy);
    checkRootInventory(directory, true);
    check(!statIfPresent(join(directory, 'open')), 'INVENTORY');
    sealedAtStart = secondCopy.head.segment;
  }
  const openSegment = sealedAtStart + 1;
  // P-4a: in second-copy mode a sealed stream that differs from the capture means the copy changed between passes.
  const changed = (code: 'FILE_SIZE' | 'FILE_HASH') => (secondCopy === undefined ? code : 'CHANGED');
  const openPath = join(directory, 'open');
  const limits = openStreamLengths(openPath);
  const confirm = openStreamLengths(openPath);
  check(limits.size === confirm.size && [...limits].every(([name, bytes]) => confirm.get(name) === bytes), 'FILE_SIZE');
  const keyringPath = join(directory, 'keyring', 'keyring.json');
  // Fix r2 (m4): a second copy's keyring file is not even looked at after the snapshot.
  if (secondCopy === undefined) {
    check(statIfPresent(join(directory, 'keyring'))?.isDirectory() && statIfPresent(keyringPath)?.isFile(), 'INVENTORY');
  }
  // Fix r1 (B6, B8): in second-copy mode, the caller's snapshot (copied here, never re-read); a malformed snapshot
  // fails with a fixed code and no input bytes in the message.
  const keyringBytes = secondCopy === undefined ? readFileSync(keyringPath) : Buffer.from(secondCopy.keyring);
  const unlocked = decodeKeyring(keyringBytes, credential, vault.vault_id);
  const streams: Record<1 | 2, CapturedStream[]> = { 1: [], 2: [] };
  const scanner = new StreamScanner();
  const captureFiles = (segment: number, files: ManifestFile[]) => {
    for (const file of [...files].sort((a, b) => streamOrdinal(a.name) - streamOrdinal(b.name))) {
      const type = streamType(file.name);
      streams[type].push({ ...file, segment, type });
    }
  };
  // R31-1: the requested prefix digests, and the manifest hash of every sealed segment (chain[n] = segment n's hash).
  const prefixDigests = new Map<string, string>();
  const probe = {
    want: (segment: number, name: string) => prefixes?.get(`${segment}/${name}`),
    found: (segment: number, name: string, sha256: string) => { prefixDigests.set(`${segment}/${name}`, sha256); },
  };
  const chain: string[] = [GENESIS.hash];
  try {
    // P-4a (A-58, A3): in second-copy mode, every record's key id must be a collection key of the copy's keyring
    // (checked before the record is decrypted); the ids seen give the active keys without records.
    let inspect: ((segment: number, stream: string, record: { keyId: string }) => void) | undefined;
    const seen = new Set<string>();
    let records = 0;
    if (secondCopy !== undefined) {
      checkSigningKey(unlocked, vault.signing_public_key);
      const known = new Set(unlocked.keyring.keys.filter(entry => entry.kind === 'collection').map(entry => entry.key_id));
      inspect = (_segment, _stream, record) => {
        check(known.has(record.keyId), 'KEY_MISSING');
        seen.add(record.keyId);
        records++;
      };
    }
    const { position, previous, erased } = scanSealed(directory, vault, scanner, unlocked, anchor, inspect, captureFiles,
      secondCopy?.exclude, probe, at => { chain[at.segment] = at.hash; },
      // Fix r2 (m5): bounded like the inspection; a larger manifest than the inspection accepted means a change.
      secondCopy === undefined ? undefined : { limit: MAX_MANIFEST_BYTES, code: 'CHANGED' });
    let open: Pick<ReturnType<typeof scanOpen>, 'files' | 'incomplete' | 'last' | 'erased'>;
    if (secondCopy === undefined) {
      check(position.segment === sealedAtStart, 'HEAD');
      checkVerifiedHead(directory, position, previous);
      open = scanOpen(openPath, position.lastEventSequence, scanner, unlocked, true, undefined, limits,
        { segment: openSegment, prefixes: probe });
      check(!statIfPresent(join(directory, 'segments', segmentName(openSegment))), 'HEAD');
      checkVerifiedHead(directory, position, previous);
    } else {
      // A4: the capture ends exactly at the verified head (a missing, added or different segment is a change).
      check(position.segment === secondCopy.head.segment && position.hash === secondCopy.head.hash, 'CHANGED');
      open = { files: [], incomplete: [], last: position.lastEventSequence, erased: 0 };
    }
    captureFiles(openSegment, open.files);
    const copyReport: CopyReadReport | undefined = secondCopy === undefined ? undefined : {
      segment: position.segment, hash: position.hash, lastEventSequence: position.lastEventSequence,
      recordsChecked: records - erased, recordsSkipped: erased,
      activeKeysWithoutRecords: unlocked.keyring.keys
        .filter(entry => entry.kind === 'collection' && entry.state === 'active' && !seen.has(entry.key_id)).length,
      keyringSha256: sha256(keyringBytes),
    };
    const destroyed = new Set(unlocked.keyring.keys.filter(entry => entry.kind === 'collection'
      && entry.state === 'destroyed').map(entry => entry.key_id));
    const packBySegment = new Map(streams[2].map(stream => [`${stream.segment}/${stream.name}`, stream]));
    const skipped = erased + open.erased;
    let closed = false;
    // Fix r2 (m3): errors the caller's own callbacks threw; never mapped to CHANGED.
    const callerErrors = new WeakSet<object>();
    const active = new Set<() => void>();

    function track<T, R>(generator: Generator<T, R, undefined>): Generator<T, R, undefined> {
      // Registered in `active` on the first next()/throw(), so dropped unstarted iterators hold no reference.
      let started = false;
      let finished = false;
      let endedByClose = false;
      // True while this generator's body runs; close() must not call .return() on a running generator.
      let running = false;
      const closeIterator = () => {
        endedByClose = true;
        active.delete(closeIterator);
        // A running read fails KEY at its next checkpoint (or when its step returns) instead.
        if (!running) generator.return(undefined as R);
      };
      const step = (resume: () => IteratorResult<T, R>): IteratorResult<T, R> => {
        // A reentrant call on this running generator: the engine throws its own TypeError and no flag changes.
        if (running) return resume();
        if (!started) {
          started = true;
          if (closed) {
            endedByClose = true;
            generator.return(undefined as R);
          } else {
            active.add(closeIterator);
          }
        }
        if (endedByClose || (closed && !finished)) check(false, 'KEY');
        let result: IteratorResult<T, R>;
        running = true;
        try {
          result = resume();
        } catch (error) {
          finished = true;
          active.delete(closeIterator);
          // close() ran during this step: the read fails KEY, whatever error ended the step.
          if (endedByClose) check(false, 'KEY');
          throw error;
        } finally {
          running = false;
        }
        if (result.done) {
          finished = true;
          active.delete(closeIterator);
        }
        if (endedByClose) {
          // close() ran during this step: end the generator now so its finally blocks wipe keys, then fail KEY.
          if (!result.done) generator.return(undefined as R);
          finished = true;
          check(false, 'KEY');
        }
        return result;
      };
      const iterator = Object.create(
        Object.getPrototypeOf(Object.getPrototypeOf(generator)),
      ) as Generator<T, R, undefined>;
      iterator.next = () => step(() => generator.next());
      iterator.return = (value: R) => {
        // On a running generator this call throws "already running" before any flag below changes; keep that order.
        const result = generator.return(value);
        // Only a never-started iterator returned after close() is marked, so its later next() fails KEY. A started one
        // was already marked by close() itself if it was still active; an ended one stays done. Never joins `active`.
        if (closed && !started) endedByClose = true;
        started = true;
        finished = true;
        active.delete(closeIterator);
        return result;
      };
      iterator.throw = (error: unknown) => step(() => generator.throw(error));
      iterator[Symbol.iterator] = () => iterator;
      return iterator;
    }

    /**
     * Fix r1 (B7): in second-copy mode, a read fault in a pass after the capture (a missing segment or stream, framing,
     * AEAD, size or hash) means the copy changed: one mapping to CHANGED here, at the pass boundary. A closed source
     * stays KEY. A3's named key failures come from the capture, which read these bytes first.
     */
    function toChanged(error: unknown): unknown {
      if (error !== null && typeof error === 'object' && callerErrors.has(error)) return error;
      const fault = error instanceof VaultFormatError ? error.code !== 'KEY' || !closed
        : typeof (error as { syscall?: unknown } | null)?.syscall === 'string';
      return fault && !(error instanceof VaultFormatError && error.code === 'CHANGED') ? new VaultFormatError('CHANGED') : error;
    }

    /** Fix r2 (m3): a synchronous read of the copy's bytes, with the same mapping. */
    function mapped<T>(read: () => T, mapFormatFaults = true): T {
      if (secondCopy === undefined) return read();
      try {
        return read();
      } catch (error) {
        if (!mapFormatFaults && error instanceof VaultFormatError) throw error;
        throw toChanged(error);
      }
    }

    function* changedOnFault<T, R>(pass: () => Generator<T, R, undefined>): Generator<T, R, undefined> {
      if (secondCopy === undefined) return yield* pass();
      try {
        return yield* pass();
      } catch (error) {
        throw toChanged(error);
      }
    }

    function* replay({ withdrawalsOnly = false, blobFilter }: ReplayOptions = {}): Generator<VaultReplayItem, { skipped: number }, undefined> {
      check(!closed, 'KEY');
      const scanner = new StreamScanner();
      const header = Buffer.alloc(HEADER_BYTES);
      for (const group of [streams[1], streams[2]]) {
        for (const stream of group) {
          check(!closed, 'KEY');
          const fd = openCapturedStream(directory, stream, openSegment);
          try {
            const size = fstatSync(fd).size;
            check(stream.segment === openSegment ? size >= stream.bytes : size === stream.bytes, changed('FILE_SIZE'));
            const verified = scanner.scan(fd, stream.bytes, stream.type, () => {});
            check(verified.shortAt === undefined, 'LENGTH');
            if (verified.sha256 !== stream.sha256) {
              // Classify the damaged record before falling back to the snapshot hash error (not for a second copy:
              // the capture verified these bytes, so any difference is a change).
              if (secondCopy === undefined) scanner.scan(fd, stream.bytes, stream.type, () => {}, unlocked);
              check(false, changed('FILE_HASH'));
            }
            const hash = createHash('sha256');
            let offset = 0;
            while (offset < stream.bytes) {
              check(!closed, 'KEY');
              const record = diskRecord(fd, offset, stream.bytes, header);
              check(record, 'LENGTH');
              check(record.type === stream.type);
              const keyId = record.keyId;
              const location = { segment: stream.segment, stream: stream.name, offset,
                encodedLength: record.end - offset, headerSha256: sha256(header) };
              offset = record.end;
              if (destroyed.has(keyId)) {
                scanner.frames(fd, record, hash);
                if (record.type === 2) issuedLocations?.add(location);
                yield record.type === 1
                  ? { type: 'skipped', recordType: 'event', seq: Number(record.context), keyId, location }
                  : { type: 'skipped', recordType: 'blob', keyId, location };
              } else if (record.type === 1) {
                const bytes = scanner.authenticate(fd, record, unlocked, hash, true)!;
                let event: Record<string, unknown>;
                try {
                  event = JSON.parse(bytes.toString()) as Record<string, unknown>;
                } finally {
                  // V-3b review item 2: wipe, and release a dedicated allocation of 64 KiB or more at once.
                  clearPlaintext(bytes);
                }
                if (!withdrawalsOnly || withdrawalKinds.has(event.kind)) {
                  yield { type: 'event', seq: Number(record.context), event, keyId, location };
                }
              } else if (withdrawalsOnly || (blobFilter !== undefined && !blobFilter(keyId))) {
                scanner.frames(fd, record, hash);
              } else {
                const key = unlocked.collectionEncryptionKey(keyId);
                const idKey = collectionIdKey(unlocked.keys.get(keyId)!, vault.vault_id);
                let blobId: string;
                try {
                  const identity = createHmac('sha256', idKey);
                  scanner.frames(fd, record, hash, { vaultId: vault.vault_id, key, consume: chunk => { identity.update(chunk); } });
                  blobId = identity.digest('hex');
                } finally {
                  idKey.fill(0);
                  key.fill(0);
                }
                issuedLocations?.add(location);
                yield { type: 'blob', blobId, keyId, location };
              }
            }
            if (hash.digest('hex') !== stream.sha256) {
              // Preserve V-3's KEY/AUTH distinction even in a framing-only filtered pack.
              if (secondCopy === undefined && (withdrawalsOnly || blobFilter !== undefined) && stream.type === 2) {
                scanner.scan(fd, stream.bytes, stream.type, () => {}, unlocked);
              }
              check(false, changed('FILE_HASH'));
            }
          } finally {
            closeSync(fd);
          }
        }
      }
      return { skipped };
    }

    /**
     * RAW (R26-1, A-48): returns the plaintext frames of any blob under a live key, withdrawn or not. Only the callers
     * listed on `openVaultReplay` read it; a product path goes through the index or the profiles withdrawn check.
     */
    function* streamBlob(location: ReplayLocation): Generator<Buffer, void, undefined> {
      check(!closed, 'KEY');
      const { segment, stream: name, offset, encodedLength, headerSha256 } = location;
      // Location getters run here and may call close().
      check(!closed, 'KEY');
      integer(offset);
      integer(encodedLength, HEADER_BYTES + FRAME_OVERHEAD);
      const stream = packBySegment.get(`${segment}/${name}`);
      check(stream, 'INVENTORY');
      check(encodedLength <= stream.bytes - offset, 'LENGTH');
      // A caller-supplied length or hash can be wrong without a copy change. Replay-issued locations describe bytes
      // already observed in this pass. Key state (ERASED for a destroyed key) keeps its own code in both modes.
      const observed = issuedLocations?.has(location) === true;
      const fd = mapped(() => openCapturedStream(directory, stream, openSegment));
      try {
        // V-3b review item 1: the same size rule as replay(). A sealed stream has exactly its captured length; the
        // open segment's stream may only have grown since the capture.
        const size = mapped(() => fstatSync(fd).size);
        check(stream.segment === openSegment ? size >= stream.bytes : size === stream.bytes, changed('FILE_SIZE'));
        const record = mapped(() => diskRecord(fd, offset, offset + encodedLength, Buffer.alloc(HEADER_BYTES)), observed);
        check(record && record.end === offset + encodedLength, observed ? 'CHANGED' : 'LENGTH');
        check(record.type === 2, observed ? 'CHANGED' : 'SCHEMA');
        check(sha256(record.header) === headerSha256, observed ? 'CHANGED' : 'FILE_HASH');
        check(!closed, 'KEY');
        const key = unlocked.collectionEncryptionKey(record.keyId);
        try {
          // One scanner per call (never shared between two iterators), with main's full-size frame buffer: V-3b item 3
          // (a buffer sized to the record) measured worse on Linux and was undone (R18-8, D1).
          const frames = new StreamScanner().frameChunks(fd, record, undefined, { vaultId: vault.vault_id, key });
          for (const chunk of secondCopy === undefined ? frames : changedOnFault(function* () { yield* frames; })) {
            check(!closed, 'KEY');
            yield chunk;
            check(!closed, 'KEY');
          }
        } finally {
          key.fill(0);
        }
      } finally {
        closeSync(fd);
      }
    }

    const issuedLocations = secondCopy === undefined ? undefined : new WeakSet<ReplayLocation>();
    const source = {
      boundary: {
        sealed: position,
        openSegment,
        // R31-1: per open stream, its authenticated byte count and the SHA-256 of exactly those bytes (from the open
        // scan above; a repaired partial tail is not counted here and is listed in `repairs`).
        openStreams: open.files.map(file => ({ segment: openSegment, name: file.name, bytes: file.bytes, sha256: file.sha256 })),
        repairs: open.incomplete,
        lastEventSequence: open.last,
      },
      skipped,
      /** R31-1: the manifest hash at every sealed chain position (index = segment; 0 = genesis). */
      chain: chain as readonly string[],
      // P-4a (A-58): present only in second-copy mode.
      ...(copyReport === undefined ? {} : { copy: copyReport }),
      /** R31-1: SHA-256 of each requested prefix (`CaptureOptions.prefixes`) that ends on a record boundary. */
      prefixDigests: prefixDigests as ReadonlyMap<string, string>,
      replay(options?: ReplayOptions) {
        // Fix r1 (B7): only a second-copy read gets the CHANGED mapping; the default path is unchanged.
        if (secondCopy === undefined) return track(replay(options));
        // Fix r2 (m3): the caller's `blobFilter` runs outside the mapping: what it throws passes through unchanged.
        const filter = options?.blobFilter;
        const own = filter === undefined ? options : {
          ...options,
          blobFilter: (keyId: string) => {
            try {
              return filter(keyId);
            } catch (error) {
              if (error !== null && typeof error === 'object') callerErrors.add(error);
              throw error;
            }
          },
        };
        return track(changedOnFault(() => replay(own)));
      },
      streamBlob(location: ReplayLocation) {
        return track(streamBlob(location));
      },
      close() {
        closed = true;
        try {
          let firstError: unknown;
          for (const closeIterator of [...active]) {
            try {
              closeIterator();
            } catch (error) {
              firstError ??= error;
            }
          }
          active.clear();
          if (firstError !== undefined) throw firstError;
        } finally {
          clearKeys(unlocked);
        }
      },
    };
    activeIterators.set(source, active);
    return source;
  } catch (error) {
    clearKeys(unlocked);
    throw error;
  }
}
