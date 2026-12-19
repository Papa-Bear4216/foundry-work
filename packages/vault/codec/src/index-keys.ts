import type { Buffer } from 'node:buffer';
import { readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { check } from './bytes.ts';
import { insideCopy } from './copy-path.ts';
import { publishKeyring, syncDirectory } from './keyring-file.ts';
import { encodeIndexKeyring, updateIndexEntry } from './keyring.ts';
import type { Unlock } from './keyring.ts';

/**
 * P-4a (A-58, A2; fix r2 M2): write the throwaway index keyring of an in-place second-copy read at `path` (a new file
 * in the caller's staging folder; an existing file fails): its own fresh master key, wrapped only under `ephemeral`
 * (see `encodeIndexKeyring`); no key entry and nothing of the copy's keyring. Fix r1 B1, B2: a `path` inside the copy
 * at `copyRoot` (also through a link, a junction or another name of the same folder) is refused with INSIDE_COPY
 * before any lock, pending-file cleanup or write.
 */
export function writeIndexKeyring(copyRoot: string, path: string, vaultId: string, ephemeral: Buffer): void {
  check(!insideCopy(copyRoot, path), 'INSIDE_COPY');
  publishKeyring(path, encodeIndexKeyring(vaultId, ephemeral));
}

/** Stage a generation under a caller-selected 16-byte hex ID. Retrying returns the same active key. */
export function stageIndexKey(path: string, vaultId: string, credential: Unlock, indexKeyId: string): Buffer {
  const previous = readFileSync(path);
  const { next, key } = updateIndexEntry(previous, vaultId, credential, indexKeyId, 'stage');
  try {
    if (next) publishKeyring(path, next, previous);
    else syncDirectory(dirname(path));
    return key!;
  } catch (error) {
    key?.fill(0);
    throw error;
  }
}

/** Retire the old generation after publishing its replacement. A retired ID remains reserved. */
export function retireIndexKey(path: string, vaultId: string, credential: Unlock, indexKeyId: string): void {
  const previous = readFileSync(path);
  const { next } = updateIndexEntry(previous, vaultId, credential, indexKeyId, 'retire');
  if (next) publishKeyring(path, next, previous);
  else syncDirectory(dirname(path));
}
