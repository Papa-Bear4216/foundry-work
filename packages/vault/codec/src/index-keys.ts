import type { Buffer } from 'node:buffer';
import { readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { publishKeyring, syncDirectory } from './keyring-file.ts';
import { encodeIndexKeyring, updateIndexEntry } from './keyring.ts';
import type { Unlock } from './keyring.ts';

/**
 * P-4a (A-58, A2): write the throwaway index keyring of an in-place second-copy read at `path` (a new file in the
 * caller's staging folder; an existing file fails). It is derived from the copy's keyring at `sourcePath`, which is
 * only read, and holds no key entry (`encodeIndexKeyring`). The same credential opens both. Pass `path` as the
 * `indexKeyring` of the index's `secondCopy` option.
 */
export function writeIndexKeyring(sourcePath: string, path: string, vaultId: string, credential: Unlock): void {
  publishKeyring(path, encodeIndexKeyring(readFileSync(sourcePath), vaultId, credential));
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
