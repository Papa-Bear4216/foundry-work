/**
 * A-51 (AR-2): the ONE global lock order. A thread may take a lock only while every lock it already holds has a lower
 * rank:
 *
 *   home (1) -> second-copy drive (2) -> working vault writer (3) -> index writer (4) -> keyring publish (5)
 *
 * - home: the CLI home lock (`packages/cli/src/lock.ts`, `acquireLock`).
 * - drive: a second-copy drive's writer lock (`second-copy.ts`, `takeTargetLock`). A second-copy target's own vault
 *   writer lock is the same file, so it counts as the drive lock (rank 2), never as rank 3.
 * - vault writer: the working vault's writer lock (`vault-writer.ts`: `initializeVault`, `createVault`,
 *   `VaultWriter.open`).
 * - index writer: the index serialization lock (`packages/index/src/store.ts`, `openWriterLock`).
 * - keyring publish: the keyring file's publish lock (`keyring-file.ts`, `publishKeyring`); always the innermost lock.
 *
 * `acquireWriterLock` is the shared primitive behind the drive, vault writer and keyring-publish locks; the rank is set
 * at each caller through `rankedLock`, never inside it.
 *
 * Tracking is per thread: module state is per thread in Node, and the CLI runs a command in a worker thread. The CLI
 * supervisor thread tracks the home lock itself; the worker starts with `assumeLockHeld('home')`, because a worker runs
 * only while the supervisor holds the home lock (or for a command that takes no lock at all, where rank 1 is never
 * requested in the worker).
 *
 * A lock whose rank is LOWER than a held lock is refused before anything is touched (no lock file is created). A lock
 * of the SAME rank as a held lock is refused only after the real lock attempt, so a busy lock keeps its existing error
 * (for example the home lock's `BUSY`); a lock that was taken is released again before the error is thrown. No
 * re-entrant case exists today. Every refusal is a `LockOrderError` (code `LOCK_ORDER`), an internal error.
 */

export const LOCK_RANKS = Object.freeze({
  home: 1,
  drive: 2,
  'vault writer': 3,
  'index writer': 4,
  'keyring publish': 5,
} as const);

export type LockName = keyof typeof LOCK_RANKS;

export class LockOrderError extends Error {
  readonly code = 'LOCK_ORDER';

  constructor(requested: LockName, held: LockName) {
    super(`Internal error: lock order violated: the ${requested} lock (rank ${LOCK_RANKS[requested]}) was requested `
      + `while the ${held} lock (rank ${LOCK_RANKS[held]}) is held. The order is home, drive, vault writer, index `
      + 'writer, keyring publish.');
    this.name = 'LockOrderError';
  }
}

/** The locks this thread holds, each with the token of the acquisition that holds it. */
const held = new Map<LockName, symbol>();

function highestHeldFrom(rank: number): LockName | undefined {
  let found: LockName | undefined;
  for (const name of held.keys()) {
    if (LOCK_RANKS[name] >= rank && (found === undefined || LOCK_RANKS[name] > LOCK_RANKS[found])) found = name;
  }
  return found;
}

/**
 * Take a lock under the global order. `acquire` takes the real lock and returns its handle; the handle's `release`
 * method (`close` for a SQLite lock, `release` for the home lock) is wrapped so that it also unregisters the rank,
 * once, on every path (a later call finds nothing to unregister).
 */
export function rankedLock<T extends object, K extends keyof T>(name: LockName, acquire: () => T, release: K): T {
  const rank = LOCK_RANKS[name];
  const higher = highestHeldFrom(rank + 1);
  if (higher !== undefined) throw new LockOrderError(name, higher);
  const lock = acquire();
  const original = lock[release] as unknown as (...args: unknown[]) => unknown;
  if (held.has(name)) {
    try { original.call(lock); } catch { /* The order error is the one reported. */ }
    throw new LockOrderError(name, name);
  }
  const token = Symbol(name);
  held.set(name, token);
  (lock as Record<K, unknown>)[release] = (...args: unknown[]) => {
    try {
      return original.apply(lock, args);
    } finally {
      if (held.get(name) === token) held.delete(name);
    }
  };
  return lock;
}

/**
 * Record a lock that another thread holds on this thread's behalf for the thread's whole life (the CLI worker:
 * `home`). It is never unregistered.
 */
export function assumeLockHeld(name: LockName): void {
  if (!held.has(name)) held.set(name, Symbol(name));
}

/** The locks this thread holds, lowest rank first. */
export function heldLockNames(): LockName[] {
  return [...held.keys()].sort((a, b) => LOCK_RANKS[a] - LOCK_RANKS[b]);
}
