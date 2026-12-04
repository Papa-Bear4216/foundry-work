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
 * supervisor thread tracks the home lock itself and passes its real state to the worker (AR2-F2): the worker calls
 * `assumeLockHeld('home')` only when the supervisor holds the home lock for that run.
 *
 * AR2-F1: the check runs BEFORE any file-system call. A request is refused when a held lock has a HIGHER rank, or the
 * SAME rank for ranks 2 to 5; nothing is opened or created then. The home lock (rank 1) is exempt from the equal-rank
 * check: two different homes may be locked in one process, and taking the same home twice keeps the real lock's `BUSY`.
 * No re-entrant case exists today. Every refusal is a `LockOrderError` (code `LOCK_ORDER`), an internal error.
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

/** The locks this thread holds: each name with the tokens of the acquisitions that hold it (home may hold several). */
const held = new Map<LockName, Set<symbol>>();

/** The held lock that refuses a request for `name`, if any (the highest one). */
function refusing(name: LockName): LockName | undefined {
  const rank = LOCK_RANKS[name];
  let found: LockName | undefined;
  for (const [other, tokens] of held) {
    if (tokens.size === 0) continue;
    const otherRank = LOCK_RANKS[other];
    const refuses = otherRank > rank || (otherRank === rank && rank !== LOCK_RANKS.home);
    if (refuses && (found === undefined || otherRank > LOCK_RANKS[found])) found = other;
  }
  return found;
}

function register(name: LockName): symbol {
  const token = Symbol(name);
  const tokens = held.get(name) ?? new Set<symbol>();
  tokens.add(token);
  held.set(name, tokens);
  return token;
}

function unregister(name: LockName, token: symbol): void {
  const tokens = held.get(name);
  if (tokens === undefined) return;
  tokens.delete(token);
  if (tokens.size === 0) held.delete(name);
}

/**
 * Take a lock under the global order. The order is checked first; only then does `acquire` take the real lock and
 * return its handle. The handle's `release` method (`close` for a SQLite lock, `release` for the home lock) is wrapped
 * so that it also unregisters this acquisition, once, on every path (a later call finds nothing to unregister).
 */
export function rankedLock<T extends object, K extends keyof T>(name: LockName, acquire: () => T, release: K): T {
  const blocker = refusing(name);
  if (blocker !== undefined) throw new LockOrderError(name, blocker);
  const lock = acquire();
  const original = lock[release] as unknown as (...args: unknown[]) => unknown;
  const token = register(name);
  (lock as Record<K, unknown>)[release] = (...args: unknown[]) => {
    try {
      return original.apply(lock, args);
    } finally {
      unregister(name, token);
    }
  };
  return lock;
}

/**
 * Record a lock that another thread holds on this thread's behalf for the thread's whole life (the CLI worker:
 * `home`, when the supervisor holds it). It is never unregistered.
 */
export function assumeLockHeld(name: LockName): void {
  if (!held.has(name)) register(name);
}

/** The locks this thread holds (each name once), lowest rank first. */
export function heldLockNames(): LockName[] {
  return [...held.keys()].sort((a, b) => LOCK_RANKS[a] - LOCK_RANKS[b]);
}