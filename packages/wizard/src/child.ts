/**
 * Runs the shipped `foundry` CLI as a child process (ruling W1, A-59).
 *
 * - The command is `process.execPath` with the packaged CLI entry, then a FIXED argument list: the command words of an
 *   allowed command (`WIZARD_COMMANDS`), `--json`, `--vault=<folder>` when a folder is given (one argument, so a value
 *   that starts with `-` cannot become an option) and, with a secret, `--passphrase-stdin` or `--recovery-key-stdin`.
 *   `shell: false` and `windowsHide` always. No other argument can be added.
 * - A secret goes ONLY to the child's stdin. The caller hands over a copy; the runner zeroes it once it is written.
 * - The child keeps its own lock (`BUSY`), time limit, signal handling and memory ceiling. Its stdout is parsed as one
 *   JSON value; of its stderr only the last line is kept (the CLI's error line, which never holds a secret).
 * - Every running child is tracked, so the server can refuse to stop on a heartbeat timeout while one runs, and kill
 *   all of them when it stops.
 * - Stopping owns the WHOLE process tree of each child (fix r1 B3): the CLI child may run helpers of its own (PowerShell
 *   for `foundry check`, its worker). Windows: `taskkill /PID <pid> /T /F` (System32 path, fixed arguments, no shell),
 *   run BEFORE anything else so the tree walk still finds the helpers. Linux: each child starts in its own process
 *   group (`detached: true`, not unref'd) and the group is signalled: SIGTERM, then SIGKILL after a short wait; the
 *   synchronous process `exit` path sends SIGKILL at once.
 *
 * B2: the allowed commands are the step commands only. No erase, redact, collection rekey or copy removal can be run
 * from here; the one destructive exception (`vault rekey --all`, the recovery path of W4) is added with P-5b.
 */
import { Buffer } from 'node:buffer';
import { spawn, spawnSync } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import process from 'node:process';

/** The commands the wizard may run (P-5a). Later steps add theirs here, each by a recorded ruling. */
export const WIZARD_COMMANDS = ['check', 'vault status'] as const;
export type WizardCommand = (typeof WIZARD_COMMANDS)[number];

const MAX_STDOUT_BYTES = 4 * 1024 * 1024;
/** Linux: after SIGTERM to a child's process group, SIGKILL follows after this long. */
const GROUP_KILL_GRACE_MS = 2000;
const TASKKILL_TIMEOUT_MS = 10_000;

/** `taskkill.exe` under a validated `SystemRoot` (the same rule as the PowerShell path of `foundry check`). */
export function taskkillPath(env: Readonly<Record<string, string | undefined>>): string {
  const root = env.SystemRoot ?? env.SYSTEMROOT
    ?? Object.entries(env).find(([key, value]) => key.toLowerCase() === 'systemroot' && value !== undefined)?.[1];
  return root !== undefined && /^[A-Za-z]:\\[^"<>|?*\u0000-\u001f]*$/u.test(root)
    ? `${root}\\System32\\taskkill.exe` : 'taskkill.exe';
}

/**
 * Kill a child and every process it started. Windows: `taskkill /T /F` (a pid that is already gone is not an error).
 * Other systems: the child leads its own process group (spawned `detached`), so the group gets `signal`.
 * Synchronous, so the process `exit` handler can use it. Never throws.
 */
export function killProcessTree(pid: number, signal: 'SIGTERM' | 'SIGKILL',
  env: Readonly<Record<string, string | undefined>> = process.env, platform: string = process.platform): void {
  if (!Number.isSafeInteger(pid) || pid <= 0) return;
  if (platform === 'win32') {
    try {
      spawnSync(taskkillPath(env), ['/PID', String(pid), '/T', '/F'], {
        shell: false, windowsHide: true, stdio: 'ignore', timeout: TASKKILL_TIMEOUT_MS,
      });
    } catch {
      // Best effort: the tree may already be gone.
    }
    return;
  }
  try {
    process.kill(-pid, signal);
  } catch {
    // ESRCH: the whole group has already ended.
  }
}
function groupExists(pid: number): boolean {
  try {
    return process.kill(-pid, 0);
  } catch {
    return false;
  }
}

/** An orphan zombie awaits reaping by its adopter but cannot run or retain open resources. */
function groupHasLiveMembers(pid: number): boolean {
  if (!groupExists(pid)) return false;
  if (process.platform !== 'linux') return true;
  try {
    for (const name of readdirSync('/proc')) {
      if (!/^\d+$/u.test(name)) continue;
      try {
        const stat = readFileSync(`/proc/${name}/stat`, 'utf8');
        const [state, , group] = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
        if (Number(group) === pid && state !== 'Z' && state !== 'X') return true;
      } catch {
        // A process that disappeared no longer keeps the group alive.
      }
    }
    return false;
  } catch {
    return groupExists(pid);
  }
}

const pauseForExit = () => new Promise<void>(done => { setTimeout(done, 25); });
const MAX_STDERR_BYTES = 64 * 1024;

export interface ChildRequest {
  command: WizardCommand;
  /** The Foundry home (`--vault`), when the wizard has one. */
  vault?: string;
  /** A secret for stdin. The runner zeroes this Buffer after writing it (or when the child cannot start). */
  secret?: { kind: 'passphrase' | 'recovery-key'; bytes: Buffer };
}

export interface ChildResult {
  /** Exit code; null when the child was killed or could not start. */
  code: number | null;
  /** The parsed stdout, when it is one JSON value. */
  json?: unknown;
  /** The last non-empty stderr line (the CLI's one error line), without the trailing line break. */
  errorLine?: string;
  /** True when the runner killed the child (server stopping). */
  killed: boolean;
}

/** The fixed argument list for one request (exported for tests). Throws on a command that is not allowed. */
export function childArguments(cliEntry: string, request: Omit<ChildRequest, 'secret'> & { secretKind?: 'passphrase' | 'recovery-key' }): string[] {
  if (!(WIZARD_COMMANDS as readonly string[]).includes(request.command)) {
    throw new Error('the wizard may not run this command');
  }
  if (request.vault !== undefined && (request.vault.length === 0 || /[\u0000-\u001f\u007f]/u.test(request.vault))) {
    throw new Error('the folder name is not valid');
  }
  return [
    cliEntry,
    ...request.command.split(' '),
    '--json',
    ...(request.vault !== undefined ? [`--vault=${request.vault}`] : []),
    ...(request.secretKind === 'passphrase' ? ['--passphrase-stdin'] : []),
    ...(request.secretKind === 'recovery-key' ? ['--recovery-key-stdin'] : []),
  ];
}

function lastLine(text: string): string | undefined {
  const lines = text.split(/\r?\n/u).filter(line => line.length > 0);
  return lines.at(-1);
}

export class ChildRunner {
  readonly #cliEntry: string;
  readonly #env: Record<string, string | undefined>;
  readonly #running = new Set<ChildProcess>();
  /** Group ownership is independent of the child handle and survives its `close`. */
  readonly #groups = new Map<number, Promise<void> | undefined>();
  #stopped = false;

  constructor(cliEntry: string, env: Record<string, string | undefined> = process.env) {
    this.#cliEntry = cliEntry;
    this.#env = env;
  }

  /** How many children run now. */
  get running(): number {
    return this.#running.size;
  }

  /** Run one CLI command to its end. Never throws for a failing command; a refused request throws before any spawn. */
  run(request: ChildRequest): Promise<ChildResult> {
    const secret = request.secret;
    let args: string[];
    try {
      if (this.#stopped) throw new Error('the wizard is stopping');
      args = childArguments(this.#cliEntry, {
        command: request.command, vault: request.vault, secretKind: secret?.kind,
      });
    } catch (error) {
      secret?.bytes.fill(0);
      return Promise.reject(error);
    }
    return new Promise<ChildResult>(resolveRun => {
      let child: ChildProcess;
      try {
        // Not unref'd: the wizard waits for its children. `detached` only off Windows (there it means a new console).
        child = spawn(process.execPath, args, {
          shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], env: this.#env,
          ...(process.platform === 'win32' ? {} : { detached: true }),
        });
      } catch {
        secret?.bytes.fill(0);
        resolveRun({ code: null, killed: false });
        return;
      }
      this.#running.add(child);
      const group = process.platform === 'win32' ? undefined : child.pid;
      if (group !== undefined) this.#groups.set(group, undefined);
      const out: Buffer[] = [];
      let outBytes = 0;
      const errs: Buffer[] = [];
      let errBytes = 0;
      child.stdout?.on('data', chunk => {
        if (outBytes + chunk.length <= MAX_STDOUT_BYTES) out.push(Buffer.from(chunk));
        outBytes += chunk.length;
      });
      child.stderr?.on('data', chunk => {
        if (errBytes + chunk.length <= MAX_STDERR_BYTES) errs.push(Buffer.from(chunk));
        errBytes += chunk.length;
      });
      // A child that ends before reading stdin gives EPIPE: harmless, the secret copy is zeroed either way.
      child.stdin?.on('error', () => {});
      if (secret !== undefined && child.stdin !== null) {
        child.stdin.write(secret.bytes, () => secret.bytes.fill(0));
        child.stdin.end();
      } else {
        secret?.bytes.fill(0);
        child.stdin?.end();
      }
      let settled = false;
      const finish = (code: number | null) => {
        if (settled) return;
        settled = true;
        this.#running.delete(child);
        if (group !== undefined && this.#groups.has(group)) void this.#stopGroup(group);
        secret?.bytes.fill(0);
        const stdout = outBytes <= MAX_STDOUT_BYTES ? Buffer.concat(out).toString('utf8') : '';
        const stderr = Buffer.concat(errs).toString('utf8');
        let json: unknown;
        try {
          json = stdout.trim().length > 0 ? JSON.parse(stdout) as unknown : undefined;
        } catch {
          json = undefined;
        }
        const errorLine = lastLine(stderr);
        resolveRun({
          code, killed: this.#stopped,
          ...(json !== undefined ? { json } : {}),
          ...(errorLine !== undefined ? { errorLine } : {}),
        });
      };
      child.on('error', () => finish(null));
      child.on('close', code => finish(code));
    });
  }

  #stopGroup(pid: number): Promise<void> {
    const stopping = this.#groups.get(pid);
    if (stopping !== undefined) return stopping;
    const task = (async () => {
      if (!groupHasLiveMembers(pid)) return;
      killProcessTree(pid, 'SIGTERM', this.#env);
      const deadline = Date.now() + GROUP_KILL_GRACE_MS;
      while (groupExists(pid) && Date.now() < deadline) await pauseForExit();
      if (!groupHasLiveMembers(pid)) return;
      killProcessTree(pid, 'SIGKILL', this.#env);
      // Signal delivery is asynchronous. Keep the event loop alive until remaining members have stopped.
      while (groupHasLiveMembers(pid)) await pauseForExit();
    })().finally(() => this.#groups.delete(pid));
    this.#groups.set(pid, task);
    return task;
  }

  /**
   * Stop: refuse new runs and kill every running child WITH its descendants (B3). `force` (the synchronous process
   * `exit` path) sends SIGKILL at once; otherwise the group gets SIGTERM and, after a short wait, SIGKILL. Windows always
   * uses `taskkill /T /F`. Safe to call more than once.
   */
  killAll(force = false): Promise<void> {
    this.#stopped = true;
    if (process.platform !== 'win32') {
      if (force) {
        for (const pid of this.#groups.keys()) killProcessTree(pid, 'SIGKILL', this.#env);
        return Promise.resolve();
      }
      return Promise.all([...this.#groups.keys()].map(pid => this.#stopGroup(pid))).then(() => {});
    }
    for (const child of this.#running) {
      const pid = child.pid;
      if (pid === undefined) continue;
      killProcessTree(pid, 'SIGKILL', this.#env);
      try {
        child.kill('SIGKILL');
      } catch {
        // Best effort: the child may already be gone.
      }
    }
    return Promise.resolve();
  }
}
