/**
 * Runs the shipped `foundry` CLI as a child process (ruling W1, A-59; expanded for P-5b W4, A-62).
 *
 * - The command is `process.execPath` with the packaged CLI entry, then a FIXED argument list: the exact command words
 *   of an allowed command (`WIZARD_COMMANDS`), `--json`, `--vault=<folder>` when a folder is given (one argument, so a
 *   value starting with `-` cannot become an option) and, with secrets, `--passphrase-stdin` or `--recovery-key-stdin`.
 *   `shell: false` and `windowsHide` always. No other argument can be added.
 * - Secret count is fixed per allowlisted command (`0` for check/status, `1` for init/verify-recovery, `2` for
 *   `vault rekey --all`). Secrets are validated BEFORE spawning (reject empty, `\r`, `\n`, NUL, lone surrogates;
 *   never trimmed or normalized) and written as ONE UTF-8 Buffer to stdin, then zeroed immediately.
 * - `vault rekey --all` is marked disconnect-protected (`keepAliveOnDisconnect`): browser close or heartbeat timeout
 *   never kills an in-flight rekey (ruling #5).
 */
import { Buffer, isUtf8 } from 'node:buffer';
import { spawn, spawnSync } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import process from 'node:process';

/** Exact allowlisted wizard CLI commands (B2, A-60, A-62). Never allow bare prefixes like `vault rekey`. */
export const WIZARD_COMMANDS = [
  'check',
  'vault status',
  'init',
  'vault verify-recovery',
  'vault rekey --all',
] as const;
export type WizardCommand = (typeof WIZARD_COMMANDS)[number];

interface CommandSecretSpec {
  count: 0 | 1 | 2;
  kind?: 'passphrase' | 'recovery-key';
  protectOnDisconnect?: boolean;
}

const COMMAND_SPECS: Readonly<Record<WizardCommand, CommandSecretSpec>> = {
  'check': { count: 0 },
  'vault status': { count: 0 },
  'init': { count: 1, kind: 'passphrase' },
  'vault verify-recovery': { count: 1, kind: 'recovery-key' },
  'vault rekey --all': { count: 2, kind: 'passphrase', protectOnDisconnect: true },
};

const MAX_STDOUT_BYTES = 4 * 1024 * 1024;
/** Linux: after SIGTERM to a child's process group, SIGKILL follows after this long. */
const GROUP_KILL_GRACE_MS = 2000;
const TASKKILL_TIMEOUT_MS = 10_000;

function hasLoneSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) i++;
      else return true;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/** Validate a single stdin secret before spawn: non-empty, no CR/LF/NUL, no lone UTF-16 surrogates. Never trims. */
export function validateSecretString(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error('secret must be a non-empty string');
  }
  if (value.includes('\r') || value.includes('\n') || value.includes('\0') || hasLoneSurrogate(value)) {
    throw new Error('secret must not contain line breaks, NUL bytes or lone surrogates');
  }
  return value;
}

/** Validate a secret Buffer before spawn without decoding to an immutable JS string: non-empty valid UTF-8, no CR/LF/NUL. */
function validateSecretBuffer(bytes: Buffer): void {
  if (bytes.length === 0) throw new Error('secret must be non-empty');
  for (const byte of bytes) {
    if (byte === 0x0a || byte === 0x0d || byte === 0x00) {
      throw new Error('secret must not contain line breaks or NUL bytes');
    }
  }
  if (!isUtf8(bytes)) {
    throw new Error('secret must be valid UTF-8');
  }
}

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
  /** Single Buffer secret for stdin (zeroed by the runner). */
  secret?: { kind: 'passphrase' | 'recovery-key'; bytes: Buffer };
  /** Ordered stdin secrets (`readonly (string | Buffer)[]`), count fixed per allowlisted command (P-5b). Buffer elements are zeroed. */
  secrets?: readonly (string | Buffer)[];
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
export function childArguments(cliEntry: string, request: Omit<ChildRequest, 'secret' | 'secrets'> & { secretKind?: 'passphrase' | 'recovery-key' }): string[] {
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

function buildStdinPayload(request: ChildRequest): { payload?: Buffer; secretKind?: 'passphrase' | 'recovery-key' } {
  const spec = COMMAND_SPECS[request.command];
  if (spec === undefined) throw new Error('the wizard may not run this command');
  if (request.secret !== undefined && request.secrets !== undefined) {
    throw new Error('pass either secret or secrets, not both');
  }
  if (spec.count === 0) {
    if (request.secret !== undefined || (request.secrets !== undefined && request.secrets.length > 0)) {
      throw new Error('this command takes no stdin secrets');
    }
    return {};
  }
  if (request.secret !== undefined) {
    if (spec.count !== 1 || request.secret.kind !== spec.kind) {
      throw new Error('wrong secret kind or count for this command');
    }
    validateSecretBuffer(request.secret.bytes);
    const out = Buffer.alloc(request.secret.bytes.length + 1);
    request.secret.bytes.copy(out, 0);
    out[request.secret.bytes.length] = 0x0a;
    request.secret.bytes.fill(0);
    return { payload: out, secretKind: spec.kind };
  }
  if (request.secrets === undefined || request.secrets.length !== spec.count) {
    throw new Error(`this command requires exactly ${spec.count} secret(s)`);
  }
  // Explicit indexed own-property loop rejects sparse/inherited holes; copy all buffers BEFORE zeroing caller inputs.
  const parts: Buffer[] = [];
  const callerBuffers: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    for (let i = 0; i < spec.count; i++) {
      if (!Object.hasOwn(request.secrets, i)) throw new Error('secret must be a non-empty string or Buffer');
      const item = request.secrets[i];
      if (item instanceof Uint8Array) {
        callerBuffers.push(item);
        const buf = Buffer.alloc(item.length);
        buf.set(item);
        parts.push(buf); // Register BEFORE validating so invalid buffers are still zeroed in finally.
        validateSecretBuffer(buf);
        totalBytes += buf.length + 1;
      } else {
        const text = validateSecretString(item);
        const len = Buffer.byteLength(text, 'utf8');
        const buf = Buffer.alloc(len);
        buf.write(text, 'utf8');
        parts.push(buf);
        totalBytes += len + 1;
      }
    }
    const out = Buffer.alloc(totalBytes);
    let offset = 0;
    for (const part of parts) {
      part.copy(out, offset);
      offset += part.length;
      out[offset++] = 0x0a;
    }
    return { payload: out, secretKind: spec.kind };
  } finally {
    for (const part of parts) part.fill(0);
    for (const caller of callerBuffers) caller.fill(0);
  }
}

function lastLine(text: string): string | undefined {
  const lines = text.split(/\r?\n/u).filter(line => line.length > 0);
  return lines.at(-1);
}

interface TrackedChild {
  process: ChildProcess;
  protectOnDisconnect: boolean;
  group?: number;
}

export class ChildRunner {
  readonly #cliEntry: string;
  readonly #env: Record<string, string | undefined>;
  readonly #running = new Map<ChildProcess, TrackedChild>();
  /** Group ownership is independent of the child handle and survives its `close`. */
  readonly #groups = new Map<number, { task: Promise<void> | undefined; protectOnDisconnect: boolean }>();
  #stopped = false;

  constructor(cliEntry: string, env: Record<string, string | undefined> = process.env) {
    this.#cliEntry = cliEntry;
    this.#env = env;
  }

  /** How many children run now. */
  get running(): number {
    return this.#running.size;
  }

  /** True while a disconnect-protected child (such as `vault rekey --all`) is running. */
  get hasProtectedRunning(): boolean {
    for (const entry of this.#running.values()) if (entry.protectOnDisconnect) return true;
    return false;
  }

  /** Run one CLI command to its end. Never throws for a failing command; a refused request throws before any spawn. */
  run(request: ChildRequest): Promise<ChildResult> {
    let args: string[];
    let payload: Buffer | undefined;
    try {
      if (this.#stopped) throw new Error('the wizard is stopping');
      const built = buildStdinPayload(request);
      payload = built.payload;
      args = childArguments(this.#cliEntry, {
        command: request.command, vault: request.vault, secretKind: built.secretKind,
      });
    } catch (error) {
      request.secret?.bytes.fill(0);
      payload?.fill(0);
      return Promise.reject(error);
    }
    const protectOnDisconnect = COMMAND_SPECS[request.command].protectOnDisconnect === true;
    return new Promise<ChildResult>(resolveRun => {
      let child: ChildProcess;
      try {
        // Not unref'd: the wizard waits for its children. `detached` only off Windows (there it means a new console).
        child = spawn(process.execPath, args, {
          shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], env: this.#env,
          ...(process.platform === 'win32' ? {} : { detached: true }),
        });
      } catch {
        payload?.fill(0);
        resolveRun({ code: null, killed: false });
        return;
      }
      const group = process.platform === 'win32' ? undefined : child.pid;
      this.#running.set(child, { process: child, protectOnDisconnect, ...(group !== undefined ? { group } : {}) });
      if (group !== undefined) this.#groups.set(group, { task: undefined, protectOnDisconnect });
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
      // A child that ends before reading stdin gives EPIPE: harmless, the secret buffer is zeroed either way.
      child.stdin?.on('error', () => {});
      if (payload !== undefined && child.stdin !== null) {
        const bytes = payload;
        child.stdin.write(bytes, () => bytes.fill(0));
        child.stdin.end();
      } else {
        payload?.fill(0);
        child.stdin?.end();
      }
      let settled = false;
      const finish = (code: number | null) => {
        if (settled) return;
        settled = true;
        this.#running.delete(child);
        if (group !== undefined && this.#groups.has(group)) void this.#stopGroup(group);
        payload?.fill(0);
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
          code, killed: this.#stopped && !protectOnDisconnect,
          ...(json !== undefined ? { json } : {}),
          ...(errorLine !== undefined ? { errorLine } : {}),
        });
      };
      child.on('error', () => finish(null));
      child.on('close', code => finish(code));
    });
  }

  #stopGroup(pid: number): Promise<void> {
    const entry = this.#groups.get(pid);
    if (entry === undefined) return Promise.resolve();
    if (entry.task !== undefined) return entry.task;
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
    entry.task = task;
    return task;
  }

  /**
   * Stop: refuse new runs and kill running children WITH descendants (B3).
   * When `disconnectOnly` is true (browser closed or heartbeat timeout), disconnect-protected children
   * (`vault rekey --all`) are NOT killed so an in-flight rekey finishes cleanly (A-62).
   */
  killAll(force = false, disconnectOnly = false): Promise<void> {
    this.#stopped = true;
    if (process.platform !== 'win32') {
      if (force) {
        for (const [pid, info] of this.#groups.entries()) {
          if (disconnectOnly && info.protectOnDisconnect) continue;
          killProcessTree(pid, 'SIGKILL', this.#env);
        }
        return Promise.resolve();
      }
      const targets = [...this.#groups.entries()]
        .filter(([, info]) => !(disconnectOnly && info.protectOnDisconnect))
        .map(([pid]) => this.#stopGroup(pid));
      return Promise.all(targets).then(() => {});
    }
    for (const [child, info] of this.#running.entries()) {
      if (disconnectOnly && info.protectOnDisconnect) continue;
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
