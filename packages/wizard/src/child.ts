/**
 * Runs the shipped `foundry` CLI as a child process (W1, A-59; P-5b A-62; P-5c A-64).
 *
 * - Discriminated-union `ChildRequest` with one strict argv builder per allowlisted command variant.
 *   No route may pass arbitrary argv or flags, and `--reveal` cannot be expressed.
 * - Spawns `process.execPath` + packaged CLI entry directly with `shell: false` and `windowsHide: true`
 *   (never `.cmd` shims, so cancellation reaches the actual process).
 * - Display names (`profile add`) and consent notes (`consent record`) NEVER go in argv: they travel on
 *   stdin line 2 as JSON `{ displayName? }` / `{ note? }` via `--fields-stdin`, right after the passphrase
 *   on line 1, and all stdin Buffers are zeroed immediately after write.
 * - Positional paths (`target`, `path`) must be absolute local paths (no control chars, no leading `-`,
 *   no UNC / `\\?\` / `\\.\`), so they can never be parsed as CLI flags or contact network shares.
 * - `start(request)` returns a handle whose `cancel()` kills ONLY that child handle (and its process group
 *   or Windows process tree via `taskkill /PID <pid> /T /F`), leaving unrelated children and the server intact.
 */
import { Buffer, isUtf8 } from 'node:buffer';
import { spawn, spawnSync } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import process from 'node:process';
import { validateRawImportPath } from './import-path.ts';

/** Exact allowlisted wizard CLI commands (B2, A-60, A-62, A-64). */
export const WIZARD_COMMANDS = [
  'check',
  'vault status',
  'init',
  'vault verify-recovery',
  'vault rekey --all',
  'vault copy check-target',
  'vault copy init',
  'vault schedule set',
  'vault schedule status',
  'profile add',
  'profile list',
  'consent record',
  'consent list',
  'import',
] as const;
export type WizardCommand = (typeof WIZARD_COMMANDS)[number];

export type ProfileKind = 'me' | 'partner' | 'child' | 'other';
export type ConsentSubjectKind = 'partner' | 'child' | 'other';
export type ConsentBasis = 'exported-by-them' | 'parent-or-guardian' | 'shared-conversation' | 'other';
export type ScheduleCadence = 'daily' | 'weekly' | 'monthly' | 'manual';

const PROFILE_KINDS = new Set<string>(['me', 'partner', 'child', 'other']);
const CONSENT_KINDS = new Set<string>(['partner', 'child', 'other']);
const CONSENT_BASES = new Set<string>(['exported-by-them', 'parent-or-guardian', 'shared-conversation', 'other']);
const CADENCES = new Set<string>(['daily', 'weekly', 'monthly', 'manual']);
const COPY_LABEL_RE = /^[A-Za-z0-9._-]{1,32}$/u;

interface BaseRequest {
  vault?: string;
  secret?: { kind: 'passphrase' | 'recovery-key'; bytes: Buffer };
  secrets?: readonly (string | Buffer)[];
}

export type ChildRequest =
  | (BaseRequest & { command: 'check' })
  | (BaseRequest & { command: 'vault status' })
  | (BaseRequest & { command: 'init' })
  | (BaseRequest & { command: 'vault verify-recovery' })
  | (BaseRequest & { command: 'vault rekey --all' })
  | (BaseRequest & { command: 'vault copy check-target'; target: string })
  | (BaseRequest & { command: 'vault copy init'; target: string; label?: string; adopt?: boolean })
  | (BaseRequest & { command: 'vault schedule set'; cadence: ScheduleCadence })
  | (BaseRequest & { command: 'vault schedule status' })
  | (BaseRequest & { command: 'profile add'; profile: ProfileKind; displayName?: string })
  | (BaseRequest & { command: 'profile list' })
  | (BaseRequest & { command: 'consent record'; profile: ConsentSubjectKind; basis: ConsentBasis; note?: string })
  | (BaseRequest & { command: 'consent list' })
  | (BaseRequest & { command: 'import'; path: string; profile: ProfileKind });

interface CommandSecretSpec {
  count: 0 | 1 | 2;
  kind?: 'passphrase' | 'recovery-key';
  protectOnDisconnect?: boolean;
  fieldsStdin?: boolean;
}

const COMMAND_SPECS: Readonly<Record<WizardCommand, CommandSecretSpec>> = {
  'check': { count: 0 },
  'vault status': { count: 0 },
  'init': { count: 1, kind: 'passphrase' },
  'vault verify-recovery': { count: 1, kind: 'recovery-key' },
  'vault rekey --all': { count: 2, kind: 'passphrase', protectOnDisconnect: true },
  'vault copy check-target': { count: 0 },
  'vault copy init': { count: 1, kind: 'passphrase' },
  'vault schedule set': { count: 0 },
  'vault schedule status': { count: 0 },
  'profile add': { count: 1, kind: 'passphrase', fieldsStdin: true },
  'profile list': { count: 1, kind: 'passphrase' },
  'consent record': { count: 1, kind: 'passphrase', fieldsStdin: true },
  'consent list': { count: 1, kind: 'passphrase' },
  'import': { count: 1, kind: 'passphrase', protectOnDisconnect: true },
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

/** Validate an absolute local path operand so it can never be interpreted as a CLI flag or UNC share. */
function requireAbsolutePathOperand(raw: unknown, label: string): string {
  if (typeof raw !== 'string') throw new Error(`${label} must be a path`);
  const valid = validateRawImportPath(raw, process.platform);
  if (valid === undefined || valid.startsWith('-')) {
    throw new Error(`${label} must be an absolute local path`);
  }
  return valid;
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

export interface ChildResult {
  /** Exit code; null when the child was killed or could not start. */
  code: number | null;
  /** The parsed stdout, when it is one JSON value. */
  json?: unknown;
  /** The last non-empty stderr line (the CLI's one error line), without the trailing line break. */
  errorLine?: string;
  /** True when the runner killed the child (server stopping or explicit cancel). */
  killed: boolean;
}

export interface RunningChildHandle {
  readonly pid: number | undefined;
  readonly done: Promise<ChildResult>;
  /** Cancel ONLY this child handle (and its process tree), leaving unrelated children untouched. */
  cancel(): Promise<void>;
}

/** One strict argv builder per discriminated-union command variant (A-64). */
export function childArguments(
  cliEntry: string,
  request: Record<string, unknown> & { command: string; vault?: string; secretKind?: 'passphrase' | 'recovery-key' },
): string[] {
  if (!(WIZARD_COMMANDS as readonly string[]).includes(request.command)) {
    throw new Error('the wizard may not run this command');
  }
  if (request.vault !== undefined && (typeof request.vault !== 'string' || request.vault.length === 0 || /[\u0000-\u001f\u007f]/u.test(request.vault))) {
    throw new Error('the folder name is not valid');
  }
  const cmd = request.command as WizardCommand;
  const args: string[] = [cliEntry, ...cmd.split(' ')];

  switch (cmd) {
    case 'check':
    case 'vault status':
    case 'init':
    case 'vault verify-recovery':
    case 'vault rekey --all':
    case 'vault schedule status':
    case 'profile list':
    case 'consent list':
      break;
    case 'vault copy check-target':
      args.push(requireAbsolutePathOperand(request.target, 'target'));
      break;
    case 'vault copy init': {
      args.push(requireAbsolutePathOperand(request.target, 'target'));
      if (request.label !== undefined && request.label !== '') {
        if (typeof request.label !== 'string' || !COPY_LABEL_RE.test(request.label)) {
          throw new Error('copy label must be 1 to 32 letters, digits, dot, dash or underscore');
        }
        args.push(`--label=${request.label}`);
      }
      if (request.adopt === true) args.push('--adopt');
      break;
    }
    case 'vault schedule set': {
      if (typeof request.cadence !== 'string' || !CADENCES.has(request.cadence)) {
        throw new Error('invalid schedule cadence');
      }
      args.push(`--cadence=${request.cadence}`);
      break;
    }
    case 'profile add': {
      if (typeof request.profile !== 'string' || !PROFILE_KINDS.has(request.profile)) {
        throw new Error('invalid profile kind');
      }
      args.push(request.profile, '--fields-stdin');
      break;
    }
    case 'consent record': {
      if (typeof request.profile !== 'string' || !CONSENT_KINDS.has(request.profile)) {
        throw new Error('invalid consent subject profile');
      }
      if (typeof request.basis !== 'string' || !CONSENT_BASES.has(request.basis)) {
        throw new Error('invalid consent basis');
      }
      if (request.basis === 'parent-or-guardian' && request.profile !== 'child') {
        throw new Error('parent-or-guardian basis is only valid for child profiles');
      }
      args.push(request.profile, `--basis=${request.basis}`, '--fields-stdin');
      break;
    }
    case 'import': {
      if (typeof request.profile !== 'string' || !PROFILE_KINDS.has(request.profile)) {
        throw new Error('invalid import profile');
      }
      args.push(requireAbsolutePathOperand(request.path, 'archive path'), `--profile=${request.profile}`, '--timeout=604800');
      break;
    }
    default: {
      const exhaustive: never = cmd;
      throw new Error(`unsupported command: ${String(exhaustive)}`);
    }
  }

  args.push('--json');
  if (request.vault !== undefined) args.push(`--vault=${request.vault}`);
  if (request.secretKind === 'passphrase') args.push('--passphrase-stdin');
  if (request.secretKind === 'recovery-key') args.push('--recovery-key-stdin');
  return args;
}

function buildFieldsLine(request: ChildRequest): Buffer | undefined {
  if (request.command === 'profile add') {
    const obj: Record<string, string> = {};
    if (request.displayName !== undefined && request.displayName.length > 0) {
      if (hasLoneSurrogate(request.displayName)) throw new Error('display name contains invalid surrogate');
      obj.displayName = request.displayName;
    }
    return Buffer.from(JSON.stringify(obj) + '\n', 'utf8');
  }
  if (request.command === 'consent record') {
    const obj: Record<string, string> = {};
    if (request.note !== undefined && request.note.length > 0) {
      if (hasLoneSurrogate(request.note)) throw new Error('consent note contains invalid surrogate');
      obj.note = request.note;
    }
    return Buffer.from(JSON.stringify(obj) + '\n', 'utf8');
  }
  return undefined;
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

  const fieldsLine = spec.fieldsStdin ? buildFieldsLine(request) : undefined;
  const parts: Buffer[] = [];
  const callerBuffers: Uint8Array[] = [];
  let totalBytes = fieldsLine ? fieldsLine.length : 0;

  try {
    if (request.secret !== undefined) {
      if (spec.count !== 1 || request.secret.kind !== spec.kind) {
        throw new Error('wrong secret kind or count for this command');
      }
      callerBuffers.push(request.secret.bytes);
      const buf = Buffer.alloc(request.secret.bytes.length);
      request.secret.bytes.copy(buf, 0);
      parts.push(buf);
      validateSecretBuffer(buf);
      totalBytes += buf.length + 1;
    } else {
      if (request.secrets === undefined || request.secrets.length !== spec.count) {
        throw new Error(`this command requires exactly ${spec.count} secret(s)`);
      }
      for (let i = 0; i < spec.count; i++) {
        if (!Object.hasOwn(request.secrets, i)) throw new Error('secret must be a non-empty string or Buffer');
        const item = request.secrets[i];
        if (item instanceof Uint8Array) {
          callerBuffers.push(item);
          const buf = Buffer.alloc(item.length);
          buf.set(item);
          parts.push(buf);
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
    }

    const out = Buffer.alloc(totalBytes);
    let offset = 0;
    for (const part of parts) {
      part.copy(out, offset);
      offset += part.length;
      out[offset++] = 0x0a;
    }
    if (fieldsLine !== undefined) {
      fieldsLine.copy(out, offset);
    }
    return { payload: out, secretKind: spec.kind };
  } finally {
    for (const part of parts) part.fill(0);
    for (const caller of callerBuffers) caller.fill(0);
    fieldsLine?.fill(0);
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
  cancelled: boolean;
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

  /** True while a disconnect-protected child (`vault rekey --all` or `import`) is running. */
  get hasProtectedRunning(): boolean {
    for (const entry of this.#running.values()) if (entry.protectOnDisconnect) return true;
    return false;
  }

  /** Start one CLI command and return a cancellable handle (A-64). Throws synchronously on refused requests. */
  start(request: ChildRequest): RunningChildHandle {
    let args: string[];
    let payload: Buffer | undefined;
    try {
      if (this.#stopped) throw new Error('the wizard is stopping');
      const built = buildStdinPayload(request);
      payload = built.payload;
      args = childArguments(this.#cliEntry, {
        ...(request as unknown as Record<string, unknown>),
        command: request.command,
        ...(request.vault !== undefined ? { vault: request.vault } : {}),
        ...(built.secretKind !== undefined ? { secretKind: built.secretKind } : {}),
      });
    } catch (error) {
      request.secret?.bytes.fill(0);
      if (request.secrets !== undefined) {
        for (const item of request.secrets) {
          if (item instanceof Uint8Array) item.fill(0);
        }
      }
      payload?.fill(0);
      throw error;
    }

    const protectOnDisconnect = COMMAND_SPECS[request.command].protectOnDisconnect === true;
    let child: ChildProcess;
    try {
      child = spawn(process.execPath, args, {
        shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], env: this.#env,
        ...(process.platform === 'win32' ? {} : { detached: true }),
      });
    } catch {
      payload?.fill(0);
      return {
        pid: undefined,
        done: Promise.resolve({ code: null, killed: false }),
        cancel: () => Promise.resolve(),
      };
    }

    const group = process.platform === 'win32' ? undefined : child.pid;
    const tracked: TrackedChild = {
      process: child,
      protectOnDisconnect,
      ...(group !== undefined ? { group } : {}),
      cancelled: false,
    };
    this.#running.set(child, tracked);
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
    child.stdin?.on('error', () => {});
    if (payload !== undefined && child.stdin !== null) {
      const bytes = payload;
      child.stdin.write(bytes, () => bytes.fill(0));
      child.stdin.end();
    } else {
      payload?.fill(0);
      child.stdin?.end();
    }

    const done = new Promise<ChildResult>(resolveRun => {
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
          code,
          killed: tracked.cancelled || (this.#stopped && !protectOnDisconnect),
          ...(json !== undefined ? { json } : {}),
          ...(errorLine !== undefined ? { errorLine } : {}),
        });
      };
      child.on('error', () => finish(null));
      child.on('close', code => finish(code));
    });

    const cancel = async (): Promise<void> => {
      tracked.cancelled = true;
      if (process.platform !== 'win32') {
        if (group !== undefined && this.#groups.has(group)) {
          await this.#stopGroup(group);
        } else {
          try { child.kill('SIGTERM'); } catch { /* already gone */ }
        }
        return;
      }
      if (child.pid !== undefined) killProcessTree(child.pid, 'SIGKILL', this.#env);
      try { child.kill('SIGKILL'); } catch { /* already gone */ }
      await done;
    };

    return { pid: child.pid, done, cancel };
  }

  /** Run one CLI command to its end. Never throws for a failing command; a refused request throws before any spawn. */
  run(request: ChildRequest): Promise<ChildResult> {
    try {
      return this.start(request).done;
    } catch (error) {
      return Promise.reject(error);
    }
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
      while (groupHasLiveMembers(pid)) await pauseForExit();
    })().finally(() => this.#groups.delete(pid));
    entry.task = task;
    return task;
  }

  /**
   * Stop: refuse new runs and kill running children WITH descendants (B3).
   * When `disconnectOnly` is true (browser closed or heartbeat timeout), disconnect-protected children
   * (`vault rekey --all` and `import`) are NOT killed so they finish cleanly (A-62, A-64).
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
