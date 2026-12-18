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
 *
 * B2: the allowed commands are the step commands only. No erase, redact, collection rekey or copy removal can be run
 * from here; the one destructive exception (`vault rekey --all`, the recovery path of W4) is added with P-5b.
 */
import { Buffer } from 'node:buffer';
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import process from 'node:process';

/** The commands the wizard may run (P-5a). Later steps add theirs here, each by a recorded ruling. */
export const WIZARD_COMMANDS = ['check', 'vault status'] as const;
export type WizardCommand = (typeof WIZARD_COMMANDS)[number];

const MAX_STDOUT_BYTES = 4 * 1024 * 1024;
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
        child = spawn(process.execPath, args, {
          shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], env: this.#env,
        });
      } catch {
        secret?.bytes.fill(0);
        resolveRun({ code: null, killed: false });
        return;
      }
      this.#running.add(child);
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

  /** Stop: refuse new runs and kill every running child. Safe to call more than once. */
  killAll(): void {
    this.#stopped = true;
    for (const child of this.#running) {
      try {
        child.kill();
      } catch {
        // Best effort: the child may already be gone.
      }
    }
  }
}
