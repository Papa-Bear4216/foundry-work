/**
 * `foundry` main-thread driver.
 *
 * The main thread parses arguments (secret guard first), refuses a terminal on stdin for the `--*-stdin` flags,
 * starts the wall-clock deadline, resolves the Foundry home, takes the lock, reads secrets and then runs the command
 * body in ONE worker thread while it acts as the watchdog (`vault seal` and `vault session` first run their keyless,
 * read-only drive check in a worker of its own, before the lock, R19-7). Secrets are read without blocking the main thread
 * (terminal prompts and `readStdinText` are asynchronous), so the deadline also covers a stdin pipe that never sends
 * EOF. (A blocking `readSync` cannot be used for this, in this thread or in a worker: on Node 24 for Windows a
 * worker blocked in it stops both `process.exit` and `worker.terminate()`.)
 *
 * On a timeout or SIGINT / SIGTERM:
 * - both paths terminate the worker first (the bin gives up after 1000 ms; the programmatic path waits for the worker
 *   to end, R38-1), then read the rekey published flag, then print the `TIMEOUT` / `INTERRUPTED` line and return 2.
 *   Worker lines are always forwarded, also during a stop (R40-1): a stop that races the body's own failure can print
 *   both lines, the body's first (known limit, A-54).
 * - the bin (`exitOnTimeout`) then ends the process WITHOUT removing the lock: if terminate timed out, the worker
 *   may still be writing until the process is gone. The dead pid then makes the lock stale, and the next command
 *   recovers it (`lock.ts`).
 * - the programmatic path cancels a pending stdin read or terminal prompt (its buffers wiped, its listener removed,
 *   the input terminal's previous raw-mode state put back, synchronously; the cancel never throws) and only then
 *   removes the lock.
 * File-system errors of the home folder and the lock print a fixed message with the error code, never the path, also
 * under `--debug` (`files.ts`). `H/vault` or `H/index` as a symbolic link or junction is refused (`LINKED_FOLDER`).
 * `init` refuses any `.init-*` folder in H and never deletes a folder it did not just create (`commands.ts`).
 * No child process is started, except by the P-3 second-copy commands: the file-system and disk probe (PowerShell CIM
 * on Windows, A-65) and the `vault schedule` scheduler programs, always with `shell: false`. A-59 (P-5) adds two more:
 * `foundry check` runs fixed read-only OS queries (PowerShell CIM storage and graphics on Windows), and `foundry wizard` runs
 * this CLI as a child for every step and opens the default browser (detached; the only process that may outlive the
 * command). No thread outlives the command. `check` and `wizard` take no lock, run no worker and read no secret.
 *
 * Location rule (design 4.1), first match wins: `--vault <dir>`, then `FOUNDRY_HOME`, then `<home directory>/Foundry`.
 * The home `H` holds `H/vault/`, `H/index/` and `H/foundry.lock`.
 */
import type { Buffer } from 'node:buffer';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import type { Stats } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import process from 'node:process';
import { isatty } from 'node:tty';
import { Worker } from 'node:worker_threads';
import { HELP, isKeyed, isTool, parseCommandLine, TOOL_HELP } from './args.ts';
import type { ParsedCommand } from './args.ts';
import {
  COLLECTION_REKEY_FINISHED_GUIDANCE, executeCommand, homePaths, INIT_MARKER, initMarkerContent, INIT_PREFIX,
  inspectInitLeftover, REKEY_POST_PUBLISH_GUIDANCE, checkRestoreHome, parseRestoreAnchor,
} from './commands.ts';
import type { CommandIo, CommandRequest, CommandSecrets, TestHooks } from './commands.ts';
import { HOME_POINTER_ERROR_CODE, HOME_POINTER_ERROR_MESSAGE, HomePointerError, readHomePointer } from 'foundry-wizard/pointer';
import { CliError, debugText, errorLine, mapError, usage } from './errors.ts';
import { withFixedFileErrors } from './files.ts';
import { acquireLock, LOCK_NAME, RECOVERY_NAME } from './lock.ts';
import type { HeldLock } from './lock.ts';
import { promptHidden, readOneSecret, readSecretAndFields, readTwoSecrets } from './secrets.ts';
import type { Cancellable, PromptIo, StdinFields, StdinRead } from './secrets.ts';
import { runCheckCommand, runWizardCommand } from './wizard.ts';

export { DEFAULT_TIMEOUTS } from './args.ts';
export { executeCommand } from './commands.ts';
export type { CommandRequest, TestHooks } from './commands.ts';

export interface RunOptions {
  /** Environment for the location rule and the secret guard. Default: `process.env`. */
  env?: Readonly<Record<string, string | undefined>>;
  /** Descriptor for `--*-stdin` secrets. Default: 0. */
  stdinFd?: number;
  stdout?: (text: string) => void;
  stderr?: (text: string) => void;
  /** Terminal for prompts. Default: `process.stdin` and `process.stderr`. */
  terminal?: PromptIo;
  /** Run the body in this thread, without the watchdog (tests count KDF runs in this thread). */
  inline?: boolean;
  /** The bin: end the process with exit 2 on a timeout or SIGINT / SIGTERM. */
  exitOnTimeout?: boolean;
  handleSignals?: boolean;
  /** Is this descriptor a terminal? Default: `isatty` from `node:tty` (tests inject it; no real terminal needed). */
  isTerminal?: (fd: number) => boolean;
  testHooks?: TestHooks;
}

export function resolveHome(
  vault: string | undefined,
  env: Readonly<Record<string, string | undefined>>,
  platform: string = process.platform,
): string {
  if (vault !== undefined) return resolve(vault);
  const fromEnv = env.BACKTHOUGHT_HOME;
  if (fromEnv) return resolve(fromEnv);
  try {
    const pointed = readHomePointer(env, platform);
    if (pointed !== undefined) return pointed;
  } catch (error) {
    if (error instanceof HomePointerError) {
      throw new CliError(HOME_POINTER_ERROR_CODE, HOME_POINTER_ERROR_MESSAGE, 2);
    }
    throw error;
  }
  return resolve(join(homedir(), 'BackThought'));
}

function version(): string {
  try {
    return (JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string }).version;
  } catch {
    return 'unknown';
  }
}

function guardMessage(error: unknown): CliError {
  const text = error instanceof Error ? error.message : '';
  return usage(text.startsWith('Secret environment variables')
    ? 'secret environment variables (BACKTHOUGHT_*/FOUNDRY_*/VAULT_* names with PASS, SECRET, KEY, RECOVERY or TOKEN) are refused'
    : 'unexpected arguments; secrets are read only from a prompt or stdin, never from arguments');
}

type Run = Extract<ParsedCommand, { kind: 'run' }>;

/** A new passphrase, typed twice. A cancel during the confirmation also zeroes the first passphrase, synchronously. */
async function promptNew(terminal: PromptIo, track: (pending: Cancellable) => void): Promise<Buffer> {
  const first = await promptHidden('New passphrase: ', terminal, track);
  let second: Buffer | undefined;
  try {
    terminal.observe?.('first', first);
    second = await promptHidden('Repeat the new passphrase: ', terminal, pending => track({
      cancel: () => {
        first.fill(0);
        pending.cancel();
      },
    }));
    if (!first.equals(second)) throw new CliError('PASSPHRASE_MISMATCH', 'the two passphrases are not the same');
    return first;
  } catch (error) {
    first.fill(0);
    throw error;
  } finally {
    second?.fill(0);
  }
}

/**
 * Read every secret the command needs. The caller zeroes them. Every read is asynchronous, so the watchdog keeps
 * running; `track` receives each pending stdin read and `trackPrompt` each open terminal prompt, so a timeout can
 * cancel it.
 */
async function readSecrets(run: Run, fd: number, terminal: PromptIo, secrets: CommandSecrets,
  track: (read: StdinRead) => void, trackPrompt: (pending: Cancellable) => void,
  stdinFields?: StdinFields): Promise<CommandRequest['credential']> {
  // P-2d (A-57): an ISO export with the keyring records an event, so it reads the current credential.
  if (run.command === 'vault export-iso' && run.includeKeyring === true) {
    return readCurrentCredential(run, fd, terminal, secrets, track, trackPrompt);
  }
  switch (run.command) {
    case 'vault verify':
    // P-3 / P-5c: keyless second-copy commands.
    case 'vault copy check-target':
    case 'vault status':
    case 'vault reminder':
    case 'vault export-iso':
    case 'vault verify-copy':
    case 'vault schedule set':
    case 'vault schedule status':
    case 'vault schedule remove':
      return undefined;
    case 'init':
      secrets.newPassphrase = run.passphraseStdin ? await readOneSecret(fd, track) : await promptNew(terminal, trackPrompt);
      return undefined;
    case 'vault verify-recovery':
      secrets.recoveryKey = run.recoveryKeyStdin
        ? await readOneSecret(fd, track)
        : await promptHidden('Recovery key: ', terminal, trackPrompt);
      return 'recovery';
    case 'vault reset-passphrase':
      if (run.recoveryKeyStdin && run.passphraseStdin) {
        [secrets.recoveryKey, secrets.newPassphrase] = await readTwoSecrets(fd, track);
      } else {
        secrets.recoveryKey = run.recoveryKeyStdin ? await readOneSecret(fd, track) : await promptHidden('Recovery key: ', terminal, trackPrompt);
        secrets.newPassphrase = run.passphraseStdin ? await readOneSecret(fd, track) : await promptNew(terminal, trackPrompt);
      }
      return undefined;
    case 'vault rekey':
      // P-2c2b: a collection rekey reads only the current credential (no new passphrase).
      if (run.rekeyCollection !== undefined) return readCurrentCredential(run, fd, terminal, secrets, track, trackPrompt);
      // Current credential, then the new passphrase (reset-passphrase order, with a passphrase current as well).
      if (run.recoveryKeyStdin && run.passphraseStdin) {
        [secrets.recoveryKey, secrets.newPassphrase] = await readTwoSecrets(fd, track);
        return 'recovery';
      }
      if (run.recoveryKeyStdin) {
        secrets.recoveryKey = await readOneSecret(fd, track);
        secrets.newPassphrase = await promptNew(terminal, trackPrompt);
        return 'recovery';
      }
      if (run.passphraseStdin) {
        [secrets.passphrase, secrets.newPassphrase] = await readTwoSecrets(fd, track);
        return 'passphrase';
      }
      secrets.passphrase = await promptHidden('Passphrase: ', terminal, trackPrompt);
      secrets.newPassphrase = await promptNew(terminal, trackPrompt);
      return 'passphrase';
    case 'profile add':
    case 'consent record':
      if (run.fieldsStdin) {
        const { secret, fields } = await readSecretAndFields(fd, track);
        if (run.command === 'profile add' && fields.note !== undefined) {
          secret.fill(0);
          throw usage('profile add --fields-stdin accepts only displayName');
        }
        if (run.command === 'consent record' && fields.displayName !== undefined) {
          secret.fill(0);
          throw usage('consent record --fields-stdin accepts only note');
        }
        if (stdinFields !== undefined) Object.assign(stdinFields, fields);
        if (run.recoveryKeyStdin) {
          secrets.recoveryKey = secret;
          return 'recovery';
        }
        secrets.passphrase = secret;
        return 'passphrase';
      }
      return readCurrentCredential(run, fd, terminal, secrets, track, trackPrompt);
    default:
      return readCurrentCredential(run, fd, terminal, secrets, track, trackPrompt);
  }
}

/** The current passphrase or recovery key of a keyed command (one secret). */
async function readCurrentCredential(run: Run, fd: number, terminal: PromptIo, secrets: CommandSecrets,
  track: (read: StdinRead) => void, trackPrompt: (pending: Cancellable) => void): Promise<CommandRequest['credential']> {
  if (run.recoveryKeyStdin) {
    secrets.recoveryKey = await readOneSecret(fd, track);
    return 'recovery';
  }
  secrets.passphrase = run.passphraseStdin ? await readOneSecret(fd, track) : await promptHidden('Passphrase: ', terminal, trackPrompt);
  return 'passphrase';
}

/** A `--*-stdin` flag with a terminal on stdin would echo the secret: refuse it (exit 1). */
function refuseTerminalStdin(run: Run, fd: number, isTerminal: (fd: number) => boolean): void {
  if (!run.passphraseStdin && !run.recoveryKeyStdin) return;
  if (!isTerminal(fd)) return;
  if (run.passphraseStdin && run.recoveryKeyStdin) {
    throw usage('do not use --recovery-key-stdin and --passphrase-stdin on a terminal; omit the flags to be prompted');
  }
  throw usage(`do not use ${run.passphraseStdin ? '--passphrase-stdin' : '--recovery-key-stdin'} on a terminal; `
    + 'omit the flag to be prompted');
}

/** Regular pre-init wizard files ignored by `init` at the home root (A-62: exact names, regular non-symlink only). */
const PRE_INIT_FILES = new Set(['settings.json', 'wizard-state.json']);

/** Names in H that do not make it "not empty" for `init`: lock, recovery, and regular pre-init wizard files. */
function ignoredByInit(home: string, name: string): boolean {
  if (name === LOCK_NAME || name === RECOVERY_NAME) return true;
  if (!PRE_INIT_FILES.has(name)) return false;
  const info = lstatOrNothing(join(home, name));
  return info !== undefined && !info.isSymbolicLink() && info.isFile();
}

/** `lstat` that treats a missing path, or a home that is not a folder, as "nothing there". */
function lstatOrNothing(path: string): Stats | undefined {
  try {
    return lstatSync(path, { throwIfNoEntry: false });
  } catch (error) {
    if ((error as { code?: unknown }).code === 'ENOTDIR') return undefined;
    throw error;
  }
}

function samePath(a: string, b: string): boolean {
  return process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
}

/**
 * Two homes must never reach one vault or index through a link (each would take its own lock). Refuse `H/vault` and
 * `H/index` when either is a symbolic link or a junction: `lstat`, and also the real path of the folder against the
 * real path of H joined with its name (so only a link at that last step counts; a linked or short-named parent of H
 * does not). Fixed text, exit 2 `LINKED_FOLDER`.
 */
function refuseLinkedFolders(home: string): void {
  const paths = homePaths(home);
  for (const [which, path] of [['vault', paths.vault], ['index', paths.index]] as const) {
    const info = lstatOrNothing(path);
    if (info === undefined) continue;
    if (info.isSymbolicLink() || !samePath(realpathSync.native(path), join(realpathSync.native(home), which))) {
      throw new CliError('LINKED_FOLDER',
        `the ${which} folder in the BackThought folder is a symbolic link or junction; BackThought needs a real folder there`);
    }
  }
}

/** True only when `home/name` is a generated staging folder holding a regular ownership marker with exact content. */
function isOwnedInitStaging(home: string, name: string): boolean {
  if (!/^\.init-[0-9a-f]{16}$/u.test(name)) return false;
  const markerPath = join(home, name, INIT_MARKER);
  const expected = initMarkerContent(name);
  try {
    const info = lstatSync(markerPath);
    if (!info.isFile() || info.size !== expected.length) return false;
    return readFileSync(markerPath, 'utf8') === expected;
  } catch {
    return false;
  }
}

/** A-66 §4: canonicalize a possibly non-existent path by resolving its nearest existing ancestor (fail-closed on errors). */
function canonicalizePath(targetPath: string, failClosed = true): string {
  const abs = resolve(targetPath);
  const parts: string[] = [];
  let cur = abs;
  while (!existsSync(cur)) {
    const parent = dirname(cur);
    if (parent === cur) return abs;
    parts.unshift(basename(cur));
    cur = parent;
  }
  try {
    const real = realpathSync(cur);
    return parts.length === 0 ? real : join(real, ...parts);
  } catch {
    if (failClosed) {
      throw new CliError('TARGET_UNSUITABLE', 'the vault folder location could not be verified; choose another folder with --vault');
    }
    return abs;
  }
}

function isSameOrInside(parent: string, candidate: string): boolean {
  const p = process.platform === 'win32' ? parent.toLowerCase() : parent;
  const c = process.platform === 'win32' ? candidate.toLowerCase() : candidate;
  const rel = relative(p, c);
  if (rel === '') return true;
  if (rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return false;
  return true;
}

/** A-66 §4: known per-user Foundry install roots (plus active bundle root when running bundled). */
function foundryInstallRoots(env: Record<string, string | undefined> = process.env): string[] {
  const roots: string[] = [];
  if (process.platform === 'win32') {
    const localAppData = env.LOCALAPPDATA && isAbsolute(env.LOCALAPPDATA)
      ? env.LOCALAPPDATA
      : join(homedir(), 'AppData', 'Local');
    roots.push(join(localAppData, 'Programs', 'BackThought'));
  } else {
    const xdgData = env.XDG_DATA_HOME && env.XDG_DATA_HOME.startsWith('/')
      ? env.XDG_DATA_HOME
      : join(homedir(), '.local', 'share');
    roots.push(join(xdgData, 'backthought-app'));
  }
  // If running from a bundled runtime `<installRoot>/versions/<ver>/runtime/node[.exe]`, also guard that root.
  const runtimeDir = dirname(resolve(process.execPath));
  if (basename(runtimeDir).toLowerCase() === 'runtime') {
    const versionDir = dirname(runtimeDir);
    const versionsDir = dirname(versionDir);
    if (basename(versionsDir).toLowerCase() === 'versions') {
      roots.push(dirname(versionsDir));
    }
  }
  return roots;
}

function refuseInsideInstallRoot(home: string, env: Record<string, string | undefined>): void {
  const canonicalHome = canonicalizePath(home, true);
  for (const root of foundryInstallRoots(env)) {
    const canonicalRoot = canonicalizePath(root, false);
    if (isSameOrInside(canonicalRoot, canonicalHome)) {
      throw new CliError(
        'TARGET_UNSUITABLE',
        'the vault folder cannot be inside the BackThought install directory; choose another folder with --vault',
      );
    }
  }
}

/** Home-folder preflight. A file-system error becomes fixed text with its code (the caller wraps it). */
function checkHome(run: Run, home: string, env: Record<string, string | undefined>): void {
  refuseLinkedFolders(home);
  if (run.command === 'init') {
    refuseInsideInstallRoot(home, env);
    if (!existsSync(home)) return;
    const names = readdirSync(home).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const hasVault = names.some(name => name.toLowerCase() === 'vault');
    const initCandidates = names.filter(name => name.startsWith(INIT_PREFIX));
    let recoverableInit: string | undefined;
    if (initCandidates.length === 1 && !hasVault) {
      const candidate = initCandidates[0]!;
      const inspection = inspectInitLeftover(home, candidate);
      if (inspection !== undefined) {
        recoverableInit = candidate;
      } else {
        const detail = isOwnedInitStaging(home, candidate)
          ? `the target folder holds the folder ${JSON.stringify(candidate)}; if it is a leftover of an interrupted \`backthought init\`, delete it and try again`
          : 'the target folder holds a `.init-*` folder; if it is a leftover of an interrupted `backthought init`, delete it and try again';
        throw new CliError('NOT_EMPTY', detail);
      }
    } else if (initCandidates.length > 0) {
      throw new CliError('NOT_EMPTY',
        'the target folder holds a `.init-*` folder; if it is a leftover of an interrupted `backthought init`, delete it and try again');
    }
    if (names.some(name => name !== recoverableInit && !ignoredByInit(home, name))) {
      throw new CliError('NOT_EMPTY', 'the target folder exists and is not empty; choose another folder with --vault');
    }
    return;
  }
  // Fixed text: the location comes from --vault or FOUNDRY_HOME, where a secret could have been pasted by mistake.
  if (!existsSync(join(homePaths(home).vault, 'VAULT.json'))) {
    throw new CliError('NO_VAULT', 'no vault found in the BackThought folder; run `backthought init`, or give --vault <dir>');
  }
}

interface WorkerHandle {
  worker?: Worker;
  /** Secret-free supervisor flag: the worker published the rekeyed keyring (R37-2). */
  rekeyPublished?: boolean;
  /** One-bit SharedArrayBuffer flag; Atomics.store in the worker, Atomics.load here (R37-2). */
  rekeyPublishedFlag?: Int32Array;
  /** True once this supervisor already printed post-publish guidance (avoid a second line on exit). */
  rekeyGuidancePrinted?: boolean;
  /** Supervisor is stopping the worker; skip INTERNAL lines from terminate (R37-2). */
  stopping?: boolean;
  /** Same function SIGINT uses; TEST-ONLY stalled message calls it. */
  onSignal?: (...args: unknown[]) => void;
}

function postPublishGuidance(handle: WorkerHandle): readonly string[] {
  const flag = handle.rekeyPublishedFlag === undefined ? 0 : Atomics.load(handle.rekeyPublishedFlag, 0);
  // P-2c2b: 2 = a collection rekey destroyed the old collection key (`noteCollectionRekeyFinished`).
  if (flag === 2) return [COLLECTION_REKEY_FINISHED_GUIDANCE];
  return flag === 1 || handle.rekeyPublished === true ? [REKEY_POST_PUBLISH_GUIDANCE] : [];
}

/**
 * Stop the worker before the published flag is read. R38-1: only the bin (`bounded`) gives up after 1000 ms, because
 * it then ends the process and leaves the lock stale. The programmatic path waits for the worker to end (a worker in
 * a synchronous system call can outlast any bound), so `foundry.lock` is never released while the worker still runs.
 */
function stopWorker(handle: WorkerHandle, bounded: boolean): Promise<unknown> {
  handle.stopping = true;
  if (!bounded) return handle.worker?.terminate().catch(() => undefined) ?? Promise.resolve();
  return new Promise(resolveStop => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolveStop(undefined);
    };
    const timer = setTimeout(finish, 1000);
    const stopped = handle.worker?.terminate();
    if (stopped === undefined) finish();
    else void stopped.then(finish, finish);
  });
}

/** AR2-F2: `homeLockHeld` is whether this (the supervisor) thread holds the home lock for this run. */
function runInWorker(
  request: CommandRequest, hooks: TestHooks, io: CommandIo, handle: WorkerHandle, homeLockHeld: boolean,
): Promise<number> {
  const transferList: ArrayBuffer[] = [];
  for (const bytes of [request.secrets.passphrase, request.secrets.recoveryKey, request.secrets.newPassphrase]) {
    if (bytes && bytes.byteLength > 0) transferList.push(bytes.buffer as ArrayBuffer);
  }
  handle.rekeyPublishedFlag = new Int32Array(new SharedArrayBuffer(4));
  return new Promise(resolvePromise => {
    let code: number | undefined;
    const worker = new Worker(new URL('./worker.js', import.meta.url), {
      workerData: { request, hooks, homeLockHeld, rekeyPublishedFlag: handle.rekeyPublishedFlag },
      transferList, stdin: false,
      // Bound V8 old-gen growth inside the worker on large-RAM hosts (e.g. 1 GiB import/rebuild on glibc).
      resourceLimits: { maxOldGenerationSizeMb: 80 },
    });
    handle.worker = worker;
    worker.on('message', message => {
      const m = message as { type: 'out' | 'err' | 'done' | 'published' | 'stalled'; text?: string; code?: number };
      if (m.type === 'published') handle.rekeyPublished = true;
      else if (m.type === 'stalled' && hooks.rekeyStallRebuild) handle.onSignal?.('SIGINT');
      else if (m.type === 'out') io.out(m.text ?? '');
      // R40-1: worker lines are always forwarded, also during a stop, so the body's own guidance (for example
      // `vault reset-passphrase`'s) is never lost. A stop that races the body's failure can add its own line too.
      else if (m.type === 'err') io.err(m.text ?? '');
      else {
        // The body is finished: end the thread now, even if some handle would keep it alive.
        code = m.code;
        void worker.terminate();
      }
    });
    worker.on('error', error => {
      if (handle.stopping === true) {
        code = 2;
        return;
      }
      // Crash text never carries the message (it could quote input); --debug adds the error's name only.
      if (request.debug) io.err(`backthought: debug: the worker thread failed (${error.name})\n`);
      io.err(errorLine(
        { code: 'INTERNAL', message: 'an unexpected internal error occurred', exit: 2 },
        postPublishGuidance(handle),
      ));
      handle.rekeyGuidancePrinted = true;
      code = 2;
    });
    worker.on('exit', () => {
      const published = (handle.rekeyPublishedFlag !== undefined && Atomics.load(handle.rekeyPublishedFlag, 0) !== 0)
        || handle.rekeyPublished === true;
      if (code === undefined && handle.stopping !== true && published && handle.rekeyGuidancePrinted !== true) {
        io.err(errorLine(
          { code: 'INTERNAL', message: 'an unexpected internal error occurred', exit: 2 },
          postPublishGuidance(handle),
        ));
        handle.rekeyGuidancePrinted = true;
      }
      resolvePromise(code ?? 2);
    });
  });
}

/**
 * R34-3 (a, c): create status' temporary folder under the OS temporary directory, but only when that directory,
 * resolved through links, lies outside the home (resolved too); otherwise create nothing and return null (status then
 * reports not done). `owned` receives the folder before anything else can fail, so the caller always removes it.
 */
function statusScratchOutside(home: string, owned: (folder: string) => void): string | null {
  const real = (path: string) => { try { return realpathSync(path); } catch { return resolve(path); } };
  const base = real(tmpdir());
  const rel = relative(real(home), base);
  if (rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))) return null;
  const folder = mkdtempSync(join(base, 'foundry-status-'));
  owned(folder);
  return folder;
}

/** Run one `foundry` command line. Returns the exit code: 0 ok, 1 usage, 2 typed failure. */
export async function runCli(argv: readonly string[], options: RunOptions = {}): Promise<number> {
  const env = options.env ?? process.env;
  const io: CommandIo = {
    out: options.stdout ?? (text => { process.stdout.write(text); }),
    err: options.stderr ?? (text => { process.stderr.write(text); }),
  };
  const terminal = options.terminal ?? { input: process.stdin, output: process.stderr };

  let parsed: ParsedCommand;
  try {
    parsed = parseCommandLine(argv, env);
  } catch (error) {
    const mapped = mapError(error instanceof CliError ? error : guardMessage(error));
    io.err(errorLine(mapped));
    return mapped.exit;
  }
  if (parsed.kind === 'version') {
    io.out(`backthought ${version()}\n`);
    return 0;
  }
  if (parsed.kind === 'help') {
    io.out(isTool(parsed.command) ? TOOL_HELP[parsed.command] : HELP[parsed.command ?? 'main']);
    return 0;
  }
  // P-5 (A-59): no home preflight, lock, worker or secret.
  if (parsed.kind === 'check') {
    let checkHomeDir: string;
    try {
      checkHomeDir = resolveHome(parsed.vault, env);
    } catch (error) {
      const mapped = mapError(error);
      io.err(errorLine(mapped));
      return mapped.exit;
    }
    return runCheckCommand(parsed, checkHomeDir, io, env);
  }
  if (parsed.kind === 'wizard') return runWizardCommand(parsed, io, env, options.handleSignals === true);
  const run = parsed;
  const stdinFd = options.stdinFd ?? 0;
  try {
    refuseTerminalStdin(run, stdinFd, options.isTerminal ?? isatty);
  } catch (error) {
    const mapped = mapError(error);
    io.err(errorLine(mapped));
    return mapped.exit;
  }
  let home: string;
  try {
    home = resolveHome(run.vault, env);
  } catch (error) {
    const mapped = mapError(error);
    io.err(errorLine(mapped));
    return mapped.exit;
  }
  const secrets: CommandSecrets = {};
  const handle: WorkerHandle = {};
  let lock: HeldLock | undefined;
  let pendingRead: StdinRead | undefined;
  let pendingPrompt: Cancellable | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let finished = false;
  // R34-3 (a): the status scratch folder this supervisor created; it removes it on every way out.
  let scratch: string | undefined;
  const removeScratch = async (): Promise<void> => {
    const folder = scratch;
    scratch = undefined;
    if (folder === undefined) return;
    try {
      (await import('foundry-index')).removeStatusScratch(folder);
    } catch {
      // Best effort: what can remain is ciphertext under an index key that erase step 3 retires (A-49).
    }
  };

  // The stop signal: the deadline or SIGINT / SIGTERM. It only resolves a promise; the reaction is below.
  interface Stop { code: 'TIMEOUT' | 'INTERRUPTED'; message: string }
  let stop: (reason: Stop) => void = () => {};
  const stopped = new Promise<Stop>(resolveStop => {
    stop = reason => {
      if (finished) return;
      finished = true; // from here on the body prints nothing and starts no worker
      resolveStop(reason);
    };
  });
  const onSignal = (...args: unknown[]) => {
    stop({ code: 'INTERRUPTED', message: `the command was stopped by ${String(args[0] ?? 'a signal')}` });
  };
  handle.onSignal = onSignal;

  const trackPrompt = (pending: Cancellable) => {
    pendingPrompt = pending;
    if (finished) pending.cancel(); // stopped already: never leave a prompt open
  };

  const work = async (): Promise<number> => {
    const request: CommandRequest = {
      command: run.command,
      home,
      debug: run.debug,
      json: run.json,
      path: run.path,
      query: run.query,
      targetProfile: run.targetProfile,
      targetCollection: run.targetCollection,
      rekeyCollection: run.rekeyCollection,
      importProfile: run.importProfile,
      importCollection: run.importCollection,
      displayName: run.displayName,
      basis: run.basis,
      note: run.note,
      childPrompts: run.childPrompts,
      reveal: run.reveal,
      filters: run.filters,
      target: run.target,
      output: run.output,
      label: run.label,
      copyLabel: run.copyLabel,
      anchorSvg: run.anchorSvg,
      qrInvert: run.qrInvert,
      includeKeyring: run.includeKeyring,
      cadence: run.cadence,
      verifyChain: run.verifyChain,
      adopt: run.adopt,
      anchor: run.anchor,
      eraseSubject: run.eraseSubject,
      redactSeqs: run.redactSeqs,
      credential: undefined,
      secrets,
    };
    // R19-4: `vault verify-copy --anchor` trusts only the printed anchor, so it needs no Foundry home (no home
    // preflight, no lock): a person with only the drive and the anchor can run it.
    const anchorOnly = run.command === 'vault verify-copy' && run.anchor !== undefined;
    const restoring = run.command === 'vault restore';
    // Fixed text for file-system errors here: the path may hold a secret pasted into --vault or FOUNDRY_HOME.
    if (restoring) {
      await parseRestoreAnchor(run.anchor);
      const { insideCopy } = await import('vault');
      if (finished) return 2;
      withFixedFileErrors(() => {
        refuseInsideInstallRoot(home, env);
        checkRestoreHome(home, false); // A prior restore's lock may precede any staging; acquireLock arbitrates it below.
        if (!lstatOrNothing(run.target!)?.isDirectory()) throw new CliError('NOT_A_COPY', 'the source is not a second-copy folder');
        if (insideCopy(run.target!, home)) throw new CliError('INSIDE_COPY', 'the staging home must be outside the copy');
      });
    } else if (!anchorOnly) withFixedFileErrors(() => checkHome(run, home, env));
    // P-2d fix r1 (M7): the keyring export's output checks run here too, so a bad destination is refused before any
    // credential is read.
    const keyringExport = run.command === 'vault export-iso' && run.includeKeyring === true;
    if (run.command === 'vault seal' || run.command === 'vault session' || keyringExport) {
      // R19-7: the keyless, read-only drive check runs before the working-home lock and before any probe file.
      const checked = { ...request, preflight: true };
      const code = options.inline ? await executeCommand(checked, io, options.testHooks) : await runInWorker(checked, options.testHooks ?? {}, io, handle, lock !== undefined);
      if (code !== 0 || finished) return code === 0 ? 2 : code;
    }
    // R33-2 (A-49): `redact status` and `erase status` create, change, rename and delete NO file in the home: no lock
    // (and so no stale-lock recovery). They read without coordination; their proof fails closed, so a status that
    // races a writer reports "not yet" (`rebuild-needed` or `recovery-needed`), never done.
    const readOnlyStatus = run.command === 'redact status' || run.command === 'erase status';
    const lockFreeReadOnly = readOnlyStatus
      || run.command === 'vault verify-recovery'
      || run.command === 'vault copy check-target';
    // R34-3: the supervisor (this thread) creates and owns status' temporary folder, outside the home only.
    if (readOnlyStatus) request.statusScratch = withFixedFileErrors(() => statusScratchOutside(home, folder => { scratch = folder; }));
    // A4: the drill takes the home lock itself, only after releasing its throwaway index writer.
    if (!anchorOnly && !lockFreeReadOnly && run.command !== 'vault drill') {
      withFixedFileErrors(() => {
        if (run.command === 'init' || restoring) mkdirSync(home, { recursive: true, mode: 0o700 });
        lock = acquireLock(join(home, LOCK_NAME), run.command, io.err);
        if (restoring) {
          refuseInsideInstallRoot(home, env);
          checkRestoreHome(home, true);
        } else checkHome(run, home, env); // again under the lock
      });
    }
    const stdinFields: StdinFields = {};
    const credential = await readSecrets(run, stdinFd, terminal, secrets, read => { pendingRead = read; }, trackPrompt, stdinFields);
    pendingRead = undefined;
    pendingPrompt = undefined;
    if (run.fieldsStdin) {
      if (run.command === 'profile add' && stdinFields.displayName !== undefined) request.displayName = stdinFields.displayName;
      if (run.command === 'consent record' && stdinFields.note !== undefined) request.note = stdinFields.note;
    }
    request.credential = isKeyed(run.command, { includeKeyring: run.includeKeyring === true }) || run.command === 'vault rekey'
      ? credential : undefined;
    if (finished) return 2;
    return options.inline ? executeCommand(request, io, options.testHooks) : runInWorker(request, options.testHooks ?? {}, io, handle, lock !== undefined);
  };
  const report = (error: unknown): number => {
    const mapped = mapError(error);
    if (!finished && (run.command === 'vault drill' || run.command === 'vault restore') && run.json) {
      io.out(JSON.stringify({ ok: false, code: mapped.code, reason: mapped.message }) + '\n');
    }
    if (!finished && run.debug) {
      const texts = [secrets.passphrase, secrets.recoveryKey, secrets.newPassphrase]
        .filter((bytes): bytes is Buffer => bytes !== undefined && bytes.byteLength > 0)
        .map(bytes => bytes.toString('utf8'));
      io.err(debugText(error, texts));
    }
    if (!finished) io.err(errorLine(mapped));
    return mapped.exit;
  };

  try {
    if (options.inline) return await work().catch(report);
    // The deadline starts before anything that can wait: the lock, a prompt or a stdin read.
    timer = setTimeout(() => {
      stop({ code: 'TIMEOUT', message: `the command passed its time limit of ${run.timeoutSeconds} second(s)` });
    }, run.timeoutSeconds * 1000);
    if (options.handleSignals) {
      process.on('SIGINT', onSignal);
      process.on('SIGTERM', onSignal);
    }
    const result = await Promise.race([work().catch(report), stopped]);
    if (typeof result === 'number') return result;
    // Cancel an open prompt first, synchronously: buffers wiped, listener off, the input terminal's previous raw-mode
    // state put back. The cancel never throws (a failing terminal restore is ignored); the guard below is only a
    // second line of defence, so the stop always ends as TIMEOUT / INTERRUPTED.
    try {
      pendingPrompt?.cancel();
    } catch {
      // Never reached by the prompts of this module.
    }
    // Programmatic: cancel a pending stdin read before the unbounded wait for the worker (the pre-R37 order).
    if (!options.exitOnTimeout) pendingRead?.cancel();
    await stopWorker(handle, options.exitOnTimeout === true);
    if ((run.command === 'vault drill' || run.command === 'vault restore') && run.json) {
      io.out(JSON.stringify({ ok: false, code: result.code, reason: result.message }) + '\n');
    }
    io.err(errorLine({ code: result.code, message: result.message, exit: 2 }, postPublishGuidance(handle)));
    handle.rekeyGuidancePrinted = true;
    // The bin: end the process now and leave the lock. If terminate timed out, the worker may still be writing until
    // the process is gone; the dead pid then makes the lock stale and the next command recovers it. R34-3: a status
    // scratch folder is removed after the worker is stopped.
    if (options.exitOnTimeout) {
      if (scratch !== undefined) await removeScratch();
      process.exit(2);
    }
    // Programmatic: the worker has ended and the stdin read is cancelled; the lock is released in `finally`.
    // One timer turn so a TIMEOUT-line stderr listener can still see the lock before `finally` releases it.
    await new Promise<void>(done => { setTimeout(() => done(), 1); });
    return 2;
  } finally {
    finished = true;
    clearTimeout(timer);
    await removeScratch();
    if (options.handleSignals) {
      process.off('SIGINT', onSignal);
      process.off('SIGTERM', onSignal);
    }
    lock?.release();
    // A Buffer transferred to the worker is detached here (length 0); the worker zeroed it.
    for (const bytes of [secrets.passphrase, secrets.recoveryKey, secrets.newPassphrase]) {
      if (bytes && bytes.byteLength > 0) bytes.fill(0);
    }
  }
}
