// Narrow Node 24 built-in declarations for the dependency-free command-line workspace.
declare module 'node:buffer' {
  export interface Buffer extends Uint8Array<ArrayBuffer> {
    subarray(start?: number, end?: number): Buffer;
    toString(encoding?: 'utf8' | 'latin1' | 'ascii' | 'hex' | 'base64', start?: number, end?: number): string;
    equals(other: Uint8Array): boolean;
    write(value: string, offset?: number): number;
    copy(target: Uint8Array, targetStart?: number, sourceStart?: number, sourceEnd?: number): number;
  }
  export const Buffer: {
    alloc(size: number, fill?: number): Buffer;
    byteLength(value: string, encoding?: 'utf8'): number;
    from(value: string, encoding?: 'utf8' | 'hex' | 'base64'): Buffer;
    from(value: ArrayBuffer, byteOffset?: number, length?: number): Buffer;
    from(value: Uint8Array | readonly number[]): Buffer;
    concat(values: readonly Uint8Array[], totalLength?: number): Buffer;
    isBuffer(value: unknown): value is Buffer;
  };
}

declare module 'node:crypto' {
  import type { Buffer } from 'node:buffer';
  interface HashLike {
    update(data: Uint8Array | string): this;
    digest(): Buffer;
    digest(encoding: 'hex'): string;
  }
  export function createHash(algorithm: 'sha256'): HashLike;
  export function randomBytes(count: number): Buffer;
  export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean;
}

declare module 'node:fs' {
  import type { Buffer } from 'node:buffer';
  export interface Stats {
    size: number;
    mtimeMs: number;
    isFile(): boolean;
    isDirectory(): boolean;
    isSymbolicLink(): boolean;
  }
  export function lstatSync(path: string): Stats;
  export function lstatSync(path: string, options: { throwIfNoEntry: false }): Stats | undefined;
  export function lstatSync(path: string, options: { bigint: true }): BigIntStats;
  export function statSync(path: string): Stats;
  export function statSync(path: string, options: { throwIfNoEntry: false }): Stats | undefined;
  export interface BigIntStats {
    dev: bigint;
    ino: bigint;
    size: bigint;
    mtimeNs: bigint;
    isFile(): boolean;
    isDirectory(): boolean;
    isSymbolicLink(): boolean;
  }
  export function statSync(path: string, options: { bigint: true }): BigIntStats;
  export interface Dirent {
    name: string;
    isFile(): boolean;
    isDirectory(): boolean;
  }
  export function existsSync(path: string): boolean;
  export function readdirSync(path: string): string[];
  export function readdirSync(path: string, options: { withFileTypes: true }): Dirent[];
  export function mkdirSync(path: string, options?: { recursive?: boolean; mode?: number }): string | undefined;
  export function readFileSync(path: string): Buffer;
  export function readFileSync(path: string | URL, encoding: 'utf8'): string;
  export function openSync(path: string, flags: 'r' | 'wx' | 'w' | number, mode?: number): number;
  export function fstatSync(fd: number): Stats;
  export function readSync(fd: number, buffer: Uint8Array, offset: number, length: number, position: number | null): number;
  /** Open flags. `O_NONBLOCK` and `O_NOFOLLOW` are absent on Windows. */
  export const constants: {
    readonly O_RDONLY: number;
    readonly O_NONBLOCK?: number;
    readonly O_NOFOLLOW?: number;
  };
  export function writeSync(fd: number, data: string | Uint8Array): number;
  export function writeSync(fd: number, data: Uint8Array, offset: number, length: number): number;
  export function fsyncSync(fd: number): void;
  export function closeSync(fd: number): void;
  export function unlinkSync(path: string): void;
  export function rmdirSync(path: string): void;
  export const realpathSync: {
    (path: string): string;
    native(path: string): string;
  };
  export function renameSync(from: string, to: string): void;
  export function rmSync(path: string, options?: { recursive?: boolean; force?: boolean }): void;
  export function mkdtempSync(prefix: string): string;
  export function createReadStream(path: string | null, options: { fd: number; autoClose?: boolean }): import('node:stream').Readable;
}

declare module 'node:tty' {
  export function isatty(fd: number): boolean;
}

declare module 'node:os' {
  export function availableParallelism(): number;
  export function cpus(): readonly unknown[];
  export function freemem(): number;
  export function totalmem(): number;
  export function homedir(): string;
  export function hostname(): string;
  export function tmpdir(): string;
}

declare module 'node:path' {
  export function dirname(path: string): string;
  export function basename(path: string): string;
  export function join(...parts: string[]): string;
  export function resolve(...parts: string[]): string;
  export function relative(from: string, to: string): string;
  export function isAbsolute(path: string): boolean;
  export const sep: string;
}

declare module 'node:url' {
  export function fileURLToPath(url: string | URL): string;
}

declare module 'node:stream' {
  export interface Readable extends AsyncIterable<unknown> {
    destroy(error?: Error): this;
    on(event: 'data', listener: (chunk: Uint8Array) => void): this;
    on(event: 'end', listener: () => void): this;
    on(event: 'error', listener: (error: Error) => void): this;
    off(event: 'data', listener: (chunk: Uint8Array) => void): this;
    off(event: 'end', listener: () => void): this;
    off(event: 'error', listener: (error: Error) => void): this;
    pause(): this;
  }
  export const Readable: {
    from(iterable: Iterable<unknown> | AsyncIterable<unknown>): Readable;
  };
}

declare module 'node:sqlite' {
  export class DatabaseSync {
    constructor(path: string, options?: Record<string, unknown>);
    close(): void;
  }
}

declare module 'node:util' {
  export interface ParseArgsOptionConfig {
    type: 'string' | 'boolean';
    short?: string;
    multiple?: boolean;
  }
  export type ParsedToken =
    | { kind: 'option'; name: string; rawName: string; index: number; value: string | undefined; inlineValue: boolean | undefined }
    | { kind: 'positional'; index: number; value: string }
    | { kind: 'option-terminator'; index: number };
  export function parseArgs(config: {
    args: string[];
    options?: Record<string, ParseArgsOptionConfig>;
    strict?: boolean;
    allowPositionals?: boolean;
    tokens?: boolean;
  }): {
    values: Record<string, string | boolean | undefined>;
    positionals: string[];
    tokens?: ParsedToken[];
  };
}

declare module 'node:worker_threads' {
  export const isMainThread: boolean;
  export const workerData: unknown;
  export const parentPort: {
    postMessage(message: unknown): void;
  } | null;
  export class Worker {
    constructor(filename: string | URL, options?: {
      workerData?: unknown;
      transferList?: ArrayBuffer[];
      stdin?: boolean;
      stdout?: boolean;
      stderr?: boolean;
      resourceLimits?: { maxOldGenerationSizeMb?: number };
    });
    on(event: 'message', listener: (message: unknown) => void): this;
    on(event: 'error', listener: (error: Error) => void): this;
    on(event: 'exit', listener: (code: number) => void): this;
    terminate(): Promise<number>;
    unref(): void;
  }
}

declare module 'node:process' {
  interface WritableStream {
    write(text: string): boolean;
    isTTY?: boolean;
  }
  interface ReadableTty {
    isTTY?: boolean;
    isRaw?: boolean;
    setRawMode?(mode: boolean): void;
    on(event: 'data', listener: (chunk: Uint8Array) => void): void;
    on(event: 'end', listener: () => void): void;
    on(event: 'error', listener: (error: Error) => void): void;
    off(event: 'data', listener: (chunk: Uint8Array) => void): void;
    off(event: 'end', listener: () => void): void;
    off(event: 'error', listener: (error: Error) => void): void;
    resume(): void;
    pause(): void;
    destroy(error?: Error): void;
  }
  const process: {
    argv: string[];
    execPath: string;
    env: Record<string, string | undefined>;
    pid: number;
    platform: string;
    exitCode: number | undefined;
    stdin: ReadableTty;
    stdout: WritableStream;
    stderr: WritableStream;
    versions: Record<string, string>;
    exit(code?: number): never;
    kill(pid: number, signal?: string | number): boolean;
    on(event: string, listener: (...args: unknown[]) => void): void;
    off(event: string, listener: (...args: unknown[]) => void): void;
  };
  export default process;
}

interface ImportMeta {
  readonly url: string;
}

declare class URL {
  constructor(url: string, base?: string | URL);
  readonly href: string;
}

declare class TextDecoder {
  constructor(label?: string, options?: { fatal?: boolean; ignoreBOM?: boolean });
  decode(bytes?: Uint8Array, options?: { stream: boolean }): string;
}

declare module 'node:v8' {
  export function setFlagsFromString(flags: string): void;
}

declare module 'node:vm' {
  export function runInNewContext(code: string): unknown;
}

/** R38-1 TEST-ONLY blocking stall (`stallBlockingMs`). */
declare module 'node:child_process' {
  export function spawnSync(
    command: string, args: readonly string[], options: { stdio: 'ignore'; windowsHide: boolean },
  ): { status: number | null };
  /** P-5 `foundry check`: kill a helper's process tree (`taskkill /T /F`). */
  export function spawnSync(
    command: string, args: readonly string[],
    options: { shell: false; windowsHide: boolean; stdio: 'ignore'; timeout: number },
  ): { status: number | null; error?: Error };
  /** P-5 `foundry check`: one async read-only helper (fix r1 M9: one deadline for the report). */
  export interface ChildProcess {
    readonly pid?: number;
    readonly stdout: { on(event: 'data', listener: (chunk: Uint8Array) => void): void } | null;
    kill(signal?: string): boolean;
    on(event: 'close', listener: (code: number | null) => void): this;
    on(event: 'error', listener: (error: Error) => void): this;
  }
  export function spawn(command: string, args: readonly string[], options: {
    shell: false; windowsHide: boolean; stdio: readonly ('ignore' | 'pipe')[]; env: Record<string, string | undefined>;
  }): ChildProcess;
}

/** P-5 `foundry check` (fix r1 M9): async file-system probes that race the report's deadline. */
declare module 'node:fs/promises' {
  export function access(path: string): Promise<void>;
  export function readdir(path: string): Promise<string[]>;
  export function readFile(path: string, encoding: 'utf8'): Promise<string>;
  export function realpath(path: string): Promise<string>;
  export function statfs(path: string): Promise<{ bavail: number | bigint; bsize: number | bigint }>;
}

declare function setTimeout(callback: () => void, ms: number): { unref(): void };
declare function setInterval(callback: () => void, ms: number): unknown;
declare function clearTimeout(handle: { unref(): void } | undefined): void;

interface AbortSignal {
  readonly aborted: boolean;
  addEventListener(event: 'abort', listener: () => void, options: { once: true }): void;
  removeEventListener(event: 'abort', listener: () => void): void;
}

declare class AbortController {
  readonly signal: AbortSignal;
  abort(): void;
}
