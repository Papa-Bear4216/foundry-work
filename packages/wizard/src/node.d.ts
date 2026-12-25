// Narrow Node 24 built-in declarations for the dependency-free wizard package (no @types/node, like the other packages).
declare module 'node:buffer' {
  export interface Buffer extends Uint8Array<ArrayBuffer> {
    subarray(start?: number, end?: number): Buffer;
    toString(encoding?: 'utf8' | 'hex' | 'base64', start?: number, end?: number): string;
    equals(other: Uint8Array): boolean;
    copy(target: Uint8Array, targetStart?: number, sourceStart?: number, sourceEnd?: number): number;
  }
  export const Buffer: {
    alloc(size: number, fill?: number): Buffer;
    byteLength(value: string, encoding?: 'utf8'): number;
    from(value: string, encoding?: 'utf8' | 'hex'): Buffer;
    from(value: Uint8Array): Buffer;
    concat(values: readonly Uint8Array[], totalLength?: number): Buffer;
  };
}

declare module 'node:crypto' {
  import type { Buffer } from 'node:buffer';
  export function randomBytes(count: number): Buffer;
  export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean;
}

declare module 'node:fs' {
  import type { Buffer } from 'node:buffer';
  export function readFileSync(path: string | URL): Buffer;
  export function readFileSync(path: string, encoding: 'utf8'): string;
  export function readdirSync(path: string): string[];
}

declare module 'node:url' {
  export function fileURLToPath(url: string | URL): string;
}

declare module 'node:http' {
  import type { Buffer } from 'node:buffer';
  export interface IncomingMessage {
    method?: string;
    url?: string;
    headers: Record<string, string | string[] | undefined>;
    on(event: 'data', listener: (chunk: Buffer) => void): this;
    on(event: 'end' | 'close', listener: () => void): this;
    on(event: 'error', listener: (error: Error) => void): this;
    resume(): this;
    destroy(error?: Error): this;
  }
  export interface ServerResponse {
    statusCode: number;
    headersSent: boolean;
    setHeader(name: string, value: string | readonly string[]): this;
    end(body?: string | Uint8Array, callback?: () => void): this;
  }
  export interface Server {
    keepAliveTimeout: number;
    headersTimeout: number;
    requestTimeout: number;
    listen(options: { port: number; host: string; exclusive?: boolean }, callback: () => void): this;
    address(): { address: string; family: string; port: number } | string | null;
    close(callback?: (error?: Error) => void): this;
    closeAllConnections(): void;
    on(event: 'error', listener: (error: Error) => void): this;
    once(event: 'error', listener: (error: Error) => void): this;
    off(event: 'error', listener: (error: Error) => void): this;
  }
  export function createServer(
    handler: (request: IncomingMessage, response: ServerResponse) => void,
  ): Server;
}

declare module 'node:child_process' {
  import type { Buffer } from 'node:buffer';
  export interface ChildProcess {
    readonly pid?: number;
    readonly exitCode: number | null;
    readonly signalCode: string | null;
    readonly stdin: { write(data: Uint8Array, callback?: (error?: Error | null) => void): boolean; end(): void;
      on(event: 'error', listener: (error: Error) => void): void } | null;
    readonly stdout: { on(event: 'data', listener: (chunk: Buffer) => void): void } | null;
    readonly stderr: { on(event: 'data', listener: (chunk: Buffer) => void): void } | null;
    kill(signal?: string): boolean;
    unref(): void;
    on(event: 'close', listener: (code: number | null, signal: string | null) => void): this;
    on(event: 'error', listener: (error: Error) => void): this;
  }
  export function spawn(command: string, args: readonly string[], options: {
    shell: false;
    windowsHide?: boolean;
    detached?: boolean;
    stdio?: 'ignore' | readonly ('pipe' | 'ignore')[];
    env?: Record<string, string | undefined>;
  }): ChildProcess;
  export function spawnSync(command: string, args: readonly string[], options: {
    shell: false;
    windowsHide?: boolean;
    stdio?: 'ignore';
    timeout?: number;
  }): { status: number | null; error?: Error };
}

declare module 'node:process' {
  const process: {
    execPath: string;
    env: Record<string, string | undefined>;
    platform: string;
    on(event: string, listener: (...args: unknown[]) => void): void;
    off(event: string, listener: (...args: unknown[]) => void): void;
    kill(pid: number, signal?: string | number): true;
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
  decode(bytes?: Uint8Array): string;
}

interface TimerHandle { unref(): TimerHandle }
declare function setTimeout(callback: () => void, ms: number): TimerHandle;
declare function setInterval(callback: () => void, ms: number): TimerHandle;
declare function clearTimeout(handle: TimerHandle | undefined): void;
declare function clearInterval(handle: TimerHandle | undefined): void;
declare function setImmediate(callback: () => void): unknown;
