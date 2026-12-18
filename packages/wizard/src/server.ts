/**
 * The wizard server (ROADMAP P-5; ARCHITECTURE 10; rulings W1-W3, B1-B3; A-59, A-60).
 *
 * Security (W2):
 * - Binds 127.0.0.1 only, on a random port chosen by the operating system.
 * - A one-time token in the printed address (`/?token=<64 hex>`) is exchanged ONCE for a session cookie (HttpOnly,
 *   SameSite=Strict, random, compared in constant time). After the exchange the token is forgotten: a second use gets
 *   403. Only one session exists.
 * - Every request: the `Host` header must be exactly `127.0.0.1:<port>` (DNS rebinding). Every POST: the `Origin`
 *   header must be exactly `http://127.0.0.1:<port>`. No CORS header is ever sent. Every request except the token
 *   exchange needs the session cookie.
 * - A FIXED endpoint list (B2): the page and its two static files, the heartbeat, the close beacon and the step-1
 *   check. Every other path gets 404. No endpoint reaches a destructive command (`child.ts` refuses those too).
 * - Secrets only ever arrive in POST bodies (none in P-5a) and never appear in a URL, log line, response or file.
 *
 * Lifecycle (B3):
 * - The page sends `navigator.sendBeacon('/api/close')` on `pagehide`. The server stops after a short grace period,
 *   unless the page comes back first (a reload sends a request within the grace period and cancels the stop).
 * - A heartbeat timeout of several minutes is only a backstop (background tabs throttle timers). The server NEVER
 *   stops on a heartbeat timeout while a child runs.
 * - Ctrl+C / SIGTERM (`handleSignals`) and the wall-clock limit stop it too.
 * - Stopping wipes the passphrase, kills every child, closes every connection and removes every listener and timer.
 *   A process `exit` handler kills the children as well, so none outlives the wizard.
 */
import { Buffer } from 'node:buffer';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import process from 'node:process';
import { ChildRunner } from './child.ts';
import { readBody } from './body.ts';
import { DEFAULT_IDLE_WIPE_MS, PassphraseHolder } from './passphrase.ts';

export type CloseReason = 'closed' | 'heartbeat' | 'timeout' | 'interrupted';

export interface WizardOptions {
  /** Absolute path of the packaged CLI entry (`bin/foundry.mjs`); every child runs it with `process.execPath`. */
  cliEntry: string;
  /** The Foundry home given with `--vault`, passed on to every child. */
  vault?: string;
  /** Environment for the children. Default: `process.env`. */
  env?: Record<string, string | undefined>;
  /** Backstop when no request arrives for this long and no child runs. Default: 5 minutes. */
  heartbeatTimeoutMs?: number;
  /** Wipe the passphrase after this long without a user step action. Default: 15 minutes (W3). */
  idleWipeMs?: number;
  /** After the close beacon, wait this long for the page to come back (a reload). Default: 3 seconds. */
  closeGraceMs?: number;
  /** The wall-clock limit of the whole wizard. Default: none (the CLI command sets one). */
  wallClockMs?: number;
  /** Stop on SIGINT / SIGTERM (the bin). Default: false. */
  handleSignals?: boolean;
}

export interface WizardHandle {
  /** The address with the one-time token, to print and to open. */
  readonly url: string;
  readonly port: number;
  /** The passphrase holder (no step uses it in P-5a). */
  readonly passphrase: PassphraseHolder;
  /** The child runner (tests start children through it). */
  readonly children: ChildRunner;
  /** Resolves once the server has stopped, every child has ended and every timer is gone. */
  readonly closed: Promise<CloseReason>;
  /** Stop now. */
  close(reason?: CloseReason): Promise<CloseReason>;
}

export const DEFAULT_HEARTBEAT_TIMEOUT_MS = 5 * 60 * 1000;
export const DEFAULT_CLOSE_GRACE_MS = 3000;
const COOKIE = 'foundry_wizard';
const CHILD_STOP_WAIT_MS = 5000;

const STATIC: Readonly<Record<string, { file: string; type: string }>> = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/wizard.css': { file: 'wizard.css', type: 'text/css; charset=utf-8' },
  '/wizard.js': { file: 'wizard.js', type: 'text/javascript; charset=utf-8' },
};

const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    + "img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
};

const LINK_USED_PAGE = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Foundry wizard</title></head>'
  + '<body><p>This wizard link was already used or is not valid. Each link works once. To start again, stop '
  + '<code>foundry wizard</code> with Ctrl+C and run it again.</p></body></html>';

function header(request: IncomingMessage, name: string): string | undefined {
  const value = request.headers[name];
  return typeof value === 'string' ? value : undefined;
}

function sameSecret(a: string, b: string): boolean {
  const left = Buffer.from(a, 'utf8');
  const right = Buffer.from(b, 'utf8');
  return left.length === right.length && timingSafeEqual(left, right);
}

function cookieValue(request: IncomingMessage): string | undefined {
  const raw = header(request, 'cookie');
  if (raw === undefined) return undefined;
  for (const part of raw.split(';')) {
    const [name, ...rest] = part.trim().split('=');
    if (name === COOKIE) return rest.join('=');
  }
  return undefined;
}

function send(response: ServerResponse, status: number, type: string, body: string | Uint8Array, extra: Record<string, string> = {}): void {
  response.statusCode = status;
  for (const [name, value] of Object.entries({ ...SECURITY_HEADERS, ...extra })) response.setHeader(name, value);
  response.setHeader('Content-Type', type);
  response.end(body);
}

function sendJson(response: ServerResponse, status: number, value: unknown): void {
  send(response, status, 'application/json; charset=utf-8', JSON.stringify(value));
}

function sendText(response: ServerResponse, status: number, text: string): void {
  send(response, status, 'text/plain; charset=utf-8', `${text}\n`);
}

function loadStatic(): Map<string, Buffer> {
  const files = new Map<string, Buffer>();
  for (const { file } of Object.values(STATIC)) files.set(file, readFileSync(new URL(`../static/${file}`, import.meta.url)));
  return files;
}

/** Start the wizard server on 127.0.0.1 and a random port. */
export async function startWizard(options: WizardOptions): Promise<WizardHandle> {
  const files = loadStatic();
  const heartbeatTimeoutMs = options.heartbeatTimeoutMs ?? DEFAULT_HEARTBEAT_TIMEOUT_MS;
  const closeGraceMs = options.closeGraceMs ?? DEFAULT_CLOSE_GRACE_MS;
  const passphrase = new PassphraseHolder(options.idleWipeMs ?? DEFAULT_IDLE_WIPE_MS);
  const children = new ChildRunner(options.cliEntry, options.env ?? process.env);

  let token: string | undefined = randomBytes(32).toString('hex');
  let session: string | undefined;
  let port = 0;
  let lastActivity = Date.now();
  let closing = false;
  let checkRunning = false;
  let closeTimer: ReturnType<typeof setTimeout> | undefined;
  let wallTimer: ReturnType<typeof setTimeout> | undefined;
  let beatTimer: ReturnType<typeof setInterval> | undefined;
  let resolveClosed: (reason: CloseReason) => void = () => {};
  const closed = new Promise<CloseReason>(resolve => { resolveClosed = resolve; });

  const authenticated = (request: IncomingMessage): boolean => {
    const value = cookieValue(request);
    return session !== undefined && value !== undefined && sameSecret(value, session);
  };

  /** Any authenticated request shows the page is alive; it also cancels a pending close (a reload). */
  const alive = () => {
    lastActivity = Date.now();
    clearTimeout(closeTimer);
    closeTimer = undefined;
  };

  const stepOne = async (response: ServerResponse) => {
    passphrase.touch();
    if (checkRunning) {
      sendJson(response, 409, { ok: false, error: 'the check is already running' });
      return;
    }
    checkRunning = true;
    try {
      const result = await children.run({ command: 'check', ...(options.vault !== undefined ? { vault: options.vault } : {}) });
      if (result.code === 0 && result.json !== undefined) sendJson(response, 200, { ok: true, check: result.json });
      else sendJson(response, 200, { ok: false, error: result.errorLine ?? 'the check did not finish' });
    } finally {
      checkRunning = false;
    }
  };

  const handle = async (request: IncomingMessage, response: ServerResponse): Promise<void> => {
    const origin = `http://127.0.0.1:${port}`;
    if (header(request, 'host') !== `127.0.0.1:${port}`) {
      request.resume();
      sendText(response, 400, 'wrong host');
      return;
    }
    const url = request.url ?? '';
    const queryAt = url.indexOf('?');
    const path = queryAt === -1 ? url : url.slice(0, queryAt);
    const query = queryAt === -1 ? '' : url.slice(queryAt + 1);
    const method = request.method ?? '';

    if (method === 'GET' || method === 'HEAD') {
      request.resume();
      if (path === '/' && query.startsWith('token=')) {
        if (method !== 'GET') {
          send(response, 403, 'text/html; charset=utf-8', LINK_USED_PAGE);
          return;
        }
        const offered = query.slice('token='.length);
        if (token === undefined || !/^[0-9a-f]{64}$/u.test(offered) || !sameSecret(offered, token)) {
          send(response, 403, 'text/html; charset=utf-8', LINK_USED_PAGE);
          return;
        }
        token = undefined; // one use only
        session = randomBytes(32).toString('hex');
        alive();
        send(response, 303, 'text/plain; charset=utf-8', 'see /\n', {
          'Location': '/',
          'Set-Cookie': `${COOKIE}=${session}; HttpOnly; SameSite=Strict; Path=/`,
        });
        return;
      }
      const entry = query === '' ? STATIC[path] : undefined;
      if (entry === undefined) {
        sendText(response, 404, 'not found');
        return;
      }
      if (!authenticated(request)) {
        send(response, 403, 'text/html; charset=utf-8', LINK_USED_PAGE);
        return;
      }
      alive();
      send(response, 200, entry.type, files.get(entry.file)!);
      return;
    }

    if (method !== 'POST') {
      request.resume();
      sendText(response, 404, 'not found');
      return;
    }
    const known = path === '/api/heartbeat' || path === '/api/close' || path === '/api/step/1';
    if (!known || query !== '') {
      request.resume();
      sendText(response, 404, 'not found');
      return;
    }
    if (header(request, 'origin') !== origin) {
      request.resume();
      sendText(response, 403, 'wrong origin');
      return;
    }
    if (!authenticated(request)) {
      request.resume();
      sendText(response, 403, 'not signed in');
      return;
    }
    let body: Buffer;
    try {
      body = await readBody(request);
    } catch {
      sendText(response, 413, 'the request is too large');
      return;
    }
    body.fill(0); // no P-5a endpoint reads a body
    if (path === '/api/close') {
      send(response, 204, 'text/plain; charset=utf-8', '');
      clearTimeout(closeTimer);
      closeTimer = setTimeout(() => { void stop('closed'); }, closeGraceMs);
      return;
    }
    alive();
    if (path === '/api/heartbeat') {
      send(response, 204, 'text/plain; charset=utf-8', '');
      return;
    }
    await stepOne(response);
  };

  const server: Server = createServer((request, response) => {
    if (closing) {
      request.resume();
      sendText(response, 503, 'the wizard is stopping');
      return;
    }
    handle(request, response).catch(() => {
      if (!response.headersSent) sendText(response, 500, 'internal error');
    });
  });
  server.keepAliveTimeout = 2000;
  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;

  const onSignal = () => { void stop('interrupted'); };
  const onExit = () => { children.killAll(); };

  async function stop(reason: CloseReason): Promise<CloseReason> {
    if (closing) return closed;
    closing = true;
    passphrase.wipe();
    children.killAll();
    clearTimeout(closeTimer);
    clearTimeout(wallTimer);
    clearInterval(beatTimer);
    if (options.handleSignals) {
      process.off('SIGINT', onSignal);
      process.off('SIGTERM', onSignal);
    }
    server.close();
    server.closeAllConnections();
    const deadline = Date.now() + CHILD_STOP_WAIT_MS;
    while (children.running > 0 && Date.now() < deadline) {
      await new Promise<void>(done => { setTimeout(done, 25); });
    }
    process.off('exit', onExit);
    resolveClosed(reason);
    return reason;
  }

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen({ port: 0, host: '127.0.0.1', exclusive: true }, () => {
      server.off('error', rejectListen);
      resolveListen();
    });
  });
  server.on('error', () => { void stop('interrupted'); });
  const address = server.address();
  if (address === null || typeof address === 'string' || address.address !== '127.0.0.1') {
    await stop('interrupted');
    throw new Error('the wizard server did not bind the loopback address');
  }
  port = address.port;

  process.on('exit', onExit);
  if (options.handleSignals) {
    process.on('SIGINT', onSignal);
    process.on('SIGTERM', onSignal);
  }
  if (options.wallClockMs !== undefined) wallTimer = setTimeout(() => { void stop('timeout'); }, options.wallClockMs);
  beatTimer = setInterval(() => {
    if (closing || children.running > 0) return;
    if (Date.now() - lastActivity > heartbeatTimeoutMs) void stop('heartbeat');
  }, Math.max(10, Math.min(15_000, Math.floor(heartbeatTimeoutMs / 4)))).unref();

  return {
    url: `http://127.0.0.1:${port}/?token=${token}`,
    port,
    passphrase,
    children,
    closed,
    close: (reason: CloseReason = 'closed') => stop(reason),
  };
}
