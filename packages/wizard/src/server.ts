/**
 * The wizard server (ROADMAP P-5; ARCHITECTURE 10; rulings W1-W3, B1-B3; A-59, A-60).
 *
 * Security (W2):
 * - Binds 127.0.0.1 only, on a random port chosen by the operating system.
 * - A one-time token in the printed address (`/?token=<64 hex>`) is exchanged ONCE for a session cookie (HttpOnly,
 *   SameSite=Strict, random, compared in constant time). After the exchange the token is forgotten: a second use gets
 *   403. Only one session exists. The cookie NAME holds the port (`foundry_wizard_<port>`): cookies are shared across
 *   ports, so a second wizard in the same browser cannot overwrite the first one's cookie (fix r1 M10).
 * - Referrer policy (fix r1 B1): the token redirect and every error or API response send `no-referrer`, so the token
 *   never leaves in a Referer header. The page and its two files are served with `same-origin`: the page's own POSTs,
 *   the close beacon included, then carry the real `Origin` (under `no-referrer` a no-cors beacon sends `Origin: null`,
 *   which the Origin check refuses).
 * - Every request: the `Host` header must be exactly `127.0.0.1:<port>` (DNS rebinding). Every POST: the `Origin`
 *   header must be exactly `http://127.0.0.1:<port>`. No CORS header is ever sent. Every request except the token
 *   exchange needs the session cookie.
 * - A FIXED endpoint list (B2): the page and its two static files, the heartbeat, the close beacon and the step-1
 *   check. Every other path gets 404. No endpoint reaches a destructive command (`child.ts` refuses those too).
 * - Secrets only ever arrive in POST bodies (none in P-5a) and never appear in a URL, log line, response or file.
 *
 * Lifecycle (B3; fix r1 B2):
 * - Every page load makes a random page-instance id (32 hex) and sends it as the body of every POST: heartbeats, steps
 *   and the close beacon. The page sends one heartbeat as soon as it loads.
 * - The page sends `navigator.sendBeacon('/api/close', <id>)` on `pagehide`. Close is TERMINAL for that page: the
 *   server wipes the held passphrase at once and marks the instance closed. Every later request from a closed
 *   instance (a late heartbeat already in flight) gets 410 and changes nothing.
 * - Live pages (R2): the server keeps each page id's last-seen time. After a beacon the server stops (after a short
 *   grace period) only when NO other page id was seen within twice the heartbeat interval, whether that page was
 *   first seen before or after the beacon: a reload whose first heartbeat won the race, or a second open tab, keeps
 *   the wizard alive (and must ask for the passphrase again). A request from a live page cancels a pending stop. A
 *   GET never does.
 * - A heartbeat timeout of several minutes is only a backstop (background tabs throttle timers). The server NEVER
 *   stops on a heartbeat timeout while a child runs.
 * - Ctrl+C / SIGTERM (`handleSignals`) and the wall-clock limit stop it too.
 * - Stopping wipes the passphrase, kills every child WITH its descendants (`child.ts`), closes every connection and
 *   removes every listener and timer. A synchronous process `exit` handler wipes the passphrase and kills the child
 *   trees as well (fix r1 M11), so neither outlives a direct `process.exit()`.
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
  /** The page's heartbeat interval; a page seen within twice this long keeps the wizard alive. Default: 30 seconds. */
  heartbeatIntervalMs?: number;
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
/** The page's heartbeat interval (`HEARTBEAT_MS` in `static/wizard.js`); a page is live for twice this long (R2). */
export const DEFAULT_HEARTBEAT_INTERVAL_MS = 30_000;
const COOKIE_PREFIX = 'foundry_wizard_';
const CHILD_STOP_WAIT_MS = 5000;
/** A page-instance id: 16 random bytes as lowercase hex, the whole POST body. */
const PAGE_ID = /^[0-9a-f]{32}$/u;
/** Page instances one wizard remembers (each reload is one). Past this, a new instance is refused (run it again). */
const MAX_PAGE_INSTANCES = 1024;

const STATIC: Readonly<Record<string, { file: string; type: string }>> = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/wizard.css': { file: 'wizard.css', type: 'text/css; charset=utf-8' },
  '/wizard.js': { file: 'wizard.js', type: 'text/javascript; charset=utf-8' },
};

/** The page and its files: same-origin, so the page's POSTs (the close beacon too) carry the real Origin (B1). */
const PAGE_HEADERS: Readonly<Record<string, string>> = { 'Referrer-Policy': 'same-origin' };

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

function cookieValue(request: IncomingMessage, cookie: string): string | undefined {
  const raw = header(request, 'cookie');
  if (raw === undefined) return undefined;
  for (const part of raw.split(';')) {
    const [name, ...rest] = part.trim().split('=');
    if (name === cookie) return rest.join('=');
  }
  return undefined;
}

/** The page-instance id from a POST body (exactly 32 lowercase hex bytes), or undefined. */
function pageId(body: Uint8Array): string | undefined {
  if (body.length !== 32) return undefined;
  let text = '';
  for (const byte of body) text += String.fromCharCode(byte);
  return PAGE_ID.test(text) ? text : undefined;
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
  let cookie = COOKIE_PREFIX;
  /** Page instances seen: open, or closed by their beacon (terminal). */
  const pages = new Map<string, { closed: boolean; seen: number }>();
  const liveWindowMs = 2 * (options.heartbeatIntervalMs ?? DEFAULT_HEARTBEAT_INTERVAL_MS);
  /** Another page (open, not closed) was seen within twice the heartbeat interval: a reload or a second tab (R2). */
  const livePageSeen = (): boolean => {
    const now = Date.now();
    for (const page of pages.values()) if (!page.closed && now - page.seen <= liveWindowMs) return true;
    return false;
  };
  let lastActivity = Date.now();
  let closing = false;
  let checkRunning = false;
  let closeTimer: ReturnType<typeof setTimeout> | undefined;
  let wallTimer: ReturnType<typeof setTimeout> | undefined;
  let beatTimer: ReturnType<typeof setInterval> | undefined;
  let resolveClosed: (reason: CloseReason) => void = () => {};
  const closed = new Promise<CloseReason>(resolve => { resolveClosed = resolve; });

  const closeIfNoLivePage = () => {
    closeTimer = undefined;
    if (!livePageSeen()) void stop('closed');
  };

  const authenticated = (request: IncomingMessage): boolean => {
    const value = cookieValue(request, cookie);
    return session !== undefined && value !== undefined && sameSecret(value, session);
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
        lastActivity = Date.now();
        send(response, 303, 'text/plain; charset=utf-8', 'see /\n', {
          'Location': '/',
          'Set-Cookie': `${cookie}=${session}; HttpOnly; SameSite=Strict; Path=/`,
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
      // A GET shows nothing about which page instance asks, so it never cancels a pending stop (B2).
      send(response, 200, entry.type, files.get(entry.file)!, PAGE_HEADERS);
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
    const id = pageId(body);
    body.fill(0); // the body is the page-instance id only
    if (id === undefined) {
      sendText(response, 400, 'no page id');
      return;
    }
    const page = pages.get(id);
    if (page?.closed === true) {
      // Terminal: a request from a closed page (a late heartbeat) can never cancel the stop, revive the wizard or
      // start a step.
      sendText(response, 410, 'this page was closed');
      return;
    }
    if (page === undefined && pages.size >= MAX_PAGE_INSTANCES) {
      sendText(response, 429, 'too many page loads; run foundry wizard again');
      return;
    }
    if (path === '/api/close') {
      pages.set(id, { closed: true, seen: Date.now() });
      passphrase.wipe(); // at once: a reload must ask for the passphrase again
      send(response, 204, 'text/plain; charset=utf-8', '');
      // R2: stop only when no other page is live, whether it was first seen before or after this beacon (a reload
      // whose first heartbeat won the race, a second tab).
      if (!livePageSeen()) closeTimer ??= setTimeout(closeIfNoLivePage, closeGraceMs);
      return;
    }
    pages.set(id, { closed: false, seen: Date.now() });
    // A live page (a reload or another tab) cancels a pending stop.
    if (closeTimer !== undefined) {
      clearTimeout(closeTimer);
      closeTimer = undefined;
    }
    lastActivity = Date.now();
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
  // Synchronous: a direct `process.exit()` skips `stop()`, so the wipe and the tree kill happen here too (M11).
  const onExit = () => {
    passphrase.wipe();
    void children.killAll(true);
  };

  async function stop(reason: CloseReason): Promise<CloseReason> {
    if (closing) return closed;
    closing = true;
    passphrase.wipe();
    const stoppingChildren = children.killAll();
    clearTimeout(closeTimer);
    clearTimeout(wallTimer);
    clearInterval(beatTimer);
    server.close();
    server.closeAllConnections();
    await stoppingChildren;
    const deadline = Date.now() + CHILD_STOP_WAIT_MS;
    while (children.running > 0 && Date.now() < deadline) {
      await new Promise<void>(done => { setTimeout(done, 25); });
    }
    if (options.handleSignals) {
      process.off('SIGINT', onSignal);
      process.off('SIGTERM', onSignal);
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
  cookie = `${COOKIE_PREFIX}${port}`;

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
