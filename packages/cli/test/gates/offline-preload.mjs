// TEST ONLY: `--import` preload for the V-7 offline gate.
// Replaces node:net, tls, dgram, dns, http, https, http2 and global fetch/WebSocket so any network attempt
// is recorded to CLI_OFFLINE_LOG and throws immediately. Inherited automatically by Worker threads.
import { appendFileSync } from 'node:fs';
import { createRequire, syncBuiltinESMExports } from 'node:module';
import process from 'node:process';

const logPath = process.env.CLI_OFFLINE_LOG;

function block(api) {
  if (logPath) {
    try {
      appendFileSync(logPath, `${api}\n`, 'utf8');
    } catch {
      // Fail closed if the attempt log cannot be written so a caught exception cannot hide an attempt.
      process.exit(99);
    }
  }
  const err = new Error(`OFFLINE_GATE_VIOLATION: blocked network call (${api})`);
  err.code = 'OFFLINE_GATE_VIOLATION';
  throw err;
}

function blocker(api) {
  return function blockedNetworkApi() {
    block(api);
  };
}

const require = createRequire(import.meta.url);
const allowLoopback = process.env.CLI_OFFLINE_ALLOW_LOOPBACK === '1';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1']);
const LISTEN_KEYS = new Set(['port', 'host', 'exclusive', 'backlog', 'ipv6Only']);
const CONNECT_KEYS = new Set(['port', 'host']);

function validPort(value) {
  const port = typeof value === 'string' && /^[0-9]+$/u.test(value) ? Number(value) : value;
  return Number.isInteger(port) && port >= 0 && port <= 65535 ? port : undefined;
}

/**
 * Loopback allowance (fix r1 B4): Node's `listen` can take the socket from `_handle`, `handle` or `fd` of its options
 * (or of a Server or handle passed as the first argument), so checking the outer `host` is not enough. Only two forms
 * pass, and a FRESH object built from allowlisted keys is what reaches the real `listen`:
 *   listen({ port, host: '127.0.0.1' | '::1', exclusive?, backlog?, ipv6Only? }, callback?)
 *   listen(port, '127.0.0.1' | '::1', [backlog], callback?)
 * Every other form (a handle, a Server, an fd, a pipe path, any other key, a wildcard or missing host) is blocked.
 * Returns the arguments to forward, or undefined to block.
 */
function loopbackListenArgs(server, args) {
  if (server !== null && typeof server === 'object' && server._handle) return undefined;
  if (args.length === 0) return undefined;
  const last = args.at(-1);
  const callback = typeof last === 'function' ? last : undefined;
  const rest = callback === undefined ? args : args.slice(0, -1);
  const first = rest[0];
  let options;
  if (first !== null && typeof first === 'object') {
    if (rest.length !== 1 || Array.isArray(first)) return undefined;
    const proto = Object.getPrototypeOf(first);
    if (proto !== Object.prototype && proto !== null) return undefined; // a Server, a handle, a socket
    const keys = Reflect.ownKeys(first);
    if (keys.some(key => typeof key !== 'string' || !LISTEN_KEYS.has(key))) return undefined;
    const { port: rawPort, host, exclusive, ipv6Only, backlog } = first;
    const port = validPort(rawPort);
    if (port === undefined || !LOOPBACK_HOSTS.has(host)) return undefined;
    options = { __proto__: null, port, host };
    if (exclusive !== undefined) options.exclusive = exclusive === true;
    if (ipv6Only !== undefined) options.ipv6Only = ipv6Only === true;
    if (backlog !== undefined) {
      if (!Number.isInteger(backlog)) return undefined;
      options.backlog = backlog;
    }
  } else {
    const port = validPort(first);
    if (port === undefined || !LOOPBACK_HOSTS.has(rest[1]) || rest.length > 3) return undefined;
    options = { __proto__: null, port, host: rest[1] };
    if (rest.length === 3) {
      if (!Number.isInteger(rest[2])) return undefined;
      options.backlog = rest[2];
    }
  }
  return callback === undefined ? [options] : [options, callback];
}

function loopbackConnectArgs(args) {
  const last = args.at(-1);
  const callback = typeof last === 'function' ? last : undefined;
  const rest = callback === undefined ? args : args.slice(0, -1);
  let [rawPort, host] = rest;
  if (rawPort !== null && typeof rawPort === 'object') {
    if (rest.length !== 1 || Array.isArray(rawPort)) return undefined;
    const proto = Object.getPrototypeOf(rawPort);
    if (proto !== Object.prototype && proto !== null) return undefined;
    if (Reflect.ownKeys(rawPort).some(key => !CONNECT_KEYS.has(key))) return undefined;
    ({ port: rawPort, host } = rawPort);
  } else if (rest.length !== 2) {
    return undefined;
  }
  const port = validPort(rawPort);
  if (host !== '127.0.0.1' || port === undefined) return undefined;
  const options = { __proto__: null, host, port };
  return callback === undefined ? [options] : [options, callback];
}

const moduleFns = {
  net: allowLoopback ? ['connect', 'createConnection', 'createServer'] : ['connect', 'createConnection', 'createServer', 'Socket', 'Stream', 'Server'],
  tls: ['connect', 'createServer', 'TLSSocket', 'Server'],
  dgram: ['createSocket', 'Socket'],
  dns: (allowLoopback ? [
    'lookupService', 'resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCaa',
    'resolveCname', 'resolveMx', 'resolveNaptr', 'resolveNs', 'resolvePtr', 'resolveSoa',
    'resolveSrv', 'resolveTxt', 'reverse', 'Resolver',
  ] : [
    'lookup', 'lookupService', 'resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCaa',
    'resolveCname', 'resolveMx', 'resolveNaptr', 'resolveNs', 'resolvePtr', 'resolveSoa',
    'resolveSrv', 'resolveTxt', 'reverse', 'Resolver',
  ]),
  http: allowLoopback ? ['request', 'get', 'Agent', 'ClientRequest'] : ['request', 'get', 'createServer', 'Agent', 'ClientRequest', 'Server'],
  https: ['request', 'get', 'createServer', 'Agent', 'Server'],
  http2: ['connect', 'createServer', 'createSecureServer'],
};

if (allowLoopback) {
  const netMod = require('node:net');
  const origNetListen = netMod.Server.prototype.listen;
  netMod.Server.prototype.listen = function guardedLoopbackListen(...args) {
    const forward = loopbackListenArgs(this, args);
    if (forward === undefined) block('net.Server.listen:non-loopback');
    return origNetListen.apply(this, forward);
  };
  // With net.Socket left in place for the server's own connections, an outbound connect is guarded too: only
  // 127.0.0.1 is allowed.
  const origConnect = netMod.Socket.prototype.connect;
  netMod.Socket.prototype.connect = function guardedLoopbackConnect(...args) {
    const forward = loopbackConnectArgs(args);
    if (forward === undefined) block('net.Socket.connect:non-loopback');
    return origConnect.apply(this, forward);
  };
  const httpMod = require('node:http');
  if (Object.hasOwn(httpMod.Server.prototype, 'listen')) {
    const origHttpListen = httpMod.Server.prototype.listen;
    httpMod.Server.prototype.listen = function guardedHttpLoopbackListen(...args) {
      const forward = loopbackListenArgs(this, args);
      if (forward === undefined) block('http.Server.listen:non-loopback');
      return origHttpListen.apply(this, forward);
    };
  }
  const dnsMod = require('node:dns');
  const origDnsLookup = dnsMod.lookup;
  dnsMod.lookup = function guardedLoopbackLookup(hostname, ...rest) {
    if (hostname !== '127.0.0.1') block('dns.lookup');
    return origDnsLookup.call(this, hostname, ...rest);
  };
}

for (const [modName, names] of Object.entries(moduleFns)) {
  const mod = require(`node:${modName}`);
  for (const fn of names) {
    if (fn in mod) {
      const api = `${modName}.${fn}`;
      try {
        Object.defineProperty(mod, fn, { value: blocker(api), writable: true, configurable: true });
      } catch {
        mod[fn] = blocker(api);
      }
    }
  }
  if (modName === 'dns' && mod.promises) {
    for (const fn of Object.keys(mod.promises)) {
      if (typeof mod.promises[fn] === 'function') {
        const api = `dns.promises.${fn}`;
        try {
          Object.defineProperty(mod.promises, fn, { value: blocker(api), writable: true, configurable: true });
        } catch {
          mod.promises[fn] = blocker(api);
        }
      }
    }
  }
}

syncBuiltinESMExports();

Object.defineProperty(globalThis, 'fetch', {
  value: blocker('globalThis.fetch'),
  writable: true,
  configurable: true,
});
if ('WebSocket' in globalThis) {
  Object.defineProperty(globalThis, 'WebSocket', {
    value: blocker('globalThis.WebSocket'),
    writable: true,
    configurable: true,
  });
}
