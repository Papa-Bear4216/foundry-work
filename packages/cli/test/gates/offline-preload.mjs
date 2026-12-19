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

function isLoopbackListenArgs(args) {
  if (args.length === 0) return false;
  const first = args[0];
  if (typeof first === 'object' && first !== null) {
    return first.host === '127.0.0.1'
      && first.path === undefined
      && first.fd === undefined
      && first.handle === undefined;
  }
  if (typeof first === 'number' || (typeof first === 'string' && /^[0-9]+$/u.test(first))) {
    return args[1] === '127.0.0.1';
  }
  return false;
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
    if (!isLoopbackListenArgs(args)) block('net.Server.listen:non-loopback');
    return origNetListen.apply(this, args);
  };
  // With net.Socket left in place for the server's own connections, an outbound connect is guarded too: only
  // 127.0.0.1 is allowed.
  const origConnect = netMod.Socket.prototype.connect;
  netMod.Socket.prototype.connect = function guardedLoopbackConnect(...args) {
    const first = args[0];
    const host = typeof first === 'object' && first !== null ? first.host : args[1];
    if (host !== '127.0.0.1' || (typeof first === 'object' && first !== null && first.path !== undefined)) {
      block('net.Socket.connect:non-loopback');
    }
    return origConnect.apply(this, args);
  };
  const httpMod = require('node:http');
  if (Object.hasOwn(httpMod.Server.prototype, 'listen')) {
    const origHttpListen = httpMod.Server.prototype.listen;
    httpMod.Server.prototype.listen = function guardedHttpLoopbackListen(...args) {
      if (!isLoopbackListenArgs(args)) block('http.Server.listen:non-loopback');
      return origHttpListen.apply(this, args);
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
