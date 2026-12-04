import { chmodSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { MessageChannel, receiveMessageOnPort, Worker } from 'node:worker_threads';
import { initializeVault, unlockByRecovery } from '../src/index.ts';
import { formatRecoveryKey } from '../src/recovery.ts';

// TEST ONLY: all credentials, keys and content come from the synthetic vector fixture.
const asset = name => readFileSync(new URL('./vectors/' + name, import.meta.url));
export const cases = JSON.parse(asset('cases.json'));
export const keyId = cases.ids.collection;
export const identity = {
  vaultId: cases.metadata.vault_id,
  createdAt: cases.metadata.created_at,
  signingPublicKey: Buffer.from(cases.metadata.signing_public_key, 'base64'),
};

export function fixture(directory) {
  mkdirSync(join(directory, 'keyring'));
  writeFileSync(keyringPath(directory), asset(cases.keyring));
  initializeVault(directory, identity);
  return unlockFixture(directory);
}

export function keyringPath(directory) {
  return join(directory, 'keyring', 'keyring.json');
}

export function unlockFixture(directory) {
  return unlockByRecovery(keyringPath(directory), identity.vaultId,
    formatRecoveryKey(Buffer.from(cases.recovery_key, 'hex')));
}

export function writable(directory) {
  for (const entry of readdirSync(join(directory, 'segments'), { withFileTypes: true })) {
    const path = join(directory, 'segments', entry.name);
    if (!entry.isDirectory()) continue;
    chmodSync(path, 0o700);
    for (const item of readdirSync(path, { withFileTypes: true })) {
      if (item.isFile()) chmodSync(join(path, item.name), 0o600);
    }
  }
}

export function event(marker) {
  return { type: 'event', keyId, event: { kind: 'vault.created', body: { marker } } };
}

export function blob(plaintext) {
  return { type: 'blob', keyId, plaintext: Buffer.from(plaintext) };
}

/**
 * A-51 / AR2-F1: run `body` (the source of an async function of one argument) in a worker thread, a real contender
 * with its own lock record, and wait for it synchronously while this thread keeps holding its locks. A thrown error
 * comes back as an Error with the same name, message, code and reason; otherwise the result is undefined.
 */
export function inContenderThread(body, data) {
  const shared = new Int32Array(new SharedArrayBuffer(4));
  const { port1, port2 } = new MessageChannel();
  const worker = new Worker(`
    const { workerData } = require('node:worker_threads');
    (async () => {
      let result;
      try {
        await (${body})(workerData.data);
        result = { ok: true };
      } catch (error) {
        result = { ok: false, name: error?.name, message: error?.message, code: error?.code, reason: error?.reason };
      }
      workerData.port.postMessage(result);
      Atomics.store(workerData.shared, 0, 1);
      Atomics.notify(workerData.shared, 0);
    })();
  `, { eval: true, workerData: { shared, port: port2, data }, transferList: [port2] });
  try {
    Atomics.wait(shared, 0, 0, 60_000);
    const answer = receiveMessageOnPort(port1)?.message;
    if (answer === undefined) throw new Error('TEST ONLY the contender thread did not answer');
    if (answer.ok) return undefined;
    throw Object.assign(new Error(answer.message), { name: answer.name, code: answer.code, reason: answer.reason });
  } finally {
    port1.close();
    void worker.terminate();
  }
}