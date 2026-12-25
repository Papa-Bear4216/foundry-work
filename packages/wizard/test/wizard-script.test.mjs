import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { it } from 'node:test';
import { runInNewContext } from 'node:vm';

const script = readFileSync(new URL('../static/wizard.js', import.meta.url), 'utf8');
const html = readFileSync(new URL('../static/index.html', import.meta.url), 'utf8');

function loadPage(beaconQueued) {
  const document = new EventTarget();
  const window = new EventTarget();
  const elements = new Map(['run-check', 'finish', 'closed-note'].map(id => [id, new EventTarget()]));
  elements.get('closed-note').hidden = true;
  document.getElementById = id => elements.get(id);
  document.querySelectorAll = () => [];
  const fetches = [];
  const beacons = [];
  let beat;
  runInNewContext(script, {
    document, window, crypto: globalThis.crypto,
    setInterval: fn => { beat = fn; },
    fetch: async (path, options) => { fetches.push({ path, ...options }); },
    navigator: { sendBeacon: (...args) => { beacons.push(args); return beaconQueued; } },
  });
  document.dispatchEvent(new Event('DOMContentLoaded'));
  assert.equal(fetches[0].path, '/api/heartbeat');
  assert.match(fetches[0].body, /^[a-f0-9]{32}$/u);
  return { window, elements, fetches, beacons, beat };
}

for (const beaconQueued of [true, false]) {
  it(`finishes this tab with ${beaconQueued ? 'a beacon' : 'a keepalive POST fallback'}`, () => {
    const { window, elements, fetches, beacons, beat } = loadPage(beaconQueued);
    const id = fetches[0].body;
    elements.get('finish').dispatchEvent(new Event('click'));
    window.dispatchEvent(new Event('pagehide'));
    beat();
    assert.deepEqual(beacons, [['/api/close', id]], 'do not duplicate close after finishing');
    assert.equal(elements.get('closed-note').hidden, false);
    assert.match(html, /id="closed-note"[^>]*>You're done in this tab\./u);
    assert.equal(elements.get('finish').disabled, true);
    assert.equal(elements.get('run-check').disabled, true);
    assert.equal(fetches.length, beaconQueued ? 1 : 2, 'no heartbeat after finishing');
    if (!beaconQueued) {
      const { path, method, keepalive, credentials, body, headers } = fetches[1];
      assert.deepEqual({ path, method, keepalive, credentials, body, type: headers['Content-Type'] },
        { path: '/api/close', method: 'POST', keepalive: true, credentials: 'same-origin', body: id, type: 'text/plain' });
    }
  });
}

it('pagehide closes the existing page with a beacon; a cached page resumes with a new instance', () => {
  const { window, fetches, beacons } = loadPage(true);
  window.dispatchEvent(new Event('pagehide'));
  assert.deepEqual(beacons, [['/api/close', fetches[0].body]]);
  assert.equal(fetches.length, 1, 'pagehide did not use fetch');
  window.dispatchEvent(Object.assign(new Event('pageshow'), { persisted: true }));
  assert.equal(fetches[1].path, '/api/heartbeat');
  assert.notEqual(fetches[1].body, fetches[0].body);
});