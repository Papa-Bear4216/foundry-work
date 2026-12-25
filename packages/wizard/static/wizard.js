// The wizard page (plain JavaScript, no framework, no build step). Text is only ever set with textContent.
'use strict';

const HEARTBEAT_MS = 30000; // = DEFAULT_HEARTBEAT_INTERVAL_MS in server.ts (a page is live for twice this)
let stopped = false;

// One random id per page instance (B2). It is the body of every POST; the server ends a closed instance for good.
function newPageId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0')).join('');
}
let pageId = newPageId();

function post(path, keepalive = false) {
  return fetch(path, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'text/plain' }, body: pageId, keepalive });
}

function beat() {
  if (!stopped) post('/api/heartbeat').catch(() => {});
}

function sendClose() {
  // A string body: the beacon is a no-cors POST. The page is served with Referrer-Policy same-origin, so it carries
  // the real Origin (B1).
  return navigator.sendBeacon('/api/close', pageId);
}

function gib(bytes) {
  return typeof bytes === 'number' ? `${(bytes / 1024 ** 3).toFixed(1)} GiB` : 'unknown';
}

function showStep(step) {
  for (const button of document.querySelectorAll('#steps button')) {
    if (button.dataset.step === step) button.setAttribute('aria-current', 'step');
    else button.removeAttribute('aria-current');
  }
  for (const panel of document.querySelectorAll('[data-panel]')) panel.hidden = panel.dataset.panel !== step;
}

function addRow(list, term, value, warning) {
  const dt = document.createElement('dt');
  dt.textContent = term;
  const dd = document.createElement('dd');
  dd.textContent = value;
  if (warning) dd.className = 'warning';
  list.append(dt, dd);
}

function healthText(disk) {
  if (disk.health === 'not-readable') return 'not readable on this computer';
  return disk.health;
}

function gpuText(gpu) {
  if (gpu.present === null) return 'unknown';
  if (!gpu.present) return 'none found';
  if (gpu.discrete === true) return 'separate graphics card found';
  return 'graphics found (not verified as a separate card)';
}

function showCheck(check) {
  const list = document.getElementById('check-result');
  list.replaceChildren();
  addRow(list, 'Memory', `${gib(check.ram.totalBytes)} in total, ${gib(check.ram.freeBytes)} free now`);
  addRow(list, 'Processor', `${check.cpu.cores === null ? 'unknown number of' : check.cpu.cores} cores (${check.cpu.logical} threads)`);
  addRow(list, 'Graphics', gpuText(check.gpu));
  addRow(list, 'Free disk space', gib(check.disk.freeBytes));
  addRow(list, 'File system', check.disk.fileSystem ?? 'unknown', check.disk.fileSystemRefused === true);
  addRow(list, 'Disk health', healthText(check.disk), check.disk.health === 'warning' || check.disk.health === 'unhealthy');
  addRow(list, 'Tier', check.tier.tier === null ? 'below the minimum' : `Tier ${check.tier.tier}`);
  addRow(list, 'Why', check.tier.reason);
  if (check.partial) addRow(list, 'Note', 'Some checks did not finish in time; they show as unknown.', true);
  list.hidden = false;
}

async function runCheck() {
  const status = document.getElementById('check-status');
  const button = document.getElementById('run-check');
  button.disabled = true;
  status.textContent = 'Checking. This takes a few seconds.';
  try {
    const response = await post('/api/step/1');
    if (response.status === 410) {
      status.textContent = 'This page was closed. Reload it to go on.';
      return;
    }
    const result = await response.json();
    if (result.ok) {
      status.textContent = 'Done.';
      showCheck(result.check);
    } else {
      status.textContent = `The check did not finish: ${result.error}`;
    }
  } catch {
    status.textContent = 'The setup is not running any more. Run foundry wizard again.';
  } finally {
    button.disabled = stopped;
  }
}

function finish() {
  if (stopped) return;
  stopped = true;
  if (!sendClose()) void post('/api/close', true).catch(() => {});
  document.getElementById('closed-note').hidden = false;
  document.getElementById('finish').disabled = true;
  document.getElementById('run-check').disabled = true;
}

document.addEventListener('DOMContentLoaded', () => {
  for (const button of document.querySelectorAll('#steps button')) {
    button.addEventListener('click', () => showStep(button.dataset.step));
  }
  document.getElementById('run-check').addEventListener('click', () => { void runCheck(); });
  document.getElementById('finish').addEventListener('click', finish);
  // At once: a reload must reach the server inside its few-second grace period to cancel the stop.
  beat();
  setInterval(beat, HEARTBEAT_MS);
});

// Page close (B3): the beacon ends this page instance; the server can stop if no other tab is live. A reload is a new instance and
// comes back within the server's grace period.
window.addEventListener('pagehide', () => {
  if (!stopped) sendClose();
});

// Back from the browser's page cache: the old instance was closed by its beacon, so this is a new one.
window.addEventListener('pageshow', event => {
  if (event.persisted && !stopped) {
    pageId = newPageId();
    beat();
  }
});
