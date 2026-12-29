// The wizard page (plain JavaScript, no framework, no build step). Text is only ever set with textContent.
'use strict';

const HEARTBEAT_MS = 30000; // = DEFAULT_HEARTBEAT_INTERVAL_MS in server.ts (a page is live for twice this)
let stopped = false;

// One random id per page instance (B2). Sent with every POST; the server ends a closed instance for good.
function newPageId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0')).join('');
}
let pageId = newPageId();
let currentState = null;
let pendingCloudPath = null;
let pendingChallengeIndices = null;
let showingRecoveryKey = false;

function post(path, keepalive = false) {
  return fetch(path, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'text/plain' }, body: pageId, keepalive });
}

function postJson(path, payload = {}) {
  return fetch(path, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...payload, pageId }),
  });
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
  const num = Number(step);
  if (num >= 4 && !(currentState && currentState.stepsUnlocked)) return;
  for (const button of document.querySelectorAll('#steps button')) {
    if (button.dataset.step === String(step)) button.setAttribute('aria-current', 'step');
    else button.removeAttribute('aria-current');
  }
  for (const panel of document.querySelectorAll('[data-panel]')) panel.hidden = panel.dataset.panel !== String(step);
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
  if (!list) return;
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

function renderGroupInputs(indices) {
  const container = document.getElementById('groups-inputs');
  if (!container) return;
  container.replaceChildren();
  for (const idx of indices) {
    const label = document.createElement('label');
    label.textContent = `Group ${idx}`;
    const input = document.createElement('input');
    input.type = 'text';
    input.maxLength = 4;
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.dataset.groupIndex = String(idx);
    label.append(input);
    container.append(label);
  }
}

function applyState(state) {
  currentState = state;
  for (const button of document.querySelectorAll('#steps button')) {
    const num = Number(button.dataset.step);
    if (num >= 4) button.disabled = !state.stepsUnlocked;
  }

  // Step 2 UI
  const homeInput = document.getElementById('home-path');
  const overrideNote = document.getElementById('location-override-note');
  const pointerBox = document.getElementById('pointer-invalid-box');
  const pointerText = document.getElementById('pointer-invalid-text');
  const pointerReplaceLabel = document.getElementById('pointer-replace-label');
  if (homeInput) {
    if (!homeInput.value || state.explicitOverride) homeInput.value = state.suggestedHome || '';
    homeInput.disabled = Boolean(state.explicitOverride);
  }
  if (overrideNote) overrideNote.hidden = !state.explicitOverride;
  if (pointerBox && pointerText && pointerReplaceLabel) {
    if (!state.explicitOverride && state.pointer && state.pointer.status === 'invalid') {
      pointerBox.hidden = false;
      if (state.pointer.replaceable) {
        pointerText.textContent = 'Your saved Foundry home pointer file is invalid. Check the box below to replace it when you save a location.';
        pointerReplaceLabel.hidden = false;
      } else {
        pointerText.textContent = 'Your Foundry home pointer is a symbolic link or non-regular file. Remove it manually before saving a location.';
        pointerReplaceLabel.hidden = true;
      }
    } else {
      pointerBox.hidden = true;
      pointerReplaceLabel.hidden = true;
    }
  }

  // Step 3 UI
  const needsStep2 = document.getElementById('lock-needs-step2');
  const createBox = document.getElementById('lock-create-box');
  const displayBox = document.getElementById('recovery-display-box');
  const groupsBox = document.getElementById('recovery-groups-box');
  const restartBox = document.getElementById('recovery-restart-box');
  const doneBox = document.getElementById('lock-done-box');
  if (!needsStep2 || !createBox || !displayBox || !groupsBox || !restartBox || !doneBox) return;

  const hasHome = Boolean(state.home) && !state.settingsCorrupt;
  needsStep2.hidden = hasHome;
  createBox.hidden = true;
  displayBox.hidden = true;
  groupsBox.hidden = true;
  restartBox.hidden = true;
  doneBox.hidden = true;

  if (!hasHome) return;
  if (state.vaultExists && state.recoveryKeyConfirmed) {
    doneBox.hidden = false;
    return;
  }
  if (showingRecoveryKey && Array.isArray(pendingChallengeIndices)) {
    displayBox.hidden = false;
    return;
  }
  if (Array.isArray(state.challengeIndices) && state.challengeIndices.length > 0) {
    pendingChallengeIndices = state.challengeIndices;
    renderGroupInputs(state.challengeIndices);
    groupsBox.hidden = false;
    return;
  }
  if (state.vaultExists) {
    restartBox.hidden = false;
    return;
  }
  createBox.hidden = false;
}

async function refreshState() {
  try {
    const response = await postJson('/api/state');
    if (response.status === 200) {
      const data = await response.json();
      if (data.ok) applyState(data);
    }
  } catch {
    // Ignore transient errors while starting up.
  }
}

async function runCheck() {
  const status = document.getElementById('check-status');
  const button = document.getElementById('run-check');
  button.disabled = true;
  if (status) status.textContent = 'Checking. This takes a few seconds.';
  try {
    const response = await post('/api/step/1');
    if (response.status === 410) {
      if (status) status.textContent = 'This page was closed. Reload it to go on.';
      return;
    }
    const result = await response.json();
    if (result.ok) {
      if (status) status.textContent = 'Done.';
      showCheck(result.check);
      await refreshState();
    } else if (status) {
      status.textContent = `The check did not finish: ${result.error}`;
    }
  } catch {
    if (status) status.textContent = 'The setup is not running any more. Run foundry wizard again.';
  } finally {
    button.disabled = stopped;
  }
}

async function saveLocation(acknowledgeCloudSync = false) {
  const input = document.getElementById('home-path');
  const status = document.getElementById('location-status');
  const cloudBox = document.getElementById('cloud-warning-box');
  const cloudText = document.getElementById('cloud-warning-text');
  const replaceCheck = document.getElementById('pointer-replace-check');
  const path = input ? input.value : '';
  if (status) status.textContent = 'Saving location...';
  try {
    const response = await postJson('/api/step/2', {
      path,
      acknowledgeCloudSync,
      replaceInvalidPointer: Boolean(replaceCheck && replaceCheck.checked),
    });
    const result = await response.json();
    if (result.ok) {
      pendingCloudPath = null;
      if (cloudBox) cloudBox.hidden = true;
      if (status) status.textContent = 'Location saved.';
      applyState(result);
    } else if (result.needsCloudAck && result.cloudSync) {
      pendingCloudPath = path;
      if (cloudText) cloudText.textContent = result.cloudSync.warning;
      if (cloudBox) cloudBox.hidden = false;
      if (status) status.textContent = 'Confirm the cloud-sync warning or choose another folder.';
    } else if (status) {
      status.textContent = result.error || 'Could not save location.';
    }
  } catch {
    if (status) status.textContent = 'The setup is not running any more. Run foundry wizard again.';
  }
}

async function handleInit(event) {
  event.preventDefault();
  const passEl = document.getElementById('init-pass');
  const confirmEl = document.getElementById('init-pass-confirm');
  const status = document.getElementById('lock-status');
  const btn = document.getElementById('init-submit');
  if (btn) btn.disabled = true;
  if (status) status.textContent = 'Creating vault...';
  try {
    const response = await postJson('/api/step/3/init', {
      passphrase: passEl ? passEl.value : '',
      confirmPassphrase: confirmEl ? confirmEl.value : '',
    });
    if (passEl) passEl.value = '';
    if (confirmEl) confirmEl.value = '';
    const result = await response.json();
    if (result.ok) {
      const keyEl = document.getElementById('recovery-key-value');
      if (keyEl) keyEl.textContent = result.recoveryKey;
      pendingChallengeIndices = result.challengeIndices;
      showingRecoveryKey = true;
      if (status) status.textContent = 'Vault created. Write down your recovery key now.';
      await refreshState();
    } else if (status) {
      status.textContent = result.error || 'Could not create vault.';
    }
  } catch {
    if (status) status.textContent = 'The setup is not running any more. Run foundry wizard again.';
  } finally {
    if (btn) btn.disabled = stopped;
  }
}

async function handleConfirmGroups(event) {
  event.preventDefault();
  const container = document.getElementById('groups-inputs');
  const status = document.getElementById('lock-status');
  const answers = container ? Array.from(container.querySelectorAll('input'), el => el.value) : [];
  if (status) status.textContent = 'Checking groups...';
  try {
    const response = await postJson('/api/step/3/confirm-groups', { answers });
    const result = await response.json();
    if (result.ok) {
      pendingChallengeIndices = null;
      showingRecoveryKey = false;
      const keyEl = document.getElementById('recovery-key-value');
      if (keyEl) keyEl.textContent = '';
      if (status) status.textContent = 'Recovery key confirmed.';
      applyState(result);
    } else if (status) {
      status.textContent = result.error || 'Groups did not match.';
    }
  } catch {
    if (status) status.textContent = 'The setup is not running any more. Run foundry wizard again.';
  }
}

async function handleVerifyRecovery(event) {
  event.preventDefault();
  const keyEl = document.getElementById('full-recovery-key');
  const status = document.getElementById('lock-status');
  const btn = document.getElementById('verify-recovery-submit');
  if (btn) btn.disabled = true;
  if (status) status.textContent = 'Verifying recovery key...';
  try {
    const response = await postJson('/api/step/3/verify-recovery', { recoveryKey: keyEl ? keyEl.value : '' });
    if (keyEl) keyEl.value = '';
    const result = await response.json();
    if (result.ok) {
      if (status) status.textContent = 'Recovery key confirmed.';
      applyState(result);
    } else if (status) {
      status.textContent = result.error || 'Recovery key did not match.';
    }
  } catch {
    if (status) status.textContent = 'The setup is not running any more. Run foundry wizard again.';
  } finally {
    if (btn) btn.disabled = stopped;
  }
}

async function handleRekey(event) {
  event.preventDefault();
  const curEl = document.getElementById('rekey-current');
  const newEl = document.getElementById('rekey-new');
  const confirmEl = document.getElementById('rekey-new-confirm');
  const status = document.getElementById('lock-status');
  const btn = document.getElementById('rekey-submit');
  if (btn) btn.disabled = true;
  if (status) status.textContent = 'Rotating vault keys. Do not stop Foundry...';
  try {
    const response = await postJson('/api/step/3/rekey', {
      currentPassphrase: curEl ? curEl.value : '',
      newPassphrase: newEl ? newEl.value : '',
      confirmNewPassphrase: confirmEl ? confirmEl.value : '',
    });
    if (curEl) curEl.value = '';
    if (newEl) newEl.value = '';
    if (confirmEl) confirmEl.value = '';
    const result = await response.json();
    if (result.ok) {
      const keyEl = document.getElementById('recovery-key-value');
      if (keyEl) keyEl.textContent = result.recoveryKey;
      pendingChallengeIndices = result.challengeIndices;
      showingRecoveryKey = true;
      if (status) status.textContent = 'Keys rotated. Write down your new recovery key now.';
      await refreshState();
    } else if (status) {
      status.textContent = result.error || 'Key rotation did not complete.';
    }
  } catch {
    if (status) status.textContent = 'Lost connection during key rotation. Either your previous or new passphrase may now be active.';
  } finally {
    if (btn) btn.disabled = stopped;
  }
}

function finish() {
  if (stopped) return;
  stopped = true;
  if (!sendClose()) void post('/api/close', true).catch(() => {});
  const closedNote = document.getElementById('closed-note');
  if (closedNote) closedNote.hidden = false;
  const finishBtn = document.getElementById('finish');
  if (finishBtn) finishBtn.disabled = true;
  const runBtn = document.getElementById('run-check');
  if (runBtn) runBtn.disabled = true;
}

document.addEventListener('DOMContentLoaded', () => {
  for (const button of document.querySelectorAll('#steps button')) {
    button.addEventListener('click', () => showStep(button.dataset.step));
  }
  document.getElementById('run-check')?.addEventListener('click', () => { void runCheck(); });
  document.getElementById('finish')?.addEventListener('click', finish);

  const locationForm = document.getElementById('location-form');
  locationForm?.addEventListener('submit', event => {
    event.preventDefault();
    void saveLocation(false);
  });
  document.getElementById('cloud-choose-another')?.addEventListener('click', () => {
    pendingCloudPath = null;
    const box = document.getElementById('cloud-warning-box');
    if (box) box.hidden = true;
    document.getElementById('home-path')?.focus();
  });
  document.getElementById('cloud-continue-anyway')?.addEventListener('click', () => {
    if (pendingCloudPath !== null) void saveLocation(true);
  });

  document.getElementById('init-form')?.addEventListener('submit', event => { void handleInit(event); });
  document.getElementById('recovery-written-btn')?.addEventListener('click', () => {
    showingRecoveryKey = false;
    const keyEl = document.getElementById('recovery-key-value');
    if (keyEl) keyEl.textContent = '';
    if (currentState) applyState(currentState);
  });
  document.getElementById('groups-form')?.addEventListener('submit', event => { void handleConfirmGroups(event); });
  document.getElementById('verify-recovery-form')?.addEventListener('submit', event => { void handleVerifyRecovery(event); });
  document.getElementById('rekey-form')?.addEventListener('submit', event => { void handleRekey(event); });

  // At once: a reload must reach the server inside its few-second grace period to cancel the stop.
  beat();
  setInterval(beat, HEARTBEAT_MS);
  if (locationForm) void refreshState();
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
    if (document.getElementById('location-form')) void refreshState();
  }
});
