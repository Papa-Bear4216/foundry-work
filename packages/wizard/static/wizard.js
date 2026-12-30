// The wizard page (plain JavaScript, no framework, no build step). Text is only ever set with textContent.
'use strict';

const HEARTBEAT_MS = 30000; // = DEFAULT_HEARTBEAT_INTERVAL_MS in server.ts (a page is live for twice this)
const IMPORT_POLL_MS = 1000;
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
let pendingScheduleCadence = 'weekly';
let pendingConsentRetry = null;
let currentImportJobId = null;
let importPollTimer = null;
let knownProfiles = [];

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

function getJson(path) {
  return fetch(path, { method: 'GET', credentials: 'same-origin' });
}

function beat() {
  if (!stopped) post('/api/heartbeat').catch(() => {});
}

function sendClose() {
  return navigator.sendBeacon('/api/close', pageId);
}

function gib(bytes) {
  return typeof bytes === 'number' ? `${(bytes / 1024 ** 3).toFixed(1)} GiB` : 'unknown';
}

function formatElapsed(ms) {
  const sec = Math.max(0, Math.floor((ms || 0) / 1000));
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return m > 0 ? `${m}m ${s}s` : `${s}s`;
}

function showUnlockBanner(visible, message = '') {
  const box = document.getElementById('unlock-banner');
  const status = document.getElementById('unlock-status');
  if (box) box.hidden = !visible;
  if (status && message) status.textContent = message;
}

function showStep(step) {
  const num = Number(step);
  if (num >= 4 && !(currentState && currentState.stepsUnlocked)) return;
  for (const button of document.querySelectorAll('#steps button')) {
    if (button.dataset.step === String(step)) button.setAttribute('aria-current', 'step');
    else button.removeAttribute('aria-current');
  }
  for (const panel of document.querySelectorAll('[data-panel]')) panel.hidden = panel.dataset.panel !== String(step);
  if (num === 4 && currentState && currentState.stepsUnlocked) void loadStepFourStatus();
  if (num === 5 && currentState && currentState.stepsUnlocked) void loadStepFivePeople();
  if (num === 6 && currentState && currentState.stepsUnlocked) {
    void loadStepFivePeople();
    void pollImportStatus();
  }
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

function setStep4Badge(text, warn = false) {
  const badge = document.getElementById('step4-badge');
  if (!badge) return;
  if (!text) {
    badge.hidden = true;
    badge.textContent = '';
    badge.className = 'badge';
    return;
  }
  badge.hidden = false;
  badge.textContent = text;
  badge.className = warn ? 'badge badge-warn' : 'badge';
}

function applyState(state) {
  currentState = state;
  for (const button of document.querySelectorAll('#steps button')) {
    const num = Number(button.dataset.step);
    if (num >= 4) button.disabled = !state.stepsUnlocked;
  }

  if (state.stepsUnlocked && !state.hasPassphrase) {
    showUnlockBanner(true);
  } else if (state.hasPassphrase) {
    showUnlockBanner(false);
  }

  if (state.step4Skipped) setStep4Badge('Skipped', true);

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
        pointerText.textContent = 'Your saved BackThought home pointer file is invalid. Check the box below to replace it when you save a location.';
        pointerReplaceLabel.hidden = false;
      } else {
        pointerText.textContent = 'Your BackThought home pointer is a symbolic link or non-regular file. Remove it manually before saving a location.';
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
      if (data.ok) {
        applyState(data);
        if (data.importActive) void pollImportStatus();
      }
    }
  } catch {
    // Ignore transient errors while starting up.
  }
}

async function handleUnlock(event) {
  event.preventDefault();
  const input = document.getElementById('unlock-pass');
  const status = document.getElementById('unlock-status');
  const btn = document.getElementById('unlock-submit');
  if (btn) btn.disabled = true;
  if (status) status.textContent = 'Unlocking...';
  try {
    const response = await postJson('/api/unlock', { passphrase: input ? input.value : '' });
    if (input) input.value = '';
    const result = await response.json();
    if (result.ok) {
      if (status) status.textContent = 'Unlocked. Repeat your action to continue.';
      showUnlockBanner(false);
      if (result.state) applyState(result.state);
      if (Array.isArray(result.profiles)) renderPeopleList(result.profiles, []);
    } else if (status) {
      status.textContent = result.error || 'Could not unlock vault.';
    }
  } catch {
    if (status) status.textContent = 'The setup is not running any more. Run backthought wizard again.';
  } finally {
    if (btn) btn.disabled = stopped;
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
    if (status) status.textContent = 'The setup is not running any more. Run backthought wizard again.';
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
    if (status) status.textContent = 'The setup is not running any more. Run backthought wizard again.';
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
    if (status) status.textContent = 'The setup is not running any more. Run backthought wizard again.';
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
    if (status) status.textContent = 'The setup is not running any more. Run backthought wizard again.';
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
    if (status) status.textContent = 'The setup is not running any more. Run backthought wizard again.';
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
  if (status) status.textContent = 'Rotating vault keys. Do not stop BackThought...';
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

// ---------------------------------------------------------------------------
// Step 4: Second copy
// ---------------------------------------------------------------------------

async function loadStepFourStatus() {
  const summaryBox = document.getElementById('step4-existing-summary');
  try {
    const res = await postJson('/api/step/4/status');
    const data = await res.json();
    if (!data.ok || !summaryBox) return;
    const copies = data.vaultStatus && Array.isArray(data.vaultStatus.copies) ? data.vaultStatus.copies : [];
    if (copies.length > 0) {
      summaryBox.hidden = false;
      const labels = copies.map(c => c.label).join(', ');
      summaryBox.textContent = `Registered second copies: ${labels}. Reminder cadence: ${data.vaultStatus.cadence || 'weekly'}.`;
    } else {
      summaryBox.hidden = true;
    }
    if (data.step4Skipped) setStep4Badge('Skipped', true);
  } catch {
    // Ignore transient status failures.
  }
}

function selectedCadence() {
  const checked = document.querySelector('input[name="copy-cadence"]:checked');
  return checked ? checked.value : 'weekly';
}

async function handleCopyInit(event) {
  event.preventDefault();
  const targetEl = document.getElementById('copy-target');
  const labelEl = document.getElementById('copy-label');
  const confirmDiskEl = document.getElementById('copy-confirm-disk');
  const confirmAdoptEl = document.getElementById('copy-confirm-adopt');
  const warnBox = document.getElementById('copy-warning-box');
  const warnText = document.getElementById('copy-warning-text');
  const diskLabel = document.getElementById('copy-confirm-disk-label');
  const adoptLabel = document.getElementById('copy-confirm-adopt-label');
  const schedBox = document.getElementById('schedule-retry-box');
  const schedText = document.getElementById('schedule-retry-text');
  const status = document.getElementById('step4-status');
  const btn = document.getElementById('copy-submit');

  const cadence = selectedCadence();
  pendingScheduleCadence = cadence;
  if (btn) btn.disabled = true;
  if (schedBox) schedBox.hidden = true;
  if (status) status.textContent = 'Checking drive and setting up second copy...';

  try {
    const response = await postJson('/api/step/4/init', {
      target: targetEl ? targetEl.value : '',
      label: labelEl ? labelEl.value : '',
      cadence,
      confirmDisk: Boolean(confirmDiskEl && confirmDiskEl.checked),
      adopt: Boolean(confirmAdoptEl && confirmAdoptEl.checked),
    });
    const result = await response.json();
    if (response.status === 401 && result.code === 'passphrase_required') {
      showUnlockBanner(true, 'Unlock your vault above, then submit Step 4 again.');
      if (status) status.textContent = result.error;
      return;
    }
    if (result.needsDiskConfirm) {
      if (warnBox) warnBox.hidden = false;
      if (warnText) warnText.textContent = result.warning;
      if (diskLabel) diskLabel.hidden = false;
      if (adoptLabel) adoptLabel.hidden = true;
      if (status) status.textContent = 'Confirm the disk warning above or choose another drive.';
      return;
    }
    if (result.needsAdoptConfirm) {
      if (warnBox) warnBox.hidden = false;
      if (warnText) warnText.textContent = result.warning;
      if (adoptLabel) adoptLabel.hidden = false;
      if (status) status.textContent = 'Confirm adopting the existing copy or choose an empty folder.';
      return;
    }
    if (!result.ok) {
      if (status) status.textContent = result.error || 'Could not initialise second copy.';
      return;
    }
    if (warnBox) warnBox.hidden = true;
    const skipBox = document.getElementById('step4-skip-box');
    if (skipBox) skipBox.hidden = true;

    if (result.sameDiskWarning) {
      setStep4Badge('Warning: same disk', true);
      if (warnBox && warnText) {
        warnBox.hidden = false;
        warnText.textContent = result.sameDiskWarning;
        if (diskLabel) diskLabel.hidden = true;
        if (adoptLabel) adoptLabel.hidden = true;
      }
    } else if (result.unknownDiskWarning) {
      setStep4Badge('Warning: disk unverified', true);
    } else {
      setStep4Badge('Complete', false);
    }

    if (result.scheduleOk) {
      const method = result.schedule && result.schedule.method ? result.schedule.method : 'saved';
      const schedDesc = cadence === 'manual'
        ? 'Reminder cadence set to manual (no scheduled task).'
        : `Reminder installed (${method}, ${cadence}). This is a reminder to connect your drive, not an automatic backup.`;
      if (status) status.textContent = `Second copy "${result.copy.label}" is ready. ${schedDesc}`;
    } else {
      if (status) status.textContent = `Second copy "${result.copy.label}" was created, but the reminder schedule failed.`;
      if (schedBox && schedText) {
        schedBox.hidden = false;
        schedText.textContent = result.scheduleError || 'Could not save reminder schedule.';
      }
    }
    if (result.state) applyState(result.state);
    await loadStepFourStatus();
  } catch {
    if (status) status.textContent = 'The setup is not running any more. Run backthought wizard again.';
  } finally {
    if (btn) btn.disabled = stopped;
  }
}

async function handleScheduleRetry() {
  const status = document.getElementById('step4-status');
  const schedBox = document.getElementById('schedule-retry-box');
  if (status) status.textContent = 'Retrying reminder schedule...';
  try {
    const res = await postJson('/api/step/4/schedule', { cadence: pendingScheduleCadence });
    const data = await res.json();
    if (data.ok) {
      if (schedBox) schedBox.hidden = true;
      const method = data.schedule && data.schedule.method ? data.schedule.method : 'saved';
      if (status) status.textContent = `Reminder schedule saved (${method}, ${pendingScheduleCadence}).`;
    } else if (status) {
      status.textContent = data.error || 'Could not save reminder schedule.';
    }
  } catch {
    if (status) status.textContent = 'The setup is not running any more. Run backthought wizard again.';
  }
}

async function handleCopySkip() {
  const status = document.getElementById('step4-status');
  const skipBox = document.getElementById('step4-skip-box');
  const skipText = document.getElementById('step4-skip-text');
  try {
    const res = await postJson('/api/step/4/skip');
    const data = await res.json();
    if (data.ok) {
      setStep4Badge('Skipped', true);
      if (skipBox && skipText) {
        skipBox.hidden = false;
        skipText.textContent = data.warning;
      }
      if (status) status.textContent = 'Step 4 skipped. You can add a second copy later.';
      if (data.state) applyState(data.state);
    }
  } catch {
    if (status) status.textContent = 'The setup is not running any more. Run backthought wizard again.';
  }
}

// ---------------------------------------------------------------------------
// Step 5: People and consent
// ---------------------------------------------------------------------------

function updateBasisOptions() {
  const kindEl = document.getElementById('person-kind');
  const basisEl = document.getElementById('consent-basis');
  if (!kindEl || !basisEl) return;
  const isChild = kindEl.value === 'child';
  for (const opt of basisEl.options) {
    if (opt.value === 'parent-or-guardian') {
      opt.hidden = !isChild;
      opt.disabled = !isChild;
      if (!isChild && basisEl.value === 'parent-or-guardian') basisEl.value = '';
    }
  }
}

function updateImportProfileSelect(profiles) {
  const select = document.getElementById('import-profile');
  if (!select) return;
  const prev = select.value || 'me';
  select.replaceChildren();
  const meOpt = document.createElement('option');
  meOpt.value = 'me';
  meOpt.textContent = 'me';
  select.append(meOpt);
  for (const p of profiles) {
    if (p.profile !== 'me' && p.consentRecorded) {
      const opt = document.createElement('option');
      opt.value = p.profile;
      opt.textContent = p.profile;
      select.append(opt);
    }
  }
  select.value = Array.from(select.options).some(o => o.value === prev) ? prev : 'me';
}

function renderPeopleList(profiles, consents) {
  knownProfiles = Array.isArray(profiles) ? profiles : [];
  const ul = document.getElementById('people-list');
  if (ul) {
    ul.replaceChildren();
    const consentByProfile = new Map();
    if (Array.isArray(consents)) {
      for (const c of consents) consentByProfile.set(c.profile, c);
    }
    if (knownProfiles.length === 0) {
      const li = document.createElement('li');
      li.textContent = 'me (will be created when you continue)';
      ul.append(li);
    } else {
      for (const p of knownProfiles) {
        const li = document.createElement('li');
        const parts = [p.profile];
        if (p.displayNameSet) parts.push('name saved');
        if (p.profile === 'me') {
          parts.push('owner');
        } else if (p.consentRecorded) {
          const rec = consentByProfile.get(p.profile);
          const dateStr = rec && rec.ts ? ` (${rec.ts})` : '';
          parts.push(`consent: ${p.consentBasis || 'recorded'}${dateStr}`);
        } else {
          parts.push('Consent not recorded — cannot be selected for import');
          li.className = 'warning';
        }
        li.textContent = parts.join(' — ');
        ul.append(li);
      }
    }
  }
  updateImportProfileSelect(knownProfiles);
}

async function loadStepFivePeople() {
  const status = document.getElementById('step5-status');
  try {
    const res = await postJson('/api/step/5/list');
    const data = await res.json();
    if (res.status === 401 && data.code === 'passphrase_required') {
      showUnlockBanner(true, 'Unlock your vault above to load profiles.');
      return;
    }
    if (data.ok) renderPeopleList(data.profiles, data.consents);
    else if (status) status.textContent = data.error || 'Could not load profiles.';
  } catch {
    // Ignore transient errors.
  }
}

async function handleSavePerson(event) {
  event.preventDefault();
  const kindEl = document.getElementById('person-kind');
  const nameEl = document.getElementById('person-name');
  const basisEl = document.getElementById('consent-basis');
  const noteEl = document.getElementById('consent-note');
  const status = document.getElementById('step5-status');
  const retryBox = document.getElementById('consent-retry-box');
  const retryText = document.getElementById('consent-retry-text');
  const btn = document.getElementById('person-submit');

  const profile = kindEl ? kindEl.value : '';
  const displayName = nameEl ? nameEl.value.trim() : '';
  const basis = basisEl ? basisEl.value : '';
  const note = noteEl ? noteEl.value.trim() : '';

  if (!profile) {
    if (status) status.textContent = 'Choose a profile kind (partner, child, or other).';
    return;
  }
  if (!basis) {
    if (status) status.textContent = 'Choose a consent basis.';
    return;
  }
  if (basis === 'other' && !note) {
    if (status) status.textContent = 'Enter a consent note explaining the basis for Other.';
    return;
  }

  if (btn) btn.disabled = true;
  if (retryBox) retryBox.hidden = true;
  if (status) status.textContent = 'Saving profile...';

  try {
    const pRes = await postJson('/api/step/5/profile', { profile, displayName });
    const pData = await pRes.json();
    if (pRes.status === 401 && pData.code === 'passphrase_required') {
      showUnlockBanner(true, 'Unlock your vault above, then submit the person again.');
      if (status) status.textContent = pData.error;
      return;
    }
    if (!pData.ok) {
      if (status) status.textContent = pData.error || 'Could not save profile.';
      return;
    }
    if (status) status.textContent = 'Recording consent...';
    const cRes = await postJson('/api/step/5/consent', { profile, basis, note });
    const cData = await cRes.json();
    if (!cData.ok) {
      pendingConsentRetry = { profile, basis, note };
      if (retryBox && retryText) {
        retryBox.hidden = false;
        retryText.textContent = `Profile "${profile}" was saved, but consent was not recorded: ${cData.error || 'unknown error'}.`;
      }
      if (status) status.textContent = 'Consent not recorded. Use Retry below.';
      await loadStepFivePeople();
      return;
    }
    pendingConsentRetry = null;
    if (kindEl) kindEl.value = '';
    if (nameEl) nameEl.value = '';
    if (basisEl) basisEl.value = '';
    if (noteEl) noteEl.value = '';
    updateBasisOptions();
    if (status) status.textContent = `Saved profile "${profile}" and recorded consent.`;
    await loadStepFivePeople();
  } catch {
    if (status) status.textContent = 'The setup is not running any more. Run backthought wizard again.';
  } finally {
    if (btn) btn.disabled = stopped;
  }
}

async function handleConsentRetry() {
  if (!pendingConsentRetry) return;
  const status = document.getElementById('step5-status');
  const retryBox = document.getElementById('consent-retry-box');
  try {
    const res = await postJson('/api/step/5/consent', pendingConsentRetry);
    const data = await res.json();
    if (res.status === 401 && data.code === 'passphrase_required') {
      showUnlockBanner(true, 'Unlock your vault above, then click Retry again.');
      return;
    }
    if (data.ok) {
      pendingConsentRetry = null;
      if (retryBox) retryBox.hidden = true;
      if (status) status.textContent = 'Consent recorded.';
      await loadStepFivePeople();
    } else if (status) {
      status.textContent = data.error || 'Could not record consent.';
    }
  } catch {
    if (status) status.textContent = 'The setup is not running any more. Run backthought wizard again.';
  }
}

async function handleStepFiveContinue() {
  const status = document.getElementById('step5-status');
  const btn = document.getElementById('step5-continue');
  if (btn) btn.disabled = true;
  if (status) status.textContent = 'Checking profiles...';
  try {
    const res = await postJson('/api/step/5/complete');
    const data = await res.json();
    if (res.status === 401 && data.code === 'passphrase_required') {
      showUnlockBanner(true, 'Unlock your vault above, then click Continue again.');
      if (status) status.textContent = data.error;
      return;
    }
    if (data.ok) {
      applyState(data);
      if (status) status.textContent = 'People step complete.';
      showStep(6);
    } else if (status) {
      status.textContent = data.error || 'Could not complete Step 5.';
    }
  } catch {
    if (status) status.textContent = 'The setup is not running any more. Run backthought wizard again.';
  } finally {
    if (btn) btn.disabled = stopped;
  }
}

// ---------------------------------------------------------------------------
// Step 6: First import
// ---------------------------------------------------------------------------

function renderImportSummary(summary) {
  const dl = document.getElementById('import-summary');
  if (!dl || !summary) return;
  dl.replaceChildren();
  addRow(dl, 'Items added', String(summary.itemsAdded ?? 0));
  addRow(dl, 'Already present', String(summary.itemsAlreadyPresent ?? 0));
  addRow(dl, 'Skipped', String(summary.itemsSkipped ?? 0));
  addRow(dl, 'Parts read', String(summary.partsCount ?? 0));
  dl.hidden = false;
}

function renderStaleCopy(staleCopyWarning, vaultStatus) {
  const staleBox = document.getElementById('stale-copy-box');
  const staleText = document.getElementById('stale-copy-text');
  const finalBox = document.getElementById('final-status-box');
  const finalText = document.getElementById('final-status-text');
  if (staleBox && staleText) {
    if (staleCopyWarning) {
      staleBox.hidden = false;
      staleText.textContent = staleCopyWarning;
    } else {
      staleBox.hidden = true;
    }
  }
  if (finalBox && finalText && vaultStatus) {
    finalBox.hidden = false;
    finalText.textContent = vaultStatus.banner || `Second-copy cadence: ${vaultStatus.cadence || 'weekly'}.`;
  }
}

function stopImportPolling() {
  if (importPollTimer !== null) {
    clearInterval(importPollTimer);
    importPollTimer = null;
  }
}

async function pollImportStatus() {
  const status = document.getElementById('step6-status');
  const startBtn = document.getElementById('import-start');
  const cancelBtn = document.getElementById('import-cancel');
  try {
    const res = await getJson('/api/import/status');
    if (res.status !== 200) return;
    const data = await res.json();
    const job = data.job;
    if (!job) {
      stopImportPolling();
      if (cancelBtn) cancelBtn.hidden = true;
      if (startBtn) startBtn.disabled = stopped;
      return;
    }
    currentImportJobId = job.jobId;
    if (job.state === 'running' || job.state === 'cancelling' || job.state === 'finalizing') {
      if (startBtn) startBtn.disabled = true;
      if (cancelBtn) {
        cancelBtn.hidden = job.state === 'finalizing';
        cancelBtn.disabled = job.state !== 'running';
      }
      if (status) {
        status.textContent = job.state === 'cancelling'
          ? `Cancelling import... (${formatElapsed(job.elapsedMs)})`
          : job.state === 'finalizing'
            ? `Finalizing import... (${formatElapsed(job.elapsedMs)})`
            : `Importing... (${formatElapsed(job.elapsedMs)} elapsed)`;
      }
      if (importPollTimer === null) importPollTimer = setInterval(() => { void pollImportStatus(); }, IMPORT_POLL_MS);
      return;
    }
    stopImportPolling();
    if (cancelBtn) cancelBtn.hidden = true;
    if (startBtn) startBtn.disabled = stopped;
    if (job.state === 'succeeded') {
      if (status) status.textContent = `Import finished in ${formatElapsed(job.elapsedMs)}.`;
      renderImportSummary(job.summary);
      renderStaleCopy(job.staleCopyWarning, job.vaultStatus);
      void refreshState();
    } else if (job.state === 'cancelled') {
      if (status) status.textContent = 'Import was cancelled. Your vault stays openable and you can run the import again safely.';
    } else if (job.state === 'failed') {
      if (status) status.textContent = `Import did not finish: ${job.error || 'unknown error'}`;
    }
  } catch {
    stopImportPolling();
  }
}

async function handleStartImport(event) {
  event.preventDefault();
  const pathEl = document.getElementById('import-path');
  const profEl = document.getElementById('import-profile');
  const warnBox = document.getElementById('import-path-warnings');
  const status = document.getElementById('step6-status');
  const startBtn = document.getElementById('import-start');

  if (warnBox) warnBox.hidden = true;
  if (startBtn) startBtn.disabled = true;
  if (status) status.textContent = 'Starting import...';

  try {
    const res = await postJson('/api/import', {
      path: pathEl ? pathEl.value : '',
      profile: profEl ? profEl.value : 'me',
    });
    const data = await res.json();
    if (res.status === 401 && data.code === 'passphrase_required') {
      showUnlockBanner(true, 'Unlock your vault above, then start the import again.');
      if (status) status.textContent = data.error;
      if (startBtn) startBtn.disabled = stopped;
      return;
    }
    if (!data.ok) {
      if (status) status.textContent = data.error || 'Could not start import.';
      if (startBtn) startBtn.disabled = stopped;
      return;
    }
    currentImportJobId = data.jobId;
    if (warnBox && Array.isArray(data.warnings) && data.warnings.length > 0) {
      warnBox.hidden = false;
      warnBox.textContent = data.warnings.join(' ');
    }
    await pollImportStatus();
  } catch {
    if (status) status.textContent = 'The setup is not running any more. Run backthought wizard again.';
    if (startBtn) startBtn.disabled = stopped;
  }
}

async function handleCancelImport() {
  if (!currentImportJobId) return;
  const cancelBtn = document.getElementById('import-cancel');
  if (cancelBtn) cancelBtn.disabled = true;
  try {
    await postJson('/api/import/cancel', { jobId: currentImportJobId });
    await pollImportStatus();
  } catch {
    // Ignore transient errors.
  }
}

async function handleImportLater() {
  const status = document.getElementById('step6-status');
  try {
    const res = await postJson('/api/step/6/skip');
    const data = await res.json();
    if (data.ok) {
      if (status) status.textContent = 'Setup complete. Run `backthought import <archive>` whenever your Takeout export arrives.';
      renderStaleCopy(null, data.vaultStatus);
      if (data.state) applyState(data.state);
    }
  } catch {
    if (status) status.textContent = 'The setup is not running any more. Run backthought wizard again.';
  }
}

function finish() {
  if (stopped) return;
  stopped = true;
  stopImportPolling();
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
  document.getElementById('unlock-form')?.addEventListener('submit', event => { void handleUnlock(event); });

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

  // Step 4
  document.getElementById('copy-form')?.addEventListener('submit', event => { void handleCopyInit(event); });
  document.getElementById('schedule-retry-btn')?.addEventListener('click', () => { void handleScheduleRetry(); });
  document.getElementById('copy-skip')?.addEventListener('click', () => { void handleCopySkip(); });

  // Step 5
  document.getElementById('person-kind')?.addEventListener('change', updateBasisOptions);
  document.getElementById('person-form')?.addEventListener('submit', event => { void handleSavePerson(event); });
  document.getElementById('consent-retry-btn')?.addEventListener('click', () => { void handleConsentRetry(); });
  document.getElementById('step5-continue')?.addEventListener('click', () => { void handleStepFiveContinue(); });

  // Step 6
  document.getElementById('import-form')?.addEventListener('submit', event => { void handleStartImport(event); });
  document.getElementById('import-cancel')?.addEventListener('click', () => { void handleCancelImport(); });
  document.getElementById('import-later')?.addEventListener('click', () => { void handleImportLater(); });

  beat();
  setInterval(beat, HEARTBEAT_MS);
  if (locationForm) void refreshState();
});

window.addEventListener('pagehide', () => {
  if (!stopped) sendClose();
});

window.addEventListener('pageshow', event => {
  if (event.persisted && !stopped) {
    pageId = newPageId();
    beat();
    if (document.getElementById('location-form')) void refreshState();
  }
});
