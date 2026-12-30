/**
 * The wizard server (ROADMAP P-5; ARCHITECTURE 10; rulings W1-W9, B1-B5; A-59, A-60, A-62, A-63, A-64).
 *
 * Security (W2, B2):
 * - Binds 127.0.0.1 only, on a random port chosen by the OS.
 * - One-time token in the printed address (`/?token=<64 hex>`) exchanged ONCE for an HttpOnly SameSite=Strict
 *   cookie whose name includes the port (`foundry_wizard_<port>`).
 * - Every request checks `Host === 127.0.0.1:<port>`. Every POST checks `Origin === http://127.0.0.1:<port>`.
 *   No CORS headers are ever sent.
 * - Fixed endpoint list only: static files, heartbeat, close, state, unlock, Step 1 (`check`), Step 2 (location &
 *   cloud-sync check), Step 3 (`init`, 4-group recovery confirm, restart `verify-recovery`, lost-key
 *   `vault rekey --all`), Step 4 (second copy check/init/schedule/skip), Step 5 (profiles & consent, masked),
 *   Step 6 (archive check, async import start/status/cancel/skip). Every other path returns 404.
 * - Secrets arrive only in POST bodies (raw body Buffer zeroed immediately after parsing), never in URLs, logs,
 *   pointer/settings/state files, or `/api/state`.
 * - At most ONE keyed child runs at a time (`409 busy`); keyless status/check calls may overlap.
 * - Browser disconnect never kills an in-flight `vault rekey --all` or `import` (A-62, A-64); Ctrl+C cancels both.
 */
import { Buffer } from 'node:buffer';
import { randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import { mkdirSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import { resolve as resolvePath } from 'node:path';
import process from 'node:process';
import { readBody } from './body.ts';
import { ChildRunner, validateSecretString } from './child.ts';
import type { ConsentBasis, ConsentSubjectKind, ProfileKind, RunningChildHandle, ScheduleCadence } from './child.ts';
import { cloudSyncWarningText, detectCloudSync } from './cloud-sync.ts';
import {
  SPEC9_BASIS_LABELS, SPEC9_CHILD_PROMPT_RULE, SPEC9_ERASURE_LIMIT, SPEC9_LEGAL_NOTICE,
  STEP4_FAT32_REFUSAL, STEP4_MODE_A_LABEL, STEP4_SAME_DISK_WARNING, STEP4_SKIP_WARNING,
  STEP4_UNKNOWN_DISK_WARNING, STEP6_SHIPPED_PRODUCTS, STEP6_STALE_COPY_WARNING, STEP6_WALKTHROUGH,
} from './copy-text.ts';
import { checkImportPath, validateRawImportPath } from './import-path.ts';
import { DEFAULT_IDLE_WIPE_MS, PassphraseHolder } from './passphrase.ts';
import {
  defaultHomePath, HomePointerError, inspectHomePointer, normalizeCandidateHomePath, writeHomePointer,
} from './pointer.ts';
import type { PointerInspection } from './pointer.ts';
import {
  cleanWizardTempFiles, deriveWizardState, writeSettings, writeWizardProgress,
} from './state.ts';
import type { HardwareTier } from './state.ts';

export type CloseReason = 'closed' | 'heartbeat' | 'timeout' | 'interrupted';

export interface WizardOptions {
  /** Absolute path of the packaged CLI entry (`bin/foundry.mjs`); every child runs it with `process.execPath`. */
  cliEntry: string;
  /** Explicit Foundry home override (`--vault` or `FOUNDRY_HOME`). Locks Step 2 and never writes a pointer. */
  vault?: string;
  /** Environment for the children and pointer/cloud-sync checks. Default: `process.env`. */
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
  /** Base delay (ms) after a wrong-passphrase `/api/unlock` attempt (exponential backoff, cap 5000 ms). Default: 500. */
  unlockBackoffBaseMs?: number;
}

export interface WizardHandle {
  /** The address with the one-time token, to print and to open. */
  readonly url: string;
  readonly port: number;
  /** The passphrase holder. */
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
const COOKIE_PREFIX = 'backthought_wizard_';
const CHILD_STOP_WAIT_MS = 5000;
/** A page-instance id: 16 random bytes as lowercase hex. */
const PAGE_ID = /^[0-9a-f]{32}$/u;
/** Page instances one wizard remembers (each reload is one). Past this, a new instance is refused (run it again). */
const MAX_PAGE_INSTANCES = 1024;
const RECOVERY_GROUP_COUNT = 14;
const RECOVERY_CHALLENGE_COUNT = 4;
const MAX_UNLOCK_BACKOFF_MS = 5000;

const PROFILE_KINDS = new Set<string>(['me', 'partner', 'child', 'other']);
const CONSENT_KINDS = new Set<string>(['partner', 'child', 'other']);
const CONSENT_BASES = new Set<string>(['exported-by-them', 'parent-or-guardian', 'shared-conversation', 'other']);
const CADENCES = new Set<string>(['daily', 'weekly', 'monthly', 'manual']);
const COPY_LABEL_RE = /^[A-Za-z0-9._-]{1,32}$/u;

const STATIC: Readonly<Record<string, { file: string; type: string }>> = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/wizard.css': { file: 'wizard.css', type: 'text/css; charset=utf-8' },
  '/wizard.js': { file: 'wizard.js', type: 'text/javascript; charset=utf-8' },
};

const TEXT_POST_PATHS = new Set(['/api/heartbeat', '/api/close', '/api/step/1']);
const JSON_POST_PATHS = new Set([
  '/api/state',
  '/api/unlock',
  '/api/step/2/check',
  '/api/step/2',
  '/api/step/3/init',
  '/api/step/3/confirm-groups',
  '/api/step/3/verify-recovery',
  '/api/step/3/rekey',
  '/api/step/4/status',
  '/api/step/4/check-target',
  '/api/step/4/init',
  '/api/step/4/schedule',
  '/api/step/4/skip',
  '/api/step/5/list',
  '/api/step/5/profile',
  '/api/step/5/consent',
  '/api/step/5/complete',
  '/api/step/6/check-path',
  '/api/step/6/skip',
  '/api/import',
  '/api/import/cancel',
]);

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

const LINK_USED_PAGE = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>BackThought wizard</title></head>'
  + '<body><p>This wizard link was already used or is not valid. Each link works once. To start again, stop '
  + '<code>backthought wizard</code> with Ctrl+C and run it again.</p></body></html>';

const REKEY_UNKNOWN_GUIDANCE = 'The key rotation did not report a clean result. Either your previous passphrase '
  + 'or your new passphrase may now be active. Try the lost recovery key flow again using whichever passphrase works.';

type ImportJobState = 'running' | 'cancelling' | 'finalizing' | 'cancelled' | 'succeeded' | 'failed';

interface ImportJob {
  readonly jobId: string;
  readonly profile: ProfileKind;
  readonly startedAt: number;
  readonly handle: RunningChildHandle;
  state: ImportJobState;
  finishedAt?: number;
  summary?: unknown;
  summaryUnavailable?: boolean;
  error?: string;
  vaultStatus?: unknown;
  vaultStatusAvailable?: boolean;
  staleCopyWarning?: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Explicit masked projection for Step 5 profile records (never forwards raw displayName or rules). */
function projectMaskedProfiles(raw: unknown): { profile: string; displayNameSet: boolean; consentRecorded: boolean; consentBasis: string | null }[] | undefined {
  if (!isPlainObject(raw) || !Array.isArray(raw.profiles)) return undefined;
  const out: { profile: string; displayNameSet: boolean; consentRecorded: boolean; consentBasis: string | null }[] = [];
  for (const item of raw.profiles) {
    if (!isPlainObject(item) || typeof item.profile !== 'string') return undefined;
    out.push({
      profile: item.profile,
      displayNameSet: item.displayNameSet === true,
      consentRecorded: item.consentRecorded === true,
      consentBasis: typeof item.consentBasis === 'string' ? item.consentBasis : null,
    });
  }
  return out;
}

/** Explicit masked projection for Step 5 consent records (never forwards raw note text). */
function projectMaskedConsents(raw: unknown): { profile: string; basis: string; noteSet: boolean; ts: string; eventSeq: number }[] | undefined {
  if (!isPlainObject(raw) || !Array.isArray(raw.consents)) return undefined;
  const out: { profile: string; basis: string; noteSet: boolean; ts: string; eventSeq: number }[] = [];
  for (const item of raw.consents) {
    if (!isPlainObject(item) || typeof item.profile !== 'string' || typeof item.basis !== 'string') return undefined;
    out.push({
      profile: item.profile,
      basis: item.basis,
      noteSet: item.noteSet === true,
      ts: typeof item.ts === 'string' ? item.ts : '',
      eventSeq: typeof item.eventSeq === 'number' ? item.eventSeq : 0,
    });
  }
  return out;
}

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

/** The page-instance id from a raw text POST body (exactly 32 lowercase hex bytes), or undefined. */
function pageIdFromBytes(body: Uint8Array): string | undefined {
  if (body.length !== 32) return undefined;
  let text = '';
  for (const byte of body) text += String.fromCharCode(byte);
  return PAGE_ID.test(text) ? text : undefined;
}

function pickChallengeIndices(): number[] {
  const picked = new Set<number>();
  while (picked.size < RECOVERY_CHALLENGE_COUNT) {
    picked.add(randomInt(1, RECOVERY_GROUP_COUNT + 1));
  }
  return [...picked].sort((a, b) => a - b);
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

function parseTierFromCheck(json: unknown): HardwareTier | undefined {
  if (typeof json !== 'object' || json === null) return undefined;
  const tier = (json as { tier?: { tier?: unknown } }).tier?.tier;
  return tier === 0 || tier === 1 || tier === 2 || tier === null ? tier : undefined;
}

function staleCopyWarningFromStatus(statusJson: unknown): string | undefined {
  if (typeof statusJson !== 'object' || statusJson === null) return undefined;
  const copies = (statusJson as { copies?: unknown }).copies;
  if (!Array.isArray(copies) || copies.length === 0) return undefined;
  return `${STEP6_STALE_COPY_WARNING}. Run \`backthought vault seal <your-drive-folder>\` to bring your second copy up to date.`;
}

function delayMs(ms: number): Promise<void> {
  return ms <= 0 ? Promise.resolve() : new Promise(done => { setTimeout(done, ms); });
}

/** Start the wizard server on 127.0.0.1 and a random port. */
export async function startWizard(options: WizardOptions): Promise<WizardHandle> {
  const files = loadStatic();
  const env = options.env ?? process.env;
  const heartbeatTimeoutMs = options.heartbeatTimeoutMs ?? DEFAULT_HEARTBEAT_TIMEOUT_MS;
  const closeGraceMs = options.closeGraceMs ?? DEFAULT_CLOSE_GRACE_MS;
  const unlockBackoffBaseMs = options.unlockBackoffBaseMs ?? 500;
  const passphrase = new PassphraseHolder(options.idleWipeMs ?? DEFAULT_IDLE_WIPE_MS);
  const children = new ChildRunner(options.cliEntry, env);

  const rawExplicit = options.vault ?? (env.BACKTHOUGHT_HOME ? env.BACKTHOUGHT_HOME : undefined);
  let explicitVault: string | undefined;
  if (rawExplicit !== undefined) {
    const resolved = normalizeCandidateHomePath(rawExplicit) ?? normalizeCandidateHomePath(resolvePath(rawExplicit));
    if (resolved === undefined) {
      throw new Error('the BackThought home folder override is not a valid local folder path');
    }
    explicitVault = resolved;
  }
  const explicitOverride = explicitVault !== undefined;
  const suggestedDefaultHome = defaultHomePath(env);

  let pointerState: PointerInspection = explicitOverride ? { status: 'missing' } : inspectHomePointer(env);
  let activeHome: string | undefined = explicitVault
    ?? (pointerState.status === 'valid' ? pointerState.home : undefined);
  if (activeHome !== undefined) cleanWizardTempFiles(activeHome);

  let lastCheckTier: HardwareTier | undefined;
  let step1DoneInMemory = false;

  // Held in an unpooled Buffer ONLY between `init`/`rekey` and the 4-group confirmation (W4).
  let pendingRecovery: { bytes: Buffer; indices: number[] } | undefined;
  const wipePendingRecovery = () => {
    pendingRecovery?.bytes.fill(0);
    pendingRecovery = undefined;
  };
  const setPendingRecovery = (recoveryKey: string): number[] => {
    wipePendingRecovery();
    const bytes = Buffer.alloc(Buffer.byteLength(recoveryKey, 'utf8'));
    bytes.write(recoveryKey, 'utf8');
    const indices = pickChallengeIndices();
    pendingRecovery = { bytes, indices };
    return indices;
  };
  const verifyPendingGroups = (answers: readonly string[]): boolean => {
    // Recovery key format is fixed 71 ASCII bytes: `1-XXXX-XXXX-...` (14 groups; group i sits at bytes 2+(i-1)*5..+4).
    if (pendingRecovery === undefined || pendingRecovery.bytes.length !== 71) return false;
    if (answers.length !== pendingRecovery.indices.length) return false;
    let allMatch = true;
    for (let i = 0; i < pendingRecovery.indices.length; i++) {
      const idx = pendingRecovery.indices[i]!;
      const start = 2 + (idx - 1) * 5;
      const expectedSlice = pendingRecovery.bytes.subarray(start, start + 4);
      const offeredText = typeof answers[i] === 'string' ? answers[i]!.trim().toUpperCase() : '';
      const offeredBytes = Buffer.from(offeredText, 'utf8');
      try {
        if (offeredBytes.length !== 4 || !timingSafeEqual(offeredBytes, expectedSlice)) allMatch = false;
      } finally {
        offeredBytes.fill(0);
      }
    }
    return allMatch;
  };

  let token: string | undefined = randomBytes(32).toString('hex');
  let session: string | undefined;
  let port = 0;
  let cookie = COOKIE_PREFIX;
  /** Page instances seen: open, or closed by their beacon (terminal). */
  const pages = new Map<string, { closed: boolean; seen: number }>();
  const liveWindowMs = 2 * (options.heartbeatIntervalMs ?? DEFAULT_HEARTBEAT_INTERVAL_MS);
  const livePageSeen = (): boolean => {
    const now = Date.now();
    for (const page of pages.values()) if (!page.closed && now - page.seen <= liveWindowMs) return true;
    return false;
  };
  let lastActivity = Date.now();
  let closing = false;
  let checkRunning = false;
  let verifyRunning = false;
  /** Single lock for all keyed vault operations (A-64 §1: one keyed child at a time -> 409 busy). */
  let keyedRunning = false;
  let rekeyRunning = false;
  let rekeyOutcomeUnknown = false;
  let unlockFailures = 0;
  let activeImport: ImportJob | undefined;
  let closeTimer: ReturnType<typeof setTimeout> | undefined;
  let wallTimer: ReturnType<typeof setTimeout> | undefined;
  let beatTimer: ReturnType<typeof setInterval> | undefined;
  let resolveClosed: (reason: CloseReason) => void = () => {};
  const closed = new Promise<CloseReason>(resolve => { resolveClosed = resolve; });

  const isImportActive = (): boolean =>
    activeImport !== undefined
    && (activeImport.state === 'running' || activeImport.state === 'cancelling' || activeImport.state === 'finalizing');

  const closeIfNoLivePage = () => {
    closeTimer = undefined;
    if (!livePageSeen() && !children.hasProtectedRunning) void stop('closed');
  };

  const scheduleCloseIfOrphaned = () => {
    if (!closing && !livePageSeen() && !children.hasProtectedRunning) {
      clearTimeout(closeTimer);
      closeTimer = setTimeout(closeIfNoLivePage, closeGraceMs);
    }
  };

  const authenticated = (request: IncomingMessage): boolean => {
    const value = cookieValue(request, cookie);
    return session !== undefined && value !== undefined && sameSecret(value, session);
  };

  const requireStepsUnlocked = (response: ServerResponse): string | undefined => {
    if (activeHome === undefined) {
      sendJson(response, 403, { ok: false, error: 'Finish Step 2 (Location) and Step 3 (Lock) first.' });
      return undefined;
    }
    const derived = deriveWizardState(activeHome);
    if (!derived.stepsUnlocked) {
      sendJson(response, 403, { ok: false, error: 'Confirm your recovery key in Step 3 before continuing.' });
      return undefined;
    }
    return activeHome;
  };

  const requirePassphrase = (response: ServerResponse): Buffer | undefined => {
    const copy = passphrase.copy();
    if (copy === undefined) {
      sendJson(response, 401, {
        ok: false,
        code: 'passphrase_required',
        error: 'Enter your passphrase to continue.',
      });
      return undefined;
    }
    return copy;
  };

  const buildPublicState = () => {
    if (!explicitOverride) pointerState = inspectHomePointer(env);
    const derived = activeHome !== undefined ? deriveWizardState(activeHome) : undefined;
    const candidateForCloud = activeHome ?? suggestedDefaultHome;
    const cloudProvider = detectCloudSync(candidateForCloud, env);
    const completedStep = derived !== undefined
      ? Math.max(derived.progress.completedStep, step1DoneInMemory ? 1 : 0)
      : (step1DoneInMemory ? 1 : 0);
    return {
      ok: true,
      explicitOverride,
      home: activeHome ?? null,
      suggestedHome: activeHome ?? suggestedDefaultHome,
      pointer: pointerState.status === 'invalid'
        ? { status: 'invalid', reason: pointerState.reason, replaceable: pointerState.replaceable }
        : { status: pointerState.status },
      cloudSync: cloudProvider !== null
        ? { provider: cloudProvider, warning: cloudSyncWarningText(cloudProvider) }
        : null,
      tier: derived?.settings?.tier ?? lastCheckTier ?? null,
      settingsValid: derived !== undefined && derived.settings !== null && !derived.settingsCorrupt,
      settingsCorrupt: derived?.settingsCorrupt === true,
      progressCorrupt: derived?.progressCorrupt === true,
      vaultExists: derived?.vaultExists === true,
      recoveryKeyConfirmed: derived?.progress.recoveryKeyConfirmed === true,
      step4Skipped: derived?.progress.step4Skipped === true,
      step6Skipped: derived?.progress.step6Skipped === true,
      completedStep,
      stepsUnlocked: derived?.stepsUnlocked === true,
      challengeIndices: pendingRecovery?.indices ?? null,
      hasPassphrase: passphrase.has(),
      rekeyRunning,
      rekeyOutcomeUnknown,
      importActive: isImportActive(),
      copyText: {
        modeALabel: STEP4_MODE_A_LABEL,
        skipWarning: STEP4_SKIP_WARNING,
        spec9BasisLabels: SPEC9_BASIS_LABELS,
        spec9LegalNotice: SPEC9_LEGAL_NOTICE,
        spec9ErasureLimit: SPEC9_ERASURE_LIMIT,
        spec9ChildPromptRule: SPEC9_CHILD_PROMPT_RULE,
        step6Walkthrough: STEP6_WALKTHROUGH,
        step6Products: STEP6_SHIPPED_PRODUCTS,
      },
    };
  };

  const formatImportJobStatus = () => {
    if (activeImport === undefined) {
      return { ok: true, job: null };
    }
    const end = activeImport.finishedAt ?? Date.now();
    return {
      ok: true,
      job: {
        jobId: activeImport.jobId,
        profile: activeImport.profile,
        state: activeImport.state,
        elapsedMs: Math.max(0, end - activeImport.startedAt),
        ...(activeImport.summary !== undefined ? { summary: activeImport.summary } : {}),
        ...(activeImport.summaryUnavailable === true ? { summaryUnavailable: true } : {}),
        ...(activeImport.error !== undefined ? { error: activeImport.error } : {}),
        ...(activeImport.vaultStatus !== undefined ? { vaultStatus: activeImport.vaultStatus } : {}),
        ...(activeImport.vaultStatusAvailable !== undefined ? { vaultStatusAvailable: activeImport.vaultStatusAvailable } : {}),
        ...(activeImport.staleCopyWarning !== undefined ? { staleCopyWarning: activeImport.staleCopyWarning } : {}),
      },
    };
  };

  const stepOne = async (response: ServerResponse) => {
    passphrase.touch();
    if (checkRunning) {
      sendJson(response, 409, { ok: false, error: 'the check is already running' });
      return;
    }
    checkRunning = true;
    try {
      const targetVault = activeHome ?? suggestedDefaultHome;
      const result = await children.run({ command: 'check', vault: targetVault });
      if (result.code === 0 && result.json !== undefined) {
        step1DoneInMemory = true;
        const tier = parseTierFromCheck(result.json);
        if (tier !== undefined) lastCheckTier = tier;
        if (activeHome !== undefined && lastCheckTier !== undefined) {
          const derived = deriveWizardState(activeHome);
          if (derived.settings !== null && !derived.settingsCorrupt) {
            try { writeSettings(activeHome, lastCheckTier); } catch { /* Step 2 will rewrite if needed */ }
          }
        }
        sendJson(response, 200, { ok: true, check: result.json });
      } else {
        sendJson(response, 200, { ok: false, error: result.errorLine ?? 'the check did not finish' });
      }
    } finally {
      checkRunning = false;
    }
  };

  const stepTwoCheck = (payload: Record<string, unknown>, response: ServerResponse) => {
    passphrase.touch();
    const rawPath = explicitVault !== undefined ? explicitVault : (typeof payload.path === 'string' ? payload.path : '');
    const normalized = normalizeCandidateHomePath(rawPath);
    if (normalized === undefined) {
      sendJson(response, 200, {
        ok: false,
        error: 'Choose a full local folder path (not a drive root, relative path, or network share).',
      });
      return;
    }
    const provider = detectCloudSync(normalized, env);
    sendJson(response, 200, {
      ok: true,
      path: normalized,
      cloudSync: provider !== null ? { provider, warning: cloudSyncWarningText(provider) } : null,
    });
  };

  const stepTwoSave = (payload: Record<string, unknown>, response: ServerResponse) => {
    passphrase.touch();
    if (keyedRunning || verifyRunning || isImportActive()) {
      sendJson(response, 409, { ok: false, code: 'busy', error: 'Wait for the running vault operation to finish before changing location.' });
      return;
    }
    const rawPath = explicitVault !== undefined ? explicitVault : (typeof payload.path === 'string' ? payload.path : '');
    const normalized = normalizeCandidateHomePath(rawPath);
    if (normalized === undefined) {
      sendJson(response, 200, {
        ok: false,
        error: 'Choose a full local folder path (not a drive root, relative path, or network share).',
      });
      return;
    }
    const provider = detectCloudSync(normalized, env);
    if (provider !== null && payload.acknowledgeCloudSync !== true) {
      sendJson(response, 200, {
        ok: false,
        needsCloudAck: true,
        cloudSync: { provider, warning: cloudSyncWarningText(provider) },
      });
      return;
    }
    if (!explicitOverride) {
      pointerState = inspectHomePointer(env);
      if (pointerState.status === 'invalid') {
        if (!pointerState.replaceable) {
          sendJson(response, 200, {
            ok: false,
            error: 'The BackThought home pointer is a symbolic link or non-regular file and cannot be replaced automatically. Remove it first.',
          });
          return;
        }
        if (payload.replaceInvalidPointer !== true) {
          sendJson(response, 200, {
            ok: false,
            needsPointerConfirm: true,
            error: 'The existing BackThought home pointer file is invalid. Confirm replacing it to continue.',
          });
          return;
        }
      }
    }

    // Step 2 write order (A-63): create home -> settings.json -> wizard-state.json -> pointer LAST.
    try {
      mkdirSync(normalized, { recursive: true, mode: 0o700 });
      cleanWizardTempFiles(normalized);
      const existing = deriveWizardState(normalized);
      const tierToSave: HardwareTier = lastCheckTier ?? existing.settings?.tier ?? null;
      writeSettings(normalized, tierToSave);
      const nextCompleted = existing.vaultExists && existing.progress.recoveryKeyConfirmed ? Math.max(existing.progress.completedStep, 3) : 2;
      writeWizardProgress(normalized, nextCompleted, existing.vaultExists && existing.progress.recoveryKeyConfirmed, {
        ...(existing.progress.step4Skipped ? { step4Skipped: true } : {}),
        ...(existing.progress.step6Skipped ? { step6Skipped: true } : {}),
      });
      if (!explicitOverride) {
        writeHomePointer(normalized, env, process.platform, {
          replaceInvalidRegular: payload.replaceInvalidPointer === true,
        });
        pointerState = { status: 'valid', home: normalized };
      }
      if (activeHome !== normalized) {
        passphrase.wipe();
        unlockFailures = 0;
        rekeyOutcomeUnknown = false;
      }
      activeHome = normalized;
      wipePendingRecovery();
      sendJson(response, 200, buildPublicState());
    } catch (error) {
      const msg = error instanceof HomePointerError
        ? error.message
        : 'Could not save the BackThought folder location.';
      sendJson(response, 200, { ok: false, error: msg });
    }
  };

  const stepThreeInit = async (payload: Record<string, unknown>, response: ServerResponse) => {
    passphrase.touch();
    if (activeHome === undefined) {
      sendJson(response, 200, { ok: false, error: 'Finish Step 2 (Location) first.' });
      return;
    }
    if (keyedRunning || verifyRunning) {
      sendJson(response, 409, { ok: false, code: 'busy', error: 'Another vault step is already running.' });
      return;
    }
    const pass = payload.passphrase;
    const confirm = payload.confirmPassphrase;
    if (typeof pass !== 'string' || typeof confirm !== 'string') {
      sendJson(response, 200, { ok: false, error: 'Enter and repeat a passphrase.' });
      return;
    }
    if (pass !== confirm) {
      sendJson(response, 200, { ok: false, error: 'The two passphrases do not match.' });
      return;
    }
    try {
      validateSecretString(pass);
    } catch {
      sendJson(response, 200, { ok: false, error: 'Passphrase must be non-empty and contain no line breaks.' });
      return;
    }
    keyedRunning = true;
    const targetHome = activeHome;
    try {
      const result = await children.run({ command: 'init', vault: targetHome, secrets: [pass] });
      const body = isPlainObject(result.json) ? result.json : undefined;
      if (result.code === 0 && body?.ok === true && typeof body.recoveryKey === 'string' && activeHome === targetHome) {
        const passBuf = Buffer.alloc(Buffer.byteLength(pass, 'utf8'));
        passBuf.write(pass, 'utf8');
        passphrase.set(passBuf);
        unlockFailures = 0;
        const challengeIndices = setPendingRecovery(body.recoveryKey);
        writeWizardProgress(targetHome, 2, false);
        sendJson(response, 200, {
          ok: true,
          recoveryKey: body.recoveryKey,
          challengeIndices,
        });
      } else {
        sendJson(response, 200, { ok: false, error: result.errorLine ?? 'Could not create the vault.' });
      }
    } finally {
      keyedRunning = false;
      scheduleCloseIfOrphaned();
    }
  };

  const stepThreeConfirmGroups = (payload: Record<string, unknown>, response: ServerResponse) => {
    passphrase.touch();
    if (activeHome === undefined) {
      sendJson(response, 200, { ok: false, error: 'Finish Step 2 (Location) first.' });
      return;
    }
    if (pendingRecovery === undefined) {
      sendJson(response, 200, { ok: false, error: 'No recovery key is waiting for confirmation. Enter the full recovery key instead.' });
      return;
    }
    if (!Array.isArray(payload.answers) || !payload.answers.every((item): item is string => typeof item === 'string')) {
      sendJson(response, 200, { ok: false, error: 'Enter the four requested 4-character groups.' });
      return;
    }
    if (!verifyPendingGroups(payload.answers)) {
      sendJson(response, 200, { ok: false, error: 'One or more groups did not match. Check what you wrote down and try again.' });
      return;
    }
    const derived = deriveWizardState(activeHome);
    if (!derived.vaultExists) {
      sendJson(response, 200, { ok: false, error: 'No vault found in the BackThought folder.' });
      return;
    }
    try {
      writeWizardProgress(activeHome, Math.max(derived.progress.completedStep, 3), true, {
        ...(derived.progress.step4Skipped ? { step4Skipped: true } : {}),
        ...(derived.progress.step6Skipped ? { step6Skipped: true } : {}),
      });
    } catch {
      sendJson(response, 200, { ok: false, error: 'Could not save confirmation progress. Try confirming again.' });
      return;
    }
    wipePendingRecovery();
    rekeyOutcomeUnknown = false;
    sendJson(response, 200, buildPublicState());
  };

  const stepThreeVerifyRecovery = async (payload: Record<string, unknown>, response: ServerResponse) => {
    passphrase.touch();
    if (activeHome === undefined) {
      sendJson(response, 200, { ok: false, error: 'Finish Step 2 (Location) first.' });
      return;
    }
    if (verifyRunning || keyedRunning) {
      sendJson(response, 409, { ok: false, code: 'busy', error: 'A recovery key check is already running.' });
      return;
    }
    const key = payload.recoveryKey;
    if (typeof key !== 'string') {
      sendJson(response, 200, { ok: false, error: 'Enter the full recovery key.' });
      return;
    }
    try {
      validateSecretString(key);
    } catch {
      sendJson(response, 200, { ok: false, error: 'The recovery key must be non-empty and contain no line breaks.' });
      return;
    }
    verifyRunning = true;
    const targetHome = activeHome;
    try {
      const result = await children.run({ command: 'vault verify-recovery', vault: targetHome, secrets: [key] });
      const body = isPlainObject(result.json) ? result.json : undefined;
      if (result.code === 0 && body?.ok === true && activeHome === targetHome) {
        const derived = deriveWizardState(targetHome);
        writeWizardProgress(targetHome, Math.max(derived.progress.completedStep, 3), true, {
          ...(derived.progress.step4Skipped ? { step4Skipped: true } : {}),
          ...(derived.progress.step6Skipped ? { step6Skipped: true } : {}),
        });
        wipePendingRecovery();
        rekeyOutcomeUnknown = false;
        sendJson(response, 200, buildPublicState());
      } else {
        sendJson(response, 200, { ok: false, error: result.errorLine ?? 'The recovery key did not match this vault.' });
      }
    } finally {
      verifyRunning = false;
    }
  };

  const stepThreeRekey = async (payload: Record<string, unknown>, response: ServerResponse) => {
    passphrase.touch();
    if (activeHome === undefined) {
      sendJson(response, 200, { ok: false, error: 'Finish Step 2 (Location) first.' });
      return;
    }
    if (keyedRunning || verifyRunning) {
      sendJson(response, 409, { ok: false, code: 'busy', error: 'A vault operation is already running.' });
      return;
    }
    const currentPass = payload.currentPassphrase;
    const newPass = payload.newPassphrase;
    const confirmNew = payload.confirmNewPassphrase;
    if (typeof currentPass !== 'string' || typeof newPass !== 'string' || typeof confirmNew !== 'string') {
      sendJson(response, 200, { ok: false, error: 'Enter your current passphrase and a new passphrase twice.' });
      return;
    }
    if (newPass !== confirmNew) {
      sendJson(response, 200, { ok: false, error: 'The two new passphrases do not match.' });
      return;
    }
    try {
      validateSecretString(currentPass);
      validateSecretString(newPass);
    } catch {
      sendJson(response, 200, { ok: false, error: 'Passphrases must be non-empty and contain no line breaks.' });
      return;
    }
    if (currentPass === newPass) {
      sendJson(response, 200, { ok: false, error: 'Choose a new passphrase different from your current one.' });
      return;
    }

    const targetHome = activeHome;
    const priorProgress = deriveWizardState(targetHome).progress;
    try {
      writeWizardProgress(targetHome, 2, false, {
        ...(priorProgress.step4Skipped ? { step4Skipped: true } : {}),
        ...(priorProgress.step6Skipped ? { step6Skipped: true } : {}),
      });
    } catch {
      sendJson(response, 200, { ok: false, error: 'Could not update wizard state before key rotation.' });
      return;
    }
    wipePendingRecovery();
    keyedRunning = true;
    rekeyRunning = true;
    rekeyOutcomeUnknown = false;
    try {
      const result = await children.run({
        command: 'vault rekey --all',
        vault: targetHome,
        secrets: [currentPass, newPass],
      });
      const body = isPlainObject(result.json) ? result.json : undefined;
      if (result.code === 0 && body?.ok === true && typeof body.recoveryKey === 'string' && activeHome === targetHome) {
        const nextBuf = Buffer.alloc(Buffer.byteLength(newPass, 'utf8'));
        nextBuf.write(newPass, 'utf8');
        passphrase.set(nextBuf);
        unlockFailures = 0;
        const challengeIndices = setPendingRecovery(body.recoveryKey);
        if (!response.writableEnded) {
          sendJson(response, 200, {
            ok: true,
            recoveryKey: body.recoveryKey,
            challengeIndices,
          });
        }
      } else {
        const line = result.errorLine ?? '';
        const clearlyPrePublish = /^\[(?:AUTH|PASSPHRASE_REUSED|EMPTY_PASSPHRASE|BUSY|NO_VAULT|ERASED)\]\b/u.test(line);
        if (clearlyPrePublish) {
          // Restore prior confirmed progress on definitive pre-publication failures.
          try {
            writeWizardProgress(targetHome, priorProgress.completedStep, priorProgress.recoveryKeyConfirmed, {
              ...(priorProgress.step4Skipped ? { step4Skipped: true } : {}),
              ...(priorProgress.step6Skipped ? { step6Skipped: true } : {}),
            });
          } catch { /* keep conservative state if disk write fails */ }
        } else {
          rekeyOutcomeUnknown = true;
        }
        if (!response.writableEnded) {
          sendJson(response, 200, {
            ok: false,
            outcomeUnknown: !clearlyPrePublish,
            error: clearlyPrePublish ? line : REKEY_UNKNOWN_GUIDANCE,
          });
        }
      }
    } catch {
      rekeyOutcomeUnknown = true;
      if (!response.writableEnded) {
        sendJson(response, 200, { ok: false, outcomeUnknown: true, error: REKEY_UNKNOWN_GUIDANCE });
      }
    } finally {
      rekeyRunning = false;
      keyedRunning = false;
      scheduleCloseIfOrphaned();
    }
  };

  /** A-64 §1: Verify passphrase via read-only `profile list --json`, bound to `activeHome`. Never sets recoveryKeyConfirmed. */
  const handleUnlock = async (payload: Record<string, unknown>, response: ServerResponse) => {
    if (activeHome === undefined) {
      sendJson(response, 400, { ok: false, code: 'no_vault', error: 'Finish Step 2 (Location) first.' });
      return;
    }
    if (keyedRunning || verifyRunning) {
      sendJson(response, 409, { ok: false, code: 'busy', error: 'Another vault operation is already running.' });
      return;
    }
    const pass = payload.passphrase;
    if (typeof pass !== 'string') {
      sendJson(response, 400, { ok: false, code: 'wrong_passphrase', error: 'Enter your passphrase.' });
      return;
    }
    try {
      validateSecretString(pass);
    } catch {
      sendJson(response, 400, { ok: false, code: 'wrong_passphrase', error: 'Passphrase must be non-empty and contain no line breaks.' });
      return;
    }

    keyedRunning = true;
    const targetHome = activeHome;
    try {
      if (unlockFailures > 0 && unlockBackoffBaseMs > 0) {
        const waitMs = Math.min(MAX_UNLOCK_BACKOFF_MS, unlockBackoffBaseMs * (2 ** (unlockFailures - 1)));
        await delayMs(waitMs);
      }
      const result = await children.run({ command: 'profile list', vault: targetHome, secrets: [pass] });
      const maskedProfiles = result.code === 0 ? projectMaskedProfiles(result.json) : undefined;
      if (result.code === 0 && maskedProfiles !== undefined && activeHome === targetHome) {
        const passBuf = Buffer.alloc(Buffer.byteLength(pass, 'utf8'));
        passBuf.write(pass, 'utf8');
        passphrase.set(passBuf);
        unlockFailures = 0;
        sendJson(response, 200, {
          ok: true,
          profiles: maskedProfiles,
          state: buildPublicState(),
        });
        return;
      }
      const line = result.errorLine ?? '';
      if (/\[BUSY\]/u.test(line)) {
        sendJson(response, 409, {
          ok: false,
          code: 'vault_busy',
          error: 'An import or another BackThought command is still running on this vault. Wait for it to finish and try again.',
        });
        return;
      }
      if (/\[NO_VAULT\]/u.test(line)) {
        sendJson(response, 400, {
          ok: false,
          code: 'no_vault',
          error: 'No vault was found in the BackThought folder.',
        });
        return;
      }
      if (/\[AUTH\]/u.test(line)) {
        unlockFailures = Math.min(unlockFailures + 1, 8);
        sendJson(response, 401, {
          ok: false,
          code: 'wrong_passphrase',
          error: 'That passphrase did not unlock this vault.',
        });
        return;
      }
      sendJson(response, 500, {
        ok: false,
        code: 'vault_damaged',
        error: line || 'Could not open the vault. It may be damaged.',
      });
    } finally {
      keyedRunning = false;
    }
  };

  /** Step 4: keyless status of second copies & reminder schedule. */
  const stepFourStatus = async (response: ServerResponse) => {
    const home = requireStepsUnlocked(response);
    if (home === undefined) return;
    passphrase.touch();
    const [statusRes, schedRes] = await Promise.all([
      children.run({ command: 'vault status', vault: home }),
      children.run({ command: 'vault schedule status', vault: home }),
    ]);
    const derived = deriveWizardState(home);
    sendJson(response, 200, {
      ok: statusRes.code === 0,
      vaultStatus: statusRes.json ?? null,
      scheduleStatus: schedRes.code === 0 ? (schedRes.json ?? null) : null,
      ...(schedRes.code !== 0 ? { scheduleError: schedRes.errorLine ?? 'Could not read reminder schedule status.' } : {}),
      step4Skipped: derived.progress.step4Skipped === true,
      ...(statusRes.code !== 0 ? { error: statusRes.errorLine ?? 'Could not read second-copy status.' } : {}),
    });
  };

  /** Step 4: keyless pre-check of a second-copy target before creating anything (A-64 §3). */
  const stepFourCheckTarget = async (payload: Record<string, unknown>, response: ServerResponse) => {
    const home = requireStepsUnlocked(response);
    if (home === undefined) return;
    passphrase.touch();
    const rawTarget = typeof payload.target === 'string' ? payload.target : '';
    const cleaned = validateRawImportPath(rawTarget, process.platform);
    if (cleaned === undefined) {
      sendJson(response, 200, {
        ok: false,
        error: 'Enter a full local folder path on an external drive (not a drive root, relative path, or network share).',
      });
      return;
    }
    const res = await children.run({ command: 'vault copy check-target', vault: home, target: cleaned });
    if (res.code !== 0 || typeof res.json !== 'object' || res.json === null) {
      sendJson(response, 200, { ok: false, error: res.errorLine ?? 'Could not inspect that folder.' });
      return;
    }
    const data = res.json as {
      fileSystem?: string | null;
      fileSystemRefused?: boolean;
      disk?: string;
      existingCopy?: boolean;
      state?: string;
      copyId?: string | null;
    };
    const disk = data.disk ?? 'unknown';
    const isSameDisk = disk === 'same-volume' || disk === 'same-disk';
    const warningText = data.fileSystemRefused
      ? STEP4_FAT32_REFUSAL
      : isSameDisk
        ? STEP4_SAME_DISK_WARNING
        : disk === 'unknown'
          ? STEP4_UNKNOWN_DISK_WARNING
          : null;
    sendJson(response, 200, {
      ok: true,
      target: cleaned,
      fileSystem: data.fileSystem ?? null,
      fileSystemRefused: data.fileSystemRefused === true,
      disk,
      existingCopy: data.existingCopy === true,
      state: data.state ?? 'empty',
      copyId: data.copyId ?? null,
      warningText,
    });
  };

  /** Step 4: initialize second copy (authoritative check + init + schedule set with schedule-only retry). */
  const stepFourInit = async (payload: Record<string, unknown>, response: ServerResponse) => {
    const home = requireStepsUnlocked(response);
    if (home === undefined) return;
    passphrase.touch();
    if (keyedRunning || verifyRunning) {
      sendJson(response, 409, { ok: false, code: 'busy', error: 'Another vault operation is already running.' });
      return;
    }
    const rawTarget = typeof payload.target === 'string' ? payload.target : '';
    const cleaned = validateRawImportPath(rawTarget, process.platform);
    if (cleaned === undefined) {
      sendJson(response, 200, {
        ok: false,
        error: 'Enter a full local folder path on an external drive (not a drive root, relative path, or network share).',
      });
      return;
    }
    const rawLabel = typeof payload.label === 'string' ? payload.label.trim() : '';
    if (rawLabel.length > 0 && !COPY_LABEL_RE.test(rawLabel)) {
      sendJson(response, 200, { ok: false, error: 'Copy label must be 1 to 32 letters, digits, dot, dash, or underscore.' });
      return;
    }
    const rawCadence = typeof payload.cadence === 'string' ? payload.cadence : 'weekly';
    if (!CADENCES.has(rawCadence)) {
      sendJson(response, 200, { ok: false, error: 'Choose daily, weekly, monthly, or manual.' });
      return;
    }
    const cadence = rawCadence as ScheduleCadence;
    const confirmDisk = payload.confirmDisk === true;
    const adopt = payload.adopt === true;

    // Acquire keyedRunning BEFORE the first await so no concurrent import or init can race pre-check (A-64).
    keyedRunning = true;
    try {
      const pre = await children.run({ command: 'vault copy check-target', vault: home, target: cleaned });
      if (pre.code !== 0 || !isPlainObject(pre.json)) {
        sendJson(response, 200, { ok: false, error: pre.errorLine ?? 'Could not inspect that folder.' });
        return;
      }
      const preData = pre.json;
      if (typeof preData.fileSystemRefused !== 'boolean') {
        sendJson(response, 200, { ok: false, error: 'Could not read target inspection result.' });
        return;
      }
      if (preData.fileSystemRefused === true) {
        sendJson(response, 200, { ok: false, refusedFat: true, error: STEP4_FAT32_REFUSAL });
        return;
      }
      if (typeof preData.existingCopy !== 'boolean') {
        sendJson(response, 200, { ok: false, error: 'Could not read target inspection result.' });
        return;
      }
      // Fail closed on any disk classification other than verified 'different-disk'.
      const preDisk = typeof preData.disk === 'string' ? preData.disk : 'unknown';
      const isSameDisk = preDisk === 'same-volume' || preDisk === 'same-disk';
      if (preDisk !== 'different-disk' && !confirmDisk) {
        sendJson(response, 200, {
          ok: false,
          needsDiskConfirm: true,
          disk: preDisk,
          warning: isSameDisk ? STEP4_SAME_DISK_WARNING : STEP4_UNKNOWN_DISK_WARNING,
        });
        return;
      }
      if (preData.existingCopy === true && !adopt) {
        sendJson(response, 200, {
          ok: false,
          needsAdoptConfirm: true,
          warning: 'This folder already holds a second copy of your vault. Confirm to adopt it into this device.',
        });
        return;
      }

      const passBuf = requirePassphrase(response);
      if (passBuf === undefined) return;
      const initRes = await children.run({
        command: 'vault copy init',
        vault: home,
        target: cleaned,
        ...(rawLabel.length > 0 ? { label: rawLabel } : {}),
        ...(adopt ? { adopt: true } : {}),
        secrets: [passBuf],
      });
      if (initRes.code !== 0 || !isPlainObject(initRes.json)) {
        const line = initRes.errorLine ?? 'Could not initialise the second copy.';
        sendJson(response, 200, {
          ok: false,
          error: /\[FILESYSTEM_UNSUPPORTED\]/u.test(line) ? STEP4_FAT32_REFUSAL : line,
        });
        return;
      }
      const copyJson = initRes.json as { disk?: string; label?: string; copyId?: string; fileSystem?: string | null };
      const finalDisk = typeof copyJson.disk === 'string' ? copyJson.disk : preDisk;
      const derived = deriveWizardState(home);
      writeWizardProgress(home, Math.max(derived.progress.completedStep, 4), true, {
        ...(derived.progress.step6Skipped ? { step6Skipped: true } : {}),
      });

      const schedRes = await children.run({ command: 'vault schedule set', vault: home, cadence });
      const scheduleOk = schedRes.code === 0 && isPlainObject(schedRes.json);
      sendJson(response, 200, {
        ok: true,
        copy: copyJson,
        diskChanged: finalDisk !== preDisk,
        sameDiskWarning: finalDisk === 'same-volume' || finalDisk === 'same-disk' ? STEP4_SAME_DISK_WARNING : null,
        unknownDiskWarning: finalDisk !== 'different-disk' && finalDisk !== 'same-volume' && finalDisk !== 'same-disk'
          ? STEP4_UNKNOWN_DISK_WARNING : null,
        scheduleOk,
        ...(scheduleOk ? { schedule: schedRes.json } : { scheduleError: schedRes.errorLine ?? 'Could not install the reminder schedule. Your second copy was still created.' }),
        state: buildPublicState(),
      });
    } finally {
      keyedRunning = false;
    }
  };

  /** Step 4: schedule-only retry or update (keyless, omits --verify per A-64 §3). */
  const stepFourSchedule = async (payload: Record<string, unknown>, response: ServerResponse) => {
    const home = requireStepsUnlocked(response);
    if (home === undefined) return;
    passphrase.touch();
    if (keyedRunning || isImportActive()) {
      sendJson(response, 409, { ok: false, code: 'busy', error: 'Wait for the running vault operation to finish before updating the schedule.' });
      return;
    }
    const rawCadence = typeof payload.cadence === 'string' ? payload.cadence : '';
    if (!CADENCES.has(rawCadence)) {
      sendJson(response, 200, { ok: false, error: 'Choose daily, weekly, monthly, or manual.' });
      return;
    }
    keyedRunning = true;
    try {
      const schedRes = await children.run({ command: 'vault schedule set', vault: home, cadence: rawCadence as ScheduleCadence });
      if (schedRes.code === 0 && isPlainObject(schedRes.json)) {
        sendJson(response, 200, { ok: true, schedule: schedRes.json });
      } else {
        sendJson(response, 200, { ok: false, error: schedRes.errorLine ?? 'Could not save the reminder schedule.' });
      }
    } finally {
      keyedRunning = false;
    }
  };

  /** Step 4: skip second copy (never runs schedule set, marks Skipped, never Complete). */
  const stepFourSkip = (response: ServerResponse) => {
    const home = requireStepsUnlocked(response);
    if (home === undefined) return;
    passphrase.touch();
    if (keyedRunning || isImportActive()) {
      sendJson(response, 409, { ok: false, code: 'busy', error: 'Wait for the running vault operation to finish before skipping Step 4.' });
      return;
    }
    const derived = deriveWizardState(home);
    writeWizardProgress(home, derived.progress.completedStep, true, {
      step4Skipped: true,
      ...(derived.progress.step6Skipped ? { step6Skipped: true } : {}),
    });
    sendJson(response, 200, { ok: true, warning: STEP4_SKIP_WARNING, state: buildPublicState() });
  };

  /** Step 5: list masked profiles and consent records (never --reveal; explicitly projects public fields). */
  const stepFiveList = async (response: ServerResponse) => {
    const home = requireStepsUnlocked(response);
    if (home === undefined) return;
    passphrase.touch();
    if (keyedRunning || verifyRunning) {
      sendJson(response, 409, { ok: false, code: 'busy', error: 'Another vault operation is already running.' });
      return;
    }
    const passA = requirePassphrase(response);
    if (passA === undefined) return;
    keyedRunning = true;
    try {
      const profRes = await children.run({ command: 'profile list', vault: home, secrets: [passA] });
      const profiles = profRes.code === 0 ? projectMaskedProfiles(profRes.json) : undefined;
      if (profiles === undefined) {
        sendJson(response, 200, { ok: false, error: profRes.errorLine ?? 'Could not list profiles.' });
        return;
      }
      const passB = passphrase.copy();
      if (passB === undefined) {
        sendJson(response, 401, { ok: false, code: 'passphrase_required', error: 'Enter your passphrase to continue.' });
        return;
      }
      const consRes = await children.run({ command: 'consent list', vault: home, secrets: [passB] });
      const consents = consRes.code === 0 ? projectMaskedConsents(consRes.json) : undefined;
      if (consents === undefined) {
        sendJson(response, 200, { ok: false, error: consRes.errorLine ?? 'Could not list consent records.' });
        return;
      }
      sendJson(response, 200, { ok: true, profiles, consents });
    } finally {
      keyedRunning = false;
    }
  };

  /** Step 5: add/update a profile (displayName over --fields-stdin, never argv; masked response projection). */
  const stepFiveAddProfile = async (payload: Record<string, unknown>, response: ServerResponse) => {
    const home = requireStepsUnlocked(response);
    if (home === undefined) return;
    passphrase.touch();
    if (keyedRunning || verifyRunning) {
      sendJson(response, 409, { ok: false, code: 'busy', error: 'Another vault operation is already running.' });
      return;
    }
    const kind = typeof payload.profile === 'string' ? payload.profile : '';
    if (!PROFILE_KINDS.has(kind)) {
      sendJson(response, 200, { ok: false, error: 'Choose me, partner, child, or other.' });
      return;
    }
    const displayName = typeof payload.displayName === 'string' ? payload.displayName.trim() : '';
    const passBuf = requirePassphrase(response);
    if (passBuf === undefined) return;
    keyedRunning = true;
    try {
      const res = await children.run({
        command: 'profile add',
        vault: home,
        profile: kind as ProfileKind,
        ...(displayName.length > 0 ? { displayName } : {}),
        secrets: [passBuf],
      });
      if (res.code === 0 && isPlainObject(res.json)) {
        sendJson(response, 200, {
          ok: true,
          result: {
            ok: true,
            profile: typeof res.json.profile === 'string' ? res.json.profile : kind,
            displayNameSet: res.json.displayNameSet === true,
            ts: typeof res.json.ts === 'string' ? res.json.ts : '',
          },
        });
      } else {
        sendJson(response, 200, { ok: false, error: res.errorLine ?? 'Could not save profile.' });
      }
    } finally {
      keyedRunning = false;
    }
  };

  /** Step 5: record consent for partner/child/other (note over --fields-stdin, never argv; masked response projection). */
  const stepFiveRecordConsent = async (payload: Record<string, unknown>, response: ServerResponse) => {
    const home = requireStepsUnlocked(response);
    if (home === undefined) return;
    passphrase.touch();
    if (keyedRunning || verifyRunning) {
      sendJson(response, 409, { ok: false, code: 'busy', error: 'Another vault operation is already running.' });
      return;
    }
    const kind = typeof payload.profile === 'string' ? payload.profile : '';
    const basis = typeof payload.basis === 'string' ? payload.basis : '';
    const note = typeof payload.note === 'string' ? payload.note.trim() : '';
    if (!CONSENT_KINDS.has(kind)) {
      sendJson(response, 200, { ok: false, error: 'Choose partner, child, or other.' });
      return;
    }
    if (!CONSENT_BASES.has(basis)) {
      sendJson(response, 200, { ok: false, error: 'Choose a consent basis.' });
      return;
    }
    if (basis === 'parent-or-guardian' && kind !== 'child') {
      sendJson(response, 200, { ok: false, error: 'The parent-or-guardian basis applies only to a child profile.' });
      return;
    }
    if (basis === 'other' && note.length === 0) {
      sendJson(response, 200, { ok: false, error: 'Describe the consent basis in the note when choosing Other.' });
      return;
    }
    const passBuf = requirePassphrase(response);
    if (passBuf === undefined) return;
    keyedRunning = true;
    try {
      const res = await children.run({
        command: 'consent record',
        vault: home,
        profile: kind as ConsentSubjectKind,
        basis: basis as ConsentBasis,
        ...(note.length > 0 ? { note } : {}),
        secrets: [passBuf],
      });
      if (res.code === 0 && isPlainObject(res.json)) {
        sendJson(response, 200, {
          ok: true,
          result: {
            ok: true,
            profile: typeof res.json.profile === 'string' ? res.json.profile : kind,
            basis: typeof res.json.basis === 'string' ? res.json.basis : basis,
            noteSet: res.json.noteSet === true,
            ts: typeof res.json.ts === 'string' ? res.json.ts : '',
          },
        });
      } else {
        sendJson(response, 200, { ok: false, error: res.errorLine ?? 'Could not record consent.' });
      }
    } finally {
      keyedRunning = false;
    }
  };

  /** Step 5: complete Step 5 (ensuring `me` profile exists, creating it only if verified absent). */
  const stepFiveComplete = async (response: ServerResponse) => {
    const home = requireStepsUnlocked(response);
    if (home === undefined) return;
    passphrase.touch();
    if (keyedRunning || verifyRunning) {
      sendJson(response, 409, { ok: false, code: 'busy', error: 'Another vault operation is already running.' });
      return;
    }
    const passA = requirePassphrase(response);
    if (passA === undefined) return;
    keyedRunning = true;
    try {
      const listRes = await children.run({ command: 'profile list', vault: home, secrets: [passA] });
      const list = listRes.code === 0 ? projectMaskedProfiles(listRes.json) : undefined;
      if (list === undefined) {
        sendJson(response, 200, { ok: false, error: listRes.errorLine ?? 'Could not verify profiles.' });
        return;
      }
      if (!list.some(item => item.profile === 'me')) {
        const passB = passphrase.copy();
        if (passB === undefined) {
          sendJson(response, 401, { ok: false, code: 'passphrase_required', error: 'Enter your passphrase to continue.' });
          return;
        }
        const addRes = await children.run({ command: 'profile add', vault: home, profile: 'me', secrets: [passB] });
        if (addRes.code !== 0) {
          sendJson(response, 200, { ok: false, error: addRes.errorLine ?? 'Could not create the me profile.' });
          return;
        }
      }
      const derived = deriveWizardState(home);
      writeWizardProgress(home, Math.max(derived.progress.completedStep, 5), true, {
        ...(derived.progress.step4Skipped ? { step4Skipped: true } : {}),
        ...(derived.progress.step6Skipped ? { step6Skipped: true } : {}),
      });
      sendJson(response, 200, buildPublicState());
    } finally {
      keyedRunning = false;
    }
  };

  /** Step 6: server-side validation of pasted archive path (no folder browser, A-64 §5). */
  const stepSixCheckPath = (payload: Record<string, unknown>, response: ServerResponse) => {
    const home = requireStepsUnlocked(response);
    if (home === undefined) return;
    passphrase.touch();
    const rawPath = typeof payload.path === 'string' ? payload.path : '';
    const check = checkImportPath(rawPath, home, process.platform);
    sendJson(response, 200, check);
  };

  /** Step 6: start async import job -> 202 { ok: true, jobId } or 409 busy / 401 passphrase_required. */
  const stepSixStartImport = (payload: Record<string, unknown>, response: ServerResponse) => {
    const home = requireStepsUnlocked(response);
    if (home === undefined) return;
    passphrase.touch();
    if (keyedRunning || verifyRunning || isImportActive()) {
      sendJson(response, 409, { ok: false, code: 'busy', error: 'An import or another vault operation is already running.' });
      return;
    }
    const rawPath = typeof payload.path === 'string' ? payload.path : '';
    const checked = checkImportPath(rawPath, home, process.platform);
    if (!checked.ok || checked.path === undefined) {
      sendJson(response, 400, { ok: false, error: checked.error ?? 'Invalid archive path.' });
      return;
    }
    // Reject explicit malformed profile values instead of silently defaulting them to 'me'.
    let rawProfile: string;
    if (payload.profile === undefined || payload.profile === '') {
      rawProfile = 'me';
    } else if (typeof payload.profile === 'string') {
      rawProfile = payload.profile;
    } else {
      sendJson(response, 400, { ok: false, error: 'Choose a valid profile (me, partner, child, or other).' });
      return;
    }
    if (!PROFILE_KINDS.has(rawProfile)) {
      sendJson(response, 400, { ok: false, error: 'Choose a valid profile (me, partner, child, or other).' });
      return;
    }
    const profile = rawProfile as ProfileKind;
    const passBuf = requirePassphrase(response);
    if (passBuf === undefined) return;

    keyedRunning = true;
    let handle: RunningChildHandle;
    try {
      handle = children.start({
        command: 'import',
        vault: home,
        path: checked.path,
        profile,
        secrets: [passBuf],
      });
    } catch (error) {
      passBuf.fill(0);
      keyedRunning = false;
      sendJson(response, 400, { ok: false, error: error instanceof Error ? error.message : 'Could not start import.' });
      return;
    }

    const job: ImportJob = {
      jobId: randomBytes(16).toString('hex'),
      profile,
      startedAt: Date.now(),
      handle,
      state: 'running',
    };
    activeImport = job;

    // Attach single supervised async settlement BEFORE sending 202 so a response write error cannot orphan the child or lock.
    void (async () => {
      try {
        const result = await handle.done;
        if (result.code === 0) {
          // Exit 0 wins over any racing cancel (A-64 §5). Enter non-cancellable finalizing while collecting status.
          job.state = 'finalizing';
          if (isPlainObject(result.json)) job.summary = result.json;
          else job.summaryUnavailable = true;
          try {
            const derived = deriveWizardState(home);
            writeWizardProgress(home, 6, true, {
              ...(derived.progress.step4Skipped ? { step4Skipped: true } : {}),
            });
          } catch { /* best-effort UI progress; never turn a committed import into failed */ }
          job.vaultStatusAvailable = false;
          if (!closing) {
            try {
              const statusRes = await children.run({ command: 'vault status', vault: home });
              if (statusRes.code === 0 && isPlainObject(statusRes.json)) {
                job.vaultStatus = statusRes.json;
                job.vaultStatusAvailable = true;
                const stale = staleCopyWarningFromStatus(statusRes.json);
                if (stale !== undefined) job.staleCopyWarning = stale;
              }
            } catch { /* keep vaultStatusAvailable: false */ }
          }
          job.state = 'succeeded';
        } else if (job.state === 'cancelling') {
          job.state = 'cancelled';
        } else {
          job.state = 'failed';
          job.error = result.errorLine ?? 'Import did not finish.';
        }
      } catch {
        if (job.state !== 'succeeded') {
          job.state = 'failed';
          job.error = 'Import did not finish.';
        }
      } finally {
        job.finishedAt = Date.now();
        keyedRunning = false;
        scheduleCloseIfOrphaned();
      }
    })();

    sendJson(response, 202, { ok: true, jobId: job.jobId, warnings: checked.warnings });
  };

  /** Step 6: idempotent cancel for a specific jobId (stale ID -> 409; non-cancellable once finalizing/terminal). */
  const stepSixCancelImport = (payload: Record<string, unknown>, response: ServerResponse) => {
    const home = requireStepsUnlocked(response);
    if (home === undefined) return;
    passphrase.touch();
    const jobId = typeof payload.jobId === 'string' ? payload.jobId : '';
    if (activeImport === undefined || activeImport.jobId !== jobId) {
      sendJson(response, 409, { ok: false, error: 'No matching import job is running.' });
      return;
    }
    if (activeImport.state === 'running') {
      const targetJob = activeImport;
      targetJob.state = 'cancelling';
      void targetJob.handle.cancel().catch(() => {
        if (targetJob.state === 'cancelling') targetJob.state = 'running';
      });
    }
    sendJson(response, 200, { ok: true, jobId: activeImport.jobId, state: activeImport.state });
  };

  /** Step 6: "I'll do this later" finishes the wizard without running an import (blocked while an import runs). */
  const stepSixSkip = async (response: ServerResponse) => {
    const home = requireStepsUnlocked(response);
    if (home === undefined) return;
    passphrase.touch();
    if (keyedRunning || isImportActive()) {
      sendJson(response, 409, { ok: false, code: 'busy', error: 'Wait for the running import to finish or cancel it first.' });
      return;
    }
    const derived = deriveWizardState(home);
    writeWizardProgress(home, derived.progress.completedStep, true, {
      ...(derived.progress.step4Skipped ? { step4Skipped: true } : {}),
      step6Skipped: true,
    });
    let vaultStatus: unknown = null;
    try {
      const statusRes = await children.run({ command: 'vault status', vault: home });
      if (statusRes.code === 0 && statusRes.json !== undefined) vaultStatus = statusRes.json;
    } catch { /* best-effort status lookup after skip persisted */ }
    sendJson(response, 200, {
      ok: true,
      vaultStatus,
      state: buildPublicState(),
    });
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
      if (method === 'GET' && path === '/api/import/status' && query === '') {
        if (!authenticated(request)) {
          sendText(response, 403, 'not signed in');
          return;
        }
        // Status polls do NOT reset the 15-minute passphrase idle timer (A-64 §5).
        lastActivity = Date.now();
        sendJson(response, 200, formatImportJobStatus());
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
      send(response, 200, entry.type, files.get(entry.file)!, PAGE_HEADERS);
      return;
    }

    if (method !== 'POST') {
      request.resume();
      sendText(response, 404, 'not found');
      return;
    }
    const isTextPost = TEXT_POST_PATHS.has(path);
    const isJsonPost = JSON_POST_PATHS.has(path);
    if ((!isTextPost && !isJsonPost) || query !== '') {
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

    let id: string | undefined;
    let jsonPayload: Record<string, unknown> = {};
    try {
      if (isTextPost) {
        id = pageIdFromBytes(body);
      } else {
        const parsed = JSON.parse(body.toString('utf8')) as unknown;
        if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
          jsonPayload = parsed as Record<string, unknown>;
          if (typeof jsonPayload.pageId === 'string' && PAGE_ID.test(jsonPayload.pageId)) {
            id = jsonPayload.pageId;
          }
        }
      }
    } catch {
      id = undefined;
    } finally {
      body.fill(0);
    }

    if (id === undefined) {
      sendText(response, 400, 'no page id');
      return;
    }
    const page = pages.get(id);
    if (page?.closed === true) {
      sendText(response, 410, 'this page was closed');
      return;
    }
    if (page === undefined && pages.size >= MAX_PAGE_INSTANCES) {
      sendText(response, 429, 'too many page loads; run backthought wizard again');
      return;
    }
    if (path === '/api/close') {
      pages.set(id, { closed: true, seen: Date.now() });
      passphrase.wipe();
      wipePendingRecovery();
      send(response, 204, 'text/plain; charset=utf-8', '');
      if (!livePageSeen() && !children.hasProtectedRunning) {
        closeTimer ??= setTimeout(closeIfNoLivePage, closeGraceMs);
      }
      return;
    }
    pages.set(id, { closed: false, seen: Date.now() });
    if (closeTimer !== undefined) {
      clearTimeout(closeTimer);
      closeTimer = undefined;
    }
    lastActivity = Date.now();

    switch (path) {
      case '/api/heartbeat':
        send(response, 204, 'text/plain; charset=utf-8', '');
        return;
      case '/api/state':
        sendJson(response, 200, buildPublicState());
        return;
      case '/api/unlock':
        await handleUnlock(jsonPayload, response);
        return;
      case '/api/step/1':
        await stepOne(response);
        return;
      case '/api/step/2/check':
        stepTwoCheck(jsonPayload, response);
        return;
      case '/api/step/2':
        stepTwoSave(jsonPayload, response);
        return;
      case '/api/step/3/init':
        await stepThreeInit(jsonPayload, response);
        return;
      case '/api/step/3/confirm-groups':
        stepThreeConfirmGroups(jsonPayload, response);
        return;
      case '/api/step/3/verify-recovery':
        await stepThreeVerifyRecovery(jsonPayload, response);
        return;
      case '/api/step/3/rekey':
        await stepThreeRekey(jsonPayload, response);
        return;
      case '/api/step/4/status':
        await stepFourStatus(response);
        return;
      case '/api/step/4/check-target':
        await stepFourCheckTarget(jsonPayload, response);
        return;
      case '/api/step/4/init':
        await stepFourInit(jsonPayload, response);
        return;
      case '/api/step/4/schedule':
        await stepFourSchedule(jsonPayload, response);
        return;
      case '/api/step/4/skip':
        stepFourSkip(response);
        return;
      case '/api/step/5/list':
        await stepFiveList(response);
        return;
      case '/api/step/5/profile':
        await stepFiveAddProfile(jsonPayload, response);
        return;
      case '/api/step/5/consent':
        await stepFiveRecordConsent(jsonPayload, response);
        return;
      case '/api/step/5/complete':
        await stepFiveComplete(response);
        return;
      case '/api/step/6/check-path':
        stepSixCheckPath(jsonPayload, response);
        return;
      case '/api/import':
        stepSixStartImport(jsonPayload, response);
        return;
      case '/api/import/cancel':
        stepSixCancelImport(jsonPayload, response);
        return;
      case '/api/step/6/skip':
        await stepSixSkip(response);
        return;
      default:
        sendText(response, 404, 'not found');
    }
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
  const onExit = () => {
    passphrase.wipe();
    wipePendingRecovery();
    void children.killAll(true, false);
  };

  async function stop(reason: CloseReason): Promise<CloseReason> {
    if (closing) return closed;
    closing = true;
    passphrase.wipe();
    wipePendingRecovery();
    const disconnectOnly = reason === 'closed' || reason === 'heartbeat';
    const stoppingChildren = children.killAll(false, disconnectOnly);
    clearTimeout(closeTimer);
    clearTimeout(wallTimer);
    clearInterval(beatTimer);
    server.close();
    server.closeAllConnections();
    await stoppingChildren;
    if (disconnectOnly && children.hasProtectedRunning) {
      while (children.running > 0) {
        await new Promise<void>(done => { setTimeout(done, 50); });
      }
    } else {
      const deadline = Date.now() + CHILD_STOP_WAIT_MS;
      while (children.running > 0 && Date.now() < deadline) {
        await new Promise<void>(done => { setTimeout(done, 25); });
      }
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
