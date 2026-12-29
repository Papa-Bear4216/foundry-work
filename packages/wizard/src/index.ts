/** The loopback wizard (ROADMAP P-5). The `foundry wizard` command in `packages/cli` starts it. */
export { startWizard, DEFAULT_CLOSE_GRACE_MS, DEFAULT_HEARTBEAT_TIMEOUT_MS } from './server.ts';
export type { CloseReason, WizardHandle, WizardOptions } from './server.ts';
export { ChildRunner, childArguments, validateSecretString, WIZARD_COMMANDS } from './child.ts';
export type { ChildRequest, ChildResult, WizardCommand } from './child.ts';
export { PassphraseHolder, DEFAULT_IDLE_WIPE_MS } from './passphrase.ts';
export { openBrowser, openerCommand } from './open.ts';
export { detectCloudSync, cloudSyncWarningText } from './cloud-sync.ts';
export type { CloudSyncProvider } from './cloud-sync.ts';
export {
  defaultHomePath, HOME_POINTER_ERROR_CODE, HOME_POINTER_ERROR_MESSAGE, HomePointerError, inspectHomePointer,
  normalizeCandidateHomePath, pointerPath, readHomePointer, validateHomePath, writeHomePointer,
} from './pointer.ts';
export type { PointerInspection } from './pointer.ts';
export {
  cleanWizardTempFiles, deriveWizardState, readSettings, readWizardProgress, SETTINGS_FILE, WIZARD_STATE_FILE,
  WIZARD_TEMP_PATTERN, writeSettings, writeWizardProgress,
} from './state.ts';
export type { DerivedWizardState, FoundrySettings, HardwareTier, WizardProgress } from './state.ts';
