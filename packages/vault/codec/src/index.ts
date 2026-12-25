export { VaultFormatError, sha256 } from './bytes.ts';
export type { ErrorCode } from './bytes.ts';
export { FRAME_BYTES, decodeRecord, decryptRecord, encodeRecord, scanRecords } from './record.ts';
export type { RecordFields } from './record.ts';
export { GENESIS_HASH, decodeManifest, decodeVaultMetadata, encodeManifest, signingPublicKey, verifySegment } from './manifest.ts';
export type { ChainPosition, Manifest, ManifestFile } from './manifest.ts';
export {
  blobId, collectionIdKey, compareKeyrings, createUnlockSession, decodeKeyring, encodeKeyring, isIndexOnlyKeyring,
  snapshotCredential, tombstoneKey,
  UnlockSession,
} from './keyring.ts';
export type { KdfParallelism, KeyringComparison, Unlock, VaultCredential } from './keyring.ts';
export {
  changePassphrase, create, rekeyAll, resetPassphrase, unlockByPassphrase, unlockByRecovery, unlockVault,
} from './keys.ts';
export type { RekeyHandoff } from './keys.ts';
export { assumeLockHeld, heldLockNames, LOCK_RANKS, LockOrderError, rankedLock } from './lock-order.ts';
export type { LockName } from './lock-order.ts';
export { decodeRecoveryKey } from './recovery.ts';
export { guardSecretInput, readSecretFromFd } from './secret-input.ts';
export { createVault, initializeVault, VaultWriter } from './vault-writer.ts';
export type { VaultAppend, VaultAppendResult, VaultCrashPoint, VaultWriterOptions } from './vault-writer.ts';
export { readVaultRecord, verifyVault, verifyVaultDeep } from './vault-reader.ts';
export type { VaultRecordLocation } from './vault-reader.ts';
export { vaultNeedsRecovery } from './vault-directory.ts';
export type { VaultAnchor, VerifyOptions } from './vault-directory.ts';
export type { UnlockedKeyring } from './record-file.ts';
export { checkSigningKey, openVaultReplay } from './vault-replay.ts';
export type {
  CaptureOptions, CopyReadReport, ReplayLocation, ReplayOptions, SecondCopyCapture, SecondCopyRead, VaultReplayItem,
} from './vault-replay.ts';
export { retireIndexKey, stageIndexKey, writeIndexKeyring } from './index-keys.ts';
export { insideCopy } from './copy-path.ts';
// P-4a fix r2 (m5): the bounded VAULT.json read, for an index rebuild that reads a second copy in place.
export { metadata as readVaultMetadata } from './vault-directory.ts';
export {
  assertErasable, beginCollectionRekey, collectionGenerations, collectionKeyId, destroyErasureKeys, ensureCollectionKeys,
  EraseNotAllowedError, erasureEventKeyId, erasureKeyIds, finishCollectionRekey, OWNER_PROFILE_LABEL, SYSTEM_COLLECTION_NAME,
} from './collection-keys.ts';
export type {
  BeginCollectionRekeyResult, CollectionGenerations, DestroyErasureKeysResult, EnsureCollectionKeysResult, EraseRefusal,
  ErasedTargets, ErasureTarget, FinishCollectionRekeyResult,
} from './collection-keys.ts';
// P-3 (second copy, anchor, ISO export, reminders) is the separate entry `vault/second-copy` (second-copy-index.ts),
// so commands without a second copy load none of it (R18-8 D2).
