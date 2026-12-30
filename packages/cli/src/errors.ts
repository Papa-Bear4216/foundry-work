/**
 * Error mapping for the `foundry` command line (design 4.6).
 *
 * Every failure becomes ONE stderr line `foundry: <short message> [<CODE>]`. The message comes from the tables below,
 * never from `error.message`: a library message could quote input, and a secret must never reach any output.
 */

/** A failure raised by the command line itself. `exit` 1 means usage error, 2 means typed failure. */
export class CliError extends Error {
  readonly code: string;
  readonly exit: 1 | 2;

  constructor(code: string, message: string, exit: 1 | 2 = 2) {
    super(message);
    this.name = 'CliError';
    this.code = code;
    this.exit = exit;
  }
}

export const usage = (message: string): CliError => new CliError('USAGE', message, 1);

const VAULT_MESSAGES: Readonly<Record<string, string>> = {
  AUTH: 'the passphrase or recovery key is wrong, or the keyring is damaged',
  MAC: 'the keyring failed its integrity check, or the credential is wrong',
  KEY: 'a key is missing or does not belong to this vault',
  KDF: 'the keyring uses key-derivation settings this version does not accept',
  ERASED: 'the vault holds records whose keys were erased',
  VERSION: 'the vault uses a format version this program does not know',
  INVENTORY: 'the vault folder holds unexpected or missing files',
  CHAIN: 'the vault segment chain is broken',
  SIGNATURE: 'a vault manifest signature is invalid',
  HEAD: 'the vault head file does not match the segments',
  ANCHOR: 'the vault does not match the expected anchor',
  FILE: 'a vault file is damaged',
  FILE_SIZE: 'a vault file has the wrong size',
  FILE_HASH: 'a vault file has the wrong checksum',
  SEQUENCE: 'the vault event sequence is broken',
  LENGTH: 'a vault record is truncated or too long',
  SCHEMA: 'a vault file does not have the expected structure',
  CANONICAL: 'a vault file is not in canonical form',
};

const INDEX_MESSAGES: Readonly<Record<string, string>> = {
  ADDON: 'the encrypted index engine could not be loaded',
  KEY: 'the index key does not match the vault keyring; run `backthought index rebuild`',
  FORMAT: 'the index files are damaged; run `backthought index rebuild`',
  CONFIG: 'the index folder belongs to another vault or uses another setting',
  EXTENSION: 'the index engine lacks a required extension',
  PLAIN_POLICY: 'an unencrypted index is not allowed here',
  PROJECTION: 'the index cannot be brought up to date; run `backthought index rebuild`',
  // R34-1: fixed text; a rebuild would meet the same refusal, so it never suggests one.
  KEYRING_OLDER: 'the vault keyring is older than the one this index last saw (a restored backup?); restore your current keyring and try again',
};

const ARCHIVE_MESSAGES: Readonly<Record<string, string>> = {
  EMPTY_ARCHIVE_DIR: 'the folder holds no .zip archive',
  INVALID_MULTIPART: 'the archive parts do not form one complete export set',
  PATH_TRAVERSAL: 'the archive holds an unsafe entry path',
  ENCRYPTED_ENTRY: 'the archive holds an encrypted entry, which is not supported',
  UNSUPPORTED_COMPRESSION: 'the archive uses a compression method that is not supported',
  ENTRY_BOMB: 'an archive entry expands beyond the safety limit',
  DUPLICATE_ENTRY: 'the archive holds the same entry twice',
};

const PROFILE_MESSAGES: Readonly<Record<string, string>> = {
  INVALID_PROFILE: 'profile must be one of the generic identifiers: me, partner, child or other',
  INVALID_DISPLAY_NAME: 'display name must be nonempty well-formed UTF-8 (at most 128 bytes, no control characters)',
  INVALID_COLLECTION: 'collection name must start with its profile and a slash (for example me/holidays), and must not be reserved or use unsafe path segments',
  INVALID_SOURCE: 'source identifier is invalid or produces an oversized collection name',
  INVALID_CONSENT_BASIS: 'consent basis must be one of: exported-by-them, parent-or-guardian, shared-conversation or other',
  CONSENT_NOT_APPLICABLE: 'profile "me" is the vault owner and does not need a consent note',
  CONSENT_REQUIRED: 'consent must be recorded for this profile before importing; run `backthought consent record`',
  INVALID_CONSENT_NOTE: 'consent note must be nonempty well-formed UTF-8 (at most 2048 bytes, no control characters); basis "other" needs a --note',
  INVALID_SENSITIVITY: 'sensitivity tier must be one of: public, personal, private, secret, clinical or child',
  INVALID_SENSITIVITY_RULE: 'user sensitivity rule is invalid',
  PRE_PROFILE_VAULT: 'this vault holds items from before profiles existed; create a new BackThought folder and import again',
};

const IMPORT_MESSAGES: Readonly<Record<string, string>> = {
  BUSY: 'another import is already running on this vault writer',
  INVALID_PROFILE: 'profile must be one of the generic identifiers: me, partner, child or other',
  RESOLVER_MODIFIED_ITEM: 'an item changed while it was classified; nothing more was imported',
};

/** P-3 second copy, export and reminders. Fixed texts: the drive path is never echoed. */
const SECOND_COPY_MESSAGES: Readonly<Record<string, string>> = {
  FILESYSTEM_UNSUPPORTED: 'the drive uses FAT32 (or another FAT file system), which cannot hold a second copy; reformat it as exFAT, NTFS or ext4',
  WRITE_PROTECTED: 'the drive is write-protected; switch the write-protect off for the session, then switch it on again',
  ROLLBACK_DETECTED: 'STOP: the second copy is older than the last seal recorded for it, or newer than this vault (a rolled-back or swapped drive); nothing was changed',
  TAMPER_DETECTED: 'STOP: the second copy and this vault hold different chains; nothing was changed',
  VAULT_MISMATCH: 'the folder holds a copy of a different vault',
  NOT_A_COPY: 'the folder is not a second copy of a vault; run `backthought vault copy init <folder>` first',
  TARGET_NOT_EMPTY: 'the folder is not empty and is not a second copy of this vault',
  TARGET_UNSUITABLE: 'the folder cannot hold a second copy (a drive root, or inside or around the vault)',
  COPY_BUSY: 'another program is writing to the second copy',
  COPY_VERIFY_FAILED: 'the second copy failed its keyless check; nothing was changed',
  WORKING_VAULT_DAMAGED: 'this vault failed its check while it was copied; run `backthought vault verify`',
  OUTPUT_EXISTS: 'the output file already exists; choose a new file name',
  REGISTER: 'the second-copy register in the BackThought folder is damaged',
  COPY_UNKNOWN: 'no registered second copy matches; run `backthought vault copy init <folder>`, or give --copy <label>',
  COPY_AMBIGUOUS: 'more than one second copy is registered; give --copy <label>',
  INVALID_LABEL: 'the label must be 1 to 32 letters, digits, dots, dashes or underscores, and new',
  INVALID_CADENCE: 'the cadence must be daily, weekly, monthly or manual',
  SCHEDULER_UNSUPPORTED: 'reminders can be scheduled on Windows and Linux only',
  SCHEDULER_FAILED: 'the scheduler did not accept the reminder',
  COPY_MISMATCH: 'the folder holds a different second copy than the one selected (its copy id differs); give --copy <label>, '
    + 'or take it over with `backthought vault copy init <folder> --adopt`',
  ISO_TOO_MANY_EXTENTS: 'a vault file is too large for the disc image (more than 100 sections of 4 GiB)',
  OUTPUT_UNSUITABLE: 'the output file cannot go inside the vault or the second copy; choose a folder outside both',
  KEYRING_INVALID: 'the keyring is damaged or belongs to another vault, so it was not put on the image; nothing was written',
  COPY_UNVERIFIABLE: 'the second copy cannot be compared with a seal recorded on this device (no readable register, no '
    + 'matching record, or never sealed); check it with --anchor <compact anchor>',
};

/** Fixed texts for a second-copy error with one particular fixed reason (`code:reason`), in place of the code's text. */
const SECOND_COPY_REASON_MESSAGES: Readonly<Record<string, string>> = {
  'COPY_MISMATCH:adopt-again': 'an unfinished `copy init --adopt` of this folder was found, and the folder has no copy id '
    + 'that ties it to that run; to finish the takeover, run `backthought vault copy init <folder> --adopt` again',
  'TARGET_NOT_EMPTY:pending-identity': 'the folder holds a COPY.json.pending file that no unfinished `copy init` on this '
    + 'device wrote; it was left in place: check what it is, delete it by hand if it is not needed, then run the command again',
  // R6 item 3 / A-45: true for a session that stopped after its recovery removed unfinished folders, and for a
  // `copy init` that stopped under the drive lock after this device wrote its init intent and register.
  'COPY_VERIFY_FAILED:CHANGED': 'the second copy changed after it was checked (another program or session used it in '
    + 'between), so the command stopped before it wrote any new copy data to it (unfinished folders left by an '
    + 'interrupted session may already have been removed); run the command again',
  'COPY_UNVERIFIABLE:needs-replay': 'the second-copy register on this device may be behind the vault\'s events, so its '
    + 'recorded seal cannot be trusted for this check; run `backthought vault seal <folder>` (it rebuilds the register '
    + 'first), or check the copy with --anchor <compact anchor>',
};

/** A-49 (P-2b): the fixed label of the import line that counts items refused because they were redacted earlier. */
export const IMPORT_REFUSED_REDACTED_TEXT = 'Refused because an identical item was redacted earlier';

/** P-2a (A-48): ERASE_NOT_ALLOWED, one fixed text per fixed reason (the target is never echoed). */
export const ERASE_REFUSALS: Readonly<Record<string, string>> = {
  'owner-profile': 'profile "me" is the vault owner and cannot be erased; every erasure record is kept under it',
  'unknown-target': 'nothing to erase: the vault holds no such profile or collection, and no erasure of it',
};

/** P-2b (A-49): REDACT_NOT_ALLOWED, one fixed text per fixed reason. A refused batch writes nothing. */
export const REDACT_REFUSALS: Readonly<Record<string, string>> = {
  'unknown-seq': 'nothing to redact: the vault holds no event with that sequence number; nothing was changed',
  'withdrawal-event': 'an erasure, consent withdrawal or redaction record cannot be redacted (that could undo it); '
    + 'nothing was changed',
  'key-destroyed': 'that item is already erased (its key is destroyed); nothing was changed',
  'subject-not-erased': 'a consent record or a custom collection name can be redacted only after its profile or '
    + 'collection is erased; nothing was changed',
  'not-redactable': 'only an imported item, or the consent record or custom collection name of an erased profile or '
    + 'collection, can be redacted; nothing was changed',
  'recovery-needed': 'the vault has an interrupted earlier write that must be finished before a redaction can be '
    + 'checked (run `backthought profile list` once, then redact again); nothing was changed',
};

/**
 * P-2b (A-49): the fixed limits of a redaction (Architecture 5.7 "Erase one item" and "Tombstones"), printed after
 * every `foundry redact` and given as the `limits` field of its `--json`.
 */
export const REDACT_LIMITS: readonly string[] = [
  'Limits of this redaction:',
  '1. The item is hidden now and removed from the index. The encrypted original stays readable in the working vault'
    + ' until `backthought vault rekey <collection>` copies the rest of its collection to a new key and destroys the old key,'
    + ' and on each second copy until that copy\'s next `backthought vault seal` after the rekey. Items of that collection'
    + ' with the same bytes are not copied either. The ciphertext stays on disk; only the key is destroyed.'
    + ' `backthought vault rekey --all` keeps the old key.',
  '2. The redaction keeps a keyed fingerprint (tombstone) of the original bytes, so the same bytes are refused at every'
    + ' later import, under any file name or collection. The trade: the vault\'s owner can later confirm that a given'
    + ' file was once redacted.',
  '3. Items with exactly the same bytes anywhere in the vault are hidden too (a tombstone matches bytes, not paths).',
];

/**
 * R31-10 (A-49): the fixed limits of a redaction whose targets are only consent records or collection bindings. Their
 * redaction carries no tombstone, so it promises no refusal of bytes at a later import.
 */
export const REDACT_RECORD_LIMITS: readonly string[] = [
  'Limits of this redaction:',
  '1. The record is hidden now: it is gone from the replayed profile state, the consent listings and the collection'
    + ' list, and the index was rebuilt. The encrypted record stays in the vault, and in every second copy: it is under'
    + ' the owner\'s system key, which no rekey destroys.',
  '2. A consent record or a collection name has no bytes to match: this redaction refuses nothing at a later import.',
];

/** R31-10: the extra line when one batch redacts items AND consent records or bindings (after `REDACT_LIMITS`). */
export const REDACT_MIXED_LIMIT = '4. The consent records and collection names in this batch carry no tombstone: for'
  + ' them nothing is refused at a later import; their encrypted records stay in the vault (under the owner\'s system key,'
  + ' which no rekey destroys).';

/** R31-10: the limits for a batch, by its target kinds: item text only for items, record text only for records. */
export function redactLimitsFor(targets: readonly ('item' | 'record')[]): readonly string[] {
  const items = targets.includes('item');
  const records = targets.includes('record');
  if (!items) return REDACT_RECORD_LIMITS;
  return records ? [...REDACT_LIMITS, REDACT_MIXED_LIMIT] : REDACT_LIMITS;
}

/** P-2a: ERASED outside an import (an erased profile or collection cannot be added or written to again). */
const ERASED_TARGET_MESSAGE = 'this profile or collection was erased; it cannot be added again';

/**
 * P-2a (A-48): Architecture 5.7 limits 1 to 3, shown after every `profile erase` and `collection erase` (fixed text).
 */
export const ERASE_LIMITS: readonly string[] = [
  'Limits of this erasure:',
  '1. Erasure is only as complete as the destruction of every copy of the key. An old keyring on a forgotten backup,'
    + ' or burned to write-once media, keeps the data readable to anyone who also has the passphrase or recovery key.'
    + ' Copies BackThought did not make are invisible to it: file-history and shadow-copy features of the operating system,'
    + ' and the version history of a cloud-sync folder.',
  '2. Flash storage may retain old blocks of an overwritten keyring. Someone with the passphrase and forensic tools is'
    + ' not ruled out. Erasure removes the data from the product\'s reach; it is not a forensic guarantee.',
  '3. Ciphertext of erased data stays in sealed segments forever. Its size and the fact that it existed remain visible.',
];

/** P-2a (A-48 limit a): one fixed sentence, shown with the limits. */
/** R26-7: the fixed disclosure sentence of an erase (plain output, and the `disclosure` field of `--json`). */
export const ERASE_CONSENT_NOTE = 'Consent records and their notes, and the names of custom collections, stay under '
  + 'the owner\'s (me) system key; this erasure does not remove them. After it, `backthought redact <event>` hides them; '
  + 'their encrypted records stay in the vault: no rekey removes them (a collection rekey never touches the system key).';

const RECOVERY_FORMAT = new Set([
  'Invalid recovery key format.', 'Recovery key checksum mismatch.', 'Invalid recovery key padding.',
]);

export interface MappedError {
  code: string;
  message: string;
  exit: 1 | 2;
}

function named(error: unknown, name: string): error is { code: string; name: string } {
  return error instanceof Error && error.name === name && typeof (error as { code?: unknown }).code === 'string';
}

/** True for the plain errors `decodeRecoveryKey` throws for a badly formatted recovery key. */
export function isRecoveryFormatError(error: unknown): boolean {
  return error instanceof Error && error.name === 'Error' && RECOVERY_FORMAT.has(error.message);
}

/** Map any thrown value to one short line. Never reads `error.message` into the output. */
export function mapError(
  error: unknown, context: { erasedInImport?: boolean; erasedTarget?: boolean } = {},
): MappedError {
  if (error instanceof CliError) return { code: error.code, message: error.message, exit: error.exit };
  if (named(error, 'VaultFormatError')) {
    if (error.code === 'ERASED' && context.erasedInImport) {
      return { code: 'ERASED', message: 'a collection in this archive was erased; it is not imported again', exit: 2 };
    }
    if (error.code === 'ERASED' && context.erasedTarget) return { code: 'ERASED', message: ERASED_TARGET_MESSAGE, exit: 2 };
    if (error.code === 'ERASE_NOT_ALLOWED') {
      const reason = (error as { reason?: unknown }).reason;
      return {
        code: error.code,
        message: (typeof reason === 'string' ? ERASE_REFUSALS[reason] : undefined) ?? 'this erasure is not allowed',
        exit: 2,
      };
    }
    return { code: error.code, message: VAULT_MESSAGES[error.code] ?? 'the vault reported an error', exit: 2 };
  }
  if (named(error, 'RedactNotAllowedError')) {
    const reason = (error as { reason?: unknown }).reason;
    return {
      code: 'REDACT_NOT_ALLOWED',
      message: (typeof reason === 'string' ? REDACT_REFUSALS[reason] : undefined) ?? 'this redaction is not allowed',
      exit: 2,
    };
  }
  if (named(error, 'IndexError') || named(error, 'OutdatedSchemaError')) {
    return { code: error.code, message: INDEX_MESSAGES[error.code] ?? 'the index reported an error', exit: 2 };
  }
  if (named(error, 'ArchiveError')) {
    return { code: error.code, message: ARCHIVE_MESSAGES[error.code] ?? 'the archive is damaged or not supported', exit: 2 };
  }
  if (named(error, 'ProfileError')) {
    return { code: error.code, message: PROFILE_MESSAGES[error.code] ?? 'profile or consent validation failed', exit: 2 };
  }
  if (named(error, 'ImportError')) {
    return { code: error.code, message: IMPORT_MESSAGES[error.code] ?? 'the import reported an error', exit: 2 };
  }
  if (named(error, 'SecondCopyError')) {
    // The reason is a fixed code (for example the vault check code); it never carries input text.
    const reason = (error as { reason?: unknown }).reason;
    const detail = error.code === 'COPY_VERIFY_FAILED' || error.code === 'WORKING_VAULT_DAMAGED'
      ? (typeof reason === 'string' && /^[A-Z_]{1,32}$/u.test(reason) ? ` (${reason})` : '')
      : '';
    const text = (typeof reason === 'string' ? SECOND_COPY_REASON_MESSAGES[`${error.code}:${reason}`] : undefined)
      ?? SECOND_COPY_MESSAGES[error.code] ?? 'the second-copy step failed';
    return { code: error.code, message: text + detail, exit: 2 };
  }
  if (isRecoveryFormatError(error)) {
    return { code: 'RECOVERY_KEY_FORMAT', message: 'the recovery key is not in the expected format', exit: 2 };
  }
  const errno = (error as { code?: unknown } | null)?.code;
  if (typeof errno === 'string' && /^E[A-Z0-9]+$/u.test(errno)) {
    return { code: 'IO', message: `a file operation failed (${errno})`, exit: 2 };
  }
  return { code: 'INTERNAL', message: 'an unexpected internal error occurred; run again with --debug for details', exit: 2 };
}

/** The one stderr line for a mapped error. Fixed guidance texts go into the same line, before the code. */
export function errorLine(mapped: MappedError, guidance: readonly string[] = []): string {
  return `backthought: ${[mapped.message, ...guidance].join('; ')} [${mapped.code}]\n`;
}

/**
 * `--debug` text: the error's name, code and stack, with every given secret removed. A redaction pass runs even
 * though library messages carry codes only, so a future message that quotes input still cannot leak a secret.
 */
export function debugText(error: unknown, secrets: readonly string[]): string {
  let text = error instanceof Error ? (error.stack ?? `${error.name}: ${error.message}`) : `non-error value of type ${typeof error}`;
  for (const secret of secrets) {
    if (!secret) continue;
    text = text.split(secret).join('[REDACTED]');
    for (const line of secret.split(/\r?\n/u)) if (line.length >= 4) text = text.split(line).join('[REDACTED]');
  }
  return `backthought: debug: ${text}\n`;
}
