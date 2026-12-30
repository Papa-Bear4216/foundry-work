/**
 * Command table and argument parsing (design 4.2, 4.3, 4.4; P-1 profile/consent/collection commands).
 *
 * Order: a loose parse finds the command words, `guardSecretInput` runs on the tokens and the environment, and only
 * then the strict parse runs. Usage errors never quote argv text (an argument could be a mistyped secret).
 */
import { parseArgs } from 'node:util';
import type { ParseArgsOptionConfig } from 'node:util';
import { guardSecretInput } from 'vault';
import { CliError, ERASE_REFUSALS, usage } from './errors.ts';

export type CommandName =
  | 'init'
  | 'import'
  | 'search'
  | 'vault verify'
  | 'vault verify-recovery'
  | 'index rebuild'
  | 'vault reset-passphrase'
  | 'vault rekey'
  | 'profile add'
  | 'profile list'
  | 'consent record'
  | 'consent list'
  | 'collection prompt-policy'
  | 'collection list'
  // P-2a: erase a profile or one collection by key destruction (Architecture 5.7, A-48).
  | 'profile erase'
  | 'collection erase'
  | 'erase status'
  // P-2b: erase one item (or an erased subject's consent record or binding) by redaction (Architecture 5.7, A-49).
  | 'redact'
  | 'redact status'
  | 'redact candidates'
  // P-3: Mode B second copy, write-once export and reminders (Architecture 8.1, A-44).
  | 'vault copy init'
  | 'vault copy check-target'
  | 'vault seal'
  | 'vault drill'
  | 'vault restore'
  | 'vault session'
  | 'vault status'
  | 'vault reminder'
  | 'vault export-iso'
  | 'vault verify-copy'
  | 'vault schedule set'
  | 'vault schedule status'
  | 'vault schedule remove';

/** Commands with second-copy operands and the related status, export and scheduling commands. */
export const SECOND_COPY_COMMANDS: readonly CommandName[] = [
  'vault copy init', 'vault copy check-target', 'vault seal', 'vault session', 'vault drill', 'vault restore', 'vault status', 'vault reminder', 'vault export-iso',
  'vault verify-copy', 'vault schedule set', 'vault schedule status', 'vault schedule remove',
];

/** Seconds (design 4.8). */
export const DEFAULT_TIMEOUTS: Readonly<Record<CommandName, number>> = {
  'init': 120,
  'vault reset-passphrase': 120,
  // P-2c1b: a rekey ends with a full index rebuild, so it gets the rebuild's limit.
  'vault rekey': 21600,
  'search': 120,
  'profile add': 120,
  'profile list': 120,
  'consent record': 120,
  'consent list': 120,
  'collection prompt-policy': 120,
  'collection list': 120,
  // An erasure ends with a full index rebuild (step 3), so it gets the rebuild's limit.
  'profile erase': 21600,
  'collection erase': 21600,
  'erase status': 120,
  // A redaction ends with a full index rebuild (step 3); its status reads the events and the original once.
  'redact': 21600,
  'redact status': 3600,
  // Reads the events only (no stored item).
  'redact candidates': 120,
  'vault verify': 3600,
  'vault verify-recovery': 120,
  'import': 21600,
  'index rebuild': 21600,
  'vault copy init': 600,
  'vault copy check-target': 120,
  'vault status': 120,
  'vault schedule set': 120,
  'vault schedule status': 120,
  'vault schedule remove': 120,
  'vault reminder': 3600,
  'vault seal': 21600,
  'vault drill': 86400,
  'vault restore': 86400,
  'vault session': 21600,
  'vault export-iso': 21600,
  'vault verify-copy': 3600,
};

export const MAX_TIMEOUT_SECONDS = 604800;

interface CommandSpec {
  words: number;
  /**
   * `subject`: `erase status` takes a profile or a `<profile>/<name>` collection. `seqs`: `redact` takes one or more
   * event sequence numbers; `seq`: `redact status` takes one.
   */
  positional?: 'path' | 'query' | 'profile' | 'collection' | 'target' | 'output' | 'subject' | 'seqs' | 'seq';
  options: readonly string[];
  keyed: boolean;
}

const COMMON = ['vault', 'timeout', 'debug', 'help'] as const;
const CREDENTIAL = ['passphrase-stdin', 'recovery-key-stdin'] as const;
const FILTERS = ['from', 'until', 'source', 'profile', 'collection', 'tier', 'limit'] as const;
const P1_STRING_OPTIONS = ['display-name', 'basis', 'note', 'child-prompts'] as const;
const P3_STRING_OPTIONS = ['label', 'copy', 'anchor-svg', 'cadence', 'anchor'] as const;
const P3_BOOLEAN_OPTIONS = ['qr-invert', 'include-keyring-irreversible', 'verify', 'adopt'] as const;
const P2A_STRING_OPTIONS = ['confirm'] as const;
/** P-5 (A-59): `backthought wizard --no-browser`. */
const TOOL_BOOLEAN_OPTIONS = ['no-browser'] as const;

/**
 * P-5 (A-59): commands outside the vault command table. They take no Foundry home lock, run no worker and read no
 * secret: `check` reads OS facts only; `wizard` serves the loopback setup page and runs every keyed step as a child.
 */
export type ToolName = 'check' | 'wizard';
const TOOLS: Readonly<Record<ToolName, readonly string[]>> = {
  check: ['vault', 'debug', 'help', 'json'],
  wizard: ['vault', 'timeout', 'debug', 'help', 'no-browser'],
};
/** Seconds: the wall-clock limit of `backthought wizard` (a first import alone may take 21600 s). */
export const WIZARD_TIMEOUT_SECONDS = 86400;

export function isTool(name: string | undefined): name is ToolName {
  return name === 'check' || name === 'wizard';
}

const COMMANDS: Readonly<Record<CommandName, CommandSpec>> = {
  'init': { words: 1, options: [...COMMON, 'passphrase-stdin', 'json'], keyed: false },
  'import': { words: 1, positional: 'path', options: [...COMMON, ...CREDENTIAL, 'json', 'profile', 'collection'], keyed: true },
  'search': { words: 1, positional: 'query', options: [...COMMON, ...CREDENTIAL, 'json', ...FILTERS], keyed: true },
  'vault verify': { words: 2, options: [...COMMON, 'json'], keyed: false },
  // P-5b (W4, A-62): read-only recovery key check (0 KDF, recovery key only, never writes).
  'vault verify-recovery': { words: 2, options: [...COMMON, 'recovery-key-stdin', 'json'], keyed: false },
  'index rebuild': { words: 2, options: [...COMMON, ...CREDENTIAL, 'json'], keyed: true },
  'vault reset-passphrase': { words: 2, options: [...COMMON, ...CREDENTIAL], keyed: false },
  // Keyed:false so both stdin flags are legal (current credential then new passphrase, like reset-passphrase).
  'vault rekey': { words: 2, options: [...COMMON, ...CREDENTIAL, 'json', 'all'], keyed: false },
  'profile add': { words: 2, positional: 'profile', options: [...COMMON, ...CREDENTIAL, 'json', 'display-name', 'fields-stdin'], keyed: true },
  'profile list': { words: 2, options: [...COMMON, ...CREDENTIAL, 'json', 'reveal'], keyed: true },
  'consent record': { words: 2, positional: 'profile', options: [...COMMON, ...CREDENTIAL, 'json', 'basis', 'note', 'fields-stdin'], keyed: true },
  'consent list': { words: 2, options: [...COMMON, ...CREDENTIAL, 'json', 'reveal'], keyed: true },
  'collection prompt-policy': { words: 2, positional: 'collection', options: [...COMMON, ...CREDENTIAL, 'json', 'child-prompts'], keyed: true },
  'collection list': { words: 2, options: [...COMMON, ...CREDENTIAL, 'json', 'reveal'], keyed: true },
  'profile erase': { words: 2, positional: 'profile', options: [...COMMON, ...CREDENTIAL, 'json', 'confirm'], keyed: true },
  'collection erase': { words: 2, positional: 'collection', options: [...COMMON, ...CREDENTIAL, 'json', 'confirm'], keyed: true },
  // Keyed: the erasure event and the profile labels are encrypted (A-48).
  'erase status': { words: 2, positional: 'subject', options: [...COMMON, ...CREDENTIAL, 'json'], keyed: true },
  // Keyed: the events are encrypted, and a redaction reads the original to compute its tombstone (A-49).
  'redact': { words: 1, positional: 'seqs', options: [...COMMON, ...CREDENTIAL, 'json', 'confirm'], keyed: true },
  'redact status': { words: 2, positional: 'seq', options: [...COMMON, ...CREDENTIAL, 'json'], keyed: true },
  // Keyed: the consent records and bindings are encrypted events. `--reveal` shows custom collection names (R14).
  'redact candidates': { words: 2, positional: 'profile', options: [...COMMON, ...CREDENTIAL, 'json', 'reveal'], keyed: true },
  // Keyed since fix round 1 (R18-2): it appends a `copy.registered` event before it writes the register.
  'vault copy init': { words: 3, positional: 'target', options: [...COMMON, ...CREDENTIAL, 'json', 'label', 'adopt'], keyed: true },
  // P-5c (A-64): keyless, read-only target inspection (file system, disk relation, existing copy) before `vault copy init`.
  'vault copy check-target': { words: 3, positional: 'target', options: [...COMMON, 'json'], keyed: false },
  'vault seal': { words: 2, positional: 'target', options: [...COMMON, ...CREDENTIAL, 'json', 'copy', 'anchor-svg', 'qr-invert'], keyed: true },
  'vault drill': { words: 2, positional: 'target', options: [...COMMON, ...CREDENTIAL, 'json', 'copy'], keyed: true },
  'vault restore': { words: 2, positional: 'target', options: [...COMMON, ...CREDENTIAL, 'json', 'anchor'], keyed: true },
  'vault session': { words: 2, positional: 'target', options: [...COMMON, ...CREDENTIAL, 'json', 'copy', 'anchor-svg', 'qr-invert'], keyed: true },
  'vault status': { words: 2, options: [...COMMON, 'json'], keyed: false },
  'vault reminder': { words: 2, options: [...COMMON, 'json', 'verify'], keyed: false },
  // Keyless without the flag. P-2d (A-57): keyed with `--include-keyring-irreversible` (`isKeyed`), because it records
  // the export as a `copy.exported` event; a credential flag without it is refused in `parseArgs`.
  'vault export-iso': { words: 2, positional: 'output', options: [...COMMON, ...CREDENTIAL, 'json', 'include-keyring-irreversible'], keyed: false },
  // Keyless check of a second copy against an anchor or the recorded seal (fix round 1, finding 32).
  'vault verify-copy': { words: 2, positional: 'target', options: [...COMMON, 'json', 'anchor', 'copy'], keyed: false },
  'vault schedule set': { words: 3, options: [...COMMON, 'json', 'cadence', 'verify'], keyed: false },
  'vault schedule status': { words: 3, options: [...COMMON, 'json'], keyed: false },
  'vault schedule remove': { words: 3, options: [...COMMON, 'json'], keyed: false },
};

const STRING_OPTIONS = new Set(['vault', 'timeout', ...FILTERS, ...P1_STRING_OPTIONS, ...P3_STRING_OPTIONS,
  ...P2A_STRING_OPTIONS]);
// `reveal` is a boolean (it takes no value), so the loose parse and `guardSecretInput` never count the token after
// it as its value: that token stays a positional and is counted against the declared positionals.
const ALL_OPTIONS: Record<string, ParseArgsOptionConfig> = Object.fromEntries(
  [...new Set([...COMMON, ...CREDENTIAL, ...FILTERS, ...P1_STRING_OPTIONS, ...P3_STRING_OPTIONS, ...P3_BOOLEAN_OPTIONS,
    ...P2A_STRING_OPTIONS, ...TOOL_BOOLEAN_OPTIONS, 'json', 'reveal', 'version', 'all', 'fields-stdin'])]
    .map(name => [name, { type: STRING_OPTIONS.has(name) ? 'string' : 'boolean' } as ParseArgsOptionConfig]),
);
ALL_OPTIONS.help = { type: 'boolean', short: 'h' };

export interface SearchFilters {
  from?: string;
  until?: string;
  source?: string;
  profile?: string;
  collection?: string;
  tier?: string;
  limit?: number;
}

export type ParsedCommand =
  | { kind: 'help'; command?: CommandName | ToolName }
  | { kind: 'version' }
  | { kind: 'check'; vault?: string; json: boolean; debug: boolean }
  | { kind: 'wizard'; vault?: string; timeoutSeconds: number; openBrowser: boolean; debug: boolean }
  | {
    kind: 'run';
    command: CommandName;
    vault?: string;
    timeoutSeconds: number;
    debug: boolean;
    json: boolean;
    passphraseStdin: boolean;
    recoveryKeyStdin: boolean;
    fieldsStdin: boolean;
    path?: string;
    query?: string;
    targetProfile?: string;
    targetCollection?: string;
    importProfile?: string;
    importCollection?: string;
    displayName?: string;
    basis?: string;
    note?: string;
    childPrompts?: boolean;
    reveal: boolean;
    filters: SearchFilters;
    /** P-3: the second-copy folder (`vault copy init`, `vault seal`, `vault session`). */
    target?: string;
    /** P-3: the image file `vault export-iso` writes. */
    output?: string;
    label?: string;
    copyLabel?: string;
    anchorSvg?: string;
    qrInvert?: boolean;
    includeKeyring?: boolean;
    cadence?: string;
    verifyChain?: boolean;
    adopt?: boolean;
    /** `vault verify-copy --anchor`: the compact anchor text. */
    anchor?: string;
    /** P-2a `erase status`: a profile or a `<profile>/<name>` collection. */
    eraseSubject?: string;
    /** P-2b `redact` / `redact status`: the event sequence numbers (validated, in the order given, no duplicates). */
    redactSeqs?: number[];
    /** P-2c2b `vault rekey <profile>/<name>`: the collection to rekey (undefined for `vault rekey --all`). */
    rekeyCollection?: string;
  };

function commandOf(positionals: readonly string[]): CommandName | undefined {
  const [first, second, third] = positionals;
  // P-3: three-word commands are checked first; they never match an earlier two-word command.
  if (first === 'vault' && second === 'copy' && (third === 'init' || third === 'check-target')) {
    return `vault copy ${third}`;
  }
  if (first === 'vault' && second === 'schedule' && (third === 'set' || third === 'status' || third === 'remove')) {
    return `vault schedule ${third}`;
  }
  if (first === 'vault' && (second === 'seal' || second === 'session' || second === 'status' || second === 'reminder'
    || second === 'export-iso' || second === 'verify-copy' || second === 'drill' || second === 'restore')) {
    return `vault ${second}`;
  }
  if (first === 'init' || first === 'import' || first === 'search') return first;
  if (first === 'vault' && (second === 'verify' || second === 'verify-recovery' || second === 'reset-passphrase' || second === 'rekey')) {
    return `vault ${second}`;
  }
  if (first === 'index' && second === 'rebuild') return 'index rebuild';
  if (first === 'profile' && (second === 'add' || second === 'list' || second === 'erase')) return `profile ${second}`;
  if (first === 'consent' && (second === 'record' || second === 'list')) return `consent ${second}`;
  if (first === 'collection' && (second === 'prompt-policy' || second === 'list' || second === 'erase')) {
    return `collection ${second}`;
  }
  if (first === 'erase' && second === 'status') return 'erase status';
  if (first === 'redact') return second === 'status' ? 'redact status' : second === 'candidates' ? 'redact candidates' : 'redact';
  return undefined;
}

function integerOption(raw: string | boolean | undefined, name: string, min: number, max: number): number | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'string' || !/^[0-9]{1,7}$/u.test(raw)) throw usage(`--${name} needs a whole number from ${min} to ${max}`);
  const value = Number(raw);
  if (value < min || value > max) throw usage(`--${name} needs a whole number from ${min} to ${max}`);
  return value;
}

function dateOption(raw: string | boolean | undefined, name: string): string | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'string' || raw.length > 64 || Number.isNaN(new Date(raw).getTime())) {
    throw usage(`--${name} needs a date such as 2024-01-31 or 2024-01-31T12:00:00Z`);
  }
  return raw;
}

function textOption(raw: string | boolean | undefined): string | undefined {
  return typeof raw === 'string' ? raw : undefined;
}

function childPromptsOption(raw: string | boolean | undefined): boolean {
  if (raw === 'on') return true;
  if (raw === 'off') return false;
  throw usage('--child-prompts needs on or off');
}

/**
 * R19-6: a path operand (the second-copy folder, the image file, the SVG file) that holds NUL or another control
 * character is refused with fixed text, before any file-system call (Node's own error could quote it).
 */
export function checkPathOperands(values: readonly (string | undefined)[]): void {
  // eslint-disable-next-line no-control-regex
  if (values.some(value => value !== undefined && /[\u0000-\u001f\u007f]/u.test(value))) {
    throw usage('a folder or file name must not contain control characters');
  }
}

function missingPositionalMessage(kind: NonNullable<CommandSpec['positional']>): string {
  switch (kind) {
    case 'path':
      return 'name the archive file or folder to import';
    case 'query':
      return 'give a search query';
    case 'profile':
      return 'give a profile identifier (me, partner, child or other)';
    case 'collection':
      return 'give a collection name';
    case 'target':
      return 'name the second-copy folder on the external drive';
    case 'output':
      return 'name the image file to write, for example vault.iso';
    case 'subject':
      return 'give a profile (partner, child or other) or a collection (<profile>/<name>)';
    case 'seqs':
      return 'give one or more event sequence numbers (`backthought search` shows them as "event N")';
    case 'seq':
      return 'give one event sequence number';
  }
}

/** A-49: the most event sequence numbers one `backthought redact` takes (the library limit). */
export const MAX_REDACT_SEQS = 256;
/** An event sequence number as typed: a positive decimal integer without a sign, leading zero or fraction. */
const SEQ_TEXT = /^[1-9][0-9]{0,15}$/u;

function isSeqText(value: string): boolean {
  return SEQ_TEXT.test(value) && Number.isSafeInteger(Number(value));
}

/**
 * P-2b (A-49): the checks of a redaction that need no key, so a refused command reads no secret and runs no KDF. Every
 * operand must be an event sequence number (at most `MAX_REDACT_SEQS`, no duplicate); `redact` needs `--confirm` with
 * exactly the same numbers, comma-separated, in the same order. The usage text never quotes either value.
 */
function checkRedact(command: CommandName, operands: readonly string[], confirm: string | boolean | undefined): number[] {
  if (operands.length === 0) throw usage(missingPositionalMessage(command === 'redact' ? 'seqs' : 'seq'));
  if (command === 'redact status' && operands.length > 1) throw usage('too many arguments');
  if (operands.length > MAX_REDACT_SEQS) throw usage(`give at most ${MAX_REDACT_SEQS} event sequence numbers in one redaction`);
  if (!operands.every(isSeqText)) throw usage('an event sequence number is a whole number from 1 upwards (see `backthought search`)');
  if (new Set(operands).size !== operands.length) throw usage('each event sequence number may be given only once');
  if (command === 'redact') {
    if (typeof confirm !== 'string' || confirm.length === 0) {
      throw usage('--confirm is required: repeat the event sequence numbers to redact, comma-separated');
    }
    if (confirm !== operands.join(',')) {
      throw usage('the --confirm value does not match what you asked to redact; nothing was changed');
    }
  }
  return operands.map(Number);
}

/**
 * P-2a (A-48): the checks of an erase command that need no key, so a refused erasure reads no secret and runs no KDF.
 * `--confirm` must repeat the target exactly (usage error otherwise; the text never quotes either value). Profile `me`
 * is refused with ERASE_NOT_ALLOWED (fixed text). R26-6: a `<profile>/system` data collection may be erased.
 */
function checkErase(command: CommandName, operand: string | undefined, confirm: string | boolean | undefined): void {
  if (command === 'profile erase' || command === 'collection erase') {
    if (typeof confirm !== 'string' || confirm.length === 0) {
      throw usage(`--confirm is required: repeat the ${command === 'profile erase' ? 'profile' : 'collection'} to erase`);
    }
    if (confirm !== operand) throw usage('the --confirm value does not match what you asked to erase; nothing was changed');
  }
  if (operand === undefined) return;
  const isCollection = command === 'collection erase' || (command === 'erase status' && operand.includes('/'));
  if (!isCollection && operand === 'me') {
    throw new CliError('ERASE_NOT_ALLOWED', ERASE_REFUSALS['owner-profile']!);
  }
}

/** P-2c2b: the one usage line of `vault rekey` (both forms, or neither, or an unknown option). */
const REKEY_USAGE = 'give one collection (`<profile>/<name>`) or --all, not both; see `backthought vault rekey --help`';

/** P-5: parse `backthought check` / `backthought wizard` (after the secret guard). */
function parseTool(tool: ToolName, args: readonly string[]): ParsedCommand {
  const options: Record<string, ParseArgsOptionConfig> = {};
  for (const name of TOOLS[tool]) options[name] = ALL_OPTIONS[name]!;
  let parsed;
  try {
    parsed = parseArgs({ args: [...args], options, strict: true, allowPositionals: true });
  } catch {
    throw usage(`unknown option or missing value; see \`backthought ${tool} --help\``);
  }
  const { values, positionals } = parsed;
  if (values.help === true) return { kind: 'help', command: tool };
  if (positionals.length !== 1) throw usage('too many arguments');
  const vault = textOption(values.vault);
  if (values.vault !== undefined && !vault) throw usage('--vault needs a folder');
  if (vault !== undefined) checkPathOperands([vault]);
  if (tool === 'check') {
    return { kind: 'check', ...(vault !== undefined ? { vault } : {}), json: values.json === true, debug: values.debug === true };
  }
  return {
    kind: 'wizard',
    ...(vault !== undefined ? { vault } : {}),
    timeoutSeconds: integerOption(values.timeout, 'timeout', 1, MAX_TIMEOUT_SECONDS) ?? WIZARD_TIMEOUT_SECONDS,
    openBrowser: values['no-browser'] !== true,
    debug: values.debug === true,
  };
}

/** Parse argv (without the node and script paths). Throws `CliError` (exit 1) or the guard's plain `Error`. */
export function parseCommandLine(argv: readonly string[], env: Readonly<Record<string, string | undefined>>): ParsedCommand {
  const args = [...argv];
  let loose;
  try {
    loose = parseArgs({ args, options: ALL_OPTIONS, strict: false, allowPositionals: true, tokens: true });
  } catch {
    throw usage('the command line could not be read; see `backthought --help`');
  }
  const command = commandOf(loose.positionals);
  const spec = command === undefined ? undefined : COMMANDS[command];
  // P-5: `check` and `wizard` declare their one command word and no operand.
  const tool = command === undefined && isTool(loose.positionals[0]) ? loose.positionals[0] : undefined;
  // A-49: `redact` declares one positional per operand that IS an event sequence number (at most the limit), so any
  // other extra token (for example a pasted secret) still trips the guard.
  const declared = tool !== undefined ? 1 : spec === undefined ? Math.min(loose.positionals.length, 2)
    : command === 'redact'
      ? spec.words + Math.min(loose.positionals.slice(spec.words).filter(isSeqText).length, MAX_REDACT_SEQS)
      // P-2c2b: `vault rekey` declares one collection operand only without --all (`--all <x>` still trips the guard).
      : command === 'vault rekey' ? spec.words + (loose.values.all === true ? 0 : Math.min(loose.positionals.length - spec.words, 1))
      : spec.words + (spec.positional ? 1 : 0);
  // Design 4.4: the secret-input guard runs first, before any other decision about the arguments.
  guardSecretInput({ tokens: loose.tokens ?? [] }, env, declared);
  if (tool !== undefined) return parseTool(tool, args);

  if (command === undefined || spec === undefined) {
    if (loose.positionals.length === 0 && loose.values.version === true) return { kind: 'version' };
    if (loose.positionals.length === 0 && loose.values.help === true) return { kind: 'help' };
    throw usage('unknown command; see `backthought --help`');
  }

  const options: Record<string, ParseArgsOptionConfig> = {};
  for (const name of spec.options) options[name] = ALL_OPTIONS[name]!;
  let parsed;
  try {
    parsed = parseArgs({ args, options, strict: true, allowPositionals: true });
  } catch {
    if (command === 'vault rekey') throw usage(REKEY_USAGE);
    throw usage(`unknown option or missing value; see \`backthought ${command} --help\``);
  }
  const { values, positionals } = parsed;
  if (values.help === true) return { kind: 'help', command };
  const operand = positionals[spec.words];
  const redactSeqs = command === 'redact' || command === 'redact status'
    ? checkRedact(command, positionals.slice(spec.words), values.confirm) : undefined;
  if (spec.positional && redactSeqs === undefined) {
    const missing =
      operand === undefined ||
      ((spec.positional === 'path' || spec.positional === 'query' || spec.positional === 'target'
        || spec.positional === 'output') && operand === '');
    if (missing) throw usage(missingPositionalMessage(spec.positional));
  }
  // P-2c2b: exactly one of a collection operand and --all.
  const rekeyCollection = command === 'vault rekey' ? positionals[spec.words] : undefined;
  if (command === 'vault rekey') {
    if ((values.all === true) === (rekeyCollection !== undefined) || positionals.length > spec.words + 1) {
      throw usage(REKEY_USAGE);
    }
    // B5 (fix r1): an empty or whitespace-only operand names no collection (refused before any prompt).
    if (rekeyCollection !== undefined && rekeyCollection.trim() === '') throw usage(REKEY_USAGE);
    if (rekeyCollection !== undefined && values['passphrase-stdin'] === true && values['recovery-key-stdin'] === true) {
      throw usage('give either --passphrase-stdin or --recovery-key-stdin, not both');
    }
  }
  if (redactSeqs === undefined && command !== 'vault rekey' && positionals.length > spec.words + (spec.positional ? 1 : 0)) {
    throw usage('too many arguments');
  }
  const passphraseStdin = values['passphrase-stdin'] === true;
  const recoveryKeyStdin = values['recovery-key-stdin'] === true;
  const fieldsStdin = values['fields-stdin'] === true;
  if (fieldsStdin) {
    if (!passphraseStdin && !recoveryKeyStdin) {
      throw usage('--fields-stdin requires --passphrase-stdin or --recovery-key-stdin');
    }
    if (command === 'profile add' && values['display-name'] !== undefined) {
      throw usage('do not combine --fields-stdin with --display-name');
    }
    if (command === 'consent record' && values.note !== undefined) {
      throw usage('do not combine --fields-stdin with --note');
    }
  }
  // P-2d (A-57): `vault export-iso` reads a credential only with `--include-keyring-irreversible`.
  const keyringExport = command === 'vault export-iso' && values['include-keyring-irreversible'] === true;
  if (command === 'vault export-iso' && !keyringExport && (passphraseStdin || recoveryKeyStdin)) {
    throw usage('vault export-iso reads no key without --include-keyring-irreversible');
  }
  if ((spec.keyed || keyringExport) && passphraseStdin && recoveryKeyStdin) {
    throw usage('give either --passphrase-stdin or --recovery-key-stdin, not both');
  }
  const vault = textOption(values.vault);
  if (values.vault !== undefined && !vault) throw usage('--vault needs a folder');

  const basis = command === 'consent record' ? textOption(values.basis) : undefined;
  if (command === 'consent record' && basis === undefined) {
    throw usage('--basis is required; see `backthought consent record --help`');
  }
  const childPrompts =
    command === 'collection prompt-policy' ? childPromptsOption(values['child-prompts']) : undefined;
  const cadence = command === 'vault schedule set' ? textOption(values.cadence) : undefined;
  if (command === 'vault schedule set' && !['daily', 'weekly', 'monthly', 'manual'].includes(cadence ?? '')) {
    throw usage('--cadence needs daily, weekly, monthly or manual');
  }
  for (const name of ['label', 'copy', 'anchor-svg'] as const) {
    if (values[name] !== undefined && !textOption(values[name])) throw usage(`--${name} needs a value`);
  }
  if (command === 'vault drill' && values.copy !== undefined && !/^[0-9a-f]{32}$/u.test(String(values.copy))) {
    throw usage('--copy needs a copy id (32 lowercase hexadecimal digits)');
  }
  if (command === 'vault restore' && !textOption(values.anchor)?.trim()) {
    throw usage('vault restore requires --anchor <text>');
  }
  if (spec.positional === 'target' || spec.positional === 'output') checkPathOperands([operand, textOption(values['anchor-svg'])]);
  if (command === 'profile erase' || command === 'collection erase' || command === 'erase status') {
    checkErase(command, operand, values.confirm);
  }

  return {
    kind: 'run',
    command,
    vault,
    timeoutSeconds: integerOption(values.timeout, 'timeout', 1, MAX_TIMEOUT_SECONDS) ?? DEFAULT_TIMEOUTS[command],
    debug: values.debug === true,
    json: values.json === true,
    passphraseStdin,
    recoveryKeyStdin,
    fieldsStdin,
    path: spec.positional === 'path' ? operand : undefined,
    query: spec.positional === 'query' ? operand : undefined,
    targetProfile: spec.positional === 'profile' ? operand : undefined,
    targetCollection: spec.positional === 'collection' ? operand : undefined,
    importProfile: command === 'import' ? textOption(values.profile) : undefined,
    importCollection: command === 'import' ? textOption(values.collection) : undefined,
    displayName: command === 'profile add' ? textOption(values['display-name']) : undefined,
    basis,
    note: command === 'consent record' ? textOption(values.note) : undefined,
    childPrompts,
    reveal: values.reveal === true,
    filters: command !== 'search' ? {} : {
      from: dateOption(values.from, 'from'),
      until: dateOption(values.until, 'until'),
      source: textOption(values.source),
      profile: textOption(values.profile),
      collection: textOption(values.collection),
      tier: textOption(values.tier),
      limit: integerOption(values.limit, 'limit', 1, 1000),
    },
    ...(spec.positional === 'target' ? { target: operand } : {}),
    ...(spec.positional === 'output' ? { output: operand } : {}),
    ...(spec.positional === 'subject' ? { eraseSubject: operand } : {}),
    ...(redactSeqs !== undefined ? { redactSeqs } : {}),
    ...(rekeyCollection !== undefined ? { rekeyCollection } : {}),
    ...(SECOND_COPY_COMMANDS.includes(command) ? {
      label: textOption(values.label),
      copyLabel: textOption(values.copy),
      anchorSvg: textOption(values['anchor-svg']),
      anchor: textOption(values.anchor),
      qrInvert: values['qr-invert'] === true,
      includeKeyring: values['include-keyring-irreversible'] === true,
      cadence,
      verifyChain: values.verify === true,
      adopt: values.adopt === true,
    } : {}),
  };
}

/** P-2d (A-57): `vault export-iso` is keyed only with `--include-keyring-irreversible`. */
export function isKeyed(command: CommandName, options: { includeKeyring?: boolean } = {}): boolean {
  return COMMANDS[command].keyed || (command === 'vault export-iso' && options.includeKeyring === true);
}

export const RESTORE_EMPTY = 'a home that holds no `vault` folder and nothing except an earlier restore’s `backthought.lock` '
  + '(a live holder blocks restore) and at most one `.restore-<16hex>` folder that is marked for restore, empty, '
  + 'or contains only an incomplete restore marker';

/** P-5: help for `backthought check` and `backthought wizard`. */
export const TOOL_HELP: Readonly<Record<ToolName, string>> = {
  check: 'Usage: backthought check [--vault <dir>] [--json]\n'
    + '  Shows memory, physical processor cores, graphics, the free space, file system and health of the volume\n'
    + '  that holds (or will hold) the BackThought folder, and the hardware tier with its reason. Reads no key; changes\n'
    + '  nothing. A part that cannot be read, or does not finish in time, shows as unknown.\n',
  wizard: 'Usage: backthought wizard [--vault <dir>] [--timeout <s>] [--no-browser]\n'
    + '  Starts the setup page on this computer only (127.0.0.1, a random port) and opens it in your browser.\n'
    + '  The printed address holds a one-time token. Closing the last setup tab stops it; so does Ctrl+C.\n'
    + '  --no-browser: only print the address.\n',
};

export const HELP: Readonly<Record<CommandName | 'main', string>> = {
  main: `Usage: backthought <command> [options]

Commands:
  wizard                                    Set up BackThought in a page in your browser (this computer only).
  check                                     Check this computer (memory, processor, graphics, disk) and its tier.
  init                                      Create a new vault (asks for a new passphrase).
  import <archive|folder>                   Import a Takeout archive, then update the index.
  search <query>                            Search the index.
  profile add <me|partner|child|other>      Add or update a generic profile in the vault.
  profile list                              List profiles recorded in the vault.
  consent record <partner|child|other>      Record consent for storing another person's data.
  consent list                              List active and historical consent records.
  collection prompt-policy <collection>     Switch child-tier model prompt inclusion on or off.
  collection list                           List collections and their prompt policies.
  profile erase <profile> --confirm <profile>
                                            Erase a profile and all its collections by destroying their keys.
  collection erase <profile>/<name> --confirm <profile>/<name>
                                            Erase one collection by destroying its key.
  erase status <profile>[/<name>]           Show the three states of an erasure.
  redact <seq> [<seq> ...] --confirm <seq,seq,...>
                                            Hide one item (or an erased profile's consent record or
                                            collection name) by redaction, then rebuild the index.
  redact status <seq>                       Show the three states of a redaction.
  redact candidates <profile>               List the consent records and custom collection names of an
                                            erased profile (or its erased collections) that can be redacted.
  vault verify                             Check the vault without a key.
  vault verify-recovery                    Verify a recovery key against the vault (read-only, no KDF).
  vault reset-passphrase                    Set a new passphrase with the recovery key.
  vault rekey <profile>/<name>              Copy one collection to a new key and destroy its old keys.
  vault rekey --all                         Rotate every key and issue a new recovery key.
  index rebuild                             Build a new index from the vault.
  vault copy init <folder>                  Prepare a second-copy folder on an external drive.
  vault seal <folder>                       Seal the vault and bring the second copy up to date.
  vault session <folder>                    The same as vault seal (the Mode B vault session).
  vault drill <copy>                        Prove a credential and check a second copy without writing to it.
  vault restore <copy> --anchor <text>       Restore a verified second copy into an empty BackThought home.
  vault status                              Show the second copies and when each was last sealed.
  vault export-iso <file.iso>               Write the sealed vault as a disc image (no keyring).
  vault verify-copy <folder>                Check a second copy against an anchor or the last seal (no key).
  vault schedule set --cadence <c>          Install a reminder: daily, weekly, monthly or manual.
  vault schedule status                     Show the installed reminder.
  vault schedule remove                     Remove the reminder.
  vault reminder                            Check the seal age (run by the reminder; no key).

Global options:
  --vault <dir>      BackThought home folder. Default: $BACKTHOUGHT_HOME, else <home>/BackThought.
  --timeout <s>      Wall-clock limit in seconds (1 to 604800).
  --debug            Show error details (never secrets).
  --json             Machine output.
  --help, --version

Secrets are never read from arguments or environment variables. They come from a
terminal prompt, or from stdin with --passphrase-stdin / --recovery-key-stdin.
`,
  'init': 'Usage: backthought init [--vault <dir>] [--passphrase-stdin]\n',
  'import': 'Usage: backthought import <archive.zip|first-part.zip|folder> [--profile <me|partner|child|other>] [--collection <profile>/<name>]\n'
    + '       [--json] [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  A --collection name must start with the import profile and a slash, for example me/holidays.\n',
  'search': 'Usage: backthought search <query> [--from <date>] [--until <date>] [--source <s>] [--profile <p>]\n'
    + '       [--collection <c>] [--tier <t>] [--limit <1-1000>] [--json] [--passphrase-stdin | --recovery-key-stdin]\n',
  'vault verify': 'Usage: backthought vault verify [--json]\n',
  'vault drill': 'Usage: backthought vault drill <copy> [--copy <id>] [--json] [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  The typed credential must open both the working vault and the registered copy. The copy is read-only.\n'
    + '  Default timeout: 86400 seconds (24 hours).\n',
  'vault restore': 'Usage: backthought vault restore <copy> --anchor <text> [--json] [--passphrase-stdin | --recovery-key-stdin]\n'
    + `  Use ${RESTORE_EMPTY}.\n`
    + '  The copy is read-only and must hold a keyring. Default timeout: 86400 seconds (24 hours).\n',
  'index rebuild': 'Usage: backthought index rebuild [--json] [--passphrase-stdin | --recovery-key-stdin]\n',
  'vault reset-passphrase': 'Usage: backthought vault reset-passphrase [--recovery-key-stdin] [--passphrase-stdin]\n'
    + '  With both flags, stdin line 1 is the recovery key and line 2 the new passphrase.\n',
  'vault rekey': 'Usage: backthought vault rekey <profile>/<name> [--json] [--passphrase-stdin | --recovery-key-stdin]\n'
    + '       backthought vault rekey --all [--passphrase-stdin] [--recovery-key-stdin] [--json]\n'
    + '  With a collection: copies the collection\'s retained items (not redacted ones) to a new collection key,\n'
    + '  destroys the old key, and updates the index.\n'
    + '  Only the current passphrase or recovery key is read. If it stops with an error before the old key is\n'
    + '  destroyed, run the same command again to finish it. If it says the key is already rotated, run\n'
    + '  `backthought index rebuild` and do not run the rekey again. If the process was killed before that line could be\n'
    + '  printed, running the command again can start another rotation; nothing is lost.\n'
    + '  With --all: rotates the master key, profile keys, collection keys and the index key,\n'
    + '  rebuilds the index, and prints a new recovery key once, like init.\n'
    + '  With both stdin flags, line 1 is the current recovery key and line 2 the new passphrase.\n'
    + '  Choose a passphrase you have not used.\n'
    + '  With --passphrase-stdin only, line 1 is the current passphrase and line 2 the new passphrase.\n',
  'profile add': 'Usage: backthought profile add <me|partner|child|other> [--display-name <name> | --fields-stdin] [--json]\n'
    + '       [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  With --fields-stdin (requires a stdin credential flag; cannot combine with --display-name): stdin line 1 is\n'
    + '  the credential and line 2 is JSON {"displayName":"..."} so names never appear in argv.\n',
  'profile list': 'Usage: backthought profile list [--reveal] [--json] [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  Display names are shown as "(name set)" unless you give --reveal.\n',
  'consent record': 'Usage: backthought consent record <partner|child|other> --basis <exported-by-them|parent-or-guardian|shared-conversation|other>\n'
    + '       [--note <text> | --fields-stdin] [--json] [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  --basis other needs a --note (or --fields-stdin JSON {"note":"..."}) that says what the basis is.\n'
    + '  With --fields-stdin (requires a stdin credential flag; cannot combine with --note): stdin line 1 is the\n'
    + '  credential and line 2 is JSON {"note":"..."} so notes never appear in argv.\n'
    + '  The note is free text, stored under the owner\'s (me) key, and it stays after the other person\'s data is erased.\n'
    + '  Do not write names or other identifying details in the note.\n',
  'consent list': 'Usage: backthought consent list [--reveal] [--json] [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  Consent notes are shown as "(note set)" unless you give --reveal.\n',
  'collection prompt-policy': 'Usage: backthought collection prompt-policy <profile>/<collection> --child-prompts <on|off> [--json]\n'
    + '       [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  The output names a default collection (<profile>/<source>/<year>); a custom name is shown as "(custom)".\n',
  'collection list': 'Usage: backthought collection list [--reveal] [--json] [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  Custom collection names are shown as "custom collection N" unless you give --reveal.\n',
  'profile erase': 'Usage: backthought profile erase <partner|child|other> --confirm <the same profile> [--json]\n'
    + '       [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  Hides the profile at once, destroys its key and every collection key under it in the working keyring, then\n'
    + '  rebuilds the index. Profile "me" cannot be erased. An erased profile cannot be added again.\n'
    + '  The output shows three states: hidden, removed from the index, and key destroyed on N of M copies.\n'
    + '  A second copy keeps the old keyring until its next `backthought vault seal`. If the command stops, run it again.\n',
  'collection erase': 'Usage: backthought collection erase <profile>/<name> --confirm <the same collection> [--json]\n'
    + '       [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  Hides the collection at once, destroys its key in the working keyring, then rebuilds the index.\n'
    + '  A profile\'s own <profile>/system collection goes only with the whole profile (`backthought profile erase`).\n'
    + '  The output shows the same three states as `backthought profile erase`. If the command stops, run it again.\n',
  'erase status': 'Usage: backthought erase status <profile>[/<name>] [--json] [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  Shows hidden, removed from the index, and key destroyed on N of M copies, without changing anything.\n',
  'redact': 'Usage: backthought redact <seq> [<seq> ...] --confirm <the same numbers, comma-separated> [--json]\n'
    + '       [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  <seq> is an event sequence number: `backthought search` shows it as "event N" (`--json`: eventSeq).\n'
    + '  Hides the item at once and records a keyed fingerprint (tombstone) of its bytes, so the same bytes are not\n'
    + '  imported again under any name or collection. Identical bytes elsewhere in the vault are hidden too. Then the\n'
    + '  index is rebuilt. A consent record or a custom collection name can be redacted only after its profile or\n'
    + '  collection was erased. The output shows three states: hidden, removed from the index, and key destroyed.\n'
    + '  For an imported item the key is not destroyed yet: its original bytes stay readable in the vault until\n'
    + '  `backthought vault rekey <collection>`, and on each second copy until that copy\'s next `backthought vault seal` after\n'
    + '  the rekey; the ciphertext stays on disk. A redacted consent record or collection name stays readable in the\n'
    + '  vault: it is under the owner\'s system key, which no rekey destroys.\n'
    + '  Refused while a collection rekey is unfinished. If the command stops, run it again.\n',
  'redact status': 'Usage: backthought redact status <seq> [--json] [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  Shows hidden, removed from the index, and key destroyed, without changing anything.\n',
  'redact candidates': 'Usage: backthought redact candidates <profile> [--reveal] [--json]\n'
    + '       [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  Lists, for a profile that is erased or has erased collections, every consent record and custom collection\n'
    + '  binding that `backthought redact` would accept now, with its event number. A consent note is never shown; a\n'
    + '  custom collection name is shown only with --reveal. A profile with nothing erased lists nothing.\n',
  'vault copy init': 'Usage: backthought vault copy init <folder> [--label <name>] [--adopt] [--json]\n'
    + '       [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  The folder must be on an external drive formatted exFAT, NTFS, ext4, APFS or similar (FAT32 is refused).\n'
    + '  It must be empty, an unfinished copy init of this device, or a second copy of this vault.\n'
    + '  --label: letters, digits, dot, dash, underscore (1-32). Repeat with the same --label to finish an\n'
    + '  interrupted init. --adopt: take over a copy of this vault that another record or device set up (its copy id\n'
    + '  is replaced; the old and new ids are printed).\n',
  'vault copy check-target': 'Usage: backthought vault copy check-target <folder> [--json]\n'
    + '  Checks a prospective second-copy folder without a key and without writing anything: reports its file system,\n'
    + '  physical-disk relationship to the working vault, and whether an existing copy of this vault is present.\n',
  'vault seal': 'Usage: backthought vault seal <folder> [--copy <label>] [--anchor-svg <file.svg>] [--qr-invert] [--json]\n'
    + '       [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  Checks the drive without a key, stops on a rolled-back or different chain, then closes the open segment,\n'
    + '  copies the new segments and the keyring, re-checks them and marks them read-only. Prints the chain anchor\n'
    + '  as text and as a QR code. Afterwards: switch on the drive\'s write-protect and disconnect it.\n',
  'vault session': 'Usage: backthought vault session <folder> [--copy <label>] [--anchor-svg <file.svg>] [--qr-invert] [--json]\n'
    + '       [--passphrase-stdin | --recovery-key-stdin]\n'
    + '  The Mode B vault session; the same steps as backthought vault seal.\n',
  'vault status': 'Usage: backthought vault status [--json]\n'
    + '  Shows each second copy, its last seal, whether its keyring copy is current, and the overdue banner.\n',
  'vault reminder': 'Usage: backthought vault reminder [--verify] [--json]\n'
    + '  Checks the seal age against the cadence and records the check. --verify also runs the keyless vault check.\n'
    + '  The scheduled reminder runs this command; it never reads a key.\n',
  'vault export-iso': 'Usage: backthought vault export-iso <file.iso> [--include-keyring-irreversible\n'
    + '       [--passphrase-stdin | --recovery-key-stdin]] [--json]\n'
    + '  Writes VAULT.json, HEAD.json and every sealed segment as an ISO 9660 + Joliet image. The keyring is left out:\n'
    + '  a key burned to a disc can never be erased. --include-keyring-irreversible adds it anyway; it then reads a key\n'
    + '  and records the export, which counts as a copy that still holds the old key after every later erase or rekey.\n',
  'vault verify-copy': 'Usage: backthought vault verify-copy <folder> [--anchor <compact anchor>] [--copy <label>] [--json]\n'
    + '  Checks a second copy without a key. With --anchor (the "compact" line of a printed anchor), the copy must hold\n'
    + '  that segment with that hash, so an older copy fails; no BackThought folder is needed. Without it, the copy must hold\n'
    + '  the last seal recorded on this device for it (a copy never sealed here cannot be checked this way).\n',
  'vault schedule set': 'Usage: backthought vault schedule set --cadence <daily|weekly|monthly|manual> [--verify] [--json]\n'
    + '  Windows: a per-user Task Scheduler task. Linux: a systemd --user timer, else a crontab line.\n'
    + '  manual: no reminder job; the overdue banner still shows after 14 days.\n',
  'vault schedule status': 'Usage: backthought vault schedule status [--json]\n',
  'vault schedule remove': 'Usage: backthought vault schedule remove [--json]\n',
  'vault verify-recovery': 'Usage: backthought vault verify-recovery [--recovery-key-stdin] [--json]\n'
    + '  Verifies that a recovery key opens this vault without running the passphrase KDF or modifying any file.\n',
};
