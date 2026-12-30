/**
 * `foundry wizard` and `foundry check` (ROADMAP P-5; A-59).
 *
 * Neither command uses the vault command table, the home lock or the worker: `check` reads OS facts only, and the
 * wizard holds no vault key and runs no KDF. Every keyed step of the wizard runs THIS CLI as a child process
 * (`packages/wizard/src/child.ts`), so each child keeps its own lock, time limit and memory ceiling.
 *
 * The wizard prints its address (with the one-time token) and opens the default browser unless `--no-browser` is
 * given; a browser that cannot be opened is not an error. It returns when the page closes (exit 0), when the page
 * stops answering (exit 0, notice), at its time limit (`TIMEOUT`, exit 2) or on Ctrl+C (`INTERRUPTED`, exit 2).
 */
import { fileURLToPath } from 'node:url';
import type { ParsedCommand } from './args.ts';
import { checkText, gatherCheck } from './check.ts';
import type { CommandIo } from './commands.ts';
import { errorLine, mapError } from './errors.ts';

type CheckRun = Extract<ParsedCommand, { kind: 'check' }>;
type WizardRun = Extract<ParsedCommand, { kind: 'wizard' }>;

/** A-66 §4: `foundry check` must prove the native SQLCipher addon loads and verifies its required extensions. */
async function probeSqlCipherAddon(): Promise<void> {
  const { verifySqlCipherAddon } = await import('foundry-index');
  verifySqlCipherAddon();
}

/** `foundry check [--vault <dir>] [--json]`. `home` is the resolved Foundry folder (location rule, design 4.1). */
export async function runCheckCommand(run: CheckRun, home: string, io: CommandIo,
  env: Readonly<Record<string, string | undefined>>): Promise<number> {
  try {
    await probeSqlCipherAddon();
    const report = await gatherCheck(home, env);
    io.out(run.json ? JSON.stringify(report) + '\n' : checkText(report));
    return 0;
  } catch (error) {
    const mapped = mapError(error);
    io.err(errorLine(mapped));
    return mapped.exit;
  }
}

/** The packaged CLI entry the wizard's children run (`bin/foundry.mjs` next to `dist/`). */
export function cliEntry(): string {
  return fileURLToPath(new URL('../bin/backthought.mjs', import.meta.url));
}

/** `foundry wizard [--vault <dir>] [--timeout <s>] [--no-browser]`. */
export async function runWizardCommand(run: WizardRun, io: CommandIo,
  env: Readonly<Record<string, string | undefined>>, handleSignals: boolean): Promise<number> {
  let wizard: typeof import('foundry-wizard');
  let handle: Awaited<ReturnType<typeof wizard.startWizard>>;
  try {
    wizard = await import('foundry-wizard');
    const explicitVault = run.vault ?? (env.BACKTHOUGHT_HOME ? env.BACKTHOUGHT_HOME : undefined);
    handle = await wizard.startWizard({
      cliEntry: cliEntry(),
      ...(explicitVault !== undefined ? { vault: explicitVault } : {}),
      env: { ...env },
      wallClockMs: run.timeoutSeconds * 1000,
      handleSignals,
    });
  } catch (error) {
    // Fixed text: a Node message could quote the folder given with --vault.
    const mapped = mapError(error);
    io.err(errorLine(mapped));
    return mapped.exit;
  }
  io.out('BackThought setup is running on this computer only. Open this address in your browser:\n\n'
    + `    ${handle.url}\n\n`
    + 'The address works once. Closing the last setup tab stops the setup; Ctrl+C stops it here.\n');
  if (run.openBrowser) wizard.openBrowser(handle.url);
  const reason = await handle.closed;
  switch (reason) {
    case 'closed':
      return 0;
    case 'heartbeat':
      io.err('backthought: notice: the setup page stopped answering, so the setup stopped; run `backthought wizard` again to go on\n');
      return 0;
    case 'timeout':
      io.err(errorLine({ code: 'TIMEOUT', message: `the command passed its time limit of ${run.timeoutSeconds} second(s)`, exit: 2 }));
      return 2;
    case 'interrupted':
      io.err(errorLine({ code: 'INTERRUPTED', message: 'the command was stopped by a signal', exit: 2 }));
      return 2;
  }
}
