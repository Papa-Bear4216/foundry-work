/**
 * Open the wizard address in the default browser (ruling B1, A-59).
 *
 * The browser is the one process allowed to outlive `foundry wizard`: it is started detached, unref'd and never
 * counted in the process tree. Fixed argument lists and no shell: never `cmd /c start`, whose parser would split an
 * address at `&`. Windows: `rundll32 url.dll,FileProtocolHandler <url>`; Linux: `xdg-open <url>`. Other platforms:
 * nothing is started. A browser that cannot be started is not an error: the address is printed as well.
 */
import { spawn } from 'node:child_process';
import process from 'node:process';

/** The program and arguments that open `url`, or undefined on a platform without an opener (exported for tests). */
export function openerCommand(url: string, platform: string = process.platform,
  env: Record<string, string | undefined> = process.env): { command: string; args: string[] } | undefined {
  if (!/^http:\/\/127\.0\.0\.1:[0-9]{1,5}\/\?token=[0-9a-f]{64}$/u.test(url)) throw new Error('not a wizard address');
  if (platform === 'win32') {
    const root = env.SystemRoot ?? env.SYSTEMROOT
      ?? Object.entries(env).find(([key, value]) => key.toLowerCase() === 'systemroot' && value !== undefined)?.[1];
    const command = root !== undefined && /^[A-Za-z]:\\[^"<>|?*\u0000-\u001f]*$/u.test(root)
      ? `${root}\\System32\\rundll32.exe` : 'rundll32.exe';
    return { command, args: ['url.dll,FileProtocolHandler', url] };
  }
  if (platform === 'linux') return { command: 'xdg-open', args: [url] };
  return undefined;
}

/** Start the opener and forget it. Returns false when no opener was started. Never throws. */
export function openBrowser(url: string): boolean {
  try {
    const opener = openerCommand(url);
    if (opener === undefined) return false;
    const child = spawn(opener.command, opener.args, { shell: false, detached: true, stdio: 'ignore', windowsHide: false });
    child.on('error', () => {});
    child.unref();
    return true;
  } catch {
    return false;
  }
}
