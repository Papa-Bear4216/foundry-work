// TEST ONLY: observe the actual check child launched by a driven wizard. Do not replace its OS queries.
import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import { realpathSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import process from 'node:process';
import { CHECK_PATH_VARIABLE, parseSmartctl, parseWindowsAnswer, windowsQueryScript } from '../../../cli/dist/check.js';
import { ownPeakRssKiB } from '../../../cli/test/gates/peak-rss.mjs';

export const windowsFolder = path => realpathSync.native(path).replace(/^\\\\\?\\(?=[A-Za-z]:\\)/u, '');

// Compare stable completion/results, not fluctuating free space or SMART counters.
export function helperResult(stdout, status, signal) {
  if (process.platform === 'win32') {
    const records = stdout.trim().split(/\r?\n/u).map(line => JSON.parse(line));
    const { adapters, cores, logical, volume } = parseWindowsAnswer(stdout);
    return {
      status, signal, completed: records.at(-1)?.complete === true,
      healthQueried: records.some(record => Object.hasOwn(record, 'health')),
      cpuKnown: cores > 0 && logical >= cores, gpuKnown: adapters !== undefined,
      fs: volume?.fileSystem, spaceKnown: volume?.freeBytes !== undefined, health: volume?.health,
    };
  }
  return { status, signal, health: parseSmartctl(status, stdout), answered: stdout.trim().length > 0 };
}

if (process.env.FOUNDRY_RSS_TRACE && process.argv[2] === 'check') {
  const trace = [];
  const spawn = childProcess.spawn;
  childProcess.spawn = (command, args, options) => {
    try {
      if (process.platform === 'win32') {
        assert.match(command, /[/\\]powershell\.exe$/iu);
        assert.deepEqual(args, ['-NoProfile', '-NonInteractive', '-Command', windowsQueryScript()]);
        const home = process.argv.find(arg => arg.startsWith('--vault=')).slice('--vault='.length);
        assert.equal(options.env[CHECK_PATH_VARIABLE], windowsFolder(home));
      } else {
        assert.match(command, /^\/(?:usr\/(?:local\/)?)?s?bin\/smartctl$/u);
        assert.equal(args.length, 4);
        assert.deepEqual(args.slice(0, 3), ['-H', '-n', 'standby']);
        assert.match(args[3], /^\/dev\/(?:sd[a-z]+|hd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme\d+n\d+|mmcblk\d+)$/u);
        assert.deepEqual(options.env, { LC_ALL: 'C', PATH: '/usr/sbin:/usr/bin:/sbin:/bin' });
      }
    } catch (error) {
      process.stderr.write(`CHECK_RSS_ASSERT_FAILED: ${error instanceof Error ? error.message : String(error)}\n`);
      throw error;
    }
    const record = { command, args };
    trace.push(record);
    const child = spawn(command, args, options);
    const chunks = [];
    child.stdout.on('data', chunk => chunks.push(chunk));
    child.on('close', (status, signal) => {
      record.result = helperResult(Buffer.concat(chunks).toString('utf8'), status, signal);
    });
    return child;
  };
  syncBuiltinESMExports();
  process.on('exit', code => {
    writeFileSync(process.env.FOUNDRY_RSS_TRACE, JSON.stringify({ code, peakKiB: ownPeakRssKiB(), trace }));
  });
}