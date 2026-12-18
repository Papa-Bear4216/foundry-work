import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  adapterDiscrete, checkText, parseWindowsAnswer, summariseGpus, tierFor, wholeGib, windowsQueryScript,
} from '../dist/check.js';

const BIN = fileURLToPath(new URL('../bin/foundry.mjs', import.meta.url));
const GIB = 1024 ** 3;

describe('foundry check & wizard CLI (W8, A-59)', () => {
  it('computes tiers and GPU classification cleanly', () => {
    assert.equal(wholeGib(15.7 * GIB), 16);
    assert.equal(tierFor(3.0 * GIB, 4, false).tier, null);
    assert.equal(tierFor(4 * GIB, 2, false).tier, 0);
    assert.equal(tierFor(8 * GIB, 2, false).tier, 0);
    assert.equal(tierFor(8 * GIB, 4, false).tier, 1);
    assert.equal(tierFor(8 * GIB, 4, true).tier, 2);
    assert.equal(tierFor(16 * GIB, 4, false).tier, 2);

    assert.equal(adapterDiscrete({ vendor: '10de', name: 'NVIDIA GeForce' }), true);
    assert.equal(adapterDiscrete({ vendor: '8086', name: 'Intel UHD Graphics' }), false);
    assert.equal(adapterDiscrete({ vendor: '8086', name: 'Intel Arc A770' }), true);
    assert.equal(adapterDiscrete({ vendor: '1002', name: 'AMD Radeon RX 6600' }), true);
    assert.equal(summariseGpus([]).present, false);
    assert.equal(summariseGpus([{ vendor: '8086', name: 'UHD' }, { vendor: '10de', name: 'RTX' }]).discrete, true);

    assert.throws(() => windowsQueryScript('C1'), /not a drive letter/u);
    assert.match(windowsQueryScript('C'), /Get-Volume -DriveLetter 'C'/u);

    const parsed = parseWindowsAnswer(JSON.stringify({
      gpus: [
        { name: 'Microsoft Basic Display Adapter', pnp: 'ROOT\\BASICDISPLAY\\0000' },
        { name: 'Intel(R) Iris(R) Xe Graphics', pnp: 'PCI\\VEN_8086&DEV_9A49' },
      ],
      disk: { health: 'Healthy' },
      fs: 'NTFS',
    }));
    assert.equal(parsed.health, 'healthy');
    assert.equal(parsed.fileSystem, 'ntfs');
    assert.equal(parsed.adapters?.length, 1);
    assert.equal(parsed.adapters?.[0]?.vendor, '8086');
  });

  it('runs `foundry check --json` without echoing the vault path, and refuses secret args', () => {
    const dir = mkdtempSync(join(tmpdir(), 'foundry-check-cli-'));
    try {
      const jsonRun = spawnSync(process.execPath, [BIN, 'check', '--json', '--vault', dir], {
        encoding: 'utf8', windowsHide: true,
      });
      assert.equal(jsonRun.status, 0, jsonRun.stderr);
      assert.equal(jsonRun.stdout.includes(dir), false, 'check --json must not echo vault path');
      const report = JSON.parse(jsonRun.stdout);
      assert.ok(typeof report.ram?.totalBytes === 'number');
      assert.ok(typeof report.ram?.freeBytes === 'number');
      assert.ok(typeof report.cpu?.cores === 'number');
      assert.ok(typeof report.disk?.health === 'string');
      assert.ok(typeof report.tier?.halfFreeRamBytes === 'number');

      const textRun = spawnSync(process.execPath, [BIN, 'check', '--vault', dir], {
        encoding: 'utf8', windowsHide: true,
      });
      assert.equal(textRun.status, 0, textRun.stderr);
      assert.equal(textRun.stdout.includes(dir), false, 'check text must not echo vault path');
      assert.match(checkText(report), /Memory:/u);

      for (const tool of ['check', 'wizard']) {
        const help = spawnSync(process.execPath, [BIN, tool, '--help'], { encoding: 'utf8', windowsHide: true });
        assert.equal(help.status, 0);
        const secretArg = spawnSync(process.execPath, [BIN, tool, 'extra-secret-arg'], { encoding: 'utf8', windowsHide: true });
        assert.equal(secretArg.status, 1);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
