// V1 success-measure harness (A-67 §3, PRODUCT_SPEC.md §11, ARCHITECTURE.md §9).
// Runs against the INSTALLED release bundle, emits structured JSON, and renders docs/V1_MEASURES.md.
// Usage:
//   node scripts/measure-v1.mjs --assets-dir <dir> --version <ver> [--runs 3] [--takeout-mib 1024]
//     [--out-json <path>] [--out-md <path>] [--run-link <url>] [--hardware-label <label>]
//   node scripts/measure-v1.mjs --render-only --in-json <path> --out-md <path>
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync,
} from 'node:fs';
import { cpus, tmpdir, totalmem } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  generateSyntheticIcalendar,
  generateSyntheticVcards,
  syntheticEmail,
  writeSyntheticLargeMboxZip,
  writeZipArchive,
} from 'importers/fixtures';
import { scanReleaseAssets } from './check-archive-identifiers.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const IS_WIN = process.platform === 'win32';
const PRELOAD_URL = pathToFileURL(join(REPO_ROOT, 'packages', 'cli', 'test', 'gates', 'offline-preload.mjs')).href;
const NEEDLE = 'foundrymeasurev1needle8842';
const PASSPHRASE = 'TEST ONLY v1 measure passphrase';

function parseArgs(argv) {
  const opts = {
    runs: 3,
    takeoutMib: 1024,
    renderOnly: false,
    runLink: 'local measurement run',
    hardwareLabel: '',
    expectedAssets: '',
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--assets-dir') opts.assetsDir = argv[++i];
    else if (a === '--version') opts.version = argv[++i];
    else if (a === '--runs') {
      const raw = argv[++i];
      assert(/^\d+$/u.test(raw ?? ''), `Invalid --runs value: ${raw}`);
      opts.runs = Number.parseInt(raw, 10);
      assert(opts.runs >= 1 && opts.runs <= 10, `--runs must be between 1 and 10, got ${opts.runs}`);
    } else if (a === '--takeout-mib') {
      const raw = argv[++i];
      assert(/^\d+$/u.test(raw ?? ''), `Invalid --takeout-mib value: ${raw}`);
      opts.takeoutMib = Number.parseInt(raw, 10);
      assert(opts.takeoutMib >= 1 && opts.takeoutMib <= 16384, `--takeout-mib must be between 1 and 16384, got ${opts.takeoutMib}`);
    } else if (a === '--out-json') opts.outJson = argv[++i];
    else if (a === '--out-md') opts.outMd = argv[++i];
    else if (a === '--in-json') opts.inJson = argv[++i];
    else if (a === '--run-link') opts.runLink = argv[++i];
    else if (a === '--hardware-label') opts.hardwareLabel = argv[++i];
    else if (a === '--expected-assets') opts.expectedAssets = argv[++i];
    else if (a === '--render-only') opts.renderOnly = true;
    else throw new Error(`Unknown argument: ${a}`);
  }
  return opts;
}

function sha256File(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

function gitHeadSha() {
  const gitBin = IS_WIN ? 'C:\\Program Files\\Git\\cmd\\git.exe' : '/usr/bin/git';
  const exe = existsSync(gitBin) ? gitBin : 'git';
  return execFileSync(exe, ['rev-parse', '--short=12', 'HEAD'], { cwd: REPO_ROOT, encoding: 'utf8', windowsHide: true }).trim();
}

function machineDescription(customLabel) {
  const ramGiB = (totalmem() / (1024 ** 3)).toFixed(1);
  const logical = cpus().length;
  const base = `${process.platform}-${process.arch}, ${logical} logical CPUs, ${ramGiB} GiB RAM, Node ${process.version}`;
  return customLabel ? `${customLabel} (${base})` : `Developer / CI host hardware, NOT a 4 GiB Tier 0 reference PC (${base})`;
}

function readWinUserPath() {
  const sysRoot = process.env.SystemRoot || process.env.WINDIR;
  const ps = join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const script = [
    '$ErrorActionPreference = "Stop"',
    '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
    '$k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $false)',
    'try {',
    '  $names = @($k.GetValueNames())',
    '  $exists = $names -contains "Path"',
    '  $kind = if ($exists) { $k.GetValueKind("Path").ToString() } else { "ExpandString" }',
    '  $val = if ($exists) { [string]$k.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } else { "" }',
    '  ConvertTo-Json -Compress @{ exists = $exists; kind = $kind; value = $val }',
    '} finally { $k.Dispose() }',
  ].join('; ');
  return JSON.parse(execFileSync(ps, ['-NoProfile', '-NonInteractive', '-Command', script], { encoding: 'utf8', windowsHide: true }).trim());
}

function writeWinUserPath(snapshot) {
  const sysRoot = process.env.SystemRoot || process.env.WINDIR;
  const ps = join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const script = [
    '$ErrorActionPreference = "Stop"',
    '$k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)',
    'try {',
    '  if ($env:FOUNDRY_MEASURE_EXISTS -eq "0") { $k.DeleteValue("Path", $false) }',
    '  else {',
    '    $rk = [Microsoft.Win32.RegistryValueKind]::Parse([Microsoft.Win32.RegistryValueKind], $env:FOUNDRY_MEASURE_KIND)',
    '    $k.SetValue("Path", $env:FOUNDRY_MEASURE_PATH, $rk)',
    '  }',
    '} finally { $k.Dispose() }',
  ].join('; ');
  execFileSync(ps, ['-NoProfile', '-NonInteractive', '-Command', script], {
    env: {
      ...process.env,
      FOUNDRY_MEASURE_EXISTS: snapshot.exists ? '1' : '0',
      FOUNDRY_MEASURE_KIND: snapshot.kind || 'ExpandString',
      FOUNDRY_MEASURE_PATH: snapshot.value ?? '',
    },
    windowsHide: true,
  });
}

function runInstalled(launcher, args, env, stdinText, timeoutMs = 1_200_000) {
  const t0 = performance.now();
  let res;
  if (IS_WIN) {
    const cmdExe = join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'cmd.exe');
    const quoted = [launcher, ...args].map(a => `"${a}"`).join(' ');
    res = spawnSync(cmdExe, ['/d', '/s', '/c', `"${quoted}"`], {
      env, input: stdinText, encoding: 'utf8', windowsHide: true, windowsVerbatimArguments: true, timeout: timeoutMs,
    });
  } else {
    res = spawnSync(launcher, args, { env, input: stdinText, encoding: 'utf8', timeout: timeoutMs });
  }
  const wallMs = Math.round(performance.now() - t0);
  return { ...res, wallMs };
}

/** Measure OS peak memory (PeakWorkingSet64 on Windows via Job/Process, /usr/bin/time -v on Linux) of bundled runtime + app entry. */
function measureBundledPeakMiB(nodeBin, appEntry, args, env, stdinText, timeoutMs = 1_200_000) {
  const t0 = performance.now();
  if (IS_WIN) {
    const sysRoot = process.env.SystemRoot || process.env.WINDIR;
    const ps = join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    const work = mkdtempSync(join(tmpdir(), 'foundry-peak-win-'));
    try {
      const stdinFile = join(work, 'in.txt');
      const stdoutFile = join(work, 'out.txt');
      const stderrFile = join(work, 'err.txt');
      writeFileSync(stdinFile, stdinText ?? '', 'utf8');
      const psScript = [
        '$ErrorActionPreference = "Stop"',
        '$psi = New-Object System.Diagnostics.ProcessStartInfo',
        '$psi.FileName = $env:FOUNDRY_M_NODE',
        '$argList = (ConvertFrom-Json $env:FOUNDRY_M_ARGS)',
        '$escaped = $argList | ForEach-Object { if ($_ -match "[\\s`"]") { "`"" + ($_ -replace "`"", "\\`"") + "`"" } else { $_ } }',
        '$psi.Arguments = ($escaped -join " ")',
        '$psi.UseShellExecute = $false',
        '$psi.CreateNoWindow = $true',
        '$psi.RedirectStandardInput = $true',
        '$psi.RedirectStandardOutput = $true',
        '$psi.RedirectStandardError = $true',
        '$p = [System.Diagnostics.Process]::Start($psi)',
        '$inText = [System.IO.File]::ReadAllText($env:FOUNDRY_M_IN, [System.Text.Encoding]::UTF8)',
        '$p.StandardInput.Write($inText)',
        '$p.StandardInput.Close()',
        '$outTask = $p.StandardOutput.ReadToEndAsync()',
        '$errTask = $p.StandardError.ReadToEndAsync()',
        '$peak = [long]0',
        'while (-not $p.HasExited) {',
        '  try { $p.Refresh(); if ($p.PeakWorkingSet64 -gt $peak) { $peak = $p.PeakWorkingSet64 } } catch {}',
        '  Start-Sleep -Milliseconds 15',
        '}',
        '$p.WaitForExit()',
        'try { $p.Refresh(); if ($p.PeakWorkingSet64 -gt $peak) { $peak = $p.PeakWorkingSet64 } } catch {}',
        '[System.IO.File]::WriteAllText($env:FOUNDRY_M_OUT, $outTask.Result, [System.Text.Encoding]::UTF8)',
        '[System.IO.File]::WriteAllText($env:FOUNDRY_M_ERR, $errTask.Result, [System.Text.Encoding]::UTF8)',
        'Write-Output ("EXIT=" + $p.ExitCode + " PEAK=" + $peak)',
      ].join('\n');
      const fullArgs = [appEntry, ...args];
      const run = spawnSync(ps, ['-NoProfile', '-NonInteractive', '-Command', psScript], {
        env: {
          ...env,
          FOUNDRY_M_NODE: nodeBin,
          FOUNDRY_M_ARGS: JSON.stringify(fullArgs),
          FOUNDRY_M_IN: stdinFile,
          FOUNDRY_M_OUT: stdoutFile,
          FOUNDRY_M_ERR: stderrFile,
        },
        encoding: 'utf8',
        windowsHide: true,
        timeout: timeoutMs,
      });
      assert.equal(run.status, 0, `Windows peak wrapper failed: ${run.stderr}`);
      const m = /EXIT=(-?\d+)\s+PEAK=(\d+)/u.exec(run.stdout);
      assert(m, `Could not parse peak output: ${run.stdout}`);
      const peakBytes = Number.parseInt(m[2], 10);
      assert(peakBytes > 0, `Windows PeakWorkingSet64 sample was 0 bytes (probe failed to capture live process peak)`);
      return {
        status: Number.parseInt(m[1], 10),
        peakMiB: Number((peakBytes / (1024 * 1024)).toFixed(2)),
        wallMs: Math.round(performance.now() - t0),
        stdout: existsSync(stdoutFile) ? readFileSync(stdoutFile, 'utf8') : '',
        stderr: existsSync(stderrFile) ? readFileSync(stderrFile, 'utf8') : '',
      };
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  }
  const timeBin = existsSync('/usr/bin/time') ? '/usr/bin/time' : 'time';
  const res = spawnSync(timeBin, ['-v', nodeBin, appEntry, ...args], {
    env: { ...env, LC_ALL: 'C', LANG: 'C' }, input: stdinText, encoding: 'utf8', timeout: timeoutMs,
  });
  const m = /Maximum resident set size \(kbytes\):\s*(\d+)/u.exec(res.stderr ?? '');
  assert(m, `Could not parse /usr/bin/time -v output: ${res.stderr}`);
  return {
    status: res.status ?? 1,
    peakMiB: Number((Number.parseInt(m[1], 10) / 1024).toFixed(2)),
    wallMs: Math.round(performance.now() - t0),
    stdout: res.stdout ?? '',
    stderr: res.stderr ?? '',
  };
}

function snapshotPersistence(installRoot) {
  if (IS_WIN) {
    const sysRoot = process.env.SystemRoot || process.env.WINDIR;
    const ps = join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    const script = [
      '$ErrorActionPreference = "Stop"',
      '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
      '$root = $env:FOUNDRY_M_ROOT.ToLowerInvariant()',
      '$procs = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.ToLowerInvariant().StartsWith($root) } | Select-Object -ExpandProperty ProcessId)',
      '$runKey = Get-ItemProperty -Path "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" -ErrorAction SilentlyContinue',
      '$runEntries = if ($runKey) { @($runKey.PSObject.Properties | Where-Object { $_.Name -notlike "PS*" } | ForEach-Object { "$($_.Name)=$($_.Value)" } | Sort-Object) } else { @() }',
      '$rawTasks = @(schtasks.exe /Query /FO CSV /NH)',
      'if ($LASTEXITCODE -ne 0) { throw "schtasks query failed" }',
      '$tasks = @($rawTasks | ConvertFrom-Csv -Header Name,NextRun,Status | Select-Object -ExpandProperty Name | Sort-Object -Unique)',
      'ConvertTo-Json -Compress @{ procs = $procs; run = $runEntries; tasks = $tasks }',
    ].join('; ');
    const out = execFileSync(ps, ['-NoProfile', '-NonInteractive', '-Command', script], {
      env: { ...process.env, FOUNDRY_M_ROOT: installRoot },
      encoding: 'utf8',
      windowsHide: true,
    });
    return JSON.parse(out.trim());
  }
  const psRes = spawnSync('/bin/ps', ['-eo', 'pid,args'], { encoding: 'utf8' });
  assert.equal(psRes.status, 0, 'ps persistence probe failed');
  const procs = (psRes.stdout ?? '').split('\n').filter(line => line.includes(installRoot));
  const cronRes = spawnSync('/usr/bin/crontab', ['-l'], { encoding: 'utf8' });
  const tasks = cronRes.status === 0 ? (cronRes.stdout ?? '').split('\n').filter(Boolean) : [];
  return { procs, run: [], tasks };
}

async function generateSyntheticTakeout(archiveDir, targetMiB) {
  mkdirSync(archiveDir, { recursive: true });
  const targetBytes = targetMiB * 1024 * 1024;
  const contacts = Buffer.concat([
    generateSyntheticVcards(10, 801),
    Buffer.from(
      [
        'BEGIN:VCARD',
        'VERSION:3.0',
        'FN:TEST ONLY Measure Contact',
        `NOTE:TEST ONLY v1 measurement needle ${NEEDLE}`,
        `EMAIL:${syntheticEmail('measure-contact')}`,
        'END:VCARD',
        '',
      ].join('\r\n'),
      'utf8',
    ),
  ]);
  const calendar = generateSyntheticIcalendar(8, 802);
  await writeZipArchive(join(archiveDir, 'takeout-20261229T000000Z-001.zip'), [
    { path: 'Takeout/Contacts/All Contacts/All Contacts.vcf', data: contacts, compression: 'deflate' },
    { path: 'Takeout/Calendar/Synthetic.ics', data: calendar, compression: 'store' },
  ]);
  const mailStats = await writeSyntheticLargeMboxZip(join(archiveDir, 'takeout-20261229T000000Z-002.zip'), {
    targetBytes,
    seed: 20261229,
    minMessageBytes: 192 * 1024,
    maxMessageBytes: 320 * 1024,
    compression: 'deflate',
  });
  return {
    expectedItems: mailStats.messageCount + 11 + 1,
    mailMessages: mailStats.messageCount,
    uncompressedBytes: mailStats.uncompressedBytes,
    compressedBytes: mailStats.compressedBytes,
  };
}

function renderMarkdown(report) {
  const lines = [];
  lines.push('# BackThought v1 Success Measures');
  lines.push('');
  lines.push('> Status: **v1 candidate measurement record (not released).** Generated by `scripts/measure-v1.mjs` against the installed release bundle. Do **not** ship this file inside release bundles (circular artifact hash).');
  lines.push('');
  lines.push('## Run Metadata');
  lines.push('');
  lines.push(`- **Commit:** \`${report.commit}\``);
  lines.push(`- **Candidate version:** \`${report.version}\``);
  lines.push(`- **Target archive:** \`${report.archiveName}\``);
  lines.push(`- **Archive SHA-256:** \`${report.archiveSha256}\``);
  lines.push(`- **Machine:** ${report.machine}`);
  lines.push(`- **Measured at (UTC):** \`${report.measuredAt}\``);
  lines.push(`- **Run / Source:** ${report.runLink}`);
  lines.push('');
  lines.push('## PRODUCT_SPEC.md §11 Measures');
  lines.push('');
  lines.push('| Requirement | Exact command | Commit | Artifact SHA-256 | Machine | Raw values | Limit | Run / Source | Status |');
  lines.push('|---|---|---|---|---|---|---|---|---|');
  for (const row of report.specRows) {
    lines.push(`| ${row.requirement} | \`${row.command}\` | \`${report.commit}\` | \`${report.archiveSha256.slice(0, 12)}...\` | ${report.machineShort} | ${row.rawValues} | ${row.limit} | ${report.runLink} | **${row.status}** |`);
  }
  lines.push('');
  lines.push('## ARCHITECTURE.md §9 Peak Memory per Command (Installed Bundle, 3 Runs)');
  lines.push('');
  lines.push('| Command | Run 1 (MiB) | Run 2 (MiB) | Run 3 (MiB) | Worst (MiB) | Ceiling (MiB) | Status |');
  lines.push('|---|---:|---:|---:|---:|---:|---|');
  for (const m of report.memoryRows) {
    const r = m.runsMiB;
    lines.push(`| \`${m.command}\` | ${r[0] ?? '—'} | ${r[1] ?? '—'} | ${r[2] ?? '—'} | **${m.worstMiB}** | ${m.ceilingMiB} | **${m.status}** |`);
  }
  lines.push('');
  lines.push('## Archive Identifier Scanner Output (Verbatim Node Exemption)');
  lines.push('');
  lines.push('```text');
  for (const line of report.scannerLogs) lines.push(line);
  lines.push('```');
  lines.push('');
  lines.push('## Not Established (Owner-Gated / Deferred Before P-8)');
  lines.push('');
  lines.push('> **Windows 11 Smart App Control: untested and not supported in unsigned v0.1.0 (`D-25`).** GitHub runners do not enforce Smart App Control, and passing CI is not evidence that BackThought runs with it enabled. Never disable Windows Smart App Control to run BackThought; Smart App Control verification (`O-2`) moves to the first SignPath-signed build after public release.');
  lines.push('');
  lines.push('| Item | Status | Notes |');
  lines.push('|---|---|---|');
  lines.push('| **Q-2:** Final public product name, package scope, and hosting organization | **DECIDED (D-26)** | Product name `BackThought`, CLI and npm package `backthought`, public repository `Dysfunction-Junction/backthought`. |');
  lines.push('| **Q-4:** Windows code-signing decision | **DECIDED (D-16, D-19, D-25)** | Unsigned $0 v0.1.0 ships with SHA-256 hashes and build provenance; apply to SignPath Foundation ($0 open-source code signing) immediately after public v0.1.0 release. |');
  lines.push('| **O-2 / D-22 / D-25:** Windows 11 Smart App Control test (Mark of the Web, enforcing mode) | **DEFERRED TO SIGNED BUILD (D-25)** | Untested and not supported in unsigned v0.1.0; never advise users to disable Smart App Control. Clean Windows 11 Smart App Control test moves to the first SignPath-signed build. |');
  lines.push('| **Public-repo provenance & re-measurement** | **NOT RUN** | Pre-P-8 artifacts from this working repo are never shipped; the clean single-commit public repo must rebuild, re-attest, and re-measure. |');
  lines.push('| **WinGet install from public source** | **DEFERRED** | Deferred from v1 after `winget validate` v1.30.320 rejected `.cmd` nested portable launchers (`The file type of the referenced file is not allowed`); no unsigned `.exe` wrapper is shipped. |');
  for (const fb of report.fallbacks) {
    lines.push(`| **Disclosure / fallback:** ${fb.item} | **DISCLOSED** | ${fb.detail} |`);
  }
  lines.push('');
  return lines.join('\n');
}

async function runMeasurements(opts) {
  assert(opts.assetsDir && opts.version, 'Required: --assets-dir <dir> --version <ver>');
  const assetsDir = resolve(opts.assetsDir);
  const target = IS_WIN ? 'win32-x64' : 'linux-x64';
  const archiveName = IS_WIN ? `backthought-${opts.version}-win32-x64.zip` : `backthought-${opts.version}-linux-x64.tar.gz`;
  const installerName = IS_WIN ? 'install.ps1' : 'install.sh';
  const archivePath = join(assetsDir, archiveName);
  const installerPath = join(assetsDir, installerName);
  assert(existsSync(archivePath), `Missing archive: ${archivePath}`);
  assert(existsSync(installerPath), `Missing installer: ${installerPath}`);

  const commit = gitHeadSha();
  const archiveSha256 = sha256File(archivePath);
  const machine = machineDescription(opts.hardwareLabel);
  const machineShort = `${process.platform}-${process.arch} (${(totalmem() / (1024 ** 3)).toFixed(0)} GiB RAM, non-Tier-0 host)`;
  const work = mkdtempSync(join(tmpdir(), 'foundry-measure-v1-'));
  const origWinPath = IS_WIN ? readWinUserPath() : null;
  const fallbacks = [];
  fallbacks.push({
    item: 'Measurement hardware vs Tier 0 target',
    detail: `Measured on ${machineShort}; results are host/runner hardware, not a 4 GiB Tier 0 PC.`,
  });

  try {
    // 1. Generate synthetic >= 1 GiB Takeout archive once (seeded, deterministic).
    const takeoutDir = join(work, 'takeout-1gib');
    const takeoutStats = await generateSyntheticTakeout(takeoutDir, opts.takeoutMib);
    const takeoutGiB = (takeoutStats.uncompressedBytes / (1024 ** 3)).toFixed(2);

    const envRoot = join(work, 'env');
    mkdirSync(envRoot, { recursive: true });
    const runEnv = IS_WIN
      ? { ...process.env, LOCALAPPDATA: envRoot }
      : { HOME: envRoot, PATH: '/usr/local/bin:/usr/bin:/bin', TMPDIR: work };
    const installRoot = IS_WIN
      ? join(envRoot, 'Programs', 'BackThought')
      : join(envRoot, '.local', 'share', 'backthought-app');
    const launcher = IS_WIN
      ? join(installRoot, 'bin', 'backthought.cmd')
      : join(envRoot, '.local', 'bin', 'backthought');
    const bundledNode = join(installRoot, 'versions', opts.version, 'runtime', IS_WIN ? 'node.exe' : 'node');
    const bundledEntry = join(installRoot, 'versions', opts.version, 'app', 'bin', 'backthought.mjs');

    const beforePersist = snapshotPersistence(installRoot);

    // Measure 1: Fresh install to first search result (3 runs, >= 1 GiB synthetic Takeout).
    const installToSearchTimesSec = [];
    let lastVaultDir = '';
    let lastRecoveryKey = '';
    let lastExpectedItems = takeoutStats.expectedItems;

    for (let runIdx = 0; runIdx < opts.runs; runIdx++) {
      const vaultDir = join(work, `vault-run-${runIdx + 1}`);
      lastVaultDir = vaultDir;
      const tStart = performance.now();

      // Run real installer.
      const inst = IS_WIN
        ? spawnSync(join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
            ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', installerPath],
            { env: runEnv, encoding: 'utf8', windowsHide: true, timeout: 300_000 })
        : spawnSync('/bin/sh', [installerPath], { env: runEnv, encoding: 'utf8', timeout: 300_000 });
      assert.equal(inst.status, 0, `Installer failed on run ${runIdx + 1}: ${inst.stderr}`);

      const initRes = runInstalled(launcher, ['init', '--vault', vaultDir, '--passphrase-stdin', '--json'], runEnv, `${PASSPHRASE}\n`);
      assert.equal(initRes.status, 0, `init failed: ${initRes.stderr}`);
      lastRecoveryKey = JSON.parse(initRes.stdout).recoveryKey;

      const impRes = runInstalled(launcher, ['import', takeoutDir, '--vault', vaultDir, '--passphrase-stdin', '--json'], runEnv, `${PASSPHRASE}\n`);
      assert.equal(impRes.status, 0, `import failed: ${impRes.stderr}`);
      const impJson = JSON.parse(impRes.stdout);
      assert.equal(impJson.itemsAdded, lastExpectedItems, `Expected ${lastExpectedItems} items, got ${impJson.itemsAdded}`);

      const searchRes = runInstalled(launcher, ['search', NEEDLE, '--vault', vaultDir, '--passphrase-stdin', '--json'], runEnv, `${PASSPHRASE}\n`);
      assert.equal(searchRes.status, 0, `search failed: ${searchRes.stderr}`);
      const searchJson = JSON.parse(searchRes.stdout);
      assert(searchJson.results.length >= 1, 'Expected planted needle search hit');

      const elapsedSec = Number(((performance.now() - tStart) / 1000).toFixed(2));
      installToSearchTimesSec.push(elapsedSec);
    }
    const worstInstallSec = Math.max(...installToSearchTimesSec);
    const installPass = worstInstallSec < 1800;

    // Measure 2: Restore drill from second copy (using smaller seeded vault on same installed bundle for speed + exact check).
    const drillOrig = join(work, 'drill-original');
    const drillCopy = join(work, 'drill-second-copy');
    const drillRestored = join(work, 'drill-restored');
    const tinyTakeout = join(work, 'tiny-takeout');
    const tinyStats = await generateSyntheticTakeout(tinyTakeout, 1);

    const dInit = runInstalled(launcher, ['init', '--vault', drillOrig, '--passphrase-stdin', '--json'], runEnv, `${PASSPHRASE}\n`);
    assert.equal(dInit.status, 0, `drill init failed: ${dInit.stderr}`);
    const dImp = runInstalled(launcher, ['import', tinyTakeout, '--vault', drillOrig, '--passphrase-stdin', '--json'], runEnv, `${PASSPHRASE}\n`);
    assert.equal(dImp.status, 0, `drill import failed: ${dImp.stderr}`);
    const dImpCount = JSON.parse(dImp.stdout).itemsAdded;
    const dSearchBefore = JSON.parse(runInstalled(launcher, ['search', NEEDLE, '--vault', drillOrig, '--passphrase-stdin', '--json'], runEnv, `${PASSPHRASE}\n`).stdout).results;

    const dCopyInit = runInstalled(launcher, ['vault', 'copy', 'init', drillCopy, '--vault', drillOrig, '--label', 'measure-copy', '--passphrase-stdin', '--json'], runEnv, `${PASSPHRASE}\n`);
    assert.equal(dCopyInit.status, 0, `copy init failed: ${dCopyInit.stderr}`);
    const dSeal = runInstalled(launcher, ['vault', 'seal', drillCopy, '--vault', drillOrig, '--passphrase-stdin', '--json'], runEnv, `${PASSPHRASE}\n`);
    assert.equal(dSeal.status, 0, `vault seal failed: ${dSeal.stderr}`);
    const sealJson = JSON.parse(dSeal.stdout);
    const compactAnchor = typeof sealJson.anchor === 'string'
      ? sealJson.anchor
      : (sealJson.anchor?.compact ?? sealJson.compactAnchor);
    assert(typeof compactAnchor === 'string' && compactAnchor.length > 0, `Missing compact anchor in seal output: ${dSeal.stdout}`);
    const verifyOrig = JSON.parse(runInstalled(launcher, ['vault', 'verify', '--vault', drillOrig, '--json'], runEnv).stdout);
    const headOrig = JSON.parse(readFileSync(join(drillOrig, 'vault', 'HEAD.json'), 'utf8'));

    // Delete original working vault completely, then restore into clean folder using only copy + anchor + passphrase + installed bundle.
    rmSync(drillOrig, { recursive: true, force: true });
    const dRestore = runInstalled(launcher, ['vault', 'restore', drillCopy, '--anchor', compactAnchor, '--vault', drillRestored, '--passphrase-stdin', '--json'], runEnv, `${PASSPHRASE}\n`);
    assert.equal(dRestore.status, 0, `vault restore failed: ${dRestore.stderr}`);
    const verifyRestored = JSON.parse(runInstalled(launcher, ['vault', 'verify', '--vault', drillRestored, '--json'], runEnv).stdout);
    const headRestored = JSON.parse(readFileSync(join(drillRestored, 'vault', 'HEAD.json'), 'utf8'));
    const dSearchAfter = JSON.parse(runInstalled(launcher, ['search', NEEDLE, '--vault', drillRestored, '--passphrase-stdin', '--json'], runEnv, `${PASSPHRASE}\n`).stdout).results;

    const restoreOk = verifyRestored.ok === true
      && headRestored.manifest_sha256 === headOrig.manifest_sha256
      && headRestored.segment === headOrig.segment
      && verifyRestored.sealedSegments === verifyOrig.sealedSegments
      && verifyRestored.lastSealedEvent === verifyOrig.lastSealedEvent
      && dSearchAfter.length === dSearchBefore.length
      && dSearchAfter[0]?.itemId === dSearchBefore[0]?.itemId
      && dImpCount === tinyStats.expectedItems;
    fallbacks.push({
      item: 'Restore drill disk locality',
      detail: 'Both original working vault and second-copy directory resided on the same local test volume during automated measurement.',
    });

    // Measure 3: Zero network packets during import and search (with mandatory positive control).
    const netVault = join(work, 'net-vault');
    const attemptLog = join(work, 'net-attempts.log');
    const controlLog = join(work, 'net-control.log');
    writeFileSync(attemptLog, '', 'utf8');
    writeFileSync(controlLog, '', 'utf8');
    let positiveControlDetected = false;
    let networkViolations = 0;
    let netMethod = '';

    if (IS_WIN) {
      netMethod = 'Bundled Node runtime + offline-preload.mjs (positive control: fetch + net.connect)';
      const ctrl = spawnSync(bundledNode, ['--import', PRELOAD_URL, '--input-type=module', '-e', "await fetch('http://127.0.0.1:1')"], {
        env: { ...runEnv, CLI_OFFLINE_LOG: controlLog }, encoding: 'utf8', windowsHide: true,
      });
      positiveControlDetected = ctrl.status !== 0 && /OFFLINE_GATE_VIOLATION/u.test(ctrl.stderr ?? '');

      const nEnv = { ...runEnv, CLI_OFFLINE_LOG: attemptLog };
      const nInit = spawnSync(bundledNode, ['--import', PRELOAD_URL, bundledEntry, 'init', '--vault', netVault, '--passphrase-stdin'], {
        env: nEnv, input: `${PASSPHRASE}\n`, encoding: 'utf8', windowsHide: true,
      });
      assert.equal(nInit.status, 0, `net init failed: ${nInit.stderr}`);
      const nImp = spawnSync(bundledNode, ['--import', PRELOAD_URL, bundledEntry, 'import', tinyTakeout, '--vault', netVault, '--passphrase-stdin', '--json'], {
        env: nEnv, input: `${PASSPHRASE}\n`, encoding: 'utf8', windowsHide: true,
      });
      assert.equal(nImp.status, 0, `net import failed: ${nImp.stderr}`);
      const nSearch = spawnSync(bundledNode, ['--import', PRELOAD_URL, bundledEntry, 'search', NEEDLE, '--vault', netVault, '--passphrase-stdin', '--json'], {
        env: nEnv, input: `${PASSPHRASE}\n`, encoding: 'utf8', windowsHide: true,
      });
      assert.equal(nSearch.status, 0, `net search failed: ${nSearch.stderr}`);
      const lines = readFileSync(attemptLog, 'utf8').trim().split(/\r?\n/u).filter(Boolean);
      networkViolations = lines.length;
      fallbacks.push({
        item: 'Windows network-packet audit method',
        detail: 'Used bundled Node offline-preload.mjs with positive control (standard user cannot enable Windows Filtering Platform auditpol without elevation); Linux CI additionally runs strace -f -e trace=socket,connect,sendto,sendmsg.',
      });
    } else {
      netMethod = 'Linux strace -f -e trace=socket,connect,sendto,sendmsg (with AF_INET positive control)';
      const straceBin = existsSync('/usr/bin/strace') ? '/usr/bin/strace' : '/bin/strace';
      const negTrace = join(work, 'strace-neg.log');
      spawnSync(straceBin, ['-f', '-e', 'trace=socket,connect,sendto,sendmsg', '-o', negTrace, bundledNode, '--input-type=module', '-e', "import net from 'node:net'; const s = net.connect(1, '127.0.0.1'); s.on('error', () => {});"], {
        env: runEnv, encoding: 'utf8', timeout: 30_000,
      });
      positiveControlDetected = /\bAF_INET6?\b/u.test(readFileSync(negTrace, 'utf8'));

      const nInit = runInstalled(launcher, ['init', '--vault', netVault, '--passphrase-stdin'], runEnv, `${PASSPHRASE}\n`);
      assert.equal(nInit.status, 0);
      const impTrace = join(work, 'strace-imp.log');
      const impRes = spawnSync(straceBin, ['-f', '-e', 'trace=socket,connect,sendto,sendmsg', '-o', impTrace, bundledNode, bundledEntry, 'import', tinyTakeout, '--vault', netVault, '--passphrase-stdin', '--json'], {
        env: runEnv, input: `${PASSPHRASE}\n`, encoding: 'utf8',
      });
      assert.equal(impRes.status, 0);
      const searchTrace = join(work, 'strace-search.log');
      const sRes = spawnSync(straceBin, ['-f', '-e', 'trace=socket,connect,sendto,sendmsg', '-o', searchTrace, bundledNode, bundledEntry, 'search', NEEDLE, '--vault', netVault, '--passphrase-stdin', '--json'], {
        env: runEnv, input: `${PASSPHRASE}\n`, encoding: 'utf8',
      });
      assert.equal(sRes.status, 0);
      const inetImp = readFileSync(impTrace, 'utf8').split('\n').filter(l => /\bAF_INET6?\b/u.test(l));
      const inetSearch = readFileSync(searchTrace, 'utf8').split('\n').filter(l => /\bAF_INET6?\b/u.test(l));
      networkViolations = inetImp.length + inetSearch.length;
    }
    const zeroNetworkPass = positiveControlDetected && networkViolations === 0;

    // Measure 5: Peak memory per ARCH §9 command (3 runs each, installed bundle).
    const memoryRows = [];
    const recordMem = (command, ceilingMiB, fn) => {
      const runsMiB = [];
      for (let i = 0; i < opts.runs; i++) {
        const m = fn(i);
        assert.equal(m.status, 0, `Memory measurement failed for ${command} run ${i + 1}: ${m.stderr}`);
        runsMiB.push(m.peakMiB);
      }
      const worstMiB = Math.max(...runsMiB);
      memoryRows.push({
        command,
        runsMiB,
        worstMiB,
        ceilingMiB,
        status: worstMiB <= ceilingMiB ? 'PASS' : 'FAIL',
      });
    };

    recordMem('vault verify (no key)', 128, () =>
      measureBundledPeakMiB(bundledNode, bundledEntry, ['vault', 'verify', '--vault', lastVaultDir, '--json'], runEnv, ''),
    );
    recordMem('backthought check (own process)', 128, () =>
      measureBundledPeakMiB(bundledNode, bundledEntry, ['check', '--vault', lastVaultDir, '--json'], runEnv, ''),
    );
    recordMem('init (passphrase KDF)', 256, i =>
      measureBundledPeakMiB(bundledNode, bundledEntry, ['init', '--vault', join(work, `mem-init-${i}`), '--passphrase-stdin', '--json'], runEnv, `${PASSPHRASE}\n`),
    );
    recordMem('import (synthetic archive)', 256, i => {
      const v = join(work, `mem-imp-${i}`);
      const r = runInstalled(launcher, ['init', '--vault', v, '--passphrase-stdin', '--json'], runEnv, `${PASSPHRASE}\n`);
      assert.equal(r.status, 0);
      return measureBundledPeakMiB(bundledNode, bundledEntry, ['import', tinyTakeout, '--vault', v, '--passphrase-stdin', '--json'], runEnv, `${PASSPHRASE}\n`);
    });
    recordMem('search (passphrase KDF)', 256, () =>
      measureBundledPeakMiB(bundledNode, bundledEntry, ['search', NEEDLE, '--vault', lastVaultDir, '--passphrase-stdin', '--json'], runEnv, `${PASSPHRASE}\n`),
    );
    recordMem('search (recovery key, no KDF)', 192, () =>
      measureBundledPeakMiB(bundledNode, bundledEntry, ['search', NEEDLE, '--vault', lastVaultDir, '--recovery-key-stdin', '--json'], runEnv, `${lastRecoveryKey}\n`),
    );
    const allMemPass = memoryRows.every(r => r.status === 'PASS');

    // Measure 4: Zero resident processes + persistence diff (after all commands finish).
    const afterPersist = snapshotPersistence(installRoot);
    const residentProcs = afterPersist.procs.length;
    const addedRunKeys = afterPersist.run.filter(x => !beforePersist.run.includes(x)).length;
    const addedTasks = afterPersist.tasks.filter(x => !beforePersist.tasks.includes(x)).length;
    const zeroResidentPass = residentProcs === 0 && addedRunKeys === 0 && addedTasks === 0;

    // Measure 6: Zero personal identifiers (repo tree + release assets with verbatim Node exemption line).
    const treeScan = spawnSync(process.execPath, [join(REPO_ROOT, 'scripts', 'check-identifiers.mjs')], {
      cwd: REPO_ROOT, encoding: 'utf8', windowsHide: true,
    });
    const expectedList = opts.expectedAssets
      ? opts.expectedAssets.split(',').map(s => s.trim()).filter(Boolean)
      : [archiveName, installerName, 'SHA256SUMS'];
    const archiveScan = scanReleaseAssets(assetsDir, expectedList);
    const zeroIdentifiersPass = treeScan.status === 0 && archiveScan.ok;

    const specRows = [
      {
        requirement: 'Install to first search result (>= 1 GiB synthetic Takeout)',
        command: `${installerName} && backthought init && backthought import && backthought search`,
        rawValues: `${takeoutGiB} GiB uncompressed (${takeoutStats.expectedItems} items); ${opts.runs} run(s): ${installToSearchTimesSec.map(s => `${s}s`).join(', ')} (worst ${worstInstallSec}s; download & human time excluded; host hardware, not 4 GiB Tier 0)`,
        limit: '< 1800s (30 min)',
        status: installPass ? 'PASS' : 'FAIL',
      },
      {
        requirement: 'Restore drill from second copy onto clean folder',
        command: 'backthought vault seal && backthought vault restore --anchor ... && backthought search',
        rawValues: `manifest ${headRestored.manifest_sha256.slice(0, 12)}... === original, segment=${headRestored.segment}, lastSealedEvent=${verifyRestored.lastSealedEvent}, items=${dImpCount}, search hits=${dSearchAfter.length} (exact itemId match; shared local disk disclosed)`,
        limit: 'Exact head, count, and search equality',
        status: restoreOk ? 'PASS' : 'FAIL',
      },
      {
        requirement: 'Zero network traffic during import and search',
        command: netMethod,
        rawValues: IS_WIN
          ? `JS preload positiveControlDetected=${positiveControlDetected}, violations=${networkViolations}; Windows OS-level WFP packet audit NOT RUN (requires elevation); Linux CI runs strace`
          : `strace positiveControlDetected=${positiveControlDetected}, AF_INET violations=${networkViolations}`,
        limit: '0 packets / attempts (positive control detected)',
        status: IS_WIN ? (zeroNetworkPass ? 'PASS (JS preload; WFP NOT RUN)' : 'FAIL') : (zeroNetworkPass ? 'PASS' : 'FAIL'),
      },
      {
        requirement: 'Zero resident processes and no added autoruns/tasks',
        command: 'Process list + Run keys / scheduled tasks diff after commands',
        rawValues: `residentFromInstallRoot=${residentProcs}, addedRunKeys=${addedRunKeys}, addedTasks=${addedTasks}`,
        limit: '0 resident processes, 0 added tasks/autoruns',
        status: zeroResidentPass ? 'PASS' : 'FAIL',
      },
      {
        requirement: 'Peak memory per command (ARCH §9)',
        command: 'Installed bundle commands (3 runs each, worst value)',
        rawValues: memoryRows.map(m => `${m.command}: ${m.worstMiB}/${m.ceilingMiB} MiB`).join('; '),
        limit: 'Within ARCH §9 ceilings',
        status: allMemPass ? 'PASS' : 'FAIL',
      },
      {
        requirement: 'Zero personal identifiers (repo tree + release archive)',
        command: 'check-identifiers.mjs + check-archive-identifiers.mjs',
        rawValues: `treeExit=${treeScan.status}, archiveOk=${archiveScan.ok}, nodeExemptionLogged=${archiveScan.logs.some(l => l.startsWith('EXEMPT: official Node binary'))}`,
        limit: '0 findings (exact-hash Node exemption only)',
        status: zeroIdentifiersPass ? 'PASS' : 'FAIL',
      },
    ];

    const report = {
      commit,
      version: opts.version,
      target,
      archiveName,
      archiveSha256,
      machine,
      machineShort,
      measuredAt: new Date().toISOString().replace(/\.\d{3}Z$/u, 'Z'),
      runLink: opts.runLink,
      specRows,
      memoryRows,
      scannerLogs: [
        `tree-scan: ${(treeScan.stdout ?? '').trim() || 'failed'}`,
        ...archiveScan.logs,
        ...(archiveScan.errors.length > 0 ? archiveScan.errors : ['Archive identifier scan passed.']),
      ],
      fallbacks,
      allPassed: specRows.every(r => r.status.startsWith('PASS')),
    };

    if (opts.outJson) writeFileSync(resolve(opts.outJson), JSON.stringify(report, null, 2) + '\n', 'utf8');
    const md = renderMarkdown(report);
    if (opts.outMd) writeFileSync(resolve(opts.outMd), md, 'utf8');
    console.log(JSON.stringify({ ok: report.allPassed, commit, archiveSha256, installToSearchTimesSec, memoryRows }));
    if (!report.allPassed) process.exit(1);
  } finally {
    if (IS_WIN && origWinPath !== null) writeWinUserPath(origWinPath);
    rmSync(work, { recursive: true, force: true });
  }
}

const opts = parseArgs(process.argv.slice(2));
if (opts.renderOnly) {
  assert(opts.inJson && opts.outMd, 'Usage: --render-only --in-json <path> --out-md <path>');
  const report = JSON.parse(readFileSync(resolve(opts.inJson), 'utf8'));
  writeFileSync(resolve(opts.outMd), renderMarkdown(report), 'utf8');
} else {
  await runMeasurements(opts);
}
