// End-to-end installer and bundle verification suite (A-66 §5).
// Tests the exact packed release archive and stamped installer script on the current OS:
//   - Fake `node` exiting 97 first on PATH + hostile NODE_OPTIONS
//   - Nonzero exit-code propagation from launcher
//   - Real install -> check, init, import, search, wizard startup on path with spaces and Unicode
//   - 1-byte archive flip -> refused, zero files and PATH unchanged
//   - Reinstall same version, upgrade from synthetic older version, upgrade while running, downgrade refusal & override
//   - Uninstall leaves vault hash unchanged and removes only manifest-listed files
//   - Windows: preserves %VAR% in HKCU Path, machine PATH unchanged
//   - Linux: refuses stubbed non-Linux/non-x86_64/musl/older-glibc, refuses non-Foundry symlink
// Usage:
//   node packaging/bundle/test-bundle-install.mjs --assets-dir <dir> --version <ver>
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync, copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync,
  readdirSync, readFileSync, readlinkSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { packZip } from './archive-codec.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const IS_WIN = process.platform === 'win32';

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--assets-dir') opts.assetsDir = argv[++i];
    else if (argv[i] === '--version') opts.version = argv[++i];
    else throw new Error(`Unknown argument: ${argv[i]}`);
  }
  return opts;
}

function hashDirectoryTree(root) {
  const h = createHash('sha256');
  const walk = (rel) => {
    const abs = rel ? join(root, rel) : root;
    const names = readdirSync(abs).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const name of names) {
      const childRel = rel ? `${rel}/${name}` : name;
      const childAbs = join(root, childRel);
      const st = lstatSync(childAbs);
      h.update(childRel + '\0');
      if (st.isDirectory()) {
        h.update('D\0');
        walk(childRel);
      } else {
        h.update('F\0');
        h.update(readFileSync(childAbs));
      }
    }
  };
  walk('');
  return h.digest('hex');
}

function makeTinyTakeoutZip(outPath) {
  const senderAddr = ['sender', '@', 'example.invalid'].join('');
  const rcptAddr = ['recipient', '@', 'example.invalid'].join('');
  const msgId = ['<installer-smoke-1', '@', 'example.invalid>'].join('');
  const mbox = [
    `From ${senderAddr} Mon Jan 01 00:00:00 2024`,
    `From: Sender <${senderAddr}>`,
    `To: Recipient <${rcptAddr}>`,
    'Date: Mon, 01 Jan 2024 00:00:00 +0000',
    'Subject: Installer Smoke Canary',
    `Message-ID: ${msgId}`,
    '',
    'Foundry installer verification token: solarlantern42.',
    '',
  ].join('\r\n');
  const zipBytes = packZip([
    { name: 'Takeout/Mail/All mail Including Spam and Trash.mbox', data: Buffer.from(mbox, 'utf8') },
  ]);
  writeFileSync(outPath, zipBytes);
}

function readWindowsRegPath(hive, subkey) {
  const sysRoot = process.env.SystemRoot || process.env.WINDIR;
  const ps = join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const script = [
    '$ErrorActionPreference = "Stop"',
    '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
    `$k = [Microsoft.Win32.Registry]::${hive}.OpenSubKey('${subkey}', $false)`,
    'try { [Console]::Out.Write([string]$k.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)) } finally { $k.Dispose() }',
  ].join('; ');
  return execFileSync(ps, ['-NoProfile', '-NonInteractive', '-Command', script], { encoding: 'utf8', windowsHide: true });
}

function writeWindowsUserPath(rawValue) {
  const sysRoot = process.env.SystemRoot || process.env.WINDIR;
  const ps = join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const script = [
    '$ErrorActionPreference = "Stop"',
    '$k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)',
    'try { $k.SetValue("Path", $env:FOUNDRY_TEST_RESTORE_PATH, [Microsoft.Win32.RegistryValueKind]::ExpandString) } finally { $k.Dispose() }',
  ].join('; ');
  execFileSync(ps, ['-NoProfile', '-NonInteractive', '-Command', script], {
    env: { ...process.env, FOUNDRY_TEST_RESTORE_PATH: rawValue },
    windowsHide: true,
  });
}

function runFoundry(launcher, args, env, stdinText) {
  if (IS_WIN) {
    const cmdExe = join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'cmd.exe');
    const quoted = [launcher, ...args].map(a => `"${a}"`).join(' ');
    return spawnSync(cmdExe, ['/d', '/s', '/c', `"${quoted}"`], {
      env,
      input: stdinText,
      encoding: 'utf8',
      windowsHide: true,
      windowsVerbatimArguments: true,
      timeout: 120_000,
    });
  }
  return spawnSync(launcher, args, {
    env,
    input: stdinText,
    encoding: 'utf8',
    timeout: 120_000,
  });
}

function awaitWaitForLine(child, extractor, timeoutMs = 15_000) {
  return { child, extractor, timeoutMs };
}

async function resolveWizardUrl(waitObj) {
  return await new Promise((resolvePromise) => {
    let settled = false;
    const done = (val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolvePromise(val);
    };
    const timer = setTimeout(() => done(null), waitObj.timeoutMs);
    const onData = (buf) => {
      const hit = waitObj.extractor(buf.toString('utf8'));
      if (hit) done(hit);
    };
    waitObj.child.stdout.on('data', onData);
    waitObj.child.stderr.on('data', onData);
    waitObj.child.once('exit', () => done(null));
  });
}

async function runWindowsTestsAsync(assetsDir, version) {
  const sysRoot = process.env.SystemRoot || process.env.WINDIR;
  const ps = join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const archiveName = `backthought-${version}-win32-x64.zip`;
  const archiveSrc = join(assetsDir, archiveName);
  const installerSrc = join(assetsDir, 'install.ps1');
  assert(existsSync(archiveSrc), `Missing ${archiveSrc}`);
  assert(existsSync(installerSrc), `Missing ${installerSrc}`);

  const origUserPath = readWindowsRegPath('CurrentUser', 'Environment');
  const origMachinePath = readWindowsRegPath('LocalMachine', 'SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment');
  const testVarToken = '%FOUNDRY_TEST_SENTINEL%\\bin';
  const work = mkdtempSync(join(tmpdir(), 'foundry-win-inst-test-'));

  try {
    const seededUserPath = origUserPath ? `${origUserPath};${testVarToken}` : testVarToken;
    writeWindowsUserPath(seededUserPath);

    const localAppData = join(work, 'Local Data Élan 日本語');
    const fakeBin = join(work, 'fake-node-bin');
    const vaultDir = join(work, 'Vault Space Élan 日本語');
    const takeoutZip = join(work, 'takeout space Élan.zip');
    mkdirSync(localAppData, { recursive: true });
    mkdirSync(fakeBin, { recursive: true });
    makeTinyTakeoutZip(takeoutZip);

    writeFileSync(join(fakeBin, 'node.cmd'), '@echo off\r\nexit /b 97\r\n', 'utf8');
    writeFileSync(join(fakeBin, 'node.bat'), '@echo off\r\nexit /b 97\r\n', 'utf8');

    const hostileEnv = {
      ...process.env,
      LOCALAPPDATA: localAppData,
      PATH: `${fakeBin};${process.env.PATH ?? ''}`,
      NODE_OPTIONS: '--require=/nonexistent/hostile-preload.cjs --max-old-space-size=1',
      NODE_PATH: join(work, 'hostile-node-path'),
    };
    const installRoot = join(localAppData, 'Programs', 'BackThought');
    const launcher = join(installRoot, 'bin', 'backthought.cmd');

    // 1. 1-byte archive flip -> refused, zero files extracted, PATH unchanged.
    const flippedZip = join(work, 'flipped.zip');
    const flippedBytes = readFileSync(archiveSrc);
    flippedBytes[Math.floor(flippedBytes.length / 2)] ^= 0x01;
    writeFileSync(flippedZip, flippedBytes);
    const badRes = spawnSync(ps, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', installerSrc, '-Archive', flippedZip], {
      env: hostileEnv, encoding: 'utf8', windowsHide: true,
    });
    assert.notEqual(badRes.status, 0, 'Flipped archive must be refused');
    assert(!existsSync(installRoot), 'Install root must not be created on hash mismatch');
    assert.equal(readWindowsRegPath('CurrentUser', 'Environment'), seededUserPath, 'HKCU Path must stay unchanged on hash mismatch');

    // 2. Real install with hostile NODE_OPTIONS & fake node first on PATH.
    const okRes = spawnSync(ps, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', installerSrc], {
      env: hostileEnv, encoding: 'utf8', windowsHide: true,
    });
    assert.equal(okRes.status, 0, `install.ps1 failed: ${okRes.stderr}\n${okRes.stdout}`);
    assert(existsSync(launcher), 'Installed bin\\backthought.cmd missing');

    const afterUserPath = readWindowsRegPath('CurrentUser', 'Environment');
    assert(afterUserPath.includes(testVarToken), 'HKCU Path lost unexpanded %VAR% entry');
    assert(afterUserPath.toLowerCase().includes(join(installRoot, 'bin').toLowerCase()), 'HKCU Path missing Foundry bin');
    assert.equal(
      readWindowsRegPath('LocalMachine', 'SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment'),
      origMachinePath,
      'Machine PATH must never be modified',
    );

    // 3. Nonzero exit-code propagation from foundry.cmd.
    const badUsage = runFoundry(launcher, ['--definitely-unknown-flag'], hostileEnv);
    assert.equal(badUsage.status, 1, `Expected exit 1 from unknown flag, got ${badUsage.status}`);

    // 4. Refuse vault inside install root.
    const insideVault = runFoundry(launcher, ['init', '--vault', join(installRoot, 'my-vault'), '--passphrase-stdin'], hostileEnv, 'pass-1234\npass-1234\n');
    assert.notEqual(insideVault.status, 0, 'foundry init must refuse a vault inside install root');

    // 5. check, init, import, search, and wizard on path with spaces + Unicode.
    const checkRes = runFoundry(launcher, ['check', '--json'], hostileEnv);
    assert.equal(checkRes.status, 0, `foundry check failed: ${checkRes.stderr}`);
    const checkJson = JSON.parse(checkRes.stdout);
    assert(checkJson && typeof checkJson.ram?.totalBytes === 'number' && typeof checkJson.tier === 'object', 'Unexpected check JSON');

    const initRes = runFoundry(launcher, ['init', '--vault', vaultDir, '--passphrase-stdin', '--json'], hostileEnv, 'correct-horse-99\n');
    assert.equal(initRes.status, 0, `foundry init failed: ${initRes.stderr}`);

    const impRes = runFoundry(launcher, ['import', takeoutZip, '--vault', vaultDir, '--passphrase-stdin', '--json'], hostileEnv, 'correct-horse-99\n');
    assert.equal(impRes.status, 0, `foundry import failed: ${impRes.stderr}`);

    const searchRes = runFoundry(launcher, ['search', 'solarlantern42', '--vault', vaultDir, '--passphrase-stdin', '--json'], hostileEnv, 'correct-horse-99\n');
    assert.equal(searchRes.status, 0, `foundry search failed: ${searchRes.stderr}`);
    const hits = JSON.parse(searchRes.stdout);
    assert(hits.results.length >= 1, 'Expected search hit for imported canary');

    // Start wizard (--no-browser) and verify loopback URL appears while running upgrade concurrently.
    const wizProc = spawn(join(sysRoot, 'System32', 'cmd.exe'), [
      '/d', '/s', '/c', `""${launcher}" wizard --vault "${vaultDir}" --no-browser"`,
    ], { env: hostileEnv, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, windowsVerbatimArguments: true });
    let wizOut = '';
    const wizUrl = await resolveWizardUrl(awaitWaitForLine(wizProc, chunk => {
      wizOut += chunk;
      const m = /http:\/\/127\.0\.0\.1:\d+\/\?token=[0-9a-f]+/u.exec(wizOut);
      return m ? m[0] : null;
    }));
    assert(wizUrl, `Wizard did not print loopback URL: ${wizOut}`);

    // 6. Upgrade from synthetic older version while Foundry runs.
    const synthOldDir = join(installRoot, 'versions', '0.0.1');
    mkdirSync(synthOldDir, { recursive: true });
    const dummyBytes = Buffer.from('old-version\n', 'utf8');
    writeFileSync(join(synthOldDir, 'old.txt'), dummyBytes);
    writeFileSync(join(synthOldDir, 'MANIFEST.sha256'), `${createHash('sha256').update(dummyBytes).digest('hex')}  old.txt\n`, 'utf8');
    writeFileSync(join(installRoot, 'current.json'), '{"version":"0.0.1"}\n', 'utf8');

    const upgradeWhileRunning = spawnSync(ps, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', installerSrc], {
      env: hostileEnv, encoding: 'utf8', windowsHide: true,
    });
    assert.equal(upgradeWhileRunning.status, 0, `Upgrade while running failed: ${upgradeWhileRunning.stderr}`);
    assert(!existsSync(synthOldDir), 'Synthetic older version 0.0.1 should have been cleaned up');

    spawnSync(join(sysRoot, 'System32', 'taskkill.exe'), ['/PID', String(wizProc.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });

    // 7. Same-version reinstall.
    const reinstallRes = spawnSync(ps, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', installerSrc], {
      env: hostileEnv, encoding: 'utf8', windowsHide: true,
    });
    assert.equal(reinstallRes.status, 0, `Same-version reinstall failed: ${reinstallRes.stderr}`);

    // 8. Downgrade refusal + -AllowDowngrade override.
    writeFileSync(join(installRoot, 'current.json'), '{"version":"99.0.0"}\n', 'utf8');
    const downgradeRefused = spawnSync(ps, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', installerSrc], {
      env: hostileEnv, encoding: 'utf8', windowsHide: true,
    });
    assert.notEqual(downgradeRefused.status, 0, 'Downgrade must be refused by default');

    const downgradeAllowed = spawnSync(ps, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', installerSrc, '-AllowDowngrade'], {
      env: hostileEnv, encoding: 'utf8', windowsHide: true,
    });
    assert.equal(downgradeAllowed.status, 0, `-AllowDowngrade failed: ${downgradeAllowed.stderr}`);

    // 9. Uninstall preserves vault hash and non-manifest user files in install root.
    const vaultHashBefore = hashDirectoryTree(vaultDir);
    const userKeep = join(installRoot, 'user-keep.txt');
    writeFileSync(userKeep, 'do-not-delete\n', 'utf8');

    const uninstRes = spawnSync(ps, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', installerSrc, '-Uninstall'], {
      env: hostileEnv, encoding: 'utf8', windowsHide: true,
    });
    assert.equal(uninstRes.status, 0, `Uninstall failed: ${uninstRes.stderr}`);
    assert(!existsSync(launcher), 'Uninstall must remove bin\\backthought.cmd');
    assert(!existsSync(join(installRoot, 'versions', version)), 'Uninstall must remove version dir');
    assert(existsSync(userKeep), 'Uninstall must NEVER delete non-manifest user files in install root');
    assert.equal(hashDirectoryTree(vaultDir), vaultHashBefore, 'Uninstall must leave vault hash byte-identical');
    const pathAfterUninstall = readWindowsRegPath('CurrentUser', 'Environment');
    assert(pathAfterUninstall.includes(testVarToken), 'Uninstall must preserve %VAR% entries in HKCU Path');
    assert(!pathAfterUninstall.toLowerCase().includes(join(installRoot, 'bin').toLowerCase()), 'Uninstall must remove Foundry bin from HKCU Path');

    console.log('Windows bundle & installer end-to-end tests passed.');
  } finally {
    writeWindowsUserPath(origUserPath);
    rmSync(work, { recursive: true, force: true });
  }
}

async function runLinuxTestsAsync(assetsDir, version) {
  const archiveName = `backthought-${version}-linux-x64.tar.gz`;
  const archiveSrc = join(assetsDir, archiveName);
  const installerSrc = join(assetsDir, 'install.sh');
  assert(existsSync(archiveSrc), `Missing ${archiveSrc}`);
  assert(existsSync(installerSrc), `Missing ${installerSrc}`);

  const work = mkdtempSync(join(tmpdir(), 'foundry-linux-inst-test-'));
  try {
    const fakeHome = join(work, 'home Élan 日本語');
    const fakeBin = join(work, 'fake-node-bin');
    const vaultDir = join(work, 'Vault Space Élan 日本語');
    const takeoutZip = join(work, 'takeout space Élan.zip');
    mkdirSync(fakeHome, { recursive: true });
    mkdirSync(fakeBin, { recursive: true });
    makeTinyTakeoutZip(takeoutZip);

    // Fake `node` exiting 97 first on PATH + hostile NODE_OPTIONS.
    const fakeNode = join(fakeBin, 'node');
    writeFileSync(fakeNode, '#!/bin/sh\nexit 97\n', 'utf8');
    chmodSync(fakeNode, 0o755);

    const baseEnv = {
      HOME: fakeHome,
      PATH: `${fakeBin}:/usr/local/bin:/usr/bin:/bin`,
      TMPDIR: work,
      NODE_OPTIONS: '--require=/nonexistent/hostile-preload.cjs --max-old-space-size=1',
      NODE_PATH: join(work, 'hostile-node-path'),
    };
    const installRoot = join(fakeHome, '.local', 'share', 'backthought-app');
    const symlinkPath = join(fakeHome, '.local', 'bin', 'backthought');

    // 0. Platform refusal tests via stubbed `uname` and `getconf` (A-66 §5).
    const testStub = (name, stubScript, stubCmd) => {
      const stubDir = join(work, `stub-${name}`);
      mkdirSync(stubDir, { recursive: true });
      const p = join(stubDir, stubCmd);
      writeFileSync(p, `#!/bin/sh\n${stubScript}\n`, 'utf8');
      chmodSync(p, 0o755);
      const r = spawnSync('/bin/sh', [installerSrc], {
        env: { ...baseEnv, PATH: `${stubDir}:${baseEnv.PATH}` },
        encoding: 'utf8',
      });
      assert.notEqual(r.status, 0, `Stubbed ${name} should have been refused`);
    };
    testStub('arm64', 'if [ "$1" = "-m" ]; then echo aarch64; else echo Linux; fi', 'uname');
    testStub('musl', 'exit 1', 'getconf');
    testStub('old-glibc', 'echo "glibc 2.31"', 'getconf');

    // 1. Refuse overwriting a non-Foundry $HOME/.local/bin/foundry.
    mkdirSync(dirname(symlinkPath), { recursive: true });
    writeFileSync(symlinkPath, '#!/bin/sh\necho foreign\n', 'utf8');
    chmodSync(symlinkPath, 0o755);
    const foreignRes = spawnSync('/bin/sh', [installerSrc], { env: baseEnv, encoding: 'utf8' });
    assert.notEqual(foreignRes.status, 0, 'Must refuse to overwrite non-Foundry command');
    rmSync(symlinkPath, { force: true });

    // 2. 1-byte archive flip -> refused, zero files extracted.
    const flipped = join(work, 'flipped.tar.gz');
    const badBytes = readFileSync(archiveSrc);
    badBytes[Math.floor(badBytes.length / 2)] ^= 0x01;
    writeFileSync(flipped, badBytes);
    const flipRes = spawnSync('/bin/sh', [installerSrc, '--archive', flipped], { env: baseEnv, encoding: 'utf8' });
    assert.notEqual(flipRes.status, 0, 'Flipped archive must be refused');
    assert(!existsSync(installRoot), 'Install root must not be created on hash mismatch');

    // 3. Real install.
    const okRes = spawnSync('/bin/sh', [installerSrc], { env: baseEnv, encoding: 'utf8' });
    assert.equal(okRes.status, 0, `install.sh failed: ${okRes.stderr}\n${okRes.stdout}`);
    assert(lstatSync(symlinkPath).isSymbolicLink(), 'Installed backthought symlink missing');
    assert(readlinkSync(symlinkPath).startsWith(join(installRoot, 'versions')), 'Symlink must point into install root');
    // Never edit shell rc files.
    assert(!existsSync(join(fakeHome, '.bashrc')) && !existsSync(join(fakeHome, '.profile')), 'Installer must never edit rc files');

    // 4. Nonzero exit propagation + refuse vault inside install root.
    const badFlag = runFoundry(symlinkPath, ['--definitely-unknown-flag'], baseEnv);
    assert.equal(badFlag.status, 1, `Expected exit 1 from unknown flag, got ${badFlag.status}`);

    const insideVault = runFoundry(symlinkPath, ['init', '--vault', join(installRoot, 'my-vault'), '--passphrase-stdin'], baseEnv, 'pass-1234\npass-1234\n');
    assert.notEqual(insideVault.status, 0, 'foundry init must refuse vault inside install root');

    // 5. check, init, import, search, wizard on spaces + Unicode paths.
    const checkRes = runFoundry(symlinkPath, ['check', '--json'], baseEnv);
    assert.equal(checkRes.status, 0, `foundry check failed: ${checkRes.stderr}`);
    const checkJson = JSON.parse(checkRes.stdout);
    assert(checkJson && typeof checkJson.ram?.totalBytes === 'number' && typeof checkJson.tier === 'object', 'Unexpected check JSON');

    const initRes = runFoundry(symlinkPath, ['init', '--vault', vaultDir, '--passphrase-stdin', '--json'], baseEnv, 'correct-horse-99\n');
    assert.equal(initRes.status, 0, `foundry init failed: ${initRes.stderr}`);

    const impRes = runFoundry(symlinkPath, ['import', takeoutZip, '--vault', vaultDir, '--passphrase-stdin', '--json'], baseEnv, 'correct-horse-99\n');
    assert.equal(impRes.status, 0, `foundry import failed: ${impRes.stderr}`);

    const searchRes = runFoundry(symlinkPath, ['search', 'solarlantern42', '--vault', vaultDir, '--passphrase-stdin', '--json'], baseEnv, 'correct-horse-99\n');
    assert.equal(searchRes.status, 0, `foundry search failed: ${searchRes.stderr}`);
    assert(JSON.parse(searchRes.stdout).results.length >= 1, 'Expected search hit');

    const wizProc = spawn(symlinkPath, ['wizard', '--vault', vaultDir, '--no-browser'], { env: baseEnv, stdio: ['ignore', 'pipe', 'pipe'] });
    let wizOut = '';
    const wizUrl = await resolveWizardUrl(awaitWaitForLine(wizProc, chunk => {
      wizOut += chunk;
      const m = /http:\/\/127\.0\.0\.1:\d+\/\?token=[0-9a-f]+/u.exec(wizOut);
      return m ? m[0] : null;
    }));
    assert(wizUrl, `Wizard did not print loopback URL: ${wizOut}`);

    // 6. Upgrade from synthetic older version while Foundry runs.
    const synthOldDir = join(installRoot, 'versions', '0.0.1');
    mkdirSync(synthOldDir, { recursive: true });
    const dummyBytes = Buffer.from('old-version\n', 'utf8');
    writeFileSync(join(synthOldDir, 'old.txt'), dummyBytes);
    writeFileSync(join(synthOldDir, 'MANIFEST.sha256'), `${createHash('sha256').update(dummyBytes).digest('hex')}  old.txt\n`, 'utf8');
    writeFileSync(join(installRoot, 'current.version'), '0.0.1\n', 'utf8');

    const upgRes = spawnSync('/bin/sh', [installerSrc], { env: baseEnv, encoding: 'utf8' });
    assert.equal(upgRes.status, 0, `Upgrade while running failed: ${upgRes.stderr}`);
    assert(!existsSync(synthOldDir), 'Synthetic older version 0.0.1 should have been removed');

    wizProc.kill('SIGINT');

    // 7. Reinstall same version.
    const reinstRes = spawnSync('/bin/sh', [installerSrc], { env: baseEnv, encoding: 'utf8' });
    assert.equal(reinstRes.status, 0, `Same-version reinstall failed: ${reinstRes.stderr}`);

    // 8. Downgrade refusal + override.
    writeFileSync(join(installRoot, 'current.version'), '99.0.0\n', 'utf8');
    const dgRef = spawnSync('/bin/sh', [installerSrc], { env: baseEnv, encoding: 'utf8' });
    assert.notEqual(dgRef.status, 0, 'Downgrade must be refused by default');
    const dgOk = spawnSync('/bin/sh', [installerSrc, '--allow-downgrade'], { env: baseEnv, encoding: 'utf8' });
    assert.equal(dgOk.status, 0, `--allow-downgrade failed: ${dgOk.stderr}`);

    // 9. Uninstall leaves vault hash unchanged and never deletes non-manifest files in install root.
    const vaultHashBefore = hashDirectoryTree(vaultDir);
    const userKeep = join(installRoot, 'user-keep.txt');
    writeFileSync(userKeep, 'do-not-delete\n', 'utf8');

    const uninstRes = spawnSync('/bin/sh', [installerSrc, '--uninstall'], { env: baseEnv, encoding: 'utf8' });
    assert.equal(uninstRes.status, 0, `Uninstall failed: ${uninstRes.stderr}`);
    assert.equal(lstatSync(symlinkPath, { throwIfNoEntry: false }), undefined, 'Uninstall must remove backthought symlink');
    assert(!existsSync(join(installRoot, 'versions', version)), 'Uninstall must remove version dir');
    assert(existsSync(userKeep), 'Uninstall must NEVER delete non-manifest user files in install root');
    assert.equal(hashDirectoryTree(vaultDir), vaultHashBefore, 'Uninstall must leave vault hash byte-identical');

    console.log('Linux bundle & installer end-to-end tests passed.');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

const opts = parseArgs(process.argv.slice(2));
assert(opts.assetsDir && opts.version, 'Usage: node packaging/bundle/test-bundle-install.mjs --assets-dir <dir> --version <ver>');
if (IS_WIN) {
  await runWindowsTestsAsync(resolve(opts.assetsDir), opts.version);
} else {
  await runLinuxTestsAsync(resolve(opts.assetsDir), opts.version);
}
