// Fetch and verify the pinned official Node.js runtime for a target platform (A-66 §2).
// Usage:
//   node packaging/node/fetch-runtime.mjs --target win32-x64|linux-x64 --out <dir>
//   node packaging/node/fetch-runtime.mjs --target win32-x64|linux-x64 --out <dir> --local-binary <path> --local-license <path>
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

export function loadRuntimePin(repoRoot = REPO_ROOT) {
  const pin = JSON.parse(readFileSync(join(repoRoot, 'packaging', 'node', 'runtime.json'), 'utf8'));
  const pkg = JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8'));
  assert.equal(
    pin.version,
    pkg.engines?.node,
    `packaging/node/runtime.json version (${pin.version}) must match package.json engines.node (${pkg.engines?.node})`,
  );
  return pin;
}

export function sha256File(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

export function verifyWindowsAuthenticode(binaryPath, expectedSubject = 'OpenJS Foundation') {
  if (process.platform !== 'win32') return;
  const sysRoot = process.env.SystemRoot || process.env.WINDIR;
  assert(sysRoot, 'SystemRoot must be set on Windows to verify Authenticode signature');
  const ps = join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const script = [
    '$ErrorActionPreference = "Stop"',
    '$sig = Get-AuthenticodeSignature -LiteralPath $env:FOUNDRY_VERIFY_BIN',
    'if ($sig.Status -ne "Valid") { Write-Error "Authenticode status: $($sig.Status)"; exit 1 }',
    '$subj = [string]$sig.SignerCertificate.Subject',
    'if (-not $subj.Contains($env:FOUNDRY_VERIFY_SUBJ)) { Write-Error "Unexpected signer: $subj"; exit 1 }',
    'Write-Output "Authenticode Valid: $subj"',
  ].join('; ');
  const out = execFileSync(ps, ['-NoProfile', '-NonInteractive', '-Command', script], {
    env: { ...process.env, FOUNDRY_VERIFY_BIN: resolve(binaryPath), FOUNDRY_VERIFY_SUBJ: expectedSubject },
    encoding: 'utf8',
    windowsHide: true,
  });
  return out.trim();
}

function resolveFixedSystemBinary(name) {
  const candidates = process.platform === 'win32'
    ? [join(process.env.SystemRoot || 'C:\\Windows', 'System32', `${name}.exe`)]
    : [`/usr/bin/${name}`, `/bin/${name}`, `/usr/local/bin/${name}`];
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  throw new Error(`Required system binary not found in fixed system directories: ${name}`);
}

function parseShasums(text) {
  const map = new Map();
  for (const rawLine of text.split(/\r?\n/u)) {
    const line = rawLine.trim();
    if (line.length < 66) continue;
    const hash = line.slice(0, 64);
    if (!/^[0-9a-f]{64}$/iu.test(hash)) continue;
    if (line[64] !== ' ' && line[64] !== '\t') continue;
    let filePart = line.slice(65).trimStart();
    if (filePart.startsWith('*')) filePart = filePart.slice(1);
    if (filePart.length > 0) map.set(filePart, hash.toLowerCase());
  }
  return map;
}

async function downloadToFile(url, dest) {
  const res = await fetch(url);
  assert(res.ok, `Download failed (${res.status}) for ${url}`);
  const buf = Buffer.from(await res.arrayBuffer());
  writeFileSync(dest, buf);
}

function extractEntryFromArchive(archivePath, target, entryPath, outFile) {
  if (target === 'win32-x64') {
    const sysRoot = process.env.SystemRoot || process.env.WINDIR;
    if (process.platform === 'win32' && sysRoot) {
      const ps = join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
      const script = [
        '$ErrorActionPreference = "Stop"',
        'Add-Type -AssemblyName System.IO.Compression.FileSystem',
        '$z = [System.IO.Compression.ZipFile]::OpenRead($env:FOUNDRY_ZIP)',
        'try {',
        '  $e = $z.GetEntry($env:FOUNDRY_ENTRY)',
        '  if ($null -eq $e) { throw "Missing entry" }',
        '  [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e, $env:FOUNDRY_OUT, $true)',
        '} finally { $z.Dispose() }',
      ].join('; ');
      execFileSync(ps, ['-NoProfile', '-NonInteractive', '-Command', script], {
        env: { ...process.env, FOUNDRY_ZIP: archivePath, FOUNDRY_ENTRY: entryPath, FOUNDRY_OUT: outFile },
        windowsHide: true,
      });
      return;
    }
    const bytes = execFileSync(resolveFixedSystemBinary('unzip'), ['-p', archivePath, entryPath], { maxBuffer: 256 * 1024 * 1024 });
    writeFileSync(outFile, bytes);
    return;
  }
  const stage = mkdtempSync(join(tmpdir(), 'foundry-node-extract-'));
  try {
    execFileSync(resolveFixedSystemBinary('tar'), ['-xJf', archivePath, '-C', stage, entryPath], { windowsHide: true });
    copyFileSync(join(stage, ...entryPath.split('/')), outFile);
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
}

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--target') opts.target = argv[++i];
    else if (a === '--out') opts.out = argv[++i];
    else if (a === '--local-binary') opts.localBinary = argv[++i];
    else if (a === '--local-license') opts.localLicense = argv[++i];
    else throw new Error(`Unknown argument: ${a}`);
  }
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  assert(opts.target === 'win32-x64' || opts.target === 'linux-x64', 'Usage: --target win32-x64|linux-x64 --out <dir>');
  assert(opts.out, 'Missing --out <dir>');
  const pin = loadRuntimePin();
  const spec = pin.platforms[opts.target];
  assert(spec, `Unsupported target: ${opts.target}`);

  const outDir = resolve(opts.out);
  mkdirSync(outDir, { recursive: true });
  const binName = opts.target === 'win32-x64' ? 'node.exe' : 'node';
  const outBin = join(outDir, binName);
  const outLicense = join(outDir, 'LICENSE');

  if (opts.localBinary) {
    const actualHash = sha256File(opts.localBinary);
    assert.equal(actualHash, spec.binarySha256, `Local Node binary SHA-256 mismatch for ${opts.target}`);
    copyFileSync(opts.localBinary, outBin);
    if (opts.localLicense) {
      copyFileSync(opts.localLicense, outLicense);
    } else {
      writeFileSync(outLicense, `Node.js v${pin.version} (MIT License)\nSee https://nodejs.org/dist/v${pin.version}/LICENSE\n`);
    }
  } else {
    const work = mkdtempSync(join(tmpdir(), 'foundry-node-fetch-'));
    try {
      const shasumsUrl = `${pin.baseUrl}/${pin.shasumsFile}`;
      const shasumsPath = join(work, pin.shasumsFile);
      await downloadToFile(shasumsUrl, shasumsPath);
      const upstream = parseShasums(readFileSync(shasumsPath, 'utf8'));
      const upstreamArchiveHash = upstream.get(spec.archive);
      assert(upstreamArchiveHash, `${spec.archive} missing from upstream ${pin.shasumsFile}`);
      assert.equal(
        upstreamArchiveHash,
        spec.archiveSha256,
        `Upstream ${pin.shasumsFile} disagrees with repo pin packaging/node/runtime.json for ${spec.archive}`,
      );

      const archivePath = join(work, spec.archive);
      await downloadToFile(`${pin.baseUrl}/${spec.archive}`, archivePath);
      const downloadedHash = sha256File(archivePath);
      assert.equal(downloadedHash, spec.archiveSha256, `Downloaded ${spec.archive} failed repo pin SHA-256 check`);
      assert.equal(downloadedHash, upstreamArchiveHash, `Downloaded ${spec.archive} failed upstream SHASUMS256 check`);

      extractEntryFromArchive(archivePath, opts.target, spec.binaryPathInArchive, outBin);
      extractEntryFromArchive(archivePath, opts.target, spec.licensePathInArchive, outLicense);
      if (spec.licenseSha256) {
        const licHash = sha256File(outLicense);
        assert.equal(licHash, spec.licenseSha256, `Extracted Node LICENSE SHA-256 mismatch for ${opts.target}`);
      }
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  }

  const binHash = sha256File(outBin);
  assert.equal(binHash, spec.binarySha256, `Extracted ${binName} SHA-256 mismatch against packaging/node/runtime.json`);
  if (opts.target === 'linux-x64') chmodSync(outBin, 0o755);
  if (opts.target === 'win32-x64' && process.platform === 'win32') {
    const sigInfo = verifyWindowsAuthenticode(outBin, spec.authenticodeSubject);
    console.log(sigInfo);
  }
  console.log(`Verified Node v${pin.version} (${opts.target}): ${binHash}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main();
}
