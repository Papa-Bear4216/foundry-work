// Build a platform release directory bundle, pack deterministic archive, re-verify runtime binary,
// stamp the matching local-only installer script, and emit SHA256SUMS (A-66 §§1, 2, 4).
// Usage:
//   node packaging/bundle/build-bundle.mjs --target win32-x64|linux-x64 --version <ver>
//     --node-binary <path> --node-license <path> --addon <path> --out-dir <dir>
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync, copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync,
  readdirSync, readFileSync, renameSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { inspectTarGz, inspectZip, packTarGz, packZip } from './archive-codec.mjs';
import { loadRuntimePin, sha256File, verifyWindowsAuthenticode } from '../node/fetch-runtime.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const MAX_RELATIVE_PATH_LEN = 140;

function cmpCodeUnit(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--target') opts.target = argv[++i];
    else if (a === '--version') opts.version = argv[++i];
    else if (a === '--node-binary') opts.nodeBinary = argv[++i];
    else if (a === '--node-license') opts.nodeLicense = argv[++i];
    else if (a === '--addon') opts.addon = argv[++i];
    else if (a === '--out-dir') opts.outDir = argv[++i];
    else throw new Error(`Unknown argument: ${a}`);
  }
  return opts;
}

function collectFiles(root, rel = '', out = []) {
  const entries = readdirSync(join(root, rel)).sort(cmpCodeUnit);
  for (const name of entries) {
    const childRel = rel ? `${rel}/${name}` : name;
    const abs = join(root, childRel);
    const st = lstatSync(abs);
    assert(!st.isSymbolicLink(), `Refusing symbolic link in bundle: ${childRel}`);
    if (st.isDirectory()) {
      collectFiles(root, childRel, out);
    } else if (st.isFile()) {
      out.push(childRel);
    } else {
      throw new Error(`Unexpected non-regular file in bundle: ${childRel}`);
    }
  }
  return out;
}

function validateVersion(version) {
  assert(version.length <= 64, `Version exceeds 64 characters: ${version}`);
  assert(
    /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*)?$/u.test(version),
    `Invalid strict SemVer version: ${version}`,
  );
}

function windowsLauncherContent(entryRel) {
  const winEntry = entryRel.replaceAll('/', '\\');
  // Single-line launch + exit /b because cmd.exe re-reads batch files between lines (A-66 §1).
  return [
    '@echo off',
    'setlocal DisableDelayedExpansion',
    'set "NODE_OPTIONS="',
    'set "NODE_PATH="',
    `"%~dp0runtime\\node.exe" "%~dp0app\\${winEntry}" %* & exit /b`,
    '',
  ].join('\r\n');
}

function linuxLauncherContent(entryRel) {
  return [
    '#!/bin/sh',
    'unset NODE_OPTIONS NODE_PATH',
    'd=$(dirname "$(readlink -f "$0")")',
    `exec "$d/runtime/node" "$d/app/${entryRel}" "$@"`,
    '',
  ].join('\n');
}

function stampInstaller(templatePath, outPath, replacements, executable = false) {
  let text = readFileSync(templatePath, 'utf8');
  for (const [token, value] of Object.entries(replacements)) {
    assert(text.includes(token), `Installer template ${templatePath} missing token ${token}`);
    text = text.replaceAll(token, value);
  }
  assert(!/__BACKTHOUGHT_[A-Z0-9_]+__/u.test(text), `Unreplaced __BACKTHOUGHT_* token in ${outPath}`);
  writeFileSync(outPath, text, 'utf8');
  if (executable) chmodSync(outPath, 0o755);
}

function updateSha256Sums(outDir, fileName, hash) {
  const sumsPath = join(outDir, 'SHA256SUMS');
  const map = new Map();
  if (existsSync(sumsPath)) {
    for (const rawLine of readFileSync(sumsPath, 'utf8').split(/\r?\n/u)) {
      const m = /^([0-9a-f]{64})  (.+)$/u.exec(rawLine.trim());
      if (m) map.set(m[2], m[1]);
    }
  }
  map.set(fileName, hash);
  const lines = [...map.keys()]
    .sort(cmpCodeUnit)
    .map(name => `${map.get(name)}  ${name}`);
  writeFileSync(sumsPath, lines.join('\n') + '\n', 'utf8');
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  assert(opts.target === 'win32-x64' || opts.target === 'linux-x64', 'Missing or invalid --target');
  assert(opts.version, 'Missing --version');
  validateVersion(opts.version);
  assert(opts.nodeBinary && opts.nodeLicense && opts.addon && opts.outDir,
    'Required: --target --version --node-binary --node-license --addon --out-dir');

  const pin = loadRuntimePin(REPO_ROOT);
  const spec = pin.platforms[opts.target];
  assert(spec, `Missing runtime pin for ${opts.target}`);

  // Verify pinned Node binary BEFORE staging.
  const inputNodeHash = sha256File(opts.nodeBinary);
  assert.equal(inputNodeHash, spec.binarySha256, `Input Node binary hash mismatch for ${opts.target}`);

  const outDir = resolve(opts.outDir);
  mkdirSync(outDir, { recursive: true });
  const bundleName = `backthought-${opts.version}-${opts.target}`;
  const work = mkdtempSync(join(tmpdir(), 'foundry-bundle-build-'));

  try {
    const bundleRoot = join(work, bundleName);
    const appDir = join(bundleRoot, 'app');
    const runtimeDir = join(bundleRoot, 'runtime');
    const binDir = join(work, 'verified-addons');
    mkdirSync(bundleRoot, { recursive: true });
    mkdirSync(runtimeDir, { recursive: true });
    mkdirSync(binDir, { recursive: true });

    copyFileSync(resolve(opts.addon), join(binDir, `${opts.target}.node`));

    // Reuse packaging/npm/stage.mjs with --target so there is only ONE allowlist (A-66 §1).
    execFileSync(
      process.execPath,
      [join(REPO_ROOT, 'packaging', 'npm', 'stage.mjs'), '--target', opts.target, appDir, binDir],
      { cwd: REPO_ROOT, stdio: 'inherit', windowsHide: true },
    );

    const stagedPkg = JSON.parse(readFileSync(join(appDir, 'package.json'), 'utf8'));
    const entryRel = stagedPkg.bin?.backthought;
    assert(typeof entryRel === 'string' && entryRel.length > 0, 'Staged app/package.json missing bin.backthought');

    // Runtime binary + license inside runtime/ (never on PATH directly).
    const binFileName = opts.target === 'win32-x64' ? 'node.exe' : 'node';
    const destNode = join(runtimeDir, binFileName);
    copyFileSync(resolve(opts.nodeBinary), destNode);
    if (opts.target === 'linux-x64') chmodSync(destNode, 0o755);
    copyFileSync(resolve(opts.nodeLicense), join(runtimeDir, 'LICENSE'));

    // Top-level launcher + required docs/notices.
    if (opts.target === 'win32-x64') {
      writeFileSync(join(bundleRoot, 'backthought.cmd'), windowsLauncherContent(entryRel), 'utf8');
    } else {
      const launcher = join(bundleRoot, 'backthought');
      writeFileSync(launcher, linuxLauncherContent(entryRel), 'utf8');
      chmodSync(launcher, 0o755);
    }
    copyFileSync(join(REPO_ROOT, 'LICENSE'), join(bundleRoot, 'LICENSE'));
    copyFileSync(join(REPO_ROOT, 'THIRD_PARTY_NOTICES'), join(bundleRoot, 'THIRD_PARTY_NOTICES'));
    copyFileSync(join(REPO_ROOT, 'docs', 'LIMITS.md'), join(bundleRoot, 'LIMITS.md'));
    copyFileSync(join(REPO_ROOT, 'docs', 'USER_GUIDE.md'), join(bundleRoot, 'USER_GUIDE.md'));

    // Validate all staged files: path length <= 140, no npm/corepack/source maps, only matching addon.
    const relFiles = collectFiles(bundleRoot);
    const manifestLines = [];
    for (const relPath of relFiles) {
      assert(
        relPath.length <= MAX_RELATIVE_PATH_LEN,
        `Relative path exceeds ${MAX_RELATIVE_PATH_LEN} characters (${relPath.length}): ${relPath}`,
      );
      assert(!relPath.endsWith('.map'), `Source map forbidden in release bundle: ${relPath}`);
      assert(!/(?:^|\/)(?:npm|corepack)(?:\/|$)/u.test(relPath), `Forbidden tool in bundle: ${relPath}`);
      if (relPath.endsWith('.node')) {
        assert(
          relPath.endsWith(`/${opts.target}.node`),
          `Unexpected platform addon in ${opts.target} bundle: ${relPath}`,
        );
      }
      const h = sha256File(join(bundleRoot, relPath));
      manifestLines.push(`${h}  ${relPath}`);
    }
    writeFileSync(join(bundleRoot, 'MANIFEST.sha256'), manifestLines.join('\n') + '\n', 'utf8');

    // Pack deterministic archive with top-level directory `foundry-<ver>-<target>/`.
    const allBundleFiles = [...relFiles, 'MANIFEST.sha256'].sort(cmpCodeUnit);
    const archiveEntries = allBundleFiles.map(relPath => {
      const full = join(bundleRoot, relPath);
      const isExec = opts.target === 'linux-x64' && (relPath === 'backthought' || relPath === 'runtime/node');
      return {
        name: `${bundleName}/${relPath}`,
        data: readFileSync(full),
        mode: isExec ? 0o755 : 0o644,
      };
    });

    const isWin = opts.target === 'win32-x64';
    if (isWin) {
      assert.equal(
        process.platform,
        'win32',
        'win32-x64 release bundles must be built on Windows so Authenticode verification runs on the packed node.exe',
      );
    }
    const archiveName = isWin ? `${bundleName}.zip` : `${bundleName}.tar.gz`;
    const archivePath = join(outDir, archiveName);
    const archiveBytes = isWin ? packZip(archiveEntries) : packTarGz(archiveEntries);
    const archiveSha = createHash('sha256').update(archiveBytes).digest('hex');

    // Re-extract the Node binary from the packed archive in temp storage BEFORE publishing to outDir (A-66 §2).
    const inspected = isWin ? inspectZip(archiveBytes) : inspectTarGz(archiveBytes);
    const expectedNodeEntry = `${bundleName}/${spec.binaryPathInBundle}`;
    const foundNode = inspected.entries.find(e => e.name === expectedNodeEntry);
    assert(foundNode, `Packed archive missing ${expectedNodeEntry}`);
    const reextractedHash = createHash('sha256').update(foundNode.data).digest('hex');
    assert.equal(reextractedHash, spec.binarySha256, 'Re-extracted Node binary SHA-256 mismatch after packing');
    if (isWin) {
      const verifyPath = join(work, 'reextracted-node.exe');
      writeFileSync(verifyPath, foundNode.data);
      verifyWindowsAuthenticode(verifyPath, spec.authenticodeSubject);
    }

    // Publish verified archive atomically into outDir.
    const tmpArchiveOut = join(outDir, `.${archiveName}.tmp-${process.pid}`);
    writeFileSync(tmpArchiveOut, archiveBytes);
    renameSync(tmpArchiveOut, archivePath);

    // Stamp matching local-only installer script with version + archive name + exact SHA-256 (A-66 §4).
    const installerName = isWin ? 'install.ps1' : 'install.sh';
    const installerOut = join(outDir, installerName);
    stampInstaller(
      join(REPO_ROOT, 'packaging', 'install', installerName),
      installerOut,
      {
        __BACKTHOUGHT_VERSION__: opts.version,
        __BACKTHOUGHT_ARCHIVE_NAME__: archiveName,
        __BACKTHOUGHT_ARCHIVE_SHA256__: archiveSha,
      },
      !isWin,
    );
    const installerSha = sha256File(installerOut);

    updateSha256Sums(outDir, archiveName, archiveSha);
    updateSha256Sums(outDir, installerName, installerSha);

    console.log(JSON.stringify({
      ok: true,
      target: opts.target,
      version: opts.version,
      archive: archiveName,
      archiveSha256: archiveSha,
      installer: installerName,
      installerSha256: installerSha,
      fileCount: allBundleFiles.length,
      maxRelPathLength: Math.max(...allBundleFiles.map(f => f.length)),
      nodeSha256: reextractedHash,
    }));
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

main();
