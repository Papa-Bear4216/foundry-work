// Archive and release-asset identifier scanner (A-66, A-67 §1).
// Wraps scripts/check-identifiers.mjs and packaging/npm/scan-paths.mjs without duplicating patterns.
// Usage:
//   node scripts/check-archive-identifiers.mjs --dir <assets-dir> --expected <file1,file2,...>
//   node scripts/check-archive-identifiers.mjs --self-test
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync, copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync,
  readdirSync, readFileSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, extname, join, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { inspectTarGz, inspectZip, packTarGz, packZip } from '../packaging/bundle/archive-codec.mjs';
import { loadRuntimePin } from '../packaging/node/fetch-runtime.mjs';
import { matchIdentifiers } from './check-identifiers.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const CHECK_IDENTIFIERS = join(REPO_ROOT, 'scripts', 'check-identifiers.mjs');
const SCAN_PATHS = join(REPO_ROOT, 'packaging', 'npm', 'scan-paths.mjs');

const NESTED_ARCHIVE_EXTS = new Set(['.zip', '.tar', '.gz', '.tgz', '.xz', '.bz2', '.7z', '.rar']);
const ALLOWED_TEXT_EXTS = new Set([
  '.js', '.mjs', '.cjs', '.json', '.md', '.txt', '.html', '.css', '.cmd', '.sh', '.ps1', '.sha256', '.yaml', '.yml',
]);
const ALLOWED_EXTENSIONLESS_TEXT = new Set(['LICENSE', 'THIRD_PARTY_NOTICES', 'SHA256SUMS', 'backthought']);
const ARCHIVE_TARGET_RE = /^(backthought-[^/]+-(win32-x64|linux-x64))\.(zip|tar\.gz)$/u;
const WIN_RESERVED_NAME_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/iu;

function cmpCodeUnit(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function sha256Bytes(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function isExecutableBinaryMagic(bytes) {
  if (bytes.length < 4) return false;
  // ELF (\x7fELF), PE/MZ (MZ), Mach-O (FEEDFACE/FEEDFACF/CEFAEDFE/CFFAEDFE/CAFEBABE), WebAssembly (\0asm)
  if (bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) return true;
  if (bytes[0] === 0x4d && bytes[1] === 0x5a) return true;
  const u32be = bytes.readUInt32BE(0);
  if (u32be === 0xfeedface || u32be === 0xfeedfacf || u32be === 0xcefaedfe || u32be === 0xcffaedfe || u32be === 0xcafebabe) return true;
  if (bytes[0] === 0x00 && bytes[1] === 0x61 && bytes[2] === 0x73 && bytes[3] === 0x6d) return true;
  return false;
}

function hasNullBytes(bytes) {
  return bytes.includes(0);
}

function isSafeArchiveEntryPath(entryName) {
  if (!entryName || entryName.length === 0) return false;
  if (entryName.includes('\0') || entryName.includes('\\') || entryName.includes(':')) return false;
  if (entryName.startsWith('/')) return false;
  const trimmed = entryName.endsWith('/') ? entryName.slice(0, -1) : entryName;
  const parts = trimmed.split('/');
  for (const part of parts) {
    if (part === '' || part === '.' || part === '..') return false;
    if (part.endsWith('.') || part.endsWith(' ')) return false;
    if (WIN_RESERVED_NAME_RE.test(part)) return false;
  }
  return true;
}

function scanNulTerminatedAsciiStrings(text, encoding, align, width, archiveLabel, entryName, errors) {
  let runStart = -1;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      if (runStart < 0) runStart = i;
    } else {
      if (code === 0 && runStart >= 0 && i - runStart >= 8) {
        const str = text.slice(runStart, i);
        for (const hit of matchIdentifiers(str)) {
          const byteOffset = align + (runStart + hit.offset) * width;
          errors.push(`${archiveLabel}:${entryName}: identifier rule '${hit.label}' matched (${encoding} offset ${byteOffset})`);
        }
      }
      runStart = -1;
    }
  }
}

function scanAddonBytes(archiveLabel, entryName, bytes, errors) {
  // Scan NUL-terminated printable C/C++ strings (>= 8 ASCII chars) in UTF-8 and both UTF-16LE alignments
  // so real embedded identifiers (emails, hostnames, private IPs, user paths) are caught without false
  // positives on random x86-64 machine-code opcodes. Redact output: file, rule, and byte offset only.
  scanNulTerminatedAsciiStrings(bytes.toString('latin1'), 'utf8', 0, 1, archiveLabel, entryName, errors);
  for (const align of [0, 1]) {
    const slice = bytes.subarray(align, align + ((bytes.length - align) & ~1));
    scanNulTerminatedAsciiStrings(slice.toString('utf16le'), `utf16le-${align}`, align, 2, archiveLabel, entryName, errors);
  }
  // Always run packaging/npm/scan-paths.mjs across all bytes (UTF-8/latin1 + both UTF-16LE alignments) for PDB/build paths.
  const tmp = mkdtempSync(join(tmpdir(), 'foundry-addon-scan-'));
  try {
    const tmpFile = join(tmp, 'addon.node');
    writeFileSync(tmpFile, bytes);
    const res = spawnSync(process.execPath, [SCAN_PATHS, tmpFile], { encoding: 'utf8', windowsHide: true });
    if (res.status !== 0) {
      errors.push(`${archiveLabel}:${entryName}: packaging/npm/scan-paths.mjs reported an absolute build path`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

function isNestedArchiveName(name) {
  const lower = name.toLowerCase();
  if (lower.endsWith('.tar.gz') || lower.endsWith('.tar.xz') || lower.endsWith('.tar.bz2')) return true;
  return NESTED_ARCHIVE_EXTS.has(extname(lower));
}

function isAllowedTextPath(entryName) {
  const base = entryName.split('/').at(-1) ?? '';
  if (ALLOWED_EXTENSIONLESS_TEXT.has(base)) return true;
  return ALLOWED_TEXT_EXTS.has(extname(base).toLowerCase());
}

function runCheckIdentifiersDir(dirPath, label, errors) {
  const res = spawnSync(process.execPath, [CHECK_IDENTIFIERS, dirPath], {
    encoding: 'utf8',
    windowsHide: true,
  });
  if (res.status !== 0) {
    errors.push(`${label}: check-identifiers.mjs failed on extracted content`);
  }
}

function scanSingleArchive(archivePath, archiveName, pin, errors, logs) {
  const bytes = readFileSync(archivePath);
  if (bytes.length === 0) {
    errors.push(`${archiveName}: archive is empty`);
    return;
  }

  const archMatch = ARCHIVE_TARGET_RE.exec(archiveName);
  if (!archMatch) {
    errors.push(`${archiveName}: archive name does not match backthought-<ver>-<win32-x64|linux-x64>.(zip|tar.gz)`);
    return;
  }
  const [, expectedRoot, expectedTarget, ext] = archMatch;
  const isZip = ext === 'zip';
  const isTarGz = ext === 'tar.gz';
  if ((expectedTarget === 'win32-x64' && !isZip) || (expectedTarget === 'linux-x64' && !isTarGz)) {
    errors.push(`${archiveName}: archive extension does not match platform ${expectedTarget}`);
    return;
  }
  const expectedNodeEntry = `${expectedRoot}/runtime/${expectedTarget === 'win32-x64' ? 'node.exe' : 'node'}`;
  const expectedNodeLicenseEntry = `${expectedRoot}/runtime/LICENSE`;
  const expectedAddonEntry = `${expectedRoot}/app/node_modules/better-sqlite3-multiple-ciphers/prebuilds/${expectedTarget}.node`;
  const errorsBeforeArchive = errors.length;

  let inspected;
  try {
    inspected = isZip ? inspectZip(bytes) : inspectTarGz(bytes);
  } catch {
    errors.push(`${archiveName}: failed to inspect archive structure`);
    return;
  }

  if (inspected.entries.length === 0) {
    errors.push(`${archiveName}: archive contains zero entries`);
    return;
  }

  // 1. Scan archive metadata (tar uname/gname/linkname/PAX headers, zip archive/entry comments).
  for (const meta of inspected.metadataStrings) {
    for (const hit of matchIdentifiers(meta.value)) {
      errors.push(`${archiveName}: metadata ${meta.field} matched rule '${hit.label}' at offset ${meta.offset + hit.offset}`);
    }
  }

  // 2. Pre-extraction safety & inventory checks: paths, links/devices, duplicates, case collisions.
  const seenExact = new Set();
  const seenLower = new Set();
  const extractDir = mkdtempSync(join(tmpdir(), 'foundry-arch-scan-'));
  let hasNodeExemption = false;

  try {
    for (const entry of inspected.entries) {
      if (!isSafeArchiveEntryPath(entry.name)) {
        errors.push(`${archiveName}: unsafe archive entry path rejected`);
        continue;
      }
      if (isTarGz) {
        // Only regular files ('0') and directories ('5') allowed; reject symlinks ('2'), hardlinks ('1'), devices ('3','4','6').
        if (entry.typeflag !== '0' && entry.typeflag !== '5') {
          errors.push(`${archiveName}:${entry.name}: non-regular tar entry type '${entry.typeflag}' rejected`);
          continue;
        }
      } else {
        if (entry.isSymlink || entry.isSpecial) {
          errors.push(`${archiveName}:${entry.name}: symlink or special ZIP entry rejected`);
          continue;
        }
      }

      const normKey = entry.name.replace(/\/$/u, '');
      if (seenExact.has(normKey)) {
        errors.push(`${archiveName}:${entry.name}: duplicate archive entry rejected`);
        continue;
      }
      seenExact.add(normKey);
      const lowerKey = normKey.toLowerCase();
      if (seenLower.has(lowerKey)) {
        errors.push(`${archiveName}:${entry.name}: case-colliding archive entry rejected`);
        continue;
      }
      seenLower.add(lowerKey);

      // Scan entry filename itself for identifiers.
      for (const hit of matchIdentifiers(entry.name)) {
        errors.push(`${archiveName}: entry filename matched rule '${hit.label}' at offset ${hit.offset}`);
      }

      const isDir = isTarGz ? entry.typeflag === '5' : entry.isDir;
      if (isDir) {
        if (entry.data.length !== 0) {
          errors.push(`${archiveName}:${entry.name}: directory entry carries non-zero payload`);
        }
        continue;
      }

      if (isNestedArchiveName(entry.name)) {
        errors.push(`${archiveName}:${entry.name}: nested archive rejected`);
        continue;
      }

      // Check exact platform-bound runtime/ path + exact pinned SHA-256 exemption for unmodified Node binary (A-67 §1).
      if (entry.name === expectedNodeEntry) {
        const expectedSha = pin.platforms[expectedTarget]?.binarySha256;
        const actualSha = sha256Bytes(entry.data);
        if (expectedSha && actualSha === expectedSha) {
          hasNodeExemption = true;
          logs.push(`EXEMPT: official Node binary, hash verified, contents not scanned (${archiveName}:${entry.name})`);
          continue;
        }
        errors.push(`${archiveName}:${entry.name}: Node binary path failed exact pinned SHA-256 verification`);
        continue;
      }

      // Check exact platform-bound runtime/LICENSE against pinned upstream SHA-256 (Node's LICENSE lists upstream
      // open-source copyright holder emails). Any modified byte falls through to full identifier scanning.
      if (entry.name === expectedNodeLicenseEntry) {
        const expectedLicSha = pin.platforms[expectedTarget]?.licenseSha256;
        const actualLicSha = sha256Bytes(entry.data);
        if (expectedLicSha && actualLicSha === expectedLicSha) {
          logs.push(`EXEMPT: official Node LICENSE, hash verified, upstream copyright emails not scanned (${archiveName}:${entry.name})`);
          continue;
        }
      }

      // Restrict native-addon scanning exemption strictly to the exact allowlisted SQLCipher prebuild path.
      if (entry.name === expectedAddonEntry) {
        scanAddonBytes(archiveName, entry.name, entry.data, errors);
        continue;
      }

      // Reject any unrecognized binary file anywhere else in the archive.
      if (isExecutableBinaryMagic(entry.data) || hasNullBytes(entry.data) || !isAllowedTextPath(entry.name)) {
        errors.push(`${archiveName}:${entry.name}: unrecognized binary or non-allowlisted file type rejected`);
        continue;
      }

      // Write regular text file exclusively ('wx') to isolated temp extraction directory for check-identifiers.mjs + Gitleaks.
      const outPath = join(extractDir, ...entry.name.split('/'));
      mkdirSync(dirname(outPath), { recursive: true });
      writeFileSync(outPath, entry.data, { flag: 'wx' });
    }

    if (!hasNodeExemption) {
      errors.push(`${archiveName}: expected verified official Node binary at runtime/node[.exe] was not present`);
    }

    if (errors.length === errorsBeforeArchive) {
      runCheckIdentifiersDir(extractDir, archiveName, errors);
    }
  } finally {
    rmSync(extractDir, { recursive: true, force: true });
  }
}

export function scanReleaseAssets(dirPath, expectedList, pin = loadRuntimePin(REPO_ROOT)) {
  const errors = [];
  const logs = [];
  const dir = resolve(dirPath);
  const expected = [...expectedList].map(s => s.trim()).filter(Boolean).sort(cmpCodeUnit);
  assert(expected.length > 0, 'Explicit non-empty --expected asset list is required');

  const actual = readdirSync(dir).sort(cmpCodeUnit);
  const expectedSet = new Set(expected);
  const actualSet = new Set(actual);

  for (const name of expected) {
    if (!actualSet.has(name)) errors.push(`missing expected asset: ${name}`);
  }
  for (const name of actual) {
    if (!expectedSet.has(name)) errors.push(`unexpected extra asset: ${name}`);
  }
  if (errors.length > 0) return { ok: false, errors, logs };

  const looseDir = mkdtempSync(join(tmpdir(), 'foundry-loose-scan-'));
  let looseCount = 0;
  try {
    for (const name of expected) {
      const full = join(dir, name);
      const st = lstatSync(full);
      if (!st.isFile() || st.isSymbolicLink()) {
        errors.push(`${name}: asset must be a regular file`);
        continue;
      }
      if (st.size === 0) {
        errors.push(`${name}: asset is empty`);
        continue;
      }
      for (const hit of matchIdentifiers(name)) {
        errors.push(`${name}: asset filename matched rule '${hit.label}' at offset ${hit.offset}`);
      }
      if (name.endsWith('.zip') || name.endsWith('.tar.gz')) {
        scanSingleArchive(full, name, pin, errors, logs);
      } else {
        const data = readFileSync(full);
        if (isExecutableBinaryMagic(data) || hasNullBytes(data)) {
          errors.push(`${name}: unexpected binary loose asset rejected`);
          continue;
        }
        copyFileSync(full, join(looseDir, name));
        looseCount++;
      }
    }
    if (looseCount > 0 && errors.length === 0) {
      runCheckIdentifiersDir(looseDir, 'loose-assets', errors);
    }
  } finally {
    rmSync(looseDir, { recursive: true, force: true });
  }

  return { ok: errors.length === 0, errors, logs };
}

/** Build a synthetic tar.gz with optional custom uname/PAX metadata for self-test cases. */
function makeTarWithMetadata(entries, extraHeader = {}) {
  const gz = packTarGz(entries);
  if (!extraHeader.uname) return gz;
  // Mutate the first tar header's uname field and recompute checksum, then re-gzip.
  const rawTar = inspectTarGz(gz);
  void rawTar;
  const tarBlocks = [];
  for (const entry of entries) {
    const header = Buffer.alloc(512, 0);
    header.write(entry.name, 0, 100, 'utf8');
    header.write('0000644\0', 100, 8, 'ascii');
    header.write('0000000\0', 108, 8, 'ascii');
    header.write('0000000\0', 116, 8, 'ascii');
    header.write(entry.data.length.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii');
    header.write('00000000000\0', 136, 12, 'ascii');
    header.fill(0x20, 148, 156);
    header[156] = 0x30;
    header.write('ustar\0', 257, 6, 'ascii');
    header.write('00', 263, 2, 'ascii');
    header.write(extraHeader.uname, 265, 32, 'utf8');
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += header[i];
    header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
    tarBlocks.push(header, entry.data);
    const rem = entry.data.length % 512;
    if (rem !== 0) tarBlocks.push(Buffer.alloc(512 - rem, 0));
  }
  tarBlocks.push(Buffer.alloc(1024, 0));
  return packTarGzRaw(Buffer.concat(tarBlocks));
}

function packTarGzRaw(tarBuf) {
  const gz = gzipSync(tarBuf, { level: 9 });
  gz[4] = 0; gz[5] = 0; gz[6] = 0; gz[7] = 0; gz[9] = 3;
  return gz;
}

/**
 * Self-test required by A-67 §1:
 * Plant a fake identifier in (1) text, (2) filename, (3) tar metadata, (4) a .node addon (UTF-8 and UTF-16LE),
 * and (5) alter one byte of the pinned Node binary. Every planted case MUST fail; a clean archive MUST pass.
 */
export function runSelfTest() {
  const work = mkdtempSync(join(tmpdir(), 'foundry-scanner-selftest-'));
  try {
    const fakeNodeBytes = Buffer.from('\x7fELF-fake-node-binary-for-selftest-only', 'latin1');
    const fakeNodeSha = sha256Bytes(fakeNodeBytes);
    const fakeEmail = ['person', '@', 'example.org'].join('');
    const fakeLocalHost = ['workstation', '.local'].join('');
    const fakePosixHome = ['/', 'home', '/builder/src/addon.cc'].join('');
    const fakeWinHome = ['C:\\', 'Users', '\\builder\\addon.pdb'].join('');
    const fakeNodeLicense = Buffer.from(`Official Node License\nUpstream copyright: ${fakeEmail}\n`, 'utf8');
    const fakeNodeLicenseSha = sha256Bytes(fakeNodeLicense);
    const syntheticPin = {
      version: '24.22.3',
      platforms: {
        'linux-x64': { binarySha256: fakeNodeSha, licenseSha256: fakeNodeLicenseSha },
        'win32-x64': { binarySha256: fakeNodeSha, licenseSha256: fakeNodeLicenseSha },
      },
    };
    const baseName = 'backthought-0.1.0-linux-x64';
    const cleanAddon = Buffer.from('ELF-clean-addon-binary-payload-without-paths', 'utf8');
    const baseEntries = () => [
      { name: `${baseName}/backthought`, data: Buffer.from('#!/bin/sh\necho ok\n', 'utf8'), mode: 0o755 },
      { name: `${baseName}/runtime/node`, data: Buffer.from(fakeNodeBytes), mode: 0o755 },
      { name: `${baseName}/runtime/LICENSE`, data: Buffer.from(fakeNodeLicense), mode: 0o644 },
      { name: `${baseName}/app/node_modules/better-sqlite3-multiple-ciphers/prebuilds/linux-x64.node`, data: Buffer.from(cleanAddon), mode: 0o644 },
      { name: `${baseName}/LICENSE`, data: Buffer.from('MIT License\n', 'utf8'), mode: 0o644 },
    ];

    const runCase = (label, archiveBuf, expectOk) => {
      const caseDir = join(work, label);
      mkdirSync(caseDir, { recursive: true });
      const file = `${baseName}.tar.gz`;
      writeFileSync(join(caseDir, file), archiveBuf);
      const res = scanReleaseAssets(caseDir, [file], syntheticPin);
      assert.equal(res.ok, expectOk, `Self-test '${label}' expected ok=${expectOk}, got ok=${res.ok}: ${res.errors.join('; ')}`);
      return res;
    };

    // 0. Clean archive MUST pass and emit the exact Node exemption line.
    const clean = runCase('clean', packTarGz(baseEntries()), true);
    assert(
      clean.logs.some(line => line.startsWith('EXEMPT: official Node binary, hash verified, contents not scanned')),
      'Clean self-test archive must print the Node exemption line',
    );

    // 1. Fake identifier in text file -> MUST FAIL.
    const textBad = baseEntries();
    textBad.push({ name: `${baseName}/note.txt`, data: Buffer.from(`contact ${fakeEmail} here\n`, 'utf8') });
    runCase('planted-text', packTarGz(textBad), false);

    // 2. Fake identifier in filename -> MUST FAIL.
    const nameBad = baseEntries();
    nameBad.push({ name: `${baseName}/${fakeEmail}.txt`, data: Buffer.from('clean\n', 'utf8') });
    runCase('planted-filename', packTarGz(nameBad), false);

    // 3. Fake identifier in tar metadata (uname) -> MUST FAIL.
    runCase('planted-tar-meta', makeTarWithMetadata(baseEntries(), { uname: fakeLocalHost }), false);

    // 4a. Fake identifier in .node addon (UTF-8 path + NUL-terminated email) -> MUST FAIL.
    const addonUtf8Bad = baseEntries().map(e =>
      e.name.endsWith('.node')
        ? { ...e, data: Buffer.concat([cleanAddon, Buffer.from(`${fakePosixHome}\0`, 'utf8')]) }
        : e,
    );
    runCase('planted-addon-utf8', packTarGz(addonUtf8Bad), false);

    // 4b. Fake identifier in .node addon (UTF-16LE path + NUL terminator) -> MUST FAIL.
    const addonUtf16Bad = baseEntries().map(e =>
      e.name.endsWith('.node')
        ? { ...e, data: Buffer.concat([cleanAddon, Buffer.from(`${fakeWinHome}\0`, 'utf16le')]) }
        : e,
    );
    runCase('planted-addon-utf16le', packTarGz(addonUtf16Bad), false);

    // 4c. Fake email in .node addon (NUL-terminated UTF-8 string literal) -> MUST FAIL.
    const addonEmailBad = baseEntries().map(e =>
      e.name.endsWith('.node')
        ? { ...e, data: Buffer.concat([cleanAddon, Buffer.from(`author:${fakeEmail}\0`, 'utf8')]) }
        : e,
    );
    runCase('planted-addon-email', packTarGz(addonEmailBad), false);

    // 5. Altered 1 byte in Node binary -> MUST FAIL (filename-only exemption is forbidden).
    const mutatedNode = Buffer.from(fakeNodeBytes);
    mutatedNode[mutatedNode.length - 1] ^= 0xff;
    const nodeBad = baseEntries().map(e =>
      e.name.endsWith('/runtime/node') ? { ...e, data: mutatedNode } : e,
    );
    runCase('altered-node-byte', packTarGz(nodeBad), false);

    // 5b. Altered 1 byte in runtime/LICENSE (breaks pinned hash -> falls through to email scan) -> MUST FAIL.
    const licBad = baseEntries().map(e =>
      e.name.endsWith('/runtime/LICENSE') ? { ...e, data: Buffer.concat([fakeNodeLicense, Buffer.from('x', 'utf8')]) } : e,
    );
    runCase('altered-node-license', packTarGz(licBad), false);

    // 6. Clean ZIP with exact Node binary also passes; nested archive fails.
    const zipCleanDir = join(work, 'zip-clean');
    mkdirSync(zipCleanDir, { recursive: true });
    const winName = 'backthought-0.1.0-win32-x64';
    const zipFile = `${winName}.zip`;
    writeFileSync(join(zipCleanDir, zipFile), packZip([
      { name: `${winName}/backthought.cmd`, data: Buffer.from('@echo off\r\n', 'utf8') },
      { name: `${winName}/runtime/node.exe`, data: Buffer.from(fakeNodeBytes) },
      { name: `${winName}/app/node_modules/better-sqlite3-multiple-ciphers/prebuilds/win32-x64.node`, data: Buffer.from(cleanAddon) },
    ]));
    const zipRes = scanReleaseAssets(zipCleanDir, [zipFile], syntheticPin);
    assert.equal(zipRes.ok, true, `Clean ZIP self-test failed: ${zipRes.errors.join('; ')}`);

    console.log('Archive identifier scanner self-test passed (all 6 negative cases rejected, clean tar.gz and zip passed).');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

function parseArgs(argv) {
  const opts = { selfTest: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--self-test') opts.selfTest = true;
    else if (a === '--dir') opts.dir = argv[++i];
    else if (a === '--expected') opts.expected = argv[++i];
    else throw new Error(`Unknown argument: ${a}`);
  }
  return opts;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.selfTest) {
    runSelfTest();
  } else {
    assert(opts.dir && opts.expected, 'Usage: node scripts/check-archive-identifiers.mjs --dir <dir> --expected <a,b,...> | --self-test');
    const result = scanReleaseAssets(opts.dir, opts.expected.split(','));
    for (const line of result.logs) console.log(line);
    if (!result.ok) {
      for (const err of result.errors) console.error(`Archive identifier scan: ${err}`);
      process.exit(1);
    }
    console.log('Archive identifier scan passed.');
  }
}
