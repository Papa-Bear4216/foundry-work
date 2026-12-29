// Pure-Node deterministic archive codec (POSIX ustar tar.gz and ZIP) for bundle packing and pre-extract inspection.
// Normalized order (ascending UTF-16 code-unit), fixed mtime (2026-01-01T00:00:00Z), numeric owner 0:0, gzip -n,
// and zero archive comments. No external runtime dependencies.
import assert from 'node:assert/strict';
import { deflateRawSync, gunzipSync, gzipSync, inflateRawSync } from 'node:zlib';

const FIXED_UNIX_MTIME = 1767225600; // 2026-01-01T00:00:00Z
const FIXED_DOS_TIME = 0x0000; // 00:00:00
const FIXED_DOS_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1; // 2026-01-01

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  CRC_TABLE[i] = c >>> 0;
}

export function crc32(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function cmpCodeUnit(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function writeOctal(buf, offset, length, value) {
  const oct = Math.floor(value).toString(8);
  assert(oct.length < length, `Octal field overflow for value ${value}`);
  const padded = oct.padStart(length - 1, '0') + '\0';
  buf.write(padded, offset, length, 'ascii');
}

function splitUstarName(pathStr) {
  const bytes = Buffer.from(pathStr, 'utf8');
  if (bytes.length <= 100) return { name: pathStr, prefix: '' };
  // Split at the rightmost '/' where prefix <= 155 bytes and name <= 100 bytes.
  for (let i = pathStr.length - 1; i > 0; i--) {
    if (pathStr[i] !== '/') continue;
    const prefix = pathStr.slice(0, i);
    const name = pathStr.slice(i + 1);
    if (Buffer.byteLength(prefix, 'utf8') <= 155 && Buffer.byteLength(name, 'utf8') <= 100) {
      return { name, prefix };
    }
  }
  throw new Error(`Archive entry path exceeds POSIX ustar limits: ${pathStr}`);
}

/**
 * Pack regular files into a deterministic POSIX ustar .tar.gz buffer (gzip -n normalized header).
 * `entries`: array of `{ name: string, data: Buffer, mode?: number }`.
 */
export function packTarGz(entries) {
  const sorted = [...entries].sort((a, b) => cmpCodeUnit(a.name, b.name));
  const blocks = [];
  for (const entry of sorted) {
    assert(!entry.name.startsWith('/') && !entry.name.includes('\\'), `Invalid tar entry path: ${entry.name}`);
    const data = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data);
    const header = Buffer.alloc(512, 0);
    const { name, prefix } = splitUstarName(entry.name);
    header.write(name, 0, 100, 'utf8');
    writeOctal(header, 100, 8, entry.mode ?? 0o644);
    writeOctal(header, 108, 8, 0); // uid 0
    writeOctal(header, 116, 8, 0); // gid 0
    writeOctal(header, 124, 12, data.length);
    writeOctal(header, 136, 12, FIXED_UNIX_MTIME);
    header.fill(0x20, 148, 156); // checksum placeholder spaces
    header[156] = 0x30; // '0' regular file
    header.write('ustar\0', 257, 6, 'ascii');
    header.write('00', 263, 2, 'ascii');
    // uname & gname left NUL-filled (owner 0:0, zero personal metadata)
    if (prefix) header.write(prefix, 345, 155, 'utf8');
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += header[i];
    header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
    blocks.push(header);
    if (data.length > 0) {
      blocks.push(data);
      const rem = data.length % 512;
      if (rem !== 0) blocks.push(Buffer.alloc(512 - rem, 0));
    }
  }
  blocks.push(Buffer.alloc(1024, 0)); // two 512-byte EOF blocks
  const tarBuf = Buffer.concat(blocks);
  const gz = gzipSync(tarBuf, { level: 9 });
  // Normalize gzip header per `gzip -n`: mtime = 0 (bytes 4..7), OS = 3 Unix (byte 9).
  gz[4] = 0; gz[5] = 0; gz[6] = 0; gz[7] = 0;
  gz[9] = 3;
  return gz;
}

function readCString(buf, start, len) {
  let end = start;
  const max = start + len;
  while (end < max && buf[end] !== 0) end++;
  return buf.subarray(start, end).toString('utf8');
}

function parseTarNumber(buf, start, len) {
  if ((buf[start] & 0x80) !== 0) {
    // Base-256 big-endian integer
    let val = 0;
    for (let i = start + 1; i < start + len; i++) val = val * 256 + buf[i];
    return val;
  }
  const str = readCString(buf, start, len).trim();
  return str === '' ? 0 : Number.parseInt(str, 8);
}

function parsePaxRecords(data) {
  const text = data.toString('utf8');
  const records = [];
  let pos = 0;
  while (pos < text.length) {
    const sp = text.indexOf(' ', pos);
    if (sp < 0) break;
    const len = Number.parseInt(text.slice(pos, sp), 10);
    if (!Number.isFinite(len) || len <= 0) break;
    const byteSlice = data.subarray(pos, pos + len).toString('utf8');
    const eq = byteSlice.indexOf('=');
    const spaceInSlice = byteSlice.indexOf(' ');
    if (eq > spaceInSlice && spaceInSlice >= 0) {
      const key = byteSlice.slice(spaceInSlice + 1, eq);
      const value = byteSlice.slice(eq + 1).replace(/\n$/u, '');
      records.push({ key, value });
    }
    pos += len;
  }
  return records;
}

/**
 * Inspect a `.tar.gz` buffer completely in memory before any extraction.
 * Returns `{ entries, metadataStrings }` where each entry has `{ name, typeflag, size, mode, uname, gname, linkname, data }`.
 */
export function inspectTarGz(gzBuf) {
  const tarBuf = gunzipSync(gzBuf);
  const entries = [];
  const metadataStrings = [];
  let offset = 0;
  let pendingPax = null;
  let pendingLongName = null;
  let pendingLongLink = null;

  while (offset + 512 <= tarBuf.length) {
    const header = tarBuf.subarray(offset, offset + 512);
    let allZero = true;
    for (let i = 0; i < 512; i++) {
      if (header[i] !== 0) { allZero = false; break; }
    }
    if (allZero) break;

    const storedSum = parseTarNumber(header, 148, 8);
    let computedSum = 0;
    for (let i = 0; i < 512; i++) computedSum += (i >= 148 && i < 156) ? 0x20 : header[i];
    assert.equal(storedSum, computedSum, `Corrupt tar header checksum at offset ${offset}`);

    const rawName = readCString(header, 0, 100);
    const prefix = readCString(header, 345, 155);
    const mode = parseTarNumber(header, 100, 8);
    const size = parseTarNumber(header, 124, 12);
    const typeflag = String.fromCharCode(header[156] === 0 ? 0x30 : header[156]);
    const linkname = readCString(header, 157, 100);
    const uname = readCString(header, 265, 32);
    const gname = readCString(header, 297, 32);

    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    assert(dataEnd <= tarBuf.length, `Truncated tar entry at offset ${offset}`);
    const data = tarBuf.subarray(dataStart, dataEnd);
    offset = dataStart + Math.ceil(size / 512) * 512;

    if (uname) metadataStrings.push({ field: 'tar.uname', value: uname, offset });
    if (gname) metadataStrings.push({ field: 'tar.gname', value: gname, offset });
    if (linkname) metadataStrings.push({ field: 'tar.linkname', value: linkname, offset });

    if (typeflag === 'x' || typeflag === 'g') {
      const pax = parsePaxRecords(data);
      for (const rec of pax) {
        metadataStrings.push({ field: `tar.pax.${rec.key}`, value: rec.value, offset });
      }
      if (typeflag === 'x') pendingPax = Object.fromEntries(pax.map(r => [r.key, r.value]));
      continue;
    }
    if (typeflag === 'L') {
      let s = data.toString('utf8');
      while (s.endsWith('\0')) s = s.slice(0, -1);
      pendingLongName = s;
      continue;
    }
    if (typeflag === 'K') {
      let s = data.toString('utf8');
      while (s.endsWith('\0')) s = s.slice(0, -1);
      pendingLongLink = s;
      continue;
    }

    let fullName = prefix ? `${prefix}/${rawName}` : rawName;
    if (pendingLongName !== null) { fullName = pendingLongName; pendingLongName = null; }
    if (pendingPax?.path) fullName = pendingPax.path;
    const resolvedLink = pendingLongLink ?? pendingPax?.linkpath ?? linkname;
    pendingLongLink = null;
    pendingPax = null;

    entries.push({
      name: fullName,
      typeflag,
      size,
      mode,
      uname,
      gname,
      linkname: resolvedLink,
      data: Buffer.from(data),
    });
  }
  return { entries, metadataStrings };
}

/**
 * Pack regular files into a deterministic ZIP buffer (sorted entries, fixed DOS timestamp, zero comments).
 * `entries`: array of `{ name: string, data: Buffer, mode?: number }`.
 */
export function packZip(entries) {
  const sorted = [...entries].sort((a, b) => cmpCodeUnit(a.name, b.name));
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of sorted) {
    assert(!entry.name.startsWith('/') && !entry.name.includes('\\'), `Invalid zip entry path: ${entry.name}`);
    const nameBytes = Buffer.from(entry.name, 'utf8');
    const raw = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data);
    const deflated = deflateRawSync(raw, { level: 9 });
    const useDeflate = deflated.length < raw.length;
    const payload = useDeflate ? deflated : raw;
    const method = useDeflate ? 8 : 0;
    const crc = crc32(raw);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // version needed 2.0
    local.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(FIXED_DOS_TIME, 10);
    local.writeUInt16LE(FIXED_DOS_DATE, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(payload.length, 18);
    local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    local.writeUInt16LE(0, 28); // extra len

    localParts.push(local, nameBytes, payload);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE((3 << 8) | 20, 4); // Unix creator, version 2.0
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt16LE(FIXED_DOS_TIME, 12);
    central.writeUInt16LE(FIXED_DOS_DATE, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(payload.length, 20);
    central.writeUInt32LE(raw.length, 24);
    central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt16LE(0, 30); // extra len
    central.writeUInt16LE(0, 32); // comment len
    central.writeUInt16LE(0, 34); // disk start
    central.writeUInt16LE(0, 36); // internal attrs
    const unixMode = (0o100000 | (entry.mode ?? 0o644)) >>> 0;
    central.writeUInt32LE((unixMode << 16) >>> 0, 38); // external attrs
    central.writeUInt32LE(offset, 42);

    centralParts.push(central, nameBytes);
    offset += local.length + nameBytes.length + payload.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(sorted.length, 8);
  eocd.writeUInt16LE(sorted.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20); // archive comment length 0

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

/**
 * Inspect a ZIP buffer via its central directory before any extraction.
 * Returns `{ entries, metadataStrings }`.
 */
export function inspectZip(zipBuf) {
  let eocdPos = -1;
  const minPos = Math.max(0, zipBuf.length - 65557);
  for (let i = zipBuf.length - 22; i >= minPos; i--) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) {
      const commentLen = zipBuf.readUInt16LE(i + 20);
      if (i + 22 + commentLen === zipBuf.length) {
        eocdPos = i;
        break;
      }
    }
  }
  assert(eocdPos >= 0, 'ZIP End of Central Directory record not found');

  const metadataStrings = [];
  const archiveCommentLen = zipBuf.readUInt16LE(eocdPos + 20);
  if (archiveCommentLen > 0) {
    metadataStrings.push({
      field: 'zip.archiveComment',
      value: zipBuf.subarray(eocdPos + 22, eocdPos + 22 + archiveCommentLen).toString('utf8'),
      offset: eocdPos + 22,
    });
  }

  const totalEntries = zipBuf.readUInt16LE(eocdPos + 10);
  const cdSize = zipBuf.readUInt32LE(eocdPos + 12);
  const cdOffset = zipBuf.readUInt32LE(eocdPos + 16);
  assert(cdOffset + cdSize <= eocdPos, 'ZIP Central Directory out of bounds');

  const entries = [];
  let pos = cdOffset;
  for (let i = 0; i < totalEntries; i++) {
    assert(pos + 46 <= cdOffset + cdSize, `Truncated ZIP central directory entry ${i}`);
    assert.equal(zipBuf.readUInt32LE(pos), 0x02014b50, `Invalid ZIP central directory signature at ${pos}`);
    const versionMadeBy = zipBuf.readUInt16LE(pos + 4);
    const method = zipBuf.readUInt16LE(pos + 10);
    const expectedCrc = zipBuf.readUInt32LE(pos + 16);
    const compSize = zipBuf.readUInt32LE(pos + 20);
    const uncompSize = zipBuf.readUInt32LE(pos + 24);
    const nameLen = zipBuf.readUInt16LE(pos + 28);
    const extraLen = zipBuf.readUInt16LE(pos + 30);
    const commentLen = zipBuf.readUInt16LE(pos + 32);
    const extAttrs = zipBuf.readUInt32LE(pos + 38);
    const localOffset = zipBuf.readUInt32LE(pos + 42);

    const name = zipBuf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');
    if (commentLen > 0) {
      metadataStrings.push({
        field: 'zip.entryComment',
        value: zipBuf.subarray(pos + 46 + nameLen + extraLen, pos + 46 + nameLen + extraLen + commentLen).toString('utf8'),
        offset: pos + 46 + nameLen + extraLen,
      });
    }
    pos += 46 + nameLen + extraLen + commentLen;

    const unixType = (versionMadeBy >>> 8) === 3 ? ((extAttrs >>> 16) & 0o170000) : 0;
    const isSymlink = unixType === 0o120000;
    const isSpecial = unixType !== 0 && unixType !== 0o100000 && unixType !== 0o040000;
    const isDir = name.endsWith('/') || unixType === 0o040000;

    assert(localOffset + 30 <= zipBuf.length, `ZIP local header out of bounds for ${name}`);
    assert.equal(zipBuf.readUInt32LE(localOffset), 0x04034b50, `Invalid ZIP local header for ${name}`);
    const lNameLen = zipBuf.readUInt16LE(localOffset + 26);
    const lExtraLen = zipBuf.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + lNameLen + lExtraLen;
    const compData = zipBuf.subarray(dataStart, dataStart + compSize);
    let data = Buffer.alloc(0);
    if (!isDir) {
      if (method === 0) data = Buffer.from(compData);
      else if (method === 8) data = inflateRawSync(compData);
      else throw new Error(`Unsupported ZIP compression method ${method} for ${name}`);
      assert.equal(data.length, uncompSize, `ZIP size mismatch for ${name}`);
      assert.equal(crc32(data), expectedCrc, `ZIP CRC-32 mismatch for ${name}`);
    }

    entries.push({
      name,
      isDir,
      isSymlink,
      isSpecial,
      size: uncompSize,
      data,
    });
  }
  return { entries, metadataStrings };
}
