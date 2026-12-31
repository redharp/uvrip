#!/usr/bin/env node
// Offline Schema v2 uvrip.json manifest generator, Ed25519 signer, and verifier.
// Uses only Node.js built-ins (node:crypto, node:fs, node:path, node:url, node:zlib)
// so signing and verification behave identically on Linux, macOS, and Windows.

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import * as zlib from 'node:zlib';

export const MANIFEST_SCHEMA = 2;
export const MANIFEST_ID = 'uvrip-engine';
export const MANIFEST_PROTOCOL = 1;
export const MANIFEST_DOMAIN = 'uvrip-engine/manifest/2';
export const MAX_MANIFEST_BYTES = 16 * 1024;
export const MAX_ARCHIVE_BYTES = 272 * 1024 * 1024;
export const MAX_ENGINE_BYTES = 256 * 1024 * 1024;
export const MAX_EXPANDED_BYTES = 272 * 1024 * 1024;
export const MAX_ARCHIVE_ENTRIES = 64;

const SEMVER_RE = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX128_RE = /^[0-9a-f]{128}$/;

// Known low-order / weak Ed25519 public key encodings rejected by strict verifiers.
const WEAK_ED25519_KEYS = new Set([
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
  '0000000000000000000000000000000000000000000000000000000000000080',
  '0100000000000000000000000000000000000000000000000000000000000080',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
]);

// Sorted strictly ascending by target triple (normative order in Schema v2).
const TARGET_DEFINITIONS = Object.freeze([
  {target: 'aarch64-apple-darwin', platform: 'macos-arm64', format: 'tar.gz', binary: 'uvrip'},
  {target: 'x86_64-apple-darwin', platform: 'macos-x86_64', format: 'tar.gz', binary: 'uvrip'},
  {target: 'x86_64-pc-windows-msvc', platform: 'windows-x86_64', format: 'zip', binary: 'uvrip.exe'},
  {target: 'x86_64-unknown-linux-gnu', platform: 'linux-x86_64', format: 'tar.gz', binary: 'uvrip'},
]);

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function computeCrc32(buffer) {
  if (typeof zlib.crc32 === 'function') {
    return zlib.crc32(buffer) >>> 0;
  }
  let crc = 0xffffffff;
  for (let i = 0; i < buffer.length; i++) {
    crc = CRC32_TABLE[(crc ^ buffer[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

export function validateVersion(version) {
  if (typeof version !== 'string' || !SEMVER_RE.test(version)) {
    throw new Error(`Invalid version "${version}": expected canonical x.y.z`);
  }
  if (version.split('.').some(part => Number(part) > 0xffffffff)) {
    throw new Error(`Invalid version "${version}": component exceeds u32`);
  }
  return version;
}

export function expectedTargets(version) {
  validateVersion(version);
  return TARGET_DEFINITIONS.map(def => {
    const folder = `uvrip-v${version}-${def.platform}`;
    const ext = def.format === 'zip' ? 'zip' : 'tar.gz';
    return {
      target: def.target,
      archive: `${folder}.${ext}`,
      format: def.format,
      entry: `${folder}/${def.binary}`,
      folder,
    };
  });
}

export function normalizePublicKeyHex(hexKey) {
  if (typeof hexKey !== 'string') {
    throw new Error('Public key must be a 64-character hex string');
  }
  const normalized = hexKey.trim().toLowerCase();
  if (!HEX64_RE.test(normalized)) {
    throw new Error('Public key must be 64 lowercase hex characters (32 raw Ed25519 bytes)');
  }
  if (WEAK_ED25519_KEYS.has(normalized)) {
    throw new Error('Weak Ed25519 public key rejected');
  }
  return normalized;
}

export function keyIdFromPublicKeyHex(hexKey) {
  const normalized = normalizePublicKeyHex(hexKey);
  return sha256Hex(Buffer.from(normalized, 'hex'));
}

export function publicKeyObjectFromHex(hexKey) {
  const normalized = normalizePublicKeyHex(hexKey);
  const raw = Buffer.from(normalized, 'hex');
  return createPublicKey({
    key: {kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url')},
    format: 'jwk',
  });
}

export function publicKeyHexFromPrivateKey(privateKeyObj) {
  const pubObj = createPublicKey(privateKeyObj);
  const jwk = pubObj.export({format: 'jwk'});
  const raw = Buffer.from(jwk.x, 'base64url');
  if (raw.length !== 32) {
    throw new Error('Unexpected Ed25519 public key byte length');
  }
  return normalizePublicKeyHex(raw.toString('hex'));
}

export function loadEd25519PrivateKey(pemBytes, passphrase) {
  const options = {key: pemBytes};
  if (passphrase !== undefined && passphrase !== null && passphrase !== '') {
    options.passphrase = passphrase;
  }
  const key = createPrivateKey(options);
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new Error(`Expected an Ed25519 private key, got ${key.asymmetricKeyType ?? 'unknown'}`);
  }
  return key;
}

export function canonicalSigningPayload(manifest, keyId) {
  if (!HEX64_RE.test(keyId)) {
    throw new Error(`Invalid key_id "${keyId}"`);
  }
  const lines = [
    MANIFEST_DOMAIN,
    manifest.id,
    manifest.version,
    String(manifest.protocol),
    keyId,
    String(manifest.targets.length),
  ];
  for (const item of manifest.targets) {
    lines.push(
      item.target,
      item.archive,
      item.format,
      item.archive_sha256,
      item.entry,
      item.sha256,
    );
  }
  return lines.join('\n') + '\n';
}

function validateMemberPath(memberName, expectedPrefix, allowDir) {
  if (typeof memberName !== 'string' || memberName.length === 0) {
    throw new Error('Archive contains empty member path');
  }
  if (memberName.includes('\0') || memberName.includes('\\') || memberName.includes(':')) {
    throw new Error(`Archive contains unsafe member path: ${memberName}`);
  }
  if (memberName.startsWith('/')) {
    throw new Error(`Archive contains absolute member path: ${memberName}`);
  }
  const isDir = memberName.endsWith('/');
  if (isDir && !allowDir) {
    throw new Error(`Unexpected directory member path: ${memberName}`);
  }
  const trimmed = isDir ? memberName.slice(0, -1) : memberName;
  const parts = trimmed.split('/');
  if (parts.some(part => part === '' || part === '.' || part === '..')) {
    throw new Error(`Archive contains invalid path traversal component: ${memberName}`);
  }
  if (parts[0] !== expectedPrefix) {
    throw new Error(
      `Archive member "${memberName}" escapes expected root "${expectedPrefix}/"`,
    );
  }
  return {isDir, normalized: memberName};
}

function gunzipSingleMember(archiveBytes) {
  if (archiveBytes.length < 18) {
    throw new Error('Truncated gzip archive');
  }
  if (archiveBytes[0] !== 0x1f || archiveBytes[1] !== 0x8b || archiveBytes[2] !== 0x08) {
    throw new Error('Invalid gzip header');
  }
  const flags = archiveBytes[3];
  if ((flags & 0xe0) !== 0) {
    throw new Error('Unsupported reserved gzip header flags');
  }
  let offset = 10;
  if (flags & 0x04) {
    if (offset + 2 > archiveBytes.length) throw new Error('Truncated gzip FEXTRA');
    const xlen = archiveBytes.readUInt16LE(offset);
    offset += 2 + xlen;
  }
  if (flags & 0x08) {
    const end = archiveBytes.indexOf(0, offset);
    if (end === -1) throw new Error('Unterminated gzip FNAME');
    offset = end + 1;
  }
  if (flags & 0x10) {
    const end = archiveBytes.indexOf(0, offset);
    if (end === -1) throw new Error('Unterminated gzip FCOMMENT');
    offset = end + 1;
  }
  if (flags & 0x02) {
    offset += 2;
  }
  if (offset + 8 > archiveBytes.length) {
    throw new Error('Truncated gzip stream');
  }
  const compressedSlice = archiveBytes.subarray(offset, archiveBytes.length - 8);
  const inflated = zlib.inflateRawSync(compressedSlice, {
    info: true,
    maxOutputLength: MAX_EXPANDED_BYTES,
  });
  const consumed = inflated.engine?.bytesWritten;
  if (consumed !== compressedSlice.length) {
    throw new Error('Gzip archive contains trailing bytes or multiple members');
  }
  const out = inflated.buffer;
  const trailerOffset = offset + consumed;
  const expectedCrc = archiveBytes.readUInt32LE(trailerOffset);
  const expectedIsize = archiveBytes.readUInt32LE(trailerOffset + 4);
  if (computeCrc32(out) !== expectedCrc || (out.length >>> 0) !== expectedIsize) {
    throw new Error('Gzip trailer CRC32 or ISIZE mismatch');
  }
  return out;
}

function parseOctal(buf, start, len) {
  const raw = buf.subarray(start, start + len).toString('ascii').replace(/\0.*$/, '').trim();
  if (raw === '') return 0;
  if (!/^[0-7]+$/.test(raw)) {
    throw new Error(`Invalid TAR octal field "${raw}"`);
  }
  return Number.parseInt(raw, 8);
}

function parsePaxRecords(data) {
  const records = {};
  let pos = 0;
  while (pos < data.length) {
    const space = data.indexOf(0x20, pos);
    if (space === -1) throw new Error('Malformed PAX header record');
    const len = Number.parseInt(data.subarray(pos, space).toString('ascii'), 10);
    if (!Number.isInteger(len) || len <= 0 || pos + len > data.length) {
      throw new Error('Invalid PAX header length');
    }
    const record = data.subarray(space + 1, pos + len - 1).toString('utf8');
    const eq = record.indexOf('=');
    if (eq !== -1) {
      records[record.slice(0, eq)] = record.slice(eq + 1);
    }
    pos += len;
  }
  return records;
}

function extractTarGzEntry(archiveBytes, expectedEntry, expectedPrefix) {
  const tarBytes = gunzipSingleMember(archiveBytes);
  let offset = 0;
  let entryCount = 0;
  let foundBytes = null;
  let nextPax = null;
  let globalPax = {};

  while (offset + 512 <= tarBytes.length) {
    const header = tarBytes.subarray(offset, offset + 512);
    if (header.every(byte => byte === 0)) {
      break;
    }
    const storedChecksum = parseOctal(header, 148, 8);
    let computedChecksum = 0;
    for (let i = 0; i < 512; i++) {
      computedChecksum += (i >= 148 && i < 156) ? 0x20 : header[i];
    }
    if (storedChecksum !== computedChecksum) {
      throw new Error('TAR header checksum mismatch');
    }

    const typeflag = String.fromCharCode(header[156]);
    const nameField = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    const prefixField = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '');
    let size = parseOctal(header, 124, 12);
    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    if (dataEnd > tarBytes.length) {
      throw new Error('Truncated TAR entry payload');
    }
    const paddedSize = Math.ceil(size / 512) * 512;
    offset = dataStart + paddedSize;

    if (typeflag === 'x') {
      nextPax = parsePaxRecords(tarBytes.subarray(dataStart, dataEnd));
      continue;
    }
    if (typeflag === 'g') {
      globalPax = {...globalPax, ...parsePaxRecords(tarBytes.subarray(dataStart, dataEnd))};
      continue;
    }

    entryCount++;
    if (entryCount > MAX_ARCHIVE_ENTRIES) {
      throw new Error(`TAR archive exceeds ${MAX_ARCHIVE_ENTRIES} entries`);
    }

    const mergedPax = {...globalPax, ...(nextPax ?? {})};
    nextPax = null;

    if (mergedPax.size !== undefined) {
      size = Number.parseInt(mergedPax.size, 10);
      if (!Number.isSafeInteger(size) || size < 0 || dataStart + size > tarBytes.length) {
        throw new Error('Invalid PAX size override');
      }
    }

    const rawPath = mergedPax.path ?? (prefixField ? `${prefixField}/${nameField}` : nameField);
    const isRegular = typeflag === '0' || typeflag === '\0';
    const isDirectory = typeflag === '5';
    if (!isRegular && !isDirectory) {
      throw new Error(`Unsupported TAR entry type "${typeflag}" for ${rawPath}`);
    }

    validateMemberPath(rawPath, expectedPrefix, isDirectory);

    if (rawPath === expectedEntry) {
      if (!isRegular) {
        throw new Error(`Expected regular file for ${expectedEntry}`);
      }
      if (foundBytes !== null) {
        throw new Error(`Duplicate TAR entry for ${expectedEntry}`);
      }
      if (size <= 0 || size > MAX_ENGINE_BYTES) {
        throw new Error(`TAR binary size ${size} out of allowed bounds`);
      }
      foundBytes = Buffer.from(tarBytes.subarray(dataStart, dataStart + size));
    }
  }

  if (foundBytes === null) {
    throw new Error(`Missing expected binary entry "${expectedEntry}" in tar.gz archive`);
  }
  return foundBytes;
}

function extractZipEntry(archiveBytes, expectedEntry, expectedPrefix) {
  if (archiveBytes.length < 22) {
    throw new Error('Truncated ZIP archive');
  }
  const minEocd = Math.max(0, archiveBytes.length - 65557);
  let eocdOffset = -1;
  for (let pos = archiveBytes.length - 22; pos >= minEocd; pos--) {
    if (archiveBytes.readUInt32LE(pos) === 0x06054b50) {
      const commentLen = archiveBytes.readUInt16LE(pos + 20);
      if (pos + 22 + commentLen === archiveBytes.length) {
        eocdOffset = pos;
        break;
      }
    }
  }
  if (eocdOffset === -1) {
    throw new Error('Missing ZIP end-of-central-directory record');
  }

  const diskNum = archiveBytes.readUInt16LE(eocdOffset + 4);
  const cdDisk = archiveBytes.readUInt16LE(eocdOffset + 6);
  const diskEntries = archiveBytes.readUInt16LE(eocdOffset + 8);
  const totalEntries = archiveBytes.readUInt16LE(eocdOffset + 10);
  const cdSize = archiveBytes.readUInt32LE(eocdOffset + 12);
  const cdOffset = archiveBytes.readUInt32LE(eocdOffset + 16);
  if (
    diskNum !== 0 ||
    cdDisk !== 0 ||
    diskEntries !== totalEntries ||
    totalEntries === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff
  ) {
    throw new Error('Unsupported multi-disk or ZIP64 archive');
  }
  if (totalEntries > MAX_ARCHIVE_ENTRIES) {
    throw new Error(`ZIP archive exceeds ${MAX_ARCHIVE_ENTRIES} entries`);
  }
  if (cdOffset + cdSize > eocdOffset) {
    throw new Error('ZIP central directory exceeds archive bounds');
  }

  let cursor = cdOffset;
  const localRanges = [];
  let foundBytes = null;

  for (let index = 0; index < totalEntries; index++) {
    if (cursor + 46 > cdOffset + cdSize || archiveBytes.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error('Invalid ZIP central directory header');
    }
    const flags = archiveBytes.readUInt16LE(cursor + 8);
    const method = archiveBytes.readUInt16LE(cursor + 10);
    const crc = archiveBytes.readUInt32LE(cursor + 16);
    const compSize = archiveBytes.readUInt32LE(cursor + 20);
    const uncompSize = archiveBytes.readUInt32LE(cursor + 24);
    const nameLen = archiveBytes.readUInt16LE(cursor + 28);
    const extraLen = archiveBytes.readUInt16LE(cursor + 30);
    const commentLen = archiveBytes.readUInt16LE(cursor + 32);
    const extAttr = archiveBytes.readUInt32LE(cursor + 38);
    const localOffset = archiveBytes.readUInt32LE(cursor + 42);

    const nameEnd = cursor + 46 + nameLen;
    const entryEnd = nameEnd + extraLen + commentLen;
    if (entryEnd > cdOffset + cdSize) {
      throw new Error('Truncated ZIP central directory entry');
    }
    const name = archiveBytes.subarray(cursor + 46, nameEnd).toString('utf8');
    cursor = entryEnd;

    if ((flags & 0x0001) !== 0) {
      throw new Error(`Encrypted ZIP entry rejected: ${name}`);
    }
    if (method !== 0 && method !== 8) {
      throw new Error(`Unsupported ZIP compression method ${method} for ${name}`);
    }
    const unixModeType = (extAttr >>> 16) & 0o170000;
    if (unixModeType !== 0 && unixModeType !== 0o100000 && unixModeType !== 0o040000) {
      throw new Error(`Unsupported ZIP entry mode 0o${unixModeType.toString(8)} for ${name}`);
    }

    const {isDir} = validateMemberPath(name, expectedPrefix, true);

    if (localOffset + 30 > cdOffset || archiveBytes.readUInt32LE(localOffset) !== 0x04034b50) {
      throw new Error(`Invalid ZIP local file header for ${name}`);
    }
    const localNameLen = archiveBytes.readUInt16LE(localOffset + 26);
    const localExtraLen = archiveBytes.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compSize;
    if (dataEnd > cdOffset) {
      throw new Error(`ZIP local payload exceeds archive bounds for ${name}`);
    }
    const localName = archiveBytes
      .subarray(localOffset + 30, localOffset + 30 + localNameLen)
      .toString('utf8');
    if (localName !== name) {
      throw new Error(`ZIP local/central filename mismatch: ${localName} vs ${name}`);
    }

    for (const [prevStart, prevEnd] of localRanges) {
      if (localOffset < prevEnd && prevStart < dataEnd) {
        throw new Error('ZIP archive contains overlapping entries');
      }
    }
    localRanges.push([localOffset, dataEnd]);

    if (name === expectedEntry) {
      if (isDir) {
        throw new Error(`Expected regular file for ${expectedEntry}`);
      }
      if (foundBytes !== null) {
        throw new Error(`Duplicate ZIP entry for ${expectedEntry}`);
      }
      if (uncompSize <= 0 || uncompSize > MAX_ENGINE_BYTES) {
        throw new Error(`ZIP binary size ${uncompSize} out of allowed bounds`);
      }
      const compressed = archiveBytes.subarray(dataStart, dataEnd);
      const payload =
        method === 0
          ? Buffer.from(compressed)
          : zlib.inflateRawSync(compressed, {maxOutputLength: MAX_ENGINE_BYTES});
      if (payload.length !== uncompSize) {
        throw new Error(`ZIP uncompressed size mismatch for ${expectedEntry}`);
      }
      if (computeCrc32(payload) !== crc) {
        throw new Error(`ZIP CRC32 mismatch for ${expectedEntry}`);
      }
      foundBytes = payload;
    }
  }

  if (foundBytes === null) {
    throw new Error(`Missing expected binary entry "${expectedEntry}" in ZIP archive`);
  }
  return foundBytes;
}

export function extractArchiveEntry(archiveBytes, format, expectedEntry, expectedPrefix) {
  if (archiveBytes.length === 0 || archiveBytes.length > MAX_ARCHIVE_BYTES) {
    throw new Error(`Archive size ${archiveBytes.length} out of allowed bounds`);
  }
  if (format === 'zip') {
    return extractZipEntry(archiveBytes, expectedEntry, expectedPrefix);
  }
  if (format === 'tar.gz') {
    return extractTarGzEntry(archiveBytes, expectedEntry, expectedPrefix);
  }
  throw new Error(`Unsupported archive format "${format}"`);
}

export function parseSha256Sums(content) {
  const sums = new Map();
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = /^([0-9a-f]{64})  ([^\s/\\]+)$/.exec(line);
    if (!match) {
      throw new Error(`Malformed SHA256SUMS line: ${rawLine}`);
    }
    const [, digest, filename] = match;
    if (sums.has(filename)) {
      throw new Error(`Duplicate SHA256SUMS entry for ${filename}`);
    }
    sums.set(filename, digest);
  }
  return sums;
}

function assertExactKeys(obj, expectedKeys, label) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new Error(`${label} must be a JSON object`);
  }
  const actual = Object.keys(obj).sort();
  const expected = [...expectedKeys].sort();
  if (actual.length !== expected.length || actual.some((k, i) => k !== expected[i])) {
    throw new Error(`${label} has unexpected or missing keys: ${actual.join(', ')}`);
  }
}

export function verifyManifestStructure(manifest) {
  assertExactKeys(
    manifest,
    ['schema', 'id', 'version', 'protocol', 'targets', 'signatures'],
    'manifest',
  );
  if (manifest.schema !== MANIFEST_SCHEMA) {
    throw new Error(`Unsupported manifest schema ${manifest.schema}; expected ${MANIFEST_SCHEMA}`);
  }
  if (manifest.id !== MANIFEST_ID) {
    throw new Error(`Unexpected manifest id "${manifest.id}"`);
  }
  validateVersion(manifest.version);
  if (manifest.protocol !== MANIFEST_PROTOCOL) {
    throw new Error(`Unsupported manifest protocol ${manifest.protocol}; expected ${MANIFEST_PROTOCOL}`);
  }
  if (!Array.isArray(manifest.targets)) {
    throw new Error('manifest.targets must be an array');
  }
  const expected = expectedTargets(manifest.version);
  if (manifest.targets.length !== expected.length) {
    throw new Error(`manifest.targets must contain exactly ${expected.length} entries`);
  }

  for (let i = 0; i < expected.length; i++) {
    const actual = manifest.targets[i];
    const spec = expected[i];
    assertExactKeys(
      actual,
      ['target', 'archive', 'format', 'archive_sha256', 'entry', 'sha256'],
      `targets[${i}]`,
    );
    if (actual.target !== spec.target) {
      throw new Error(
        `targets[${i}].target must be "${spec.target}" (ascending order), got "${actual.target}"`,
      );
    }
    if (actual.archive !== spec.archive) {
      throw new Error(`targets[${i}].archive must be "${spec.archive}", got "${actual.archive}"`);
    }
    if (actual.format !== spec.format) {
      throw new Error(`targets[${i}].format must be "${spec.format}", got "${actual.format}"`);
    }
    if (actual.entry !== spec.entry) {
      throw new Error(`targets[${i}].entry must be "${spec.entry}", got "${actual.entry}"`);
    }
    if (typeof actual.archive_sha256 !== 'string' || !HEX64_RE.test(actual.archive_sha256)) {
      throw new Error(`targets[${i}].archive_sha256 must be 64 lowercase hex characters`);
    }
    if (typeof actual.sha256 !== 'string' || !HEX64_RE.test(actual.sha256)) {
      throw new Error(`targets[${i}].sha256 must be 64 lowercase hex characters`);
    }
  }

  if (!Array.isArray(manifest.signatures) || manifest.signatures.length < 1 || manifest.signatures.length > 2) {
    throw new Error('manifest.signatures must contain 1 or 2 entries');
  }
  const seenKeyIds = new Set();
  for (let i = 0; i < manifest.signatures.length; i++) {
    const sig = manifest.signatures[i];
    assertExactKeys(sig, ['key_id', 'signature'], `signatures[${i}]`);
    if (typeof sig.key_id !== 'string' || !HEX64_RE.test(sig.key_id)) {
      throw new Error(`signatures[${i}].key_id must be 64 lowercase hex characters`);
    }
    if (seenKeyIds.has(sig.key_id)) {
      throw new Error(`Duplicate signature key_id "${sig.key_id}"`);
    }
    seenKeyIds.add(sig.key_id);
    if (typeof sig.signature !== 'string' || !HEX128_RE.test(sig.signature)) {
      throw new Error(`signatures[${i}].signature must be 128 lowercase hex characters`);
    }
  }
}

export function verifyManifestSignature(manifest, trustedPublicKeys) {
  verifyManifestStructure(manifest);
  if (!Array.isArray(trustedPublicKeys) || trustedPublicKeys.length === 0) {
    throw new Error('At least one trusted Ed25519 public key is required');
  }
  const trustedByKeyId = new Map();
  for (const hexKey of trustedPublicKeys) {
    const normalized = normalizePublicKeyHex(hexKey);
    const keyId = keyIdFromPublicKeyHex(normalized);
    trustedByKeyId.set(keyId, {
      publicKeyHex: normalized,
      keyObject: publicKeyObjectFromHex(normalized),
    });
  }

  const matchedKeyIds = [];
  for (const entry of manifest.signatures) {
    const trusted = trustedByKeyId.get(entry.key_id);
    if (!trusted) continue;
    const payload = Buffer.from(canonicalSigningPayload(manifest, entry.key_id), 'utf8');
    const ok = cryptoVerify(
      null,
      payload,
      trusted.keyObject,
      Buffer.from(entry.signature, 'hex'),
    );
    if (!ok) {
      throw new Error(`Invalid Ed25519 signature for key_id ${entry.key_id}`);
    }
    matchedKeyIds.push(entry.key_id);
  }

  if (matchedKeyIds.length === 0) {
    throw new Error('Manifest does not contain a signature matching any trusted public key');
  }
  return matchedKeyIds;
}

export function buildAndSignManifest({
  distDir,
  version,
  primaryKeyPem,
  primaryPassphrase,
  extraKeyPem,
  extraPassphrase,
  expectedPublicKey,
  extraExpectedPublicKey,
}) {
  validateVersion(version);
  const resolvedDist = resolve(distDir);
  const sumsPath = join(resolvedDist, 'SHA256SUMS');
  if (!existsSync(sumsPath)) {
    throw new Error(`Missing SHA256SUMS in ${resolvedDist}`);
  }
  const sums = parseSha256Sums(readFileSync(sumsPath, 'utf8'));

  const primaryKey = loadEd25519PrivateKey(primaryKeyPem, primaryPassphrase);
  const primaryPublicKey = publicKeyHexFromPrivateKey(primaryKey);
  if (expectedPublicKey) {
    const want = normalizePublicKeyHex(expectedPublicKey);
    if (primaryPublicKey !== want) {
      throw new Error(
        `Primary signing key public key ${primaryPublicKey} does not match expected ${want}`,
      );
    }
  }

  const signers = [{key: primaryKey, publicKey: primaryPublicKey, keyId: keyIdFromPublicKeyHex(primaryPublicKey)}];
  if (extraKeyPem) {
    const extraKey = loadEd25519PrivateKey(extraKeyPem, extraPassphrase);
    const extraPublicKey = publicKeyHexFromPrivateKey(extraKey);
    if (extraExpectedPublicKey) {
      const wantExtra = normalizePublicKeyHex(extraExpectedPublicKey);
      if (extraPublicKey !== wantExtra) {
        throw new Error(
          `Extra signing key public key ${extraPublicKey} does not match expected ${wantExtra}`,
        );
      }
    }
    const extraKeyId = keyIdFromPublicKeyHex(extraPublicKey);
    if (extraKeyId === signers[0].keyId) {
      throw new Error('Extra signing key must be distinct from the primary signing key');
    }
    signers.push({key: extraKey, publicKey: extraPublicKey, keyId: extraKeyId});
  }

  const specs = expectedTargets(version);
  const targets = specs.map(spec => {
    const archivePath = join(resolvedDist, spec.archive);
    if (!existsSync(archivePath)) {
      throw new Error(`Missing release archive ${spec.archive} in ${resolvedDist}`);
    }
    const stat = lstatSync(archivePath);
    if (!stat.isFile()) {
      throw new Error(`Archive ${archivePath} must be a regular file`);
    }
    const archiveBytes = readFileSync(archivePath);
    const archiveSha256 = sha256Hex(archiveBytes);

    const listedDigest = sums.get(spec.archive);
    if (!listedDigest) {
      throw new Error(`SHA256SUMS is missing an entry for ${spec.archive}`);
    }
    if (listedDigest !== archiveSha256) {
      throw new Error(
        `SHA256SUMS mismatch for ${spec.archive}: expected ${listedDigest}, got ${archiveSha256}`,
      );
    }

    const binaryBytes = extractArchiveEntry(archiveBytes, spec.format, spec.entry, spec.folder);
    const binarySha256 = sha256Hex(binaryBytes);

    return {
      target: spec.target,
      archive: spec.archive,
      format: spec.format,
      archive_sha256: archiveSha256,
      entry: spec.entry,
      sha256: binarySha256,
    };
  });

  const unsignedManifest = {
    schema: MANIFEST_SCHEMA,
    id: MANIFEST_ID,
    version,
    protocol: MANIFEST_PROTOCOL,
    targets,
  };

  const signatures = signers.map(signer => {
    const payload = Buffer.from(canonicalSigningPayload(unsignedManifest, signer.keyId), 'utf8');
    const signature = cryptoSign(null, payload, signer.key).toString('hex');
    return {key_id: signer.keyId, signature};
  });

  const manifest = {...unsignedManifest, signatures};
  verifyManifestSignature(
    manifest,
    signers.map(s => s.publicKey),
  );
  return {
    manifest,
    signers: signers.map(({publicKey, keyId}) => ({publicKey, keyId})),
  };
}

export function verifyReleaseDist({distDir, manifestPath, publicKeys}) {
  const resolvedDist = resolve(distDir);
  const resolvedManifest = resolve(manifestPath ?? join(resolvedDist, 'uvrip.json'));
  const rawBytes = readFileSync(resolvedManifest);
  if (rawBytes.length === 0 || rawBytes.length > MAX_MANIFEST_BYTES) {
    throw new Error(`Manifest size ${rawBytes.length} exceeds ${MAX_MANIFEST_BYTES} bytes`);
  }
  const manifest = JSON.parse(rawBytes.toString('utf8'));
  const matchedKeyIds = verifyManifestSignature(manifest, publicKeys);

  const sumsPath = join(resolvedDist, 'SHA256SUMS');
  const sums = existsSync(sumsPath) ? parseSha256Sums(readFileSync(sumsPath, 'utf8')) : null;
  const specs = expectedTargets(manifest.version);

  for (let i = 0; i < manifest.targets.length; i++) {
    const target = manifest.targets[i];
    const spec = specs[i];
    const archivePath = join(resolvedDist, target.archive);
    if (!existsSync(archivePath)) {
      throw new Error(`Missing release archive ${target.archive} in ${resolvedDist}`);
    }
    const stat = lstatSync(archivePath);
    if (!stat.isFile()) {
      throw new Error(`Archive ${archivePath} must be a regular file`);
    }
    const archiveBytes = readFileSync(archivePath);
    const actualArchiveSha256 = sha256Hex(archiveBytes);
    if (actualArchiveSha256 !== target.archive_sha256) {
      throw new Error(
        `Archive SHA-256 mismatch for ${target.archive}: expected ${target.archive_sha256}, got ${actualArchiveSha256}`,
      );
    }
    if (sums) {
      const listed = sums.get(target.archive);
      if (listed !== actualArchiveSha256) {
        throw new Error(`SHA256SUMS mismatch for ${target.archive}`);
      }
    }
    const binaryBytes = extractArchiveEntry(archiveBytes, spec.format, spec.entry, spec.folder);
    const actualBinarySha256 = sha256Hex(binaryBytes);
    if (actualBinarySha256 !== target.sha256) {
      throw new Error(
        `Inner binary SHA-256 mismatch for ${target.entry}: expected ${target.sha256}, got ${actualBinarySha256}`,
      );
    }
  }

  return {
    version: manifest.version,
    matchedKeyIds,
    targetsVerified: manifest.targets.length,
  };
}

function isGitMarker(dotGitPath) {
  if (!existsSync(dotGitPath)) return false;
  const stat = lstatSync(dotGitPath);
  if (stat.isDirectory()) {
    return existsSync(join(dotGitPath, 'HEAD'));
  }
  if (stat.isFile()) {
    try {
      return readFileSync(dotGitPath, 'utf8').trimStart().startsWith('gitdir:');
    } catch {
      return false;
    }
  }
  return false;
}

function isInsideGitRepo(targetPath) {
  let current = dirname(resolve(targetPath));
  while (true) {
    if (isGitMarker(join(current, '.git'))) {
      return true;
    }
    const parent = dirname(current);
    if (parent === current) return false;
    current = parent;
  }
}

export function generateKeyFile({outPath, passphrase, allowUnencrypted = false}) {
  const resolvedOut = resolve(outPath);
  if (isInsideGitRepo(resolvedOut)) {
    throw new Error(
      `Refusing to write private signing key inside a git repository: ${resolvedOut}`,
    );
  }
  if (!passphrase && !allowUnencrypted) {
    throw new Error(
      'Set UVRIP_SIGNING_KEY_PASSPHRASE to encrypt the generated PEM key (or pass --unencrypted explicitly)',
    );
  }
  mkdirSync(dirname(resolvedOut), {recursive: true});
  const {privateKey, publicKey} = generateKeyPairSync('ed25519');
  const exportOpts = {type: 'pkcs8', format: 'pem'};
  if (passphrase) {
    exportOpts.cipher = 'aes-256-cbc';
    exportOpts.passphrase = passphrase;
  }
  const pem = privateKey.export(exportOpts);
  writeFileSync(resolvedOut, pem, {mode: 0o600, flag: 'wx'});
  const rawPub = Buffer.from(publicKey.export({format: 'jwk'}).x, 'base64url');
  const publicKeyHex = normalizePublicKeyHex(rawPub.toString('hex'));
  const keyId = keyIdFromPublicKeyHex(publicKeyHex);
  return {outPath: resolvedOut, publicKey: publicKeyHex, keyId};
}

function parseCliArgs(argv) {
  const command = argv[0];
  const positionals = [];
  const flags = {};
  for (let i = 1; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const name = token.slice(2);
      if (name === 'force' || name === 'unencrypted' || name === 'print-instructions') {
        flags[name] = true;
      } else {
        const value = argv[++i];
        if (value === undefined) {
          throw new Error(`Missing value for --${name}`);
        }
        if (name === 'public-key') {
          flags[name] = flags[name] ?? [];
          flags[name].push(value);
        } else {
          flags[name] = value;
        }
      }
    } else {
      positionals.push(token);
    }
  }
  return {command, positionals, flags};
}

function printKeygenInstructions() {
  console.log(
    [
      'Generate an offline passphrase-encrypted Ed25519 signing key outside any git repository:',
      '',
      '  UVRIP_SIGNING_KEY_PASSPHRASE="<strong-passphrase>" \\',
      '    node tools/extension-manifest.mjs keygen --out "$HOME/keys/uvrip-release-ed25519.pem"',
      '',
      'Store the PEM file offline with 0600 permissions and keep an encrypted backup.',
      'Only commit or publish the printed UVRIP_PUBLIC_KEY (64 hex) and UVRIP_KEY_ID.',
    ].join('\n'),
  );
}

function printUsage() {
  console.error(
    [
      'Usage:',
      '  UVRIP_SIGNING_KEY_FILE=/path/to/key.pem node tools/extension-manifest.mjs sign <dist-dir> <x.y.z> [--expected-public-key <64-hex>] [--extra-key-file <pem>] [--extra-expected-public-key <64-hex>] [--output <path>] [--force]',
      '  node tools/extension-manifest.mjs verify <dist-dir> --public-key <64-hex> [--public-key <64-hex>] [--manifest <path>]',
      '  node tools/extension-manifest.mjs keygen [--out <path-outside-git>] [--unencrypted]',
    ].join('\n'),
  );
}

export function runCli(argv = process.argv.slice(2)) {
  const {command, positionals, flags} = parseCliArgs(argv);
  if (!command || command === '-h' || command === '--help') {
    printUsage();
    return command ? 0 : 1;
  }

  if (command === 'sign') {
    const [distDir, version] = positionals;
    if (!distDir || !version) {
      throw new Error('sign requires <dist-dir> and <version>');
    }
    const keyFile = process.env.UVRIP_SIGNING_KEY_FILE;
    if (!keyFile) {
      throw new Error('Set UVRIP_SIGNING_KEY_FILE to an external Ed25519 private PEM file');
    }
    const primaryKeyPem = readFileSync(keyFile);
    const extraKeyPem = flags['extra-key-file'] ? readFileSync(flags['extra-key-file']) : undefined;
    const {manifest, signers} = buildAndSignManifest({
      distDir,
      version,
      primaryKeyPem,
      primaryPassphrase: process.env.UVRIP_SIGNING_KEY_PASSPHRASE,
      extraKeyPem,
      extraPassphrase:
        process.env.UVRIP_EXTRA_SIGNING_KEY_PASSPHRASE ?? process.env.UVRIP_SIGNING_KEY_PASSPHRASE,
      expectedPublicKey: flags['expected-public-key'],
      extraExpectedPublicKey: flags['extra-expected-public-key'],
    });
    const outPath = resolve(flags.output ?? join(distDir, 'uvrip.json'));
    const serialized = JSON.stringify(manifest, null, 2) + '\n';
    if (Buffer.byteLength(serialized, 'utf8') > MAX_MANIFEST_BYTES) {
      throw new Error(`Signed manifest exceeds ${MAX_MANIFEST_BYTES} bytes`);
    }
    writeFileSync(outPath, serialized, {flag: flags.force ? 'w' : 'wx'});
    verifyReleaseDist({
      distDir,
      manifestPath: outPath,
      publicKeys: signers.map(s => s.publicKey),
    });
    console.log(`UVRIP_PUBLIC_KEY=${signers[0].publicKey}`);
    console.log(`UVRIP_KEY_ID=${signers[0].keyId}`);
    if (signers[1]) {
      console.log(`UVRIP_EXTRA_PUBLIC_KEY=${signers[1].publicKey}`);
      console.log(`UVRIP_EXTRA_KEY_ID=${signers[1].keyId}`);
    }
    console.log(`MANIFEST=${outPath}`);
    return 0;
  }

  if (command === 'verify') {
    const [distDir] = positionals;
    if (!distDir) {
      throw new Error('verify requires <dist-dir>');
    }
    const publicKeys = flags['public-key'] ?? [];
    if (publicKeys.length === 0) {
      throw new Error('verify requires at least one --public-key <64-hex>');
    }
    const result = verifyReleaseDist({
      distDir,
      manifestPath: flags.manifest,
      publicKeys,
    });
    console.log(JSON.stringify(result, null, 2));
    return 0;
  }

  if (command === 'keygen') {
    if (!flags.out || flags['print-instructions']) {
      printKeygenInstructions();
      return 0;
    }
    const created = generateKeyFile({
      outPath: flags.out,
      passphrase: process.env.UVRIP_SIGNING_KEY_PASSPHRASE,
      allowUnencrypted: Boolean(flags.unencrypted),
    });
    console.log(`KEY_FILE=${created.outPath}`);
    console.log(`UVRIP_PUBLIC_KEY=${created.publicKey}`);
    console.log(`UVRIP_KEY_ID=${created.keyId}`);
    return 0;
  }

  throw new Error(`Unknown command "${command}"`);
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  try {
    process.exitCode = runCli();
  } catch (error) {
    console.error(`error: ${error.message}`);
    process.exitCode = 1;
  }
}
