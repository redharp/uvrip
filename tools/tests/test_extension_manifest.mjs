import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import {tmpdir} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {gzipSync} from 'node:zlib';

import {
  buildAndSignManifest,
  canonicalSigningPayload,
  extractArchiveEntry,
  generateKeyFile,
  keyIdFromPublicKeyHex,
  normalizePublicKeyHex,
  publicKeyHexFromPrivateKey,
  verifyManifestSignature,
  verifyReleaseDist,
} from '../extension-manifest.mjs';

const TESTS_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(TESTS_DIR, '..', '..');
const PACKAGE_SCRIPT = join(REPO_ROOT, 'tools', 'package_release.py');
const MANIFEST_SCRIPT = join(REPO_ROOT, 'tools', 'extension-manifest.mjs');

function sha256(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function makePackagedReleaseDist(dir, version = '0.2.1') {
  const binaries = {
    'aarch64-apple-darwin': Buffer.from('fake-macos-arm64-binary-payload-v' + version),
    'x86_64-apple-darwin': Buffer.from('fake-macos-x64-binary-payload-v' + version),
    'x86_64-pc-windows-msvc': Buffer.from('fake-windows-x64-binary-payload-v' + version),
    'x86_64-unknown-linux-gnu': Buffer.from('fake-linux-x64-binary-payload-v' + version),
  };
  const distDir = join(dir, 'dist');
  const binDir = join(dir, 'bins');
  execFileSync('python3', ['-c', `import pathlib; pathlib.Path(${JSON.stringify(binDir)}).mkdir(parents=True, exist_ok=True)`]);
  for (const [target, bytes] of Object.entries(binaries)) {
    const binPath = join(binDir, target);
    writeFileSync(binPath, bytes);
    execFileSync('python3', [
      PACKAGE_SCRIPT,
      'package',
      '--target',
      target,
      '--version',
      version,
      '--binary',
      binPath,
      '--out-dir',
      distDir,
      '--repo-root',
      REPO_ROOT,
      '--skip-audit',
    ]);
  }
  execFileSync('python3', [
    PACKAGE_SCRIPT,
    'checksums',
    '--dist-dir',
    distDir,
    '--version',
    version,
  ]);
  return {distDir, binaries};
}

function buildRawTarHeader(name, size, typeflag = '0') {
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, Math.min(100, Buffer.byteLength(name)), 'utf8');
  header.write('0000755\0', 100, 8, 'ascii');
  header.write('0000000\0', 108, 8, 'ascii');
  header.write('0000000\0', 116, 8, 'ascii');
  header.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii');
  header.write('14536000000\0', 136, 12, 'ascii');
  header.fill(0x20, 148, 156);
  header.write(typeflag, 156, 1, 'ascii');
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  let checksum = 0;
  for (let i = 0; i < 512; i++) checksum += header[i];
  header.write(checksum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
  return header;
}

function makeTarGz(entries) {
  const chunks = [];
  for (const {name, data = Buffer.alloc(0), typeflag = '0'} of entries) {
    chunks.push(buildRawTarHeader(name, data.length, typeflag));
    if (data.length > 0) {
      chunks.push(data);
      const pad = (512 - (data.length % 512)) % 512;
      if (pad) chunks.push(Buffer.alloc(pad, 0));
    }
  }
  chunks.push(Buffer.alloc(1024, 0));
  return gzipSync(Buffer.concat(chunks));
}

test('canonicalSigningPayload matches exact Schema v2 wire contract', () => {
  const keyId = '11'.repeat(32);
  const manifest = {
    schema: 2,
    id: 'uvrip-engine',
    version: '0.2.1',
    protocol: 1,
    targets: [
      {
        target: 'aarch64-apple-darwin',
        archive: 'uvrip-v0.2.1-macos-arm64.tar.gz',
        format: 'tar.gz',
        archive_sha256: 'aa'.repeat(32),
        entry: 'uvrip-v0.2.1-macos-arm64/uvrip',
        sha256: 'ab'.repeat(32),
      },
      {
        target: 'x86_64-apple-darwin',
        archive: 'uvrip-v0.2.1-macos-x86_64.tar.gz',
        format: 'tar.gz',
        archive_sha256: 'bb'.repeat(32),
        entry: 'uvrip-v0.2.1-macos-x86_64/uvrip',
        sha256: 'bc'.repeat(32),
      },
      {
        target: 'x86_64-pc-windows-msvc',
        archive: 'uvrip-v0.2.1-windows-x86_64.zip',
        format: 'zip',
        archive_sha256: 'cc'.repeat(32),
        entry: 'uvrip-v0.2.1-windows-x86_64/uvrip.exe',
        sha256: 'cd'.repeat(32),
      },
      {
        target: 'x86_64-unknown-linux-gnu',
        archive: 'uvrip-v0.2.1-linux-x86_64.tar.gz',
        format: 'tar.gz',
        archive_sha256: 'dd'.repeat(32),
        entry: 'uvrip-v0.2.1-linux-x86_64/uvrip',
        sha256: 'de'.repeat(32),
      },
    ],
  };

  const expected =
    [
      'uvrip-engine/manifest/2',
      'uvrip-engine',
      '0.2.1',
      '1',
      keyId,
      '4',
      'aarch64-apple-darwin',
      'uvrip-v0.2.1-macos-arm64.tar.gz',
      'tar.gz',
      'aa'.repeat(32),
      'uvrip-v0.2.1-macos-arm64/uvrip',
      'ab'.repeat(32),
      'x86_64-apple-darwin',
      'uvrip-v0.2.1-macos-x86_64.tar.gz',
      'tar.gz',
      'bb'.repeat(32),
      'uvrip-v0.2.1-macos-x86_64/uvrip',
      'bc'.repeat(32),
      'x86_64-pc-windows-msvc',
      'uvrip-v0.2.1-windows-x86_64.zip',
      'zip',
      'cc'.repeat(32),
      'uvrip-v0.2.1-windows-x86_64/uvrip.exe',
      'cd'.repeat(32),
      'x86_64-unknown-linux-gnu',
      'uvrip-v0.2.1-linux-x86_64.tar.gz',
      'tar.gz',
      'dd'.repeat(32),
      'uvrip-v0.2.1-linux-x86_64/uvrip',
      'de'.repeat(32),
    ].join('\n') + '\n';

  assert.equal(canonicalSigningPayload(manifest, keyId), expected);
});

test('CLI keygen, encrypted sign, overwrite guard, and verify succeed end-to-end', () => {
  const workDir = mkdtempSync(join(tmpdir(), 'uvrip-manifest-e2e-'));
  try {
    const {distDir, binaries} = makePackagedReleaseDist(workDir, '0.2.1');
    const keyPath = join(workDir, 'release-signing.pem');
    const passphrase = 'test-offline-passphrase';

    const keygenOut = execFileSync(
      process.execPath,
      [MANIFEST_SCRIPT, 'keygen', '--out', keyPath],
      {env: {...process.env, UVRIP_SIGNING_KEY_PASSPHRASE: passphrase}, encoding: 'utf8'},
    );
    const pubMatch = /^UVRIP_PUBLIC_KEY=([0-9a-f]{64})$/m.exec(keygenOut);
    const idMatch = /^UVRIP_KEY_ID=([0-9a-f]{64})$/m.exec(keygenOut);
    assert.ok(pubMatch && idMatch);
    const pubHex = pubMatch[1];
    assert.equal(idMatch[1], keyIdFromPublicKeyHex(pubHex));
    if (process.platform !== 'win32') {
      assert.equal(statSync(keyPath).mode & 0o777, 0o600);
    }

    execFileSync(
      process.execPath,
      [MANIFEST_SCRIPT, 'sign', distDir, '0.2.1', '--expected-public-key', pubHex],
      {
        env: {
          ...process.env,
          UVRIP_SIGNING_KEY_FILE: keyPath,
          UVRIP_SIGNING_KEY_PASSPHRASE: passphrase,
        },
        encoding: 'utf8',
      },
    );

    const manifest = JSON.parse(readFileSync(join(distDir, 'uvrip.json'), 'utf8'));
    assert.equal(manifest.schema, 2);
    assert.equal(manifest.targets.length, 4);
    for (const item of manifest.targets) {
      assert.equal(item.sha256, sha256(binaries[item.target]));
    }

    // Re-signing without --force must not overwrite an existing uvrip.json.
    assert.throws(() => {
      execFileSync(
        process.execPath,
        [MANIFEST_SCRIPT, 'sign', distDir, '0.2.1'],
        {
          env: {
            ...process.env,
            UVRIP_SIGNING_KEY_FILE: keyPath,
            UVRIP_SIGNING_KEY_PASSPHRASE: passphrase,
          },
          stdio: 'pipe',
        },
      );
    });

    const verifyOut = execFileSync(
      process.execPath,
      [MANIFEST_SCRIPT, 'verify', distDir, '--public-key', pubHex],
      {encoding: 'utf8'},
    );
    const verified = JSON.parse(verifyOut);
    assert.equal(verified.version, '0.2.1');
    assert.equal(verified.targetsVerified, 4);
    assert.deepEqual(verified.matchedKeyIds, [idMatch[1]]);
  } finally {
    rmSync(workDir, {recursive: true, force: true});
  }
});

test('dual-key rotation verifies with either key and rejects duplicate or unknown keys', () => {
  const workDir = mkdtempSync(join(tmpdir(), 'uvrip-manifest-rot-'));
  try {
    const {distDir} = makePackagedReleaseDist(workDir, '0.3.0');
    const kp1 = generateKeyPairSync('ed25519');
    const kp2 = generateKeyPairSync('ed25519');
    const kp3 = generateKeyPairSync('ed25519');
    const pem1 = kp1.privateKey.export({type: 'pkcs8', format: 'pem'});
    const pem2 = kp2.privateKey.export({type: 'pkcs8', format: 'pem'});
    const pub1 = publicKeyHexFromPrivateKey(kp1.privateKey);
    const pub2 = publicKeyHexFromPrivateKey(kp2.privateKey);
    const pub3 = publicKeyHexFromPrivateKey(kp3.privateKey);

    assert.throws(
      () =>
        buildAndSignManifest({
          distDir,
          version: '0.3.0',
          primaryKeyPem: pem1,
          extraKeyPem: pem1,
        }),
      /distinct from the primary signing key/,
    );

    const {manifest} = buildAndSignManifest({
      distDir,
      version: '0.3.0',
      primaryKeyPem: pem1,
      extraKeyPem: pem2,
    });
    assert.equal(manifest.signatures.length, 2);
    writeFileSync(join(distDir, 'uvrip.json'), JSON.stringify(manifest, null, 2) + '\n');

    assert.equal(verifyReleaseDist({distDir, publicKeys: [pub1]}).targetsVerified, 4);
    assert.equal(verifyReleaseDist({distDir, publicKeys: [pub2]}).targetsVerified, 4);
    assert.throws(
      () => verifyReleaseDist({distDir, publicKeys: [pub3]}),
      /does not contain a signature matching/,
    );
  } finally {
    rmSync(workDir, {recursive: true, force: true});
  }
});

test('tampered archive, manifest fields, unknown fields, and missing archives are rejected', () => {
  const workDir = mkdtempSync(join(tmpdir(), 'uvrip-manifest-tamper-'));
  try {
    const {distDir} = makePackagedReleaseDist(workDir, '0.2.1');
    const kp = generateKeyPairSync('ed25519');
    const pem = kp.privateKey.export({type: 'pkcs8', format: 'pem'});
    const pub = publicKeyHexFromPrivateKey(kp.privateKey);

    const {manifest} = buildAndSignManifest({distDir, version: '0.2.1', primaryKeyPem: pem});
    const manifestPath = join(distDir, 'uvrip.json');
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n');

    // Unknown field rejected (matches #[serde(deny_unknown_fields)]).
    const withUnknown = {...manifest, extra: true};
    assert.throws(() => verifyManifestSignature(withUnknown, [pub]), /unexpected or missing keys/);

    // Swapped target order rejected.
    const wrongOrder = {
      ...manifest,
      targets: [manifest.targets[1], manifest.targets[0], manifest.targets[2], manifest.targets[3]],
    };
    assert.throws(() => verifyManifestSignature(wrongOrder, [pub]), /ascending order/);

    // Tampered sha256 fails Ed25519 signature verification.
    const tamperedDigest = structuredClone(manifest);
    tamperedDigest.targets[0].sha256 = '00'.repeat(32);
    assert.throws(() => verifyManifestSignature(tamperedDigest, [pub]), /Invalid Ed25519 signature/);

    // Tampered archive bytes on disk fail archive_sha256 check.
    const winArchive = join(distDir, 'uvrip-v0.2.1-windows-x86_64.zip');
    const originalZip = readFileSync(winArchive);
    const flippedZip = Buffer.from(originalZip);
    flippedZip[flippedZip.length - 1] ^= 0xff;
    writeFileSync(winArchive, flippedZip);
    assert.throws(() => verifyReleaseDist({distDir, publicKeys: [pub]}), /Archive SHA-256 mismatch/);

    // Missing archive fails both verify and sign.
    unlinkSync(winArchive);
    assert.throws(() => verifyReleaseDist({distDir, publicKeys: [pub]}), /Missing release archive/);
    assert.throws(
      () => buildAndSignManifest({distDir, version: '0.2.1', primaryKeyPem: pem}),
      /Missing release archive/,
    );
  } finally {
    rmSync(workDir, {recursive: true, force: true});
  }
});

test('archive extractor rejects path traversal, symlinks, and multi-member gzip smuggling', () => {
  const prefix = 'uvrip-v0.2.1-linux-x86_64';
  const entry = `${prefix}/uvrip`;

  const traversalTar = makeTarGz([
    {name: `${prefix}/../evil`, data: Buffer.from('nope')},
    {name: entry, data: Buffer.from('bin')},
  ]);
  assert.throws(
    () => extractArchiveEntry(traversalTar, 'tar.gz', entry, prefix),
    /path traversal/,
  );

  const symlinkTar = makeTarGz([
    {name: `${prefix}/link`, data: Buffer.alloc(0), typeflag: '2'},
    {name: entry, data: Buffer.from('bin')},
  ]);
  assert.throws(
    () => extractArchiveEntry(symlinkTar, 'tar.gz', entry, prefix),
    /Unsupported TAR entry type/,
  );

  const validTar = makeTarGz([{name: entry, data: Buffer.from('real-bin')}]);
  const smuggled = Buffer.concat([validTar, gzipSync(Buffer.from('trailing-member'))]);
  assert.throws(
    () => extractArchiveEntry(smuggled, 'tar.gz', entry, prefix),
    /trailing bytes or multiple members/,
  );
  assert.deepEqual(extractArchiveEntry(validTar, 'tar.gz', entry, prefix), Buffer.from('real-bin'));

  const winPrefix = 'uvrip-v0.2.1-windows-x86_64';
  const winEntry = `${winPrefix}/uvrip.exe`;
  const makeZipB64 = script =>
    Buffer.from(execFileSync('python3', ['-c', script], {encoding: 'utf8'}).trim(), 'base64');

  const traversalZip = makeZipB64(`
import base64, io, zipfile
buf = io.BytesIO()
with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
    zf.writestr('${winPrefix}/../evil.exe', b'bad')
    zf.writestr('${winEntry}', b'ok')
print(base64.b64encode(buf.getvalue()).decode())
`);
  assert.throws(
    () => extractArchiveEntry(traversalZip, 'zip', winEntry, winPrefix),
    /path traversal/,
  );

  const symlinkZip = makeZipB64(`
import base64, io, zipfile
buf = io.BytesIO()
with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
    info = zipfile.ZipInfo('${winPrefix}/link')
    info.external_attr = 0o120777 << 16
    zf.writestr(info, b'target')
    zf.writestr('${winEntry}', b'ok')
print(base64.b64encode(buf.getvalue()).decode())
`);
  assert.throws(
    () => extractArchiveEntry(symlinkZip, 'zip', winEntry, winPrefix),
    /Unsupported ZIP entry mode/,
  );
});

test('keygen refuses writing inside a git repo and weak public keys are rejected', () => {
  assert.throws(
    () =>
      generateKeyFile({
        outPath: join(REPO_ROOT, 'should-never-exist.pem'),
        passphrase: 'secret',
      }),
    /inside a git repository/,
  );

  assert.throws(
    () => normalizePublicKeyHex('00'.repeat(32)),
    /Weak Ed25519 public key/,
  );
});
