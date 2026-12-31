# Using UVRIP as a trev.bot desktop extension

UVRIP is a standalone, MIT-licensed command-line tool. Nothing in the CLI depends on trev.bot, and it continues to work directly from any terminal or script.

For desktop users who want a graphical interface, the [trev.bot](https://trev.bot/extensions) desktop app can optionally install official signed UVRIP releases as an external extension. trev.bot does not bundle `uvrip` inside its installer; the user chooses whether to download or import an official GitHub release on demand.

## Supported platforms

| Platform | Rust target | Release archive | Inner binary path |
| --- | --- | --- | --- |
| macOS Apple Silicon | `aarch64-apple-darwin` | `uvrip-v{version}-macos-arm64.tar.gz` | `uvrip-v{version}-macos-arm64/uvrip` |
| macOS Intel | `x86_64-apple-darwin` | `uvrip-v{version}-macos-x86_64.tar.gz` | `uvrip-v{version}-macos-x86_64/uvrip` |
| Windows x64 | `x86_64-pc-windows-msvc` | `uvrip-v{version}-windows-x86_64.zip` | `uvrip-v{version}-windows-x86_64/uvrip.exe` |
| Linux x64 | `x86_64-unknown-linux-gnu` | `uvrip-v{version}-linux-x86_64.tar.gz` | `uvrip-v{version}-linux-x86_64/uvrip` |

Windows releases link the MSVC C runtime statically (`+crt-static`) so no Visual C++ Redistributable is required. macOS releases target macOS 12.0+ with ad-hoc Mach-O signatures for Apple Silicon execution. Linux releases target `glibc 2.35` (`ubuntu-22.04`).

## How installation and verification work

Every signed GitHub release publishes six files together:

1. `uvrip-vX.Y.Z-windows-x86_64.zip`
2. `uvrip-vX.Y.Z-linux-x86_64.tar.gz`
3. `uvrip-vX.Y.Z-macos-arm64.tar.gz`
4. `uvrip-vX.Y.Z-macos-x86_64.tar.gz`
5. `SHA256SUMS`
6. `uvrip.json` (Schema v2, Ed25519-signed)

### Automatic install

Inside trev.bot desktop, selecting **Install engine** fetches `uvrip.json` from the latest public release on `github.com/redharp/uvrip`, verifies its Ed25519 signature against the pinned release verification key, downloads the version-pinned archive for the current platform, checks `archive_sha256` before decompressing, extracts only the expected `uvrip` binary, and verifies the inner binary `sha256` before committing it.

### Manual offline import

To install offline from a browser download:

1. Download `uvrip.json` and the UVRIP archive for your platform from the same [GitHub Release](https://github.com/redharp/uvrip/releases) into the same folder.
2. In trev.bot desktop, choose **Import package** and select either `uvrip.json` or the downloaded archive.
3. trev.bot verifies the signature, archive digest, and extracted binary digest locally without network requests.

## Schema v2 manifest format (`uvrip.json`)

`uvrip.json` is a single unified manifest covering all four desktop targets in ascending `target` order. It contains no download URLs; hosts derive release asset paths deterministically from `version` and `archive`.

```json
{
  "schema": 2,
  "id": "uvrip-engine",
  "version": "0.2.1",
  "protocol": 1,
  "targets": [
    {
      "target": "aarch64-apple-darwin",
      "archive": "uvrip-v0.2.1-macos-arm64.tar.gz",
      "format": "tar.gz",
      "archive_sha256": "<64 lowercase hex>",
      "entry": "uvrip-v0.2.1-macos-arm64/uvrip",
      "sha256": "<64 lowercase hex>"
    },
    {
      "target": "x86_64-apple-darwin",
      "archive": "uvrip-v0.2.1-macos-x86_64.tar.gz",
      "format": "tar.gz",
      "archive_sha256": "<64 lowercase hex>",
      "entry": "uvrip-v0.2.1-macos-x86_64/uvrip",
      "sha256": "<64 lowercase hex>"
    },
    {
      "target": "x86_64-pc-windows-msvc",
      "archive": "uvrip-v0.2.1-windows-x86_64.zip",
      "format": "zip",
      "archive_sha256": "<64 lowercase hex>",
      "entry": "uvrip-v0.2.1-windows-x86_64/uvrip.exe",
      "sha256": "<64 lowercase hex>"
    },
    {
      "target": "x86_64-unknown-linux-gnu",
      "archive": "uvrip-v0.2.1-linux-x86_64.tar.gz",
      "format": "tar.gz",
      "archive_sha256": "<64 lowercase hex>",
      "entry": "uvrip-v0.2.1-linux-x86_64/uvrip",
      "sha256": "<64 lowercase hex>"
    }
  ],
  "signatures": [
    {
      "key_id": "<sha256(raw 32-byte Ed25519 public key) as 64 lowercase hex>",
      "signature": "<raw 64-byte Ed25519 signature as 128 lowercase hex>"
    }
  ]
}
```

### Canonical Ed25519 signing payload

Each signature in `signatures` is computed over a domain-separated, LF-delimited UTF-8 payload (with a trailing LF), making verification independent of JSON formatting:

```text
uvrip-engine/manifest/2
uvrip-engine
<version>
1
<key_id>
4
aarch64-apple-darwin
uvrip-v<version>-macos-arm64.tar.gz
tar.gz
<archive_sha256>
uvrip-v<version>-macos-arm64/uvrip
<sha256>
x86_64-apple-darwin
uvrip-v<version>-macos-x86_64.tar.gz
tar.gz
<archive_sha256>
uvrip-v<version>-macos-x86_64/uvrip
<sha256>
x86_64-pc-windows-msvc
uvrip-v<version>-windows-x86_64.zip
zip
<archive_sha256>
uvrip-v<version>-windows-x86_64/uvrip.exe
<sha256>
x86_64-unknown-linux-gnu
uvrip-v<version>-linux-x86_64.tar.gz
tar.gz
<archive_sha256>
uvrip-v<version>-linux-x86_64/uvrip
<sha256>
```

The `signatures` array holds one entry normally, or two entries with distinct `key_id` values during zero-downtime key rotation.

## Maintainer release workflow

Signing keys stay offline and are never stored in the repository or CI secrets.

### 1. Build the release bundle

Run the manual `Release assets` workflow (`.github/workflows/release-assets.yml`) with the target version (matching `engine/Cargo.toml`). It builds all four targets, audits CRT linkage, glibc ceiling, and Mach-O architecture/signatures, runs NDJSON protocol smoke tests, packages deterministic archives with `tools/package_release.py`, generates `SHA256SUMS`, and uploads `uvrip-vX.Y.Z-release-bundle`.

### 2. Generate a signing key once (offline)

Store the encrypted private PEM outside any git repository with `0600` permissions:

```sh
UVRIP_SIGNING_KEY_PASSPHRASE="<strong-passphrase>" \
  node tools/extension-manifest.mjs keygen --out "$HOME/keys/uvrip-release-ed25519.pem"
```

### 3. Sign and verify locally

Extract `uvrip-vX.Y.Z-release-bundle` into `./dist`, then sign and verify:

```sh
UVRIP_SIGNING_KEY_FILE="$HOME/keys/uvrip-release-ed25519.pem" \
UVRIP_SIGNING_KEY_PASSPHRASE="<strong-passphrase>" \
  node tools/extension-manifest.mjs sign ./dist 0.2.1 \
    --expected-public-key <64-hex-public-key>
```

To dual-sign during key rotation, pass `--extra-key-file "$HOME/keys/uvrip-next-ed25519.pem"` (and optional `UVRIP_EXTRA_SIGNING_KEY_PASSPHRASE`).

Verify the signed directory independently:

```sh
make verify-extension-manifest DIST_DIR=./dist PUBLIC_KEY=<64-hex-public-key>
```

### 4. Publish atomically

Create a **draft** GitHub Release for `vX.Y.Z`, upload all six files (`4 archives + SHA256SUMS + uvrip.json`), verify every asset is present, and publish the release once all six files are attached.
