# Contributing to UVRIP

Glad you're here. UVRIP is a small Rust workspace that talks to real optical drives, so the bar is simple: keep it correct, keep it safe for hardware, and keep secrets and copyrighted bytes out of the repository.

## Never commit

- Keys, key databases (`KEYDB.cfg`), key caches or anything derived from them.
- Movies, disc images, captured transport streams or other copyrighted media.
- Drive firmware, firmware dumps, or drive runtimes and microcode taken from other software. A new drive runtime must be built from source that can be published with this repository.
- Device serial numbers, personal paths, hostnames, tokens or other private data, including inside test fixtures and logs.

Tests run on synthetic media from `engine/crates/testgen` and hand-built byte fixtures. A test that needs real hardware or a local fixture is `#[ignore]`d with a reason and reads its input from an environment variable.

## Set up

Rust stable with `rustfmt` and `clippy`. The minimum supported Rust version is **1.88**. On macOS, install the Xcode Command Line Tools too.

## Run the checks

Linux or macOS, from the repository root:

```sh
make lint test build
```

Windows, the same checks from `engine/`:

```sh
cd engine
cargo fmt --all --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
```

[CI](.github/workflows/ci.yml) runs on pull requests, pushes to `main` and manual dispatch. On GitHub it tests the workspace on Linux, Windows and macOS (Apple Silicon and Intel), runs the two-title demo with each release binary, and checks the minimum Rust version on Linux. On other forges the same workflow runs `make lint test build` and the minimum-version check on Linux.

**Try a CI build.** Open a successful run's **Artifacts** section and download the CLI for your platform. Extract the ZIP and run `uvrip --version` from its directory: `./uvrip` on Linux (run `chmod +x ./uvrip` first), `.\uvrip.exe` in PowerShell. These builds expire after seven days.

## Code style

- **No `unsafe`.** The workspace forbids it. The only exception is the OS pass-through modules in `crates/scsi` and `crates/transport`, which deny it crate-wide and allow it only where they call the platform APIs.
- **Clippy pedantic, zero warnings.** Fix warnings instead of allowing them. When an `allow` is the right call, keep it narrow and say why.
- **`cargo fmt`** formats all Rust.
- **The protocol is a contract.** Keep the CLI's JSON and NDJSON output backward compatible. Hosts depend on field names, error codes and exit codes.
- **Tests must be able to fail.** Write tests that would break if the behavior broke. Skip tests that only restate a constant or a type.

## Drive initialization

Changes under `engine/crates/drive-init`, including the [runtime tables](engine/crates/drive-init/PAYLOADS.md), can affect real hardware. Treat them that way.

- Never retry an upload whose outcome is uncertain, and never resume one on another device session.
- Keep wire values, such as status signatures, exactly as the firmware expects them, whatever the host-side naming.
- A new runtime or profile needs its source, its pinned hashes and simulated command-sequence tests. Say in the pull request which hardware, if any, it was tested on.

**Want a new drive supported?** Attach the output of `uvrip capture-drive --device <dev>` to an issue. Inspect the file before sharing it.

## Pull requests

One change per pull request. Say what changed and why, how you tested it, and anything you could not test. Use imperative commit subjects, such as "Retry reported read errors longer".

## Security

Report security problems privately as described in [SECURITY.md](SECURITY.md), not in a public issue.
