<p align="center">
  <img src="docs/images/frog.png" width="680" alt="A lime-green frog riding an iridescent Blu-ray disc">
</p>

<h1 align="center">UVRIP</h1>

<p align="center">
  <strong>Blu-ray to MKV in two commands.</strong><br>
  Pure Rust, zero re-encode. Reads the drive itself, keeps the original streams, and speaks NDJSON to your scripts.
</p>

<p align="center">
  <a href="https://github.com/redharp/uvrip/releases/download/v0.2.0/uvrip-v0.2.0-windows-x86_64.zip"><img src="docs/images/download-windows.svg" width="148" alt="Download UVRIP for Windows x64 (ZIP)"></a> &nbsp;
  <a href="https://github.com/redharp/uvrip/releases/download/v0.2.0/uvrip-v0.2.0-linux-x86_64.tar.gz"><img src="docs/images/download-linux.svg" width="148" alt="Download UVRIP for Linux x64 (tar.gz)"></a> &nbsp;
  <a href="https://github.com/redharp/uvrip/releases/download/v0.2.0/uvrip-v0.2.0-macos-arm64.tar.gz"><img src="docs/images/download-macos.svg" width="148" alt="Download UVRIP for macOS Apple Silicon (tar.gz)"></a><br>
  <sub><a href="https://github.com/redharp/uvrip/releases/download/v0.2.0/uvrip-v0.2.0-macos-x86_64.tar.gz">macOS Intel (x64)</a> &nbsp;·&nbsp; <a href="https://github.com/redharp/uvrip/releases/tag/v0.2.0">v0.2.0 release notes</a> &nbsp;·&nbsp; <a href="https://github.com/redharp/uvrip/releases/download/v0.2.0/SHA256SUMS">SHA-256 checksums</a></sub>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#try-it-without-a-disc">Demo</a> ·
  <a href="#choose-your-tracks">Tracks</a> ·
  <a href="#use-it-in-a-script">Scripts</a> ·
  <a href="#talk-to-the-drive">Drives</a> ·
  <a href="#use-uvrip-with-trevbot">trev.bot</a> ·
  <a href="engine/README.md">Engine guide</a>
</p>

- **Lossless by construction.** Video, audio and subtitles go into Matroska untouched. Nothing is re-encoded.
- **Talks to the drive.** Native SCSI pass-through on Windows, Linux and macOS, with block retries, bad-sector isolation, speed stepping and a two-minute reconnect window if the drive drops out.
- **Quick on its feet.** Demux, mux and verify run at [708 MiB/s](engine/PERFORMANCE.md) on a synthetic workload, so the drive sets the pace.
- **Built for pipes.** Tables in a terminal, versioned NDJSON in a pipe, stable error and exit codes either way.
- **Never clobbers.** Writes a `.partial`, rechecks the source, then saves without overwriting an existing file.
- **Clean licensing.** MIT. Every dependency is MIT, Apache-2.0, Unlicense or Unicode-3.0. `unsafe` stays fenced inside the OS pass-through modules.

## Quick start

Download a build above, extract it, and open a terminal in that folder. Scan, pick a title, rip.

**Windows** · PowerShell

```powershell
.\uvrip.exe scan --device E:
.\uvrip.exe rip --device E: --title 0 --output ./rips
```

**Linux** · Terminal

```sh
./uvrip scan --device /dev/sr0
./uvrip rip --device /dev/sr0 --title 0 --output ./rips
```

**macOS** · Terminal

```sh
./uvrip drives
./uvrip scan --device /dev/disk4
./uvrip rip --device /dev/disk4 --title 0 --output ./rips
```

<sub>macOS builds are unsigned CLI binaries; clear Gatekeeper quarantine (`xattr -dr com.apple.quarantine ./uvrip`) or [build from source](engine/README.md#macos).</sub>

Your movie lands in **`./rips/title_00.mkv`** with every audio and subtitle track. Not sure of the device? `uvrip drives` lists them. `--device` also takes a folder containing `BDMV/` or a UDF disc image, and on macOS a mounted `/Volumes/...` path or the `ioreg:` ID from `drives`.

> [!NOTE]
> Protected discs need your own [local keys](engine/README.md#local-keys); UVRIP ships none. A protected rip [prepares supported LG and Pioneer drives](engine/README.md#drive-preparation) on its own. On a Mac, direct reads can unmount the disc ([details](engine/README.md#macos)).

## Try it without a disc

No drive, no keys, no popcorn. Two simulated titles:

```sh
uvrip scan --device mock:// --mock-titles 2
```

[![Terminal scan of a simulated disc. Title 0 is the suggested 90-minute feature. Title 1 runs 30 minutes and 30 seconds.](docs/images/scan.svg)](docs/images/scan.svg)

`*` marks the suggested title and **Next** hands you the rip command. A mock rip writes a text placeholder, so point it at a real source for a playable MKV.

<sub>Examples from here on say `uvrip`. In the extracted folder that's `.\uvrip.exe` on Windows or `./uvrip` elsewhere.</sub>

## Choose your tracks

English or French audio, no subtitles. If neither language matches, UVRIP keeps the primary audio.

```sh
uvrip rip --device ./disc --title 0 --output ./preferred \
  --audio preferred --languages eng,fra --subtitles none
```

Exact streams from an ISO: find the track IDs with [jq](https://jqlang.org/), then keep English and Japanese audio plus English subtitles.

```sh
uvrip scan --device ./movie.iso --json |
  jq 'select(.type == "result") | .tracks["0"]'
uvrip rip --device ./movie.iso --title 0 --output ./extras \
  --audio-pids 4352,4353 --subtitle-pids 4608
```

Every track option: `uvrip help rip`.

## Use it in a script

Pipe it and `scan` switches from a table to one JSON object per line.

```sh
uvrip scan --device mock:// --mock-titles 2 |
  jq -r 'select(.type == "result") | .titles[] | [.index, .playlist, .duration_seconds] | @tsv'
```

```text
0	00000.mpls	5400
1	00001.mpls	1830
```

<details>
<summary><strong>Scan once, rip the exact playlist you saw</strong></summary>

When the scan reports `supports_playlist: true`, hand its playlist and selection ID back to `rip` and skip the second playlist search.

```bash
set -euo pipefail
source_dir=./disc
title=0
scan=$(uvrip scan --device "$source_dir" --json | jq -ce 'select(.type == "result" and .supports_playlist)')
playlist=$(jq -er --argjson n "$title" '.titles[] | select(.index == $n) | .playlist' <<< "$scan")
selection=$(jq -er --arg n "$title" '.selection_ids[$n]' <<< "$scan")

uvrip rip --device "$source_dir" --title "$title" --output ./reuse \
  --playlist "$playlist" --expected-selection "$selection"
```

If the disc changed underneath you, UVRIP stops with `stale_selection`. Scan again and retry.

</details>

Building an app on top? The [NDJSON protocol](engine/README.md#ndjson-protocol) covers frames, cancellation and [exit codes](engine/README.md#exit-codes).

## Check a file

```sh
uvrip verify-mkv ./rips/title_00.mkv
```

Checks the Matroska structure; add `--json` for a machine-readable report. Play the tracks you care about to confirm they decode.

## Talk to the drive

UVRIP reads mounted discs through the filesystem and switches to direct SCSI reads when it has to, such as an unmounted drive on Linux or macOS. Force direct reads, check firmware, or capture a drive report:

```sh
uvrip rip --device /dev/sr0 --title 0 --output ./rips --read-profile standard
uvrip check-drive-init --device /dev/sr0   # supported firmware? no runtime upload
uvrip capture-drive --device /dev/sr0 --output drive-report.json
```

Read profiles, recovery and per-platform details live in [optical drives](engine/README.md#optical-drives). To ask for a new drive, [attach a report](engine/README.md#report-an-unknown-drive) to an issue after reading it yourself.

## Use UVRIP with trev.bot

UVRIP is a standalone MIT-licensed CLI, and it can also run as an optional desktop extension inside [trev.bot](https://trev.bot/extensions) on Windows, macOS (Apple Silicon and Intel), and Linux. Signed releases publish a unified `uvrip.json` manifest alongside the four platform archives so trev.bot can fetch or manually import the official binary and verify its Ed25519 signature and SHA-256 digests before running it. See the [trev.bot extension guide](docs/trevbot-extension.md) for automatic install, offline import, and Schema v2 verification details.

<details>
<summary><strong>Storage, logs and troubleshooting</strong></summary>

- **Free space.** Plan for the title plus headroom. A destination that needs a separate final copy can need twice the title size. See [storage](engine/README.md#storage-and-atomic-output).
- **Logs.** `--log-file ./rip.jsonl` saves one event per line. The [diagnostics](engine/README.md#diagnostics) table maps symptoms to events.
- **Settings.** Every `UVRIP_*` variable is listed under [environment variables](engine/README.md#environment-variables).

</details>

<details>
<summary><strong>Build, test and contribute</strong></summary>

Install from source with [Rust 1.88 or newer](https://rustup.rs/), from the repository root:

```sh
cargo install --locked --path engine/crates/cli
```

Run the same checks as CI. The tests generate their own media.

```sh
make lint test build
```

Windows commands and house rules are in [Contributing](CONTRIBUTING.md). The [crate map](engine/README.md#crate-map) shows where things live, and the [mux benchmark](engine/PERFORMANCE.md) shows how fast.

</details>

---

<p align="center">
  🐸 &nbsp; Made by <strong>fr0gz</strong> &nbsp;·&nbsp;
  <a href="LICENSE">MIT</a> &nbsp;·&nbsp;
  <a href="THIRD_PARTY_NOTICES.md">Third-party notices</a> &nbsp;·&nbsp;
  <a href="SECURITY.md">Security</a>
</p>

<p align="center"><sub>Use UVRIP only with media you have permission to copy.</sub></p>
