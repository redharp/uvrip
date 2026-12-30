<p align="center">
  <img src="docs/images/frog.png" width="680" alt="A lime-green frog riding an iridescent Blu-ray disc">
</p>

<h1 align="center">UVRIP</h1>

<p align="center">
  <strong>Blu-ray to MKV in two commands.</strong><br>
  Pick a title, keep your favorite tracks, and save the original video without re-encoding.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> &nbsp;·&nbsp;
  <a href="#try-it-without-a-disc">Demo</a> &nbsp;·&nbsp;
  <a href="#choose-your-tracks">Tracks</a> &nbsp;·&nbsp;
  <a href="#use-it-in-a-script">Scripts</a> &nbsp;·&nbsp;
  <a href="engine/README.md">Guide</a>
</p>

## Quick start

With [Rust 1.88 or newer](https://rustup.rs/) installed, run this from the repository root.

```sh
cargo install --locked --path engine/crates/cli
```

Find your drive with `uvrip drives`. Scan the disc, then pick a title by its index. Here’s title `0` on Windows drive `E:`.

```powershell
uvrip scan --device E:
uvrip rip --device E: --title 0 --output ./rips
```

Your movie lands in **`./rips/title_00.mkv`** with all audio and subtitle tracks. UVRIP won’t overwrite an existing file.

On Linux, swap `E:` for `/dev/sr0`. The same commands work with a folder containing `BDMV/` or a UDF disc image.

> [!NOTE]
> Protected discs need your own [local keys](engine/README.md#local-keys). Check [drive support](engine/README.md#optical-drives) for LG and Pioneer firmware compatibility.

## Try it without a disc

Give it a spin with two simulated titles. No drive or key files required.

```sh
uvrip scan --device mock:// --mock-titles 2
```

[![Terminal scan of a simulated disc. Title 0 is the suggested 90-minute feature. Title 1 runs 30 minutes and 30 seconds.](docs/images/scan.svg)](docs/images/scan.svg)

The `*` marks the suggested title. **Next** gives you a command to copy. A mock rip writes a text placeholder, so switch to a real source for a playable MKV.

## Choose your tracks

**Prefer English or French audio and skip subtitles.** If neither language matches, UVRIP keeps the primary audio.

```sh
uvrip rip --device ./disc --title 0 --output ./preferred \
  --audio preferred --languages eng,fra --subtitles none
```

**Pick exact tracks from an ISO.** This example keeps English and Japanese audio plus English subtitles. Use [jq](https://jqlang.org/) to find the track IDs for your title first.

```sh
uvrip scan --device ./movie.iso --json |
  jq 'select(.type == "result") | .tracks["0"]'
uvrip rip --device ./movie.iso --title 0 --output ./extras \
  --audio-pids 4352,4353 --subtitle-pids 4608
```

See every track option with `uvrip help rip`.

## Use it in a script

In a terminal, `scan` prints a table. In a pipe, it emits one JSON object per line. Pull out the title index, playlist, and duration in seconds with jq.

```sh
uvrip scan --device mock:// --mock-titles 2 |
  jq -r 'select(.type == "result") | .titles[] | [.index, .playlist, .duration_seconds] | @tsv'
```

```text
0	00000.mpls	5400
1	00001.mpls	1830
```

<details>
<summary><strong>Scan once and open the selected playlist directly</strong></summary>

When the scan reports `supports_playlist: true`, reuse the playlist and selection ID from that scan. This Bash example saves title `0` without searching every playlist again.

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

If the selection changed, UVRIP stops with `stale_selection`. Scan the new source before trying again. The [embedding guide](engine/README.md#embedding-the-cli) covers progress events, diagnostics, and cancellation.

</details>

## Check a file

```sh
uvrip verify-mkv ./rips/title_00.mkv
```

Add `--json` for a machine-readable report. UVRIP checks the Matroska structure. Play the tracks you care about to confirm they decode correctly.

<details>
<summary><strong>Drive checks, storage, and troubleshooting</strong></summary>

- **Drive support** — Run `uvrip check-drive-init --device E:` with an idle drive to check firmware support without loading a runtime. A rip handles [drive preparation](engine/README.md#preparing-a-drive) automatically.
- **Free space** — Allow space for the title plus headroom. A share that needs a separate final copy can require twice the title size. See [output and scratch space](engine/README.md#output-and-scratch-space).
- **Read problems** — See [diagnostics](engine/README.md#diagnose-a-failed-scan-or-rip) for logs and [drive reports](engine/README.md#report-an-unknown-drive) for an unrecognized model.

</details>

<details>
<summary><strong>Build, test, and contribute</strong></summary>

The Rust workspace lives in [engine/](engine/). Run the checks from the repository root with Make, rustfmt, and Clippy. The tests generate their own media.

```sh
make lint test build
```

For Windows commands, see [Contributing](CONTRIBUTING.md). Explore the [CLI](engine/crates/cli), [muxer](engine/crates/bdmv-mux), [MKV verifier](engine/crates/mkv-verify), or [mux benchmark](engine/PERFORMANCE.md).

</details>

---

<p align="center">
  🐸 &nbsp; Made by <strong>fr0gz</strong> &nbsp;·&nbsp;
  <a href="LICENSE">MIT</a> &nbsp;·&nbsp;
  <a href="THIRD_PARTY_NOTICES.md">Third-party notices</a> &nbsp;·&nbsp;
  <a href="SECURITY.md">Security</a>
</p>

<p align="center"><sub>Use UVRIP only with media you have permission to copy.</sub></p>
