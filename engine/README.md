<p align="center">
  <a href="../README.md"><img src="../docs/images/frog.png" width="290" alt="UVRIP home"></a>
</p>

<h1 align="center">UVRIP engine</h1>

<p align="center">
  <strong>One Rust executable. Blu-ray and optical audio in, lossless files out.</strong><br>
  The same <code>uvrip</code> binary serves your terminal, your shell scripts and your app.
</p>

<p align="center">
  <a href="#how-it-works">How it works</a> &nbsp;·&nbsp;
  <a href="#commands">Commands</a> &nbsp;·&nbsp;
  <a href="#build-and-run">Build</a> &nbsp;·&nbsp;
  <a href="#optical-drives">Drives</a> &nbsp;·&nbsp;
  <a href="#ndjson-protocol">Protocol</a> &nbsp;·&nbsp;
  <a href="#local-keys">Keys</a> &nbsp;·&nbsp;
  <a href="#diagnostics">Diagnostics</a> &nbsp;·&nbsp;
  <a href="#crate-map">Crates</a>
</p>

## How it works

Every command is one short-lived process. Every rip is one title, one file.

```text
 SOURCE  drive (E:, /dev/sr0, /dev/disk4, ioreg:…) · BDMV/AUDIO_TS dir · ISO · sacd://host · mock://
   │
 READ    mounted filesystem, direct SCSI (SPTI · SG_IO · IOKit), or sacd:// TCP
   │       └─ drive prep (LG, Pioneer) · ECC bisection · speed steps · reconnect check
 UNLOCK  AACS from local KEYDB.cfg/HK cache · CPPM from local key file  unprotected discs skip this
   │
 SELECT  MPLS playlist, Audio CD TOC, SACD area or DVD-Audio group       by scan index or playlist
   │
 MUX     M2TS/audio extract → MKV or FLAC/WAV/MKA/M4A/DSF/DFF → .partial → atomic commit
   │
 REPORT  terminal report · NDJSON v1 frames + exit code                  verify-mkv checks MKV/MKA
```

No telemetry, no bundled keys, no external muxer. Everything stays local (except `sacd://` when you point UVRIP at your own LAN server).

## Commands

| Command | Answers | stdout when piped (or with `--json`) | Touches the drive |
| --- | --- | --- | --- |
| `drives` | Which optical drives exist, and their paths? | One JSON document | Identity probe per drive |
| `scan` | Which titles, tracks and selection IDs? | NDJSON frames | Reads the source |
| `rip` | Save one title as MKV or lossless audio (`flac`/`wav`/`mka`/`m4a`/`dsf`/`dff`/`iso`) | NDJSON frames | Reads, prepares protected discs |
| `verify-mkv` | Is this Matroska (`.mkv`/`.mka`) file structurally sound? | JSON report with `--json` only | No |
| `compatibility` | Can UVRIP open this source? | One JSON document | Opens the source |
| `check-drive-init` | Is this firmware recognized, with a runtime? | NDJSON traces + result with `--json` | Discovery only, no upload |
| `init-drive` | Load the runtime, `--prepare-read` sets up the disc | NDJSON traces + result with `--json` | Uploads a checked runtime |
| `capture-drive` | Make a local report for an unknown drive | JSON document, or a new file with `--output` | Read-only identity queries |
| `check-keys` | Do my local keys decrypt a sample of this clip? | NDJSON with `--json` only | Reads one sample |
| `decrypt-clip` | Export a whole M2TS clip, every track | NDJSON with `--json` only | Reads one clip |
| `eject` | Open the tray | JSON with `--json` only | Ejects |

`uvrip help <command>` prints every option. In a terminal, output is a readable report. `NO_COLOR=1` or `TERM=dumb` turns off color.

## Build and run

From `engine/`, with [Rust 1.88+](https://rustup.rs/):

```sh
cargo build --release --locked
./target/release/uvrip scan --device mock:// --mock-titles 2    # no disc needed
```

The binary is `target/release/uvrip` (`uvrip.exe` on Windows). `cargo install --locked --path crates/cli` puts it on your `PATH`, which the examples below assume.

```sh
uvrip scan --device ./disc                              # a folder containing BDMV/
uvrip rip  --device ./disc --title 0 --output ./rips    # writes ./rips/title_00.mkv
uvrip verify-mkv ./rips/title_00.mkv
```

Swap `./disc` for `./movie.iso`, `E:` on Windows, `/dev/sr0` on Linux or `/dev/disk4` on macOS. The root guide shows [track selection](../README.md#choose-your-tracks) and [scripting](../README.md#use-it-in-a-script).

### Simulated sources

`mock://` (or `--mock-titles <n>`) fakes `scan`, `rip` and `compatibility`. A mock rip writes a text placeholder named `.mkv`, so point it at a scratch directory. For real parsing, muxing and verification on generated discs, run the [end-to-end test](#crate-map).

> [!IMPORTANT]
> `UVRIP_ENGINE_MOCK=1` also fakes `drives` and turns every scan, rip and compatibility check into a mock. **Drive commands still touch hardware:** `check-drive-init`, `init-drive`, `capture-drive` and `eject`.

### Universal macOS archive

With the Xcode Command Line Tools installed, run from the repository root:

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
make macos      # → engine/target/uvrip-macos-universal.tar.gz (arm64 + x86_64)
```

The local archive has no Developer ID signature or notarization.

## Optical drives

```sh
uvrip drives                         # find the device path
uvrip compatibility --device E:      # can UVRIP open it?
uvrip check-drive-init --device E:   # is the firmware recognized? (idle drive)
uvrip scan --device E:               # what is on the disc?
```

A **profile** tells UVRIP how to recognize and talk to one firmware build. A **runtime** is a program it loads into drive memory. A firmware check never uploads anything, and it cannot promise a disc is readable.

| Family | Firmware matches | [Bundled runtimes](crates/drive-init/PAYLOADS.md) |
| --- | ---: | ---: |
| [LG patched](crates/drive-init/LG-PROFILES.md) | 30 | 30 |
| [LG stock](crates/drive-init/LG-PROFILES.md) | 34 | 0 |
| [Pioneer](crates/drive-init/PIONEER-CATALOG.md) | 91 | 89 |

Some Pioneer firmware identities share a profile. On recognized LG stock builds, UVRIP can use a compatible runtime that is already running.

### Platforms

| | Windows | Linux | macOS |
| --- | --- | --- | --- |
| Device paths | `E:`, `\\.\E:` | `/dev/srN`, `/dev/sgN`, or the mount path | `/dev/diskN`, `ioreg:<16 hex>`, or `/Volumes/…` |
| SCSI pass-through | SPTI | `SG_IO` | IOKit (shared MMC, exclusive SCSITask) |
| Mounted disc, default read | Filesystem | Filesystem | Filesystem when unprotected |
| Direct reads start automatically | Never, pass `--read-profile` | Unmounted `/dev/srN`, any `/dev/sgN` | Unmounted disc, or mounted protected disc |
| Protected `rip` prepares the drive | Yes | Yes | Yes, through a direct read session |
| Unbuffered file reads | `FILE_FLAG_NO_BUFFERING` | `O_DIRECT`, buffered fallback | `F_NOCACHE` |
| Quirks handled | `drives` probes time out after 4 s | `EROFS` on `/dev/srN` retries via the paired `/dev/sgN`; `CDROM_DRIVE_STATUS` spots empty trays; 4 s probe timeout | Exclusive access can unmount the disc, never forced |

Direct access needs read/write permission (SPTI, `SG_IO`) or exclusive IOKit access. UVRIP reserves the drive for the whole session, paired Linux nodes included, so two UVRIP processes never share one drive.

### Mounted or direct reads

Mounted discs read through the filesystem, uncached. **Direct reads** talk SCSI to the drive and add sector-level recovery and position reporting.

```sh
uvrip rip --device /dev/sr0 --title 0 --output ./rips --read-profile standard
```

| Option | Values |
| --- | --- |
| `--read-profile` | `standard` (`read12`, 32 sectors), `compact` (`read10`, 16 sectors), or a JSON file such as `{"command":"read12","chunk_sectors":32}` |
| `--read-command` + `--read-chunk-sectors` | `read10` or `read12`, with 1 to 256 sectors per command. Use instead of a profile. |
| `UVRIP_READ_PROFILE` | Same values as `--read-profile`. Command-line flags win. |

A profile also sets the chunk size for UDF images. Linux and macOS go direct on their own in the cases listed under [Platforms](#platforms); unprotected mounted discs stay on the filesystem unless you ask.

### macOS

Download a release archive from GitHub (Apple Silicon or Intel) or build with `make build` from the repository root (Rust plus the Xcode Command Line Tools), then:

```sh
./uvrip drives                                           # IOKit listing with ioreg: IDs
./uvrip scan --device "/Volumes/My Disc"                 # mounted, stays mounted
./uvrip rip  --device /dev/disk4 --title 0 --output ./rips
```

- **Every command accepts `ioreg:<16 hex>`.** It names one physical drive, survives disc swaps (disk numbers do not) and tells identical drives apart. An empty drive lists by this ID; once a disc mounts, drive and volume share one row.
- **Protected or unmounted discs rip in a direct session**: drive preparation, sector recovery and reconnects pinned to the same `ioreg:` drive. Unprotected mounted discs stay mounted and read through the filesystem.
- **Exclusive access can unmount the disc.** Direct reads, `check-drive-init`, `init-drive` and `capture-drive --pioneer-fingerprint` need it, so quit other apps using the disc first. If the volume stays unmounted, keep using `/dev/diskN` or `ioreg:`, or remount it in Disk Utility.
- Unmounted `scan`, `compatibility` and `check-keys` fall back to direct UDF reads when macOS refuses the raw device.

Native Mac drive support is experimental.

### Drive preparation

A protected `rip` on a recognized drive prepares it automatically. With no matching runtime or no direct access, the rip carries on without setup. A busy drive, a bad path or a failed setup stops the job.

<details>
<summary><strong>Check firmware or prepare a drive by hand</strong></summary>

```sh
uvrip check-drive-init --device /dev/sr0 --json      # read the final frame after the traces
uvrip init-drive --device /dev/sr0 --prepare-read --json
```

| `check-drive-init` says | Meaning |
| --- | --- |
| `compatible` | A runtime is available. Scan the disc next. |
| `unsupported_drive_firmware` | No bundled runtime for this build, including recognized LG stock builds. |
| `drive_identity_rejected` | The drive's replies did not prove an exact match. [Capture a report](#report-an-unknown-drive). |
| `drive_busy`, `device_access_denied` | Close other sessions or fix OS permissions. |

`init-drive` reports `activated` after a completed load and status check, or `already_active` if a program was already running. `--prepare-read` runs disc setup; repeat it after a disc change. Pioneer confirms the match during disc setup. If it reports a different runtime, power cycle the drive.

**Safety rules.** Pioneer discovery may briefly map a firmware sample. Every runtime's length and SHA-256 are checked before upload. After a cancellation, read the reported stage. Never retry an upload whose outcome is uncertain, and never resume one in another session.

</details>

### Recovery model

| Layer | What happens |
| --- | --- |
| Cache bypass | Unbuffered, aligned reads so retries hit the disc, not the OS cache. |
| Block retry | A failed block is retried before sectors are isolated by ECC-aligned bisection (32 sectors on BD). |
| Speed steps | Recovery can drop to 2x and 1x, then requests full speed again when the session ends. Drives may refuse. |
| Disconnect | Direct reads wait up to two minutes for a drive with the same model, revision and disc capacity. A saved playlist is re-checked, and setup repeats only if this rip did it. |
| Mounted reads | A clip read over five seconds logs `slow_read`. Selected device errors get up to eight more attempts over about 20 s. A vanished drive is polled every two seconds for two minutes. |
| Data errors | A rejected unit is reread four or twelve more times; the longer pass reads elsewhere in the clip first to defeat drive caching. |

Waits exclude the drive's own response time, and cancelling ends any of them. `--log-frames` adds live `disc_position` updates; keep those apart from title progress, because the drive seeks across unrelated parts of the disc.

### Report an unknown drive

With the drive idle (no disc needed):

```sh
uvrip capture-drive --device /dev/sr0 --output drive-report.json
```

The report holds the schema, engine version, vendor, product, revision and optional firmware date. It never contains serial numbers, device paths, raw responses, disc data or keys. `--output` creates a new file and never overwrites. UVRIP sends nothing; inspect the file before you share it.

<details>
<summary><strong>Fingerprint a new Pioneer drive or firmware</strong></summary>

For a known Pioneer model using direct identification, a reviewer may ask for `--pioneer-fingerprint`. It needs an idle drive and may need read/write permission. It runs standard discovery plus two fixed reads: no sample mapping, no upload, no fallback. The v2 report adds `pioneer.prefix_sha256` and `pioneer.selector_sha256`. These help identify firmware; the protocol, status response and transfers still need independent review.

</details>

## NDJSON protocol

Start one process per command, pass `--json`, read stdout and stderr separately, and wait for exit. `scan` and `rip` stream **protocol v1**: one JSON object per line, each tagged `"v":1`.

```sh
uvrip scan --device ./disc --json |
  jq 'select(.type == "result") | .titles[] | {index, playlist, duration_seconds, chapters}'
```

```json
{ "index": 0, "playlist": "00100.mpls", "duration_seconds": 4, "chapters": 2 }
```

A scan result also carries `tracks["0"]` for title 0; each audio and subtitle entry has the PID that `--audio-pids` and `--subtitle-pids` take. Always rip by the result's `index`, even if your UI sorts by duration.

### Frames

**Size your line reader for 1 MiB.** That is the per-frame ceiling, and scan results routinely pass 64 KiB.

| `type` | Fields | Host does |
| --- | --- | --- |
| `progress` | `phase`, `fraction` 0..1, optional `bytes_done`, `total_bytes`, `bytes_per_sec`, `eta_seconds` | Draw progress. |
| `log` | `t_ms`, `level`, `event`, `message`, `fields` | Only with `--log-frames`; may arrive anywhere before the last frame. |
| `result` | Scan: `disc_name`, `titles`, `selection_ids`, `supports_playlist`, `tracks`. Rip: `path`, optional `read_profile`. | Trust it only after a zero exit status. |
| `error` | `code`, `message`, optional `detail` | Branch on `code`. Argument errors may only reach stderr. |

```json
{"v":1,"type":"result","path":"./rips/title_00.mkv"}
```

`detail` can include the last phase and fraction, byte counts, elapsed time, warning and error counts, a likely cause, the log path and up to 16 recent events, warnings and errors first. Cancellation omits it.

### Reuse a scan

When the scan result says `supports_playlist: true`, a rip can open exactly the playlist you picked instead of re-resolving the disc. Keep three values from **the same scan of the same drive** together:

| Rip option | Title 0 from the example |
| --- | --- |
| `--title` | `0`, the scan index (also names the file) |
| `--playlist` | `00100.mpls`: five digits plus `.mpls`, no path |
| `--expected-selection` | The full string in `selection_ids["0"]` |

UVRIP opens that playlist, confirms the selection still matches and recomputes storage needs. On `stale_selection`, drop the cached choice and scan again. Older engines and mock scans may omit playlist support: leave out `--playlist`, keep `--expected-selection` when you have it, and UVRIP finds the title by index.

### Cancellation

Pass `--cancel-on-stdin-eof`, hold the child's stdin pipe open, and close it to cancel. Expect exit `130`. A stdin that is already closed cancels immediately. This flag and `--log-frames` both force NDJSON for `scan` and `rip`.

### Exit codes

| Exit | Meaning |
| ---: | --- |
| 0 | Success |
| 2 | Invalid arguments |
| 10 / 11 / 12 | Drive busy / no disc / access denied |
| 20 | Read, selection, local key or drive setup failure (see `code`) |
| 40 | Insufficient space |
| 50 | Ambiguous playlist |
| 60 | Mux, verification, protocol or existing output |
| 130 | Cancelled |

## Local keys

UVRIP ships no keys. Keep your own files outside the repository. For protected media, `rip` takes the first source that matches the disc:

```text
--keydb  →  UVRIP_KEYDB  →  UVRIP_HK_CACHE  →  platform directories below
```

| Platform | Directories searched for `KEYDB.cfg`, in order |
| --- | --- |
| Windows | `%APPDATA%\aacs`, `%PROGRAMDATA%\aacs`, `%USERPROFILE%\.MakeMKV`, `%USERPROFILE%\.config\aacs` |
| macOS | `~/.MakeMKV`, `~/Library/MakeMKV`, `~/Library/Preferences/aacs`, `$XDG_CONFIG_HOME/aacs`, `~/.config/aacs`, `/Library/Preferences/aacs` |
| Linux | `$XDG_CONFIG_HOME/aacs`, `~/.config/aacs`, `~/.MakeMKV`, each `$XDG_CONFIG_DIRS/aacs` (default `/etc/xdg/aacs`) |

Names match case-insensitively, `$XDG_*` paths count only when absolute, and a file reached twice is tried once. Missing or unmatched files fall through. Limits: 128 MiB per file, 64 KiB per matching entry (continuations included). LF, CRLF and CR all parse; long comments and unrelated records are skipped.

`check-keys` and `decrypt-clip` take one explicit `--keydb` or `--hk-cache` and never prepare the drive. Both accept a drive selector or a mount folder. `check-keys` also reads unmounted discs and `.iso` images; `decrypt-clip` needs a mounted disc. Archive limits live in the [HK format notes](crates/disc-keys/HK-FORMAT.md).

For protected DVD-Audio (`AUDIO_TS`) discs, UVRIP also accepts bring-your-own CPPM keys via `--cppm-keys` or `UVRIP_CPPM_KEYS` (directives: `SBOX`, `DEVICE_KEY`, `MEDIA_KEY`, `ALBUM_ID`, `ALBUM_KEY`; see `uvrip help rip`). UVRIP ships no CPPM keys or S-boxes.

## Storage and atomic output

1. Write `title_00.mkv.partial` beside the destination.
2. Re-check the source.
3. Commit without overwriting: exclusive rename, else hard link, else copy into a newly created file. Only during that copy can the final name appear before the job ends.

| Destination | Plan for, plus 2 GiB headroom |
| --- | --- |
| Rename or hard link works | About one title |
| Separate final copy needed | About two titles while both exist |
| Out-of-mux Dolby Vision enhancement clips | Extra scratch for those clips during muxing |

Scratch defaults to the output directory; `UVRIP_SCRATCH_DIR` moves it. [Storage checks](crates/cli/src/local_backend/storage.rs) account for shared volumes, and a cross-process reservation ledger stops concurrent rips overbooking a disk. `verify-mkv` checks structure, not decoding, so play the tracks you care about.

## Environment variables

| Variable | Effect |
| --- | --- |
| `UVRIP_KEYDB` | `KEYDB.cfg` path, after `--keydb` |
| `UVRIP_HK_CACHE` | HK cache archive, after `UVRIP_KEYDB` |
| `UVRIP_CPPM_KEYS` | Bring-your-own DVD-Audio CPPM key file, after `--cppm-keys` |
| `UVRIP_READ_PROFILE` | Default read profile; flags win |
| `UVRIP_SCRATCH_DIR` | Scratch volume for staged clips |
| `UVRIP_RESERVATION_DIR` | Space reservation ledger (default `$XDG_RUNTIME_DIR/uvrip-space-reservations` or a per-user temp directory) |
| `UVRIP_LOG_FILE` | Append JSONL events to one file; `off`, `none`, `0` or `false` disables. Beats `UVRIP_LOG_DIR`. |
| `UVRIP_LOG_DIR` | A new JSONL log per command |
| `UVRIP_LOG_LEVEL` | `debug` (default), `info`, `warn`, `error` |
| `UVRIP_VERBOSE` | `1` streams live events to stderr |
| `UVRIP_ENGINE_MOCK` | `1` mocks drives, scans, rips and compatibility checks |
| `NO_COLOR`, `TERM=dumb` | Plain terminal output |

`--log-file`, `--log-level` and `--verbose` override their variables.

## Diagnostics

Log every event, then ask the log a question:

```sh
uvrip rip --device ./disc --title 0 --output ./debug-rips --log-file ./rip.jsonl
jq 'select(.event == "title_selected") | .fields | {playlist, reused_scan, lookup_ms}' ./rip.jsonl
```

`lookup_ms` covers playlist lookup only. Drive preparation, storage checks and the first clip read add their own time; compare event timestamps to find the gap.

| Symptom | Events |
| --- | --- |
| Long wait before reading | `rip_started` `title_selected` `storage_checked` `rip_source_opened` `drive_prepared` `drive_prepare_skipped` |
| Setup or key trouble | `drive_prepare_failed` `disc_operation_failed` `key_source_accepted` `key_source_rejected` |
| Slow or interrupted clip | `clip_started` `slow_read` `read_retry` `read_recovered` `read_failed` `clip_finished` `clip_failed` |
| Drive vanished | `drive_lost` `drive_reprepared` `drive_recovered` `drive_not_recovered` |
| Where on the disc | `disc_position` (`lba`, `sector_count`, `disc_sectors`, optional `retry_lba`) |
| Sector errors | `sector_read_failed` `sector_retry_pass` `sectors_recovered` `sectors_unrecoverable` `drive_reset` |
| Speed during recovery | `drive_reopen` `drive_speed` `drive_speed_refused` `sector_slow_stretch` `sector_slow_stretch_ended` |
| Repeated data errors | `unit_reread` `unit_recovered` `unit_rejected` |
| Input changed | `media_changed` `clip_changed` |
| Outcome and throughput | `mux_finished` `rip_finished` `rip_failed` |

Failure summaries show the first error, a likely cause, the last progress and the log path. Events never carry key material or key file paths; still check paths, disc labels and clip names before sharing a log.

## Crate map

Seventeen crates under [`crates/`](crates), pure Rust apart from one small IOKit C shim. Only `scsi` and `transport` may use `unsafe`, scoped to OS calls.

| Crate | Owns |
| --- | --- |
| [`cli`](crates/cli) | Argument parsing, terminal reports, [protocol v1](crates/cli/src/protocol.rs), backends |
| [`udf`](crates/udf) | Read-only UDF 1.02 to 2.60 with VDS and metadata mirror failover, plus `AUDIO_TS` source reading |
| [`playlist`](crates/playlist) | MPLS resolution: bounded HDMV VM, static BD-J scan, ambiguity gating |
| [`bdmv-mux`](crates/bdmv-mux) | Multi-clip BDMV demux, Matroska mux, and Pure Audio Blu-ray extraction |
| [`audio-dsp`](crates/audio-dsp) | Pure-Rust FLAC, WAV, MP4/ALAC, DSD-to-PCM decimation, HDCD, pre-emphasis and loudness/DR analysis |
| [`cdda`](crates/cdda) | Red Book Audio CD TOC/pregap/CD-TEXT, secure multi-pass ripper, C2 inspection, `.cue` and `.log` |
| [`sacd`](crates/sacd) | SACD ISO/disc reader, DST/DSD extraction, DSF/DFF writers and `sacd://` TCP:2002 client |
| [`dvda`](crates/dvda) | DVD-Audio `AUDIO_TS` IFO/AOB parser, packed LPCM, clean-room MLP decoder and BYO-key CPPM |
| [`mkv-verify`](crates/mkv-verify) | EBML and elementary-stream structure checks for `.mkv` and `.mka` |
| [`disc-keys`](crates/disc-keys) · [`crypto`](crates/crypto) | Local key resolution, unbuffered content reads, AACS primitives |
| [`scsi`](crates/scsi) | SPTI, `SG_IO` and IOKit pass-through, drive listing, CD-DA reads, eject |
| [`transport`](crates/transport) | Read profiles, transfer limits, six-stage recovery, leases, space ledger, no-clobber publish |
| [`drive-init`](crates/drive-init) | LG and Pioneer profiles, 119 checked runtimes, initialization protocols |
| [`domain`](crates/domain) · [`diag`](crates/diag) | Drive, title and track policy; structured diagnostic events |
| [`testgen`](crates/testgen) | Synthetic unencrypted discs, streams and fault-injecting transports |

From `engine/`, the end-to-end test drives a generated BDMV folder through scan, rip and verify via the real CLI; the second command runs everything. Neither needs a disc or key files.

```sh
cargo test --locked -p uvrip-cli --test cli_contract cli_scan_rip_verify_end_to_end_on_real_bdmv_directory
cargo test --workspace --locked
```

From the repository root, `make lint test build` runs `cargo fmt --check`, Clippy with `-D warnings`, the workspace tests and the release build.

[Contributing](../CONTRIBUTING.md) · [Performance](PERFORMANCE.md) · [MIT license](LICENSE) · [Back to UVRIP](../README.md)
