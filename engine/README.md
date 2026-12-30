<p align="center">
  <a href="../README.md"><img src="../docs/images/frog.png" width="290" alt="UVRIP home"></a>
</p>

<h1 align="center">UVRIP engine</h1>

<p align="center">
  <strong>One executable for your terminal, scripts, and apps.</strong><br>
  Read a Blu-ray drive, a BDMV folder, or a UDF image. Save one title per MKV.
</p>

<p align="center">
  <a href="#build-and-try-a-local-source">Build</a> &nbsp;·&nbsp;
  <a href="#embedding-the-cli">Protocol</a> &nbsp;·&nbsp;
  <a href="#reuse-a-scan">Scan reuse</a> &nbsp;·&nbsp;
  <a href="#optical-drives">Drives</a> &nbsp;·&nbsp;
  <a href="#diagnose-a-failed-scan-or-rip">Logs</a>
</p>

## Build and try a local source

From `engine/`, use [Rust 1.88 or newer](https://rustup.rs/) to build the same executable that a host app launches. The first scan uses generated titles and needs no drive.

```sh
cargo build --release --locked
./target/release/uvrip scan --device mock:// --mock-titles 2
```

On Windows the binary is `target\release\uvrip.exe`. The examples below use `uvrip` on your `PATH`. To install it from this directory, run `cargo install --locked --path crates/cli`.

For a folder named `disc` containing `BDMV/`, scan first and choose an index. This example saves title `0`, then checks the file.

```sh
uvrip scan --device ./disc
uvrip rip --device ./disc --title 0 --output ./rips
uvrip verify-mkv ./rips/title_00.mkv
```

Swap `./disc` for `./movie.iso`, a Windows drive letter like `E:`, or a Linux device like `/dev/sr0`. See the [track recipes](../README.md#choose-your-tracks) to filter languages or select individual streams. Run `uvrip help rip` for all options.

### Simulated sources

Use `mock://` to try `scan`, `rip`, or `compatibility`. A mock rip writes a text placeholder with an `.mkv` extension. Use a scratch directory. To test real media parsing, muxing, and verification together on generated data, run the [end-to-end test](#development).

> [!IMPORTANT]
> `UVRIP_ENGINE_MOCK=1` also simulates the drive list and treats every scan, rip, and compatibility check as a mock. **Drive commands still access hardware**, including `check-drive-init`, `init-drive`, `capture-drive`, and `eject`.

## Embedding the CLI

Start one process per command. Request `--json` explicitly, read stdout and stderr separately, and wait for the process to exit. A terminal shows readable reports by default. Set `NO_COLOR=1` to disable color.

| Command | What to read on stdout |
| --- | --- |
| `drives`, `compatibility` | One JSON document when piped or with `--json` |
| `scan`, `rip` | One JSON object per line when piped or with `--json` |
| `verify-mkv` | Pass `--json` for a report with `passed`, `tracks`, and `issues`, even in a pipe |
| `check-drive-init`, `init-drive` | With `--json`, command traces followed by a result or error |
| `capture-drive` | A JSON document by default, or a new file with `--output` |

### Read a scan result

```sh
uvrip scan --device ./disc --json |
  jq 'select(.type == "result") | .titles[] | {index, playlist, duration_seconds, chapters}'
```

For example, the generated two-clip test disc gives this title.

```json
{
  "index": 0,
  "playlist": "00100.mpls",
  "duration_seconds": 4,
  "chapters": 2
}
```

The scan result can also include `tracks["0"]` for title 0. Each audio or subtitle entry has a PID you can pass to `--audio-pids` or `--subtitle-pids`. Use the index from the result even if your app sorts titles by duration.

### Reuse a scan

**Open just the chosen playlist.** If the scan result has `supports_playlist: true`, keep these three values together for the selected title. In the example above, they come from the same scan of `./disc`.

| Rip option | Value for title 0 |
| --- | --- |
| `--title` | `0`, the scan index used in the output filename |
| `--playlist` | `00100.mpls`, the selected title’s playlist name |
| `--expected-selection` | The complete string in `selection_ids["0"]` |

UVRIP opens the named playlist, checks that the selection still matches, and recalculates storage needs. The playlist name must be five digits followed by `.mpls`, with no path. If you get `stale_selection`, discard the cached choice and scan again. Keep each drive’s scan separate.

Older engines and simulated scans can omit playlist support. In that case, omit `--playlist` and keep `--expected-selection` when available. UVRIP finds the title by index. See the [working Bash example](../README.md#use-it-in-a-script).

### Handle progress, completion, and cancellation

Each protocol v1 frame fits on one line of up to 1 MiB before the newline. A scan result can exceed 64 KiB. Configure your line reader accordingly.

| Frame `type` | Host behavior |
| --- | --- |
| `progress` | Show `phase` and `fraction` from 0 to 1. Use `bytes_done`, `total_bytes`, `bytes_per_sec`, and `eta_seconds` when present. |
| `log` | With `--log-frames`, expect diagnostics anywhere before the final frame. Read `event`, `level`, `message`, `fields`, and `t_ms`. |
| `result` | Read `titles` after a scan or the final `path` after a rip. Confirm a zero exit status before using the result. |
| `error` | Branch on `code`, display `message`, and use `detail` when present. Argument errors may only print to stderr. |

A successful rip of the example above ends with this frame on Linux.

```json
{"v":1,"type":"result","path":"./rips/title_00.mkv"}
```

To cancel a job, pass `--cancel-on-stdin-eof`, keep the child’s stdin pipe open while it runs, then close the pipe. Wait for exit `130`. An already closed stdin requests immediate cancellation. Both this option and `--log-frames` select JSON lines for `scan` and `rip`.

<details>
<summary><strong>Exit codes and error details</strong></summary>

| Exit | Meaning |
| ---: | --- |
| 0 | Success |
| 2 | Invalid arguments |
| 10 / 11 / 12 | Drive busy / no disc / access denied |
| 20 | Read, selection, local key, or drive setup failure. Inspect `code` for the specific cause. |
| 40 | Insufficient space |
| 50 | Ambiguous playlist |
| 60 | Mux, verification, or protocol failure |
| 130 | Cancelled |

An optional `detail` can include the last phase, fraction, byte counts, elapsed time, warning and error counts, likely cause, log path, and up to 16 recent events. The engine prioritizes warnings and errors. Cancellation omits this report.

</details>

## Output and scratch space

UVRIP writes `title_00.mkv.partial`, checks the source again, and saves the finished file without overwriting an existing one. It first tries an exclusive rename, then a hard link, then a copy into a newly created file. During a copy the final filename can appear before the job finishes.

| Destination | Space to plan for, plus headroom |
| --- | --- |
| Rename or hard link available | About one title |
| Separate final copy required | About two titles’ worth while both files exist |
| Separate Dolby Vision enhancement clips | Extra scratch space for those clips during muxing |

Scratch defaults to the output directory. Set `UVRIP_SCRATCH_DIR` to use another volume. The [storage checks](crates/cli/src/local_backend/storage.rs) account for whether both paths share a volume.

**Verification is a separate step.** `uvrip verify-mkv` checks Matroska structure. Play the tracks you care about to confirm they decode correctly.

## Optical drives

Use `uvrip drives` to find a device. These commands answer different questions.

| Question | Command |
| --- | --- |
| Can UVRIP open this source? | `uvrip compatibility --device E:` |
| Does UVRIP recognize the firmware and have a runtime for it? | `uvrip check-drive-init --device E:` |
| Which titles are on the disc? | `uvrip scan --device E:` |

A **profile** describes how UVRIP recognizes and communicates with a firmware build. A **runtime** is a program it can load into drive memory. A firmware check skips runtime upload. It cannot guarantee that a disc is readable.

| Family | Firmware matches | [Bundled runtimes](crates/drive-init/PAYLOADS.md) |
| --- | ---: | ---: |
| [LG patched](crates/drive-init/LG-PROFILES.md) | 30 | 30 |
| [LG stock](crates/drive-init/LG-PROFILES.md) | 34 | 0 |
| [Pioneer](crates/drive-init/PIONEER-CATALOG.md) | 91 | 89 |

Some Pioneer firmware identities share a profile. For recognized LG stock builds, UVRIP can use a compatible runtime already in memory.

### Preparing a drive

For protected media on a recognized optical path, `rip` attempts drive preparation automatically. If no matching runtime or direct drive access is available, it can continue without setup. A busy drive, invalid path, or failed setup can stop the job.

<details>
<summary><strong>Interpret a firmware check or prepare a drive manually</strong></summary>

Run `uvrip check-drive-init --device /dev/sr0 --json`. Read the final frame after the command traces.

| Outcome or error | What to do |
| --- | --- |
| `compatible` | A runtime is available. Scan the disc to check its contents. |
| `unsupported_drive_firmware` | No bundled runtime matches this build. This includes recognized stock LG builds. |
| `drive_identity_rejected` | The drive’s replies did not establish an exact match. [Capture a report](#report-an-unknown-drive). |
| `drive_busy` or `device_access_denied` | Close other drive sessions or check OS permissions. |

Manual initialization uses `uvrip init-drive --device /dev/sr0 --json`. The outcome `activated` indicates a completed load and status check. `already_active` means the drive reported a running program. Pioneer verifies the match during disc setup. Add `--prepare-read` with a disc loaded to run setup. Repeat disc setup after changing discs. If Pioneer reports a different runtime, power cycle the drive.

Discovery needs read/write access through Windows SPTI or Linux `SG_IO`. UVRIP reserves the drive for the session, including paired Linux device nodes. Pioneer discovery may temporarily map a firmware sample. UVRIP checks each runtime’s length and hash before upload. After cancellation, check the reported stage. Never retry an upload with an uncertain outcome or resume it in another session.

</details>

### Report an unknown drive

With the drive idle, collect a local read-only report. No disc is required.

```sh
uvrip capture-drive --device /dev/sr0 --output drive-report.json
```

The report contains the schema, engine version, vendor, product, revision, and optional firmware date. It excludes serial numbers, device paths, raw responses, disc data, and keys. Inspect the file before sharing. UVRIP sends nothing automatically.

<details>
<summary><strong>Review a new Pioneer drive or firmware</strong></summary>

For a known Pioneer model using direct identification, a reviewer may request a second report with `--pioneer-fingerprint`. It requires an idle drive and may need read/write OS permissions. It uses standard discovery and two fixed reads, with no sample mapping, runtime upload, or fallback.

The v2 report adds `pioneer.prefix_sha256` and `pioneer.selector_sha256`. The hashes help identify firmware. A reviewer still needs to verify the protocol, status response, and transfers independently.

</details>

## Local keys

UVRIP ships without a key database. Keep your local files outside the repository. For protected media, `rip` tries `--keydb`, then `UVRIP_KEYDB`, then the optional `UVRIP_HK_CACHE` archive, then `aacs/KEYDB.cfg` under the following directories. Missing or unmatched files can fall through to the next source.

| Platform | Search order |
| --- | --- |
| Windows | `%APPDATA%`, `%PROGRAMDATA%`, `%USERPROFILE%\.config` |
| macOS | `~/Library/Preferences`, `~/.config` |
| Linux | `$XDG_CONFIG_HOME`, `~/.config` |

Mounted-disc commands `check-keys` and `decrypt-clip` require one explicit source and skip drive initialization. See their command help and the [archive format notes](crates/disc-keys/HK-FORMAT.md) for limits.

## Diagnose a failed scan or rip

Save one event per line to a file. For example, use a fresh output directory and inspect how long title selection took.

```sh
uvrip rip --device ./disc --title 0 --output ./debug-rips --log-file ./rip.jsonl
jq 'select(.event == "title_selected") | .fields | {playlist, reused_scan, lookup_ms}' ./rip.jsonl
```

`lookup_ms` measures playlist lookup. Drive preparation, storage checks, and the first clip read can each add time. Use the event timestamps to see where a delay occurred.

| Symptom | Events to check |
| --- | --- |
| Long wait before reading | `rip_started`, `title_selected`, `storage_checked`, `rip_source_opened`, `drive_prepared`, `drive_prepare_skipped` |
| Setup or local key issue | `drive_prepare_failed`, `disc_operation_failed`, `key_source_accepted`, `key_source_rejected` |
| Slow or interrupted clip | `clip_started`, `slow_read`, `read_retry`, `read_recovered`, `read_failed`, `clip_finished`, `clip_failed` |
| Repeated data errors | `unit_reread`, `unit_recovered`, `unit_rejected` |
| Changed input | `media_changed`, `clip_changed` |
| Final status and throughput | `mux_finished`, `rip_finished`, `rip_failed` |

<details>
<summary><strong>Logging controls and retry timing</strong></summary>

- `--log-file` or `UVRIP_LOG_FILE` appends to one file. Use `UVRIP_LOG_DIR` for a new log per command.
- `--log-level` or `UVRIP_LOG_LEVEL` selects `debug` (default), `info`, `warn`, or `error`. Use `--verbose` or `UVRIP_VERBOSE=1` for live events on stderr.
- A failure summary can show the first error, a possible cause, the last progress, and the log path. Check paths, disc labels, and clip names before sharing logs.
- A mounted clip read taking at least five seconds triggers `slow_read`. Selected device errors get up to eight additional attempts over about 20 seconds of scheduled waits.
- Rejected units can trigger four or twelve additional reads depending on the earlier reads and the data pattern. The longer schedule can read elsewhere in the clip to avoid a cached response. These waits exclude the time the drive takes to answer.

</details>

## Development

Run these commands from `engine/`. The first exercises a generated BDMV folder through the CLI, including scan, rip, and verification. The second runs the whole workspace. The suite can enumerate local drives but needs no loaded disc or key files.

```sh
cargo test --locked -p uvrip-cli --test cli_contract cli_scan_rip_verify_end_to_end_on_real_bdmv_directory
cargo test --workspace --locked
```

| Start here | For changes to |
| --- | --- |
| [CLI](crates/cli) · [Protocol](crates/cli/src/protocol.rs) | Arguments, terminal reports, and host integration |
| [Playlist](crates/playlist) · [UDF](crates/udf) | Title selection and disc images |
| [Muxer](crates/bdmv-mux) · [Verifier](crates/mkv-verify) | Stream handling and Matroska structure |
| [SCSI](crates/scsi) · [Transport](crates/transport) · [Drive setup](crates/drive-init) | Device access, reservations, and preparation |

[Contributing](../CONTRIBUTING.md) · [Performance](PERFORMANCE.md) · [MIT license](LICENSE) · [Back to UVRIP](../README.md)
