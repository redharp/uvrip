# Mux performance

**708 MiB/s** from an unencrypted `BDMV/` folder to a verified, closed MKV.

`mux_bench` times the software path only: open the playlist, demux, interleave, write, then run the production verifier on the finished file. Physical drive I/O, read retries, decryption and playback are outside the measurement.

| Reference run, median of nine | Time |
| --- | ---: |
| Read, demux, interleave and write | 284.756609 ms |
| Verify from file | 25.150715 ms |
| **Total elapsed** | **308.842178 ms** |
| **Input throughput** | **708.493 MiB/s** |

Each row is an independent median, so the phases need not sum to the total. Throughput is input bytes divided by the median total, at 1,048,576 bytes per MiB. Absolute times depend on your CPU and storage; the output bytes do not.

## The workload

| | |
| --- | --- |
| Transport | 32 seconds, synthetic BDMV |
| Video | 768 HEVC-framed samples at 24 fps |
| Audio | 768 packets of 48 kHz 16-bit 5.1 PCM |
| Input | 229,441,536 bytes |
| Output | 219,777,282 bytes |
| Output SHA-256 | `5726fe1cd55783daeb84f2cd1b30f75fadc51f61d7a27c55b576c1547ef0c0b2` |

The video exercises framing and packetization without needing a decoder or a source disc. Every run finalizes and flushes a new MKV, and only counts if the verifier passes it with two tracks and 768 blocks per track. The output is deterministic: if your SHA-256 differs, the muxer's output changed.

## Why it's fast

- Annex B start codes are found with a byte-pattern search.
- Single-NAL buffers are reused when the prefix fits.
- Block headers and payloads stream separately instead of being assembled into one buffer.
- The PCM frame layout is selected once per packet.

## Run it

From the repository root, with Rust, Python 3.11 or later and at least 1 GiB of temporary space:

```sh
cargo build --release --locked --manifest-path engine/Cargo.toml -p uvrip-bdmv-mux --example mux_bench
python3 engine/bench/mux.py engine/target/release/examples/mux_bench
```

The driver generates the input once, warms each binary, then collects nine timed samples and prints the medians.

**A/B your change.** Build `mux_bench` on both revisions, copy one binary aside, and pass both paths. The driver alternates run order and requires every output to hash identically, so both builds must write identical container metadata.

```sh
python3 engine/bench/mux.py ./mux_bench_before engine/target/release/examples/mux_bench
```
