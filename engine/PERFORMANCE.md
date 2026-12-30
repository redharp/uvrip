# Mux and verification performance

The original pre-release comparison of the generated file-backed workload measured **61.91% more throughput** and **38.24% less elapsed time** for a complete playlist mux and verification. This measures the software path from an unencrypted BDMV directory through verification of the closed MKV. Physical drive speed, retries, decryption and playback are outside this measurement.

| Median of nine timed runs | Baseline | Optimized |
| --- | ---: | ---: |
| Read, demux, interleave and write | 474.625749 ms | 284.756609 ms |
| Verify from file | 26.286653 ms | 25.150715 ms |
| Total elapsed | 500.046819 ms | 308.842178 ms |
| Input throughput | 437.584 MiB/s | 708.493 MiB/s |

Each column uses the median for each measure independently. The phase medians need not sum to the total. Throughput divides 229,441,536 input bytes by median elapsed time and 1,048,576 bytes per MiB.

## Workload and integrity

The benchmark generates 32 seconds of synthetic transport with 768 HEVC-framed video samples at 24 frames per second and 768 packets of 48 kHz 16-bit 5.1 PCM. The video data exercises framing and packetization without requiring a decoder or a source disc. Each run opens the playlist, processes the transport, finalizes and flushes a new MKV, then calls the production file verifier. It requires a passing report, two tracks and 768 blocks per track. The workload produces 219,777,282 bytes with SHA-256 `5726fe1cd55783daeb84f2cd1b30f75fadc51f61d7a27c55b576c1547ef0c0b2`.

A separate instrumented baseline run spent 101.977207 ms scanning video NAL boundaries, 52.480752 ms assembling block buffers and 23.319529 ms converting PCM. The optimized mux uses byte-pattern search for Annex B start codes, reuses single-NAL buffers when the prefix fits, streams block headers and payloads separately and selects the PCM frame layout once per packet. The verifier and drive I/O policies are unchanged.

## Measure a checkout

From the repository root, use Rust and Python 3.11 or later with at least 1 GiB of temporary space.

```sh
cargo build --release --locked --manifest-path engine/Cargo.toml -p uvrip-bdmv-mux --example mux_bench
python3 engine/bench/mux.py engine/target/release/examples/mux_bench
```

The driver generates input once, warms each binary and collects nine samples per binary. To compare two builds, provide a second executable path. The driver alternates run order and requires every output to have the same SHA-256, so use builds with identical container metadata. The original unoptimized revision predates this repository.
