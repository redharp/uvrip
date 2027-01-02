# Third-party software

UVRIP's own source is licensed under [MIT](LICENSE). That license does not relicense dependencies.

## Rust dependencies

These crates are pinned in `engine/Cargo.lock`. Every dependency is MIT, Apache-2.0, Unlicense or Unicode-3.0; none is GPL or LGPL. Regenerate this table when `engine/Cargo.lock` changes.

| Crate | Version | License |
| --- | --- | --- |
| `aes` | 0.8.4 | MIT OR Apache-2.0 |
| `autocfg` | 1.5.2 | Apache-2.0 OR MIT |
| `bitflags` | 1.3.2 | MIT/Apache-2.0 |
| `block-buffer` | 0.10.4 | MIT OR Apache-2.0 |
| `built` | 0.7.7 | MIT |
| `byteorder` | 1.5.1 | Unlicense OR MIT |
| `cfg-if` | 1.0.5 | MIT OR Apache-2.0 |
| `cipher` | 0.4.4 | MIT OR Apache-2.0 |
| `cpufeatures` | 0.2.17 | MIT OR Apache-2.0 |
| `crc` | 3.4.0 | MIT OR Apache-2.0 |
| `crc-catalog` | 2.5.0 | MIT OR Apache-2.0 |
| `crc32fast` | 1.5.6 | MIT OR Apache-2.0 |
| `crossbeam-channel` | 0.5.17 | MIT OR Apache-2.0 |
| `crossbeam-utils` | 0.8.23 | MIT OR Apache-2.0 |
| `crypto-common` | 0.1.7 | MIT OR Apache-2.0 |
| `dasp_frame` | 0.11.0 | MIT OR Apache-2.0 |
| `dasp_sample` | 0.11.0 | MIT OR Apache-2.0 |
| `digest` | 0.10.7 | MIT OR Apache-2.0 |
| `ebur128` | 0.1.11 | MIT |
| `flacenc` | 0.5.1 | Apache-2.0 |
| `generic-array` | 0.14.7 | MIT |
| `hash32` | 0.3.1 | MIT OR Apache-2.0 |
| `heapless` | 0.8.0 | MIT OR Apache-2.0 |
| `hex` | 0.4.3 | MIT OR Apache-2.0 |
| `inout` | 0.1.4 | MIT OR Apache-2.0 |
| `itoa` | 1.0.19 | MIT OR Apache-2.0 |
| `libc` | 0.2.191 | MIT OR Apache-2.0 |
| `log` | 0.4.35 | MIT OR Apache-2.0 |
| `md-5` | 0.10.6 | MIT OR Apache-2.0 |
| `memchr` | 2.8.3 | Unlicense OR MIT |
| `num-traits` | 0.2.19 | MIT OR Apache-2.0 |
| `proc-macro2` | 1.0.107 | MIT OR Apache-2.0 |
| `quote` | 1.0.47 | MIT OR Apache-2.0 |
| `rustversion` | 1.0.23 | MIT OR Apache-2.0 |
| `scarletbook` | 1.5.0 | MIT OR Apache-2.0 |
| `seq-macro` | 0.3.6 | MIT OR Apache-2.0 |
| `serde` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_core` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_derive` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_json` | 1.0.154 | MIT OR Apache-2.0 |
| `sha2` | 0.10.9 | MIT OR Apache-2.0 |
| `smallvec` | 1.16.8 | MIT OR Apache-2.0 |
| `stable_deref_trait` | 1.2.1 | MIT OR Apache-2.0 |
| `syn` | 3.0.10 | MIT OR Apache-2.0 |
| `thiserror` | 2.0.21 | MIT OR Apache-2.0 |
| `thiserror-impl` | 2.0.21 | MIT OR Apache-2.0 |
| `typenum` | 1.20.1 | MIT OR Apache-2.0 |
| `unicode-ident` | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `version_check` | 0.9.5 | MIT/Apache-2.0 |
| `zmij` | 1.0.23 | MIT |

## Project material

UVRIP embeds volatile drive runtimes built for the project. The source tree does not include movies, disc images, disc decryption keys, firmware images or a key database. Users supply their own `KEYDB.cfg`.

`engine/crates/crypto/src/sha1.rs` and `engine/crates/disc-keys/src/{crypto,hash,keydb,metadata}.rs` are adapted from the project's own native implementation and carry a source SHA-256 header. The [drive runtime tables](engine/crates/drive-init/PAYLOADS.md) under `engine/crates/drive-init/src/payload` are generated from UVRIP's source-built runtime programs.
