# Bundled drive runtimes

Every UVRIP build includes 119 runtimes. A firmware profile tells UVRIP how
to recognize and communicate with a drive. A runtime is a program that
UVRIP can load into drive memory. The `uvrip-drive-init` crate keeps the
compiled programs in two tables under `src/payload`.

| Drive family | Runtimes | Program table |
| --- | ---: | --- |
| [LG patched firmware](LG-PROFILES.md) | 30 | [LG programs](src/payload/lg/programs.rs) |
| [Pioneer](PIONEER-CATALOG.md) | 89 | [Pioneer programs](src/payload/pioneer/programs.rs) |

The LG catalog also recognizes 34 stock firmware builds. UVRIP can check
for an active runtime on those drives but has no program to upload.

UVRIP selects each runtime by its exact profile ID and checks the length
and SHA-256 of each transfer before upload. To run the integrity checks and
simulated drive tests from `engine/`, use `cargo test --locked -p uvrip-drive-init`.

## Regeneration

Cargo builds use the checked-in tables directly. The separate runtime build
repository maintains the sources, generators and manifests. Use its verification
workflow when changing runtime sources or toolchains.

- LG uses `family.json` from `fz-source-family-v2` (schema `source-built-fz-family-v1`).
- Pioneer uses `generated-manifest.json`, `mode-warm-manifest.json` and `log-warm-manifest.json`.

The table headers record the source manifest hashes. To check a regenerated
table, compare each expanded program with its expected length and SHA-256.
