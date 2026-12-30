# LG firmware profiles

A **firmware profile** identifies the build installed on a drive. A **runtime**
is a small program that UVRIP can load into drive memory for the current
session. Loading a runtime leaves the installed firmware unchanged.

| Installed firmware | Recognized builds | Bundled runtimes | Check result |
| --- | ---: | ---: | --- |
| Patched firmware | 30 | 30 | `compatible` |
| Stock firmware | 34 | 0 | `unsupported_drive_firmware` |

The model and version alone can be ambiguous. For example, an LG BU40N
running version 1.01 can report several build codes. UVRIP has runtimes for
the patched builds `RM01801` and `RM00000`. It recognizes the stock build
`N000000` but has no runtime to upload for it.

## Checking your drive

Follow the [drive check example](../../README.md#optical-drives) to see
whether UVRIP has a runtime for your build. The [LG catalog](src/lg/catalog_table.rs)
matches the full firmware identity, including the build code and firmware
date. An unknown identity stops initialization before upload.

## What happens during a rip

UVRIP checks for a compatible runtime already in drive memory. A matching
status reply allows disc setup on either firmware family. An unexpected
reply stops initialization.

If no runtime is active, the installed firmware determines the next step.

- On **patched firmware**, UVRIP checks the [bundled runtime](PAYLOADS.md),
  uploads it once and requires two consecutive matching status replies.
- On **stock firmware**, UVRIP skips initialization and continues the rip.
  Running `init-drive` separately reports `unsupported_drive_firmware`.

After changing discs, repeat disc setup with `init-drive --prepare-read`
or let `rip` do it automatically. Never retry an uncertain upload or resume
it in another device session.
