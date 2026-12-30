# Pioneer firmware profiles

The [Pioneer catalog](src/pioneer/catalog_table.rs) maps 91 firmware identities
to 89 profiles. UVRIP includes a [bundled runtime](PAYLOADS.md) for every
profile. Each profile name combines the model, firmware revision and first
four bytes of the runtime status reply, such as `bdr-s12u-1.02-adef0f17`.

## Checking your drive

Follow the [drive check example](../../README.md#optical-drives) to match
your drive's exact firmware. UVRIP checks the drive identity, firmware
prefix and a firmware sample. On certain XS08 and XD08 builds, it can
temporarily map the sample if the first read fails. A missing or ambiguous
match stops initialization before upload.

## Active runtimes

When `init-drive` reports `already_active`, the drive has reported an active
runtime. Before disc setup, UVRIP also checks that the runtime matches
the selected profile. The profile determines which check to use.

| Protocol | Profiles | Check before disc setup |
| --- | ---: | --- |
| MODE SELECT | 64 | Match the four-byte runtime descriptor in the drive's state reply |
| LOG SELECT | 25 | Read the 112-byte runtime and match its SHA-256 |

If UVRIP cannot confirm that the active runtime is its own, it stops
before uploading the disc setup program. If prompted, power cycle the drive.

## Disc setup

With a Blu-ray loaded, `init-drive --prepare-read` runs setup for that disc.
Repeat setup after changing discs or let `rip` do it automatically. Successful
setup does not guarantee that the disc is readable.

Keep the same drive session open through identification, activation and
disc setup. The initial upload starts the runtime. A separate upload prepares
the disc and must never be used to retry a failed activation.
