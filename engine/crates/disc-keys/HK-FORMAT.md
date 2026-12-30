# Importing local HK archives

The importer reads a user-supplied TAR archive in place. It accepts regular root-level `hkd_XXXXXXXX.bin` members. It checks header checksums, member bounds, numeric fields, record limits, duplicate member numbers and the archive terminator. It never extracts archive paths.

Each member contains concatenated sections.

| Field | Encoding |
| --- | --- |
| Signature | Three bytes `HKD` |
| Type | One byte |
| Blocks per record minus one | Two bytes, big endian |
| Records in section minus one | Two bytes, big endian |
| Record | Four bytes of big-endian selector and flags followed by the declared 16-byte blocks |

The importer accepts direct unit-key candidates from single-block type `0x02` records with selector `1` and plaintext blocks from multi-block types `0x80` and `0x83`. Single-block type `0x00` records with high flags byte `0x80` contain wrapped volume-key candidates. Other wrapped formats remain unsupported.

A disc fingerprint filters wrapped candidates. The selector is the low 24 bits of the first little-endian word of the SHA-1 digest over the BDMV application byte, big-endian CPS unit count and encrypted unit slots in order. A zero selector on either side matches any value. A match alone cannot establish that a key is valid.

The importer deduplicates candidates. The decryptor rejects wrong candidates using two transport headers and then checks all 32 packets in each 6,144-byte unit. It reselects candidates on later units if necessary. Failure leaves the caller's unit unchanged. This validates transport structure only. It does not authenticate the disc or verify codec playback.
