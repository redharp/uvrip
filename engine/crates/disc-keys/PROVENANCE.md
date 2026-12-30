# Disc-key implementation

The mounted metadata reader, KEYDB lookup and portable cryptographic routines were adapted from the first-party UVRIP native worker. The library uses the workspace crypto crate and exposes opaque key candidates and an owned decryptor. The fixed constants in the HK decoder describe the archive encoding. Disc-specific keys must come from local inputs.

Tests construct synthetic metadata, keys and transport units. They exercise candidate changes mid-stream, malformed rows, stale metadata, cancellation and wrong keys. No media or key archive is needed to run them.
