use super::*;
use crate::crypto::encrypt_aacs_fixture;
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use uvrip_crypto::Aes128;

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);
const VOLUME: Key = [0x21; 16];
const UNIT_A: Key = [0x36; 16];
const UNIT_B: Key = [0x53; 16];
const OTHER: Key = [0x9b; 16];

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let base = std::env::temp_dir();
        loop {
            let index = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
            let root = base.join(format!("uvrip-disc-keys-{}-{index}", std::process::id()));
            match fs::create_dir(&root) {
                Ok(()) => {
                    let fixture = Self(root);
                    fs::create_dir(fixture.0.join("AACS")).unwrap();
                    fs::create_dir_all(fixture.0.join("BDMV/STREAM")).unwrap();
                    let mut mkb = [0; 12];
                    mkb[..8].copy_from_slice(&[0x10, 0, 0, 12, 0, 4, 0x10, 3]);
                    fs::write(fixture.0.join("AACS/MKB_RO.INF"), mkb).unwrap();
                    let mut unit = vec![0; 112];
                    unit[..4].copy_from_slice(&48_u32.to_be_bytes());
                    unit[16..18].copy_from_slice(&[1, 1]);
                    unit[24..26].copy_from_slice(&1_u16.to_be_bytes());
                    unit[48..50].copy_from_slice(&1_u16.to_be_bytes());
                    unit[96..112].copy_from_slice(&Aes128::new(&VOLUME).encrypt(&UNIT_A));
                    fs::write(fixture.metadata(), unit).unwrap();
                    return fixture;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => panic!("create synthetic fixture: {err}"),
            }
        }
    }

    fn metadata(&self) -> PathBuf {
        self.0.join("AACS/UNIT_KEY_RO.INF")
    }

    fn keydb(&self, context: &DiscKeyContext, fields: &str) -> PathBuf {
        let path = self.0.join("KEYDB.cfg");
        let record = format!("0x{} = Synthetic title {fields}\n", hex(context.disc_id()));
        fs::write(&path, record).unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hex(input: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(input.len() * 2);
    for byte in input {
        write!(&mut out, "{byte:02x}").unwrap();
    }
    out
}

fn clear_transport_unit() -> [u8; AACS_UNIT_BYTES] {
    let mut unit = [0x32; AACS_UNIT_BYTES];
    for packet in unit.as_chunks_mut::<192>().0 {
        packet[..9].copy_from_slice(&[0x03, 0, 0, 0, 0x47, 0x40, 0x11, 0x10, 0]);
    }
    unit
}

fn protect(mut unit: [u8; AACS_UNIT_BYTES], key: &Key) -> [u8; AACS_UNIT_BYTES] {
    for packet in unit.as_chunks_mut::<192>().0 {
        packet[0] |= 0x40;
    }
    encrypt_aacs_fixture(&mut unit, key);
    unit
}

fn hk_archive_fixture() -> Vec<u8> {
    let mut data = b"HKD\x02\0\0\0\x03".to_vec();
    for (flags, key) in [
        (1_u32, OTHER),
        (1, UNIT_A),
        (1, UNIT_A),
        (0x8000_0001, UNIT_B),
    ] {
        data.extend_from_slice(&flags.to_be_bytes());
        data.extend_from_slice(&key);
    }
    hk_archive_with_data(&data)
}

fn hk_archive_with_data(data: &[u8]) -> Vec<u8> {
    let mut header = [0; 512];
    let name = b"hkd_00000200.bin";
    header[..name.len()].copy_from_slice(name);
    header[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
    header[156] = b'0';
    header[148..156].fill(b' ');
    let checksum: usize = header.iter().map(|&byte| usize::from(byte)).sum();
    header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    let mut archive = header.to_vec();
    archive.extend_from_slice(data);
    archive.resize(archive.len().div_ceil(512) * 512 + 2 * 512, 0);
    archive
}

#[test]
fn wrapped_only_cache_derives_unit_keys_and_validates_protected_transport() {
    let fixture = Fixture::new();
    let mut metadata = fs::read(fixture.metadata()).unwrap();
    metadata[96..112].copy_from_slice(&Aes128::new(&hk_wrapped::TEST_VOLUME).encrypt(&UNIT_A));
    fs::write(fixture.metadata(), metadata).unwrap();
    let context = DiscKeyContext::open(&fixture.0, None).unwrap();
    let mut data = b"HKD\x00\0\0\0\0".to_vec();
    data.extend_from_slice(&(0x8000_0000 | context.hk_selector()).to_be_bytes());
    data.extend_from_slice(&hk_wrapped::TEST_WRAPPED);
    let archive = fixture.0.join("keys.tar");
    fs::write(&archive, hk_archive_with_data(&data)).unwrap();
    let (keys, summary) = resolve_hk_cache(&context, &archive).unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(summary.unique_candidates, 1);
    assert_eq!(summary.direct_unit_records, 0);
    assert_eq!(summary.plain_multi_records, 0);
    assert_eq!(summary.wrapped_volume_records, 1);
    assert_eq!(summary.decoded_wrapped_records, 1);

    let cancel = AtomicBool::new(false);
    let clear = clear_transport_unit();
    let mut protected = protect(clear, &UNIT_A);
    assert!(
        context
            .decryptor(&keys)
            .unwrap()
            .clear_unit(&mut protected, &cancel)
            .unwrap()
    );
    assert_eq!(protected, clear);

    // A matching selector identifies a candidate; it does not authenticate it.
    data[12] ^= 1;
    fs::write(&archive, hk_archive_with_data(&data)).unwrap();
    let (wrong, _) = resolve_hk_cache(&context, &archive).unwrap();
    let mut protected = protect(clear, &UNIT_A);
    let before = protected;
    assert_eq!(
        context
            .decryptor(&wrong)
            .unwrap()
            .clear_unit(&mut protected, &cancel)
            .unwrap_err()
            .code,
        "key_verification_failed"
    );
    assert_eq!(protected, before);
}

#[test]
fn wrapped_cache_filters_disc_identity_and_keeps_unknown_formats_unsupported() {
    let fixture = Fixture::new();
    let context = DiscKeyContext::open(&fixture.0, None).unwrap();
    let mut data = b"HKD\x00\0\0\0\0".to_vec();
    let selector = context.hk_selector();
    let other = if selector == 1 { 2 } else { 1 };
    data.extend_from_slice(&(0x8000_0000u32 | other).to_be_bytes());
    data.extend_from_slice(&hk_wrapped::TEST_WRAPPED);
    let archive = fixture.0.join("keys.tar");
    fs::write(&archive, hk_archive_with_data(&data)).unwrap();
    assert_eq!(
        resolve_hk_cache(&context, &archive).err().unwrap().code,
        "hk_cache_unsupported"
    );

    data[8..12].copy_from_slice(&(0x8100_0000 | selector).to_be_bytes());
    fs::write(&archive, hk_archive_with_data(&data)).unwrap();
    assert_eq!(
        resolve_hk_cache(&context, &archive).err().unwrap().code,
        "hk_cache_unsupported"
    );

    // Preserve the native zero-selector wildcard, still requiring validation.
    data[8..12].copy_from_slice(&0x8000_0000u32.to_be_bytes());
    fs::write(&archive, hk_archive_with_data(&data)).unwrap();
    let (_, summary) = resolve_hk_cache(&context, &archive).unwrap();
    assert_eq!(summary.decoded_wrapped_records, 1);
}

#[test]
fn plaintext_multiblock_cache_validates_a_protected_unit_without_direct_records() {
    let fixture = Fixture::new();
    let context = DiscKeyContext::open(&fixture.0, None).unwrap();
    let mut data = b"HKD\x80\0\x01\0\0".to_vec();
    data.extend_from_slice(&0x1234u32.to_be_bytes());
    data.extend_from_slice(&OTHER);
    data.extend_from_slice(&UNIT_A);
    let archive = fixture.0.join("keys.tar");
    fs::write(&archive, hk_archive_with_data(&data)).unwrap();
    let (keys, summary) = resolve_hk_cache(&context, &archive).unwrap();
    assert_eq!(summary.direct_unit_records, 0);
    assert_eq!(summary.plain_multi_records, 1);
    let clip = Path::new("BDMV/STREAM/00002.m2ts");
    fs::write(
        fixture.0.join(clip),
        protect(clear_transport_unit(), &UNIT_A),
    )
    .unwrap();
    let sample = validate_m2ts_sample(&context, clip, &keys, &AtomicBool::new(false)).unwrap();
    assert_eq!(sample.protected_units_validated, 1);
}

#[test]
fn hk_archive_and_keydb_validate_the_same_protected_clip() {
    let fixture = Fixture::new();
    let context = DiscKeyContext::open(&fixture.0, None).unwrap();
    let archive = fixture.0.join("keys.tar");
    fs::write(&archive, hk_archive_fixture()).unwrap();
    let (hk, summary) = resolve_hk_cache(&context, &archive).unwrap();
    assert_eq!(hk.len(), 2);
    assert_eq!(summary.members, 1);
    assert_eq!(summary.records, 4);
    assert_eq!(summary.direct_unit_records, 3);
    assert_eq!(summary.wrapped_records, 1);

    let keydb = fixture.keydb(&context, &format!("| U | 1-0x{}", hex(&UNIT_A)));
    let keydb = resolve_keydb(&context, &keydb).unwrap();
    let clear = clear_transport_unit();
    let protected = protect(clear, &UNIT_A);
    let clip = Path::new("BDMV/STREAM/00002.m2ts");
    fs::write(fixture.0.join(clip), protected).unwrap();
    let cancel = AtomicBool::new(false);
    let hk_sample = validate_m2ts_sample(&context, clip, &hk, &cancel).unwrap();
    assert_eq!(hk_sample.protected_units_validated, 1);
    assert_eq!(
        hk_sample,
        validate_m2ts_sample(&context, clip, &keydb, &cancel).unwrap()
    );

    let mut hk_unit = protected;
    let mut keydb_unit = protected;
    let mut hk_decryptor = context.decryptor(&hk).unwrap();
    assert!(hk_decryptor.clear_unit(&mut hk_unit, &cancel).unwrap());
    assert!(
        context
            .decryptor(&keydb)
            .unwrap()
            .clear_unit(&mut keydb_unit, &cancel)
            .unwrap()
    );
    assert_eq!(hk_unit, clear);
    assert_eq!(hk_unit, keydb_unit);

    let wrapped_only = protect(clear, &UNIT_B);
    let mut unit = wrapped_only;
    assert_eq!(
        hk_decryptor
            .clear_unit(&mut unit, &cancel)
            .unwrap_err()
            .code,
        "key_verification_failed"
    );
    assert_eq!(unit, wrapped_only);
}

#[test]
fn sha1_disc_lookup_digest_matches_known_answer() {
    assert_eq!(
        hex(&sha1::digest(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
}

#[test]
fn keydb_unwraps_volume_candidate_and_accepts_unit_candidate_in_real_sample_path() {
    let fixture = Fixture::new();
    let context = DiscKeyContext::open(&fixture.0, None).unwrap();
    assert_eq!(context.unit_slot_count(), 1);
    let keys = resolve_keydb(
        &context,
        &fixture.keydb(
            &context,
            &format!("| V | 0x{} | U | 1-0x{}", hex(&VOLUME), hex(&UNIT_B)),
        ),
    )
    .unwrap();
    assert_eq!(keys.len(), 2);
    let plaintext = clear_transport_unit();
    let unit_a = protect(plaintext, &UNIT_A);
    let unit_b = protect(plaintext, &UNIT_B);
    let mut disc_bytes = unit_a.to_vec();
    disc_bytes.extend_from_slice(&unit_b);
    let clip = Path::new("BDMV/STREAM/00001.m2ts");
    fs::write(fixture.0.join(clip), &disc_bytes).unwrap();
    let cancel = AtomicBool::new(false);
    let sample = validate_m2ts_sample(&context, clip, &keys, &cancel).unwrap();
    assert_eq!(sample.sample_offsets, [0]);
    assert_eq!(sample.sampled_bytes, (AACS_UNIT_BYTES * 2) as u64);
    assert_eq!(sample.validated_packets, 64);
    assert_eq!(sample.protected_units_validated, 2);
    assert_eq!(fs::read(fixture.0.join(clip)).unwrap(), disc_bytes);

    let mut decryptor = context.decryptor(&keys).unwrap();
    drop(keys);
    let mut sample = unit_a;
    assert!(decryptor.clear_unit(&mut sample, &cancel).unwrap());
    assert_eq!(sample, plaintext);
    let mut sample = unit_b;
    assert!(decryptor.clear_unit(&mut sample, &cancel).unwrap());
    assert_eq!(sample, plaintext);
    assert!(!decryptor.clear_unit(&mut sample, &cancel).unwrap());
}

#[test]
fn rejected_keys_and_late_corruption_leave_the_input_unit_intact() {
    let fixture = Fixture::new();
    let context = DiscKeyContext::open(&fixture.0, None).unwrap();
    let keys = resolve_keydb(
        &context,
        &fixture.keydb(&context, &format!("| U | 1-0x{}", hex(&OTHER))),
    )
    .unwrap();
    let cancel = AtomicBool::new(false);
    let original = protect(clear_transport_unit(), &UNIT_A);
    let mut unit = original;
    let error = context
        .decryptor(&keys)
        .unwrap()
        .clear_unit(&mut unit, &cancel)
        .unwrap_err();
    assert_eq!(error.code, "key_verification_failed");
    assert_eq!(unit, original);

    let keys = resolve_keydb(
        &context,
        &fixture.keydb(&context, &format!("| U | 1-0x{}", hex(&UNIT_A))),
    )
    .unwrap();
    let mut decryptor = context.decryptor(&keys).unwrap();
    assert!(decryptor.clear_unit(&mut unit, &cancel).unwrap());
    let mut malformed = clear_transport_unit();
    malformed[192 * 20 + 4] = 0;
    let original = protect(malformed, &UNIT_A);
    let mut unit = original;
    let error = decryptor.clear_unit(&mut unit, &cancel).unwrap_err();
    assert_eq!(error.code, "key_verification_failed");
    assert_eq!(unit, original);
    cancel.store(true, Ordering::Release);
    assert_eq!(
        decryptor.clear_unit(&mut unit, &cancel).unwrap_err().code,
        "cancelled"
    );
    assert_eq!(unit, original);
}

#[test]
fn keydb_handles_mac_line_endings_and_continuations() {
    let id = [1; 20];
    for newline in ["\r", "\r\n", "\n"] {
        let text = format!(
            "; header{newline}0x{} = Title \\{newline}| V | 0x{}",
            hex(&id),
            hex(&VOLUME),
        );
        let entry = keydb::keydb_entry(text.as_bytes(), &id, 1).unwrap();
        assert_eq!(entry.volume, [VOLUME]);
    }
}

#[test]
fn keydb_skips_oversized_unrelated_rows_without_parsing_their_tails() {
    let id = [1; 20];
    let long = "x".repeat(128 * 1024);
    let text = format!(
        "0x{} = {long}0x{} = Ignore | V | wrong\n0x{} = Title | V | 0x{}\n;{long}",
        hex(&[2; 20]),
        hex(&id),
        hex(&id),
        hex(&VOLUME),
    );
    let entry = keydb::keydb_entry(text.as_bytes(), &id, 1).unwrap();
    assert_eq!(entry.volume, [VOLUME]);
}

#[test]
fn keydb_rejects_oversized_matching_rows_and_continuations() {
    let id = [1; 20];
    for separator in ["", "\\\r\n"] {
        let text = format!(
            "0x{} = Title {separator}{} | V | 0x{}",
            hex(&id),
            "x".repeat(64 * 1024),
            hex(&VOLUME),
        );
        let error = keydb::keydb_entry(text.as_bytes(), &id, 1).err().unwrap();
        assert_eq!(error.code, "keydb_invalid");
    }
}

#[test]
fn malformed_key_fields_and_stale_metadata_are_rejected() {
    let fixture = Fixture::new();
    let context = DiscKeyContext::open(&fixture.0, None).unwrap();
    for fields in [
        "| V | wrong",
        "| U | 1-0x12",
        "| U | wrong",
        "| U | 1-0x12\\",
    ] {
        let path = fixture.keydb(&context, fields);
        assert_eq!(
            resolve_keydb(&context, &path).err().unwrap().code,
            "keydb_invalid"
        );
    }
    let valid = fixture.keydb(&context, &format!("| V | 0x{}", hex(&VOLUME)));
    assert!(resolve_keydb(&context, &valid).is_ok());
    let mut metadata = fs::read(fixture.metadata()).unwrap();
    metadata[20] ^= 1;
    fs::write(fixture.metadata(), metadata).unwrap();
    assert_eq!(context.verify_current().unwrap_err().code, "stale_media");
    assert_eq!(
        resolve_keydb(&context, &valid).err().unwrap().code,
        "stale_media"
    );
    assert_eq!(
        DiscKeyContext::open(&fixture.0, Some(context.unit_key_sha256()))
            .err()
            .unwrap()
            .code,
        "stale_media"
    );
}

#[test]
fn bd_plus_marker_in_bdmv_rejects_the_key_only_path() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("BDMV/BDPLUS"), b"").unwrap();
    assert_eq!(
        DiscKeyContext::open(&fixture.0, None).err().unwrap().code,
        "unsupported_protection"
    );
}

#[test]
fn from_media_bytes_supports_aacs1_and_aacs2_and_enforces_bd_plus_and_digest() {
    // Regression: raw UDF byte-based DiscKeyContext must match mounted AACS 1.0/2.0
    // parsing, reject BD+ and stale digests, and guard mounted-only clip resolution.
    let fixture = Fixture::new();
    let mounted = DiscKeyContext::open(&fixture.0, None).unwrap();
    let unit_bytes = fs::read(fixture.metadata()).unwrap();
    let mkb_aacs1 = [0x10, 0, 0, 12, 0x00, 0x04, 0x10, 0x03, 0, 0, 0, 0];

    let udf_aacs1 =
        DiscKeyContext::from_media_bytes(unit_bytes.clone(), mkb_aacs1, 12, false, None).unwrap();
    assert_eq!(udf_aacs1.disc_id(), mounted.disc_id());
    assert_eq!(udf_aacs1.unit_key_sha256(), mounted.unit_key_sha256());
    assert_eq!(udf_aacs1.unit_slot_count(), 1);
    assert!(udf_aacs1.verify_current().is_ok());
    assert_eq!(
        udf_aacs1
            .resolve_clip_path(Path::new("BDMV/STREAM/00001.m2ts"))
            .unwrap_err()
            .code,
        "mounted_source_required"
    );

    // Matching digest succeeds; mismatched digest fails with stale_media.
    assert!(
        DiscKeyContext::from_media_bytes(
            unit_bytes.clone(),
            mkb_aacs1,
            12,
            false,
            Some(udf_aacs1.unit_key_sha256()),
        )
        .is_ok()
    );
    assert_eq!(
        DiscKeyContext::from_media_bytes(
            unit_bytes.clone(),
            mkb_aacs1,
            12,
            false,
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
        )
        .err()
        .unwrap()
        .code,
        "stale_media"
    );

    // BD+ marker is rejected before trusting AACS metadata.
    assert_eq!(
        DiscKeyContext::from_media_bytes(unit_bytes, mkb_aacs1, 12, true, None)
            .err()
            .unwrap()
            .code,
        "unsupported_protection"
    );

    // AACS 2.0 (type 0x4814_1003 -> stride 64) unwraps two distinct CPS unit slots.
    let mut aacs2_units = vec![0u8; 48 + 48 + 64 + 16];
    aacs2_units[..4].copy_from_slice(&48_u32.to_be_bytes());
    aacs2_units[16..18].copy_from_slice(&[1, 1]);
    aacs2_units[24..26].copy_from_slice(&2_u16.to_be_bytes());
    aacs2_units[48..50].copy_from_slice(&2_u16.to_be_bytes());
    let cipher = Aes128::new(&VOLUME);
    aacs2_units[96..112].copy_from_slice(&cipher.encrypt(&UNIT_A));
    aacs2_units[160..176].copy_from_slice(&cipher.encrypt(&UNIT_B));
    let mkb_aacs2 = [0x10, 0, 0, 12, 0x48, 0x14, 0x10, 0x03, 0, 0, 0, 0];

    let udf_aacs2 =
        DiscKeyContext::from_media_bytes(aacs2_units, mkb_aacs2, 65_536, false, None).unwrap();
    assert_eq!(udf_aacs2.unit_slot_count(), 2);
    let keydb_path = fixture.keydb(&udf_aacs2, &format!("| V | 0x{}", hex(&VOLUME)));
    let keys = resolve_keydb(&udf_aacs2, &keydb_path).unwrap();
    assert_eq!(keys.len(), 2);
    let cancel = AtomicBool::new(false);
    let clear = clear_transport_unit();
    let mut decryptor = udf_aacs2.decryptor(&keys).unwrap();
    let mut unit_b_enc = protect(clear, &UNIT_B);
    assert!(decryptor.clear_unit(&mut unit_b_enc, &cancel).unwrap());
    assert_eq!(unit_b_enc, clear);
}

#[test]
fn resolve_clip_path_matches_case_insensitively_and_rejects_traversal_and_symlinks() {
    // Regression: mounted discs on case-sensitive Linux filesystems may expose
    // bdmv/stream/00001.M2TS or BDMV/STREAM/00001.M2TS while callers request
    // BDMV/STREAM/00001.m2ts; traversal, absolute paths, and symlinks must still fail.
    let fixture = Fixture::new();
    let upper_clip = fixture.0.join("BDMV/STREAM/00001.M2TS");
    fs::write(&upper_clip, clear_transport_unit()).unwrap();
    let context = DiscKeyContext::open(&fixture.0, None).unwrap();
    assert_eq!(
        context
            .resolve_clip_path(Path::new("BDMV/STREAM/00001.m2ts"))
            .unwrap(),
        upper_clip.canonicalize().unwrap()
    );

    // Lowercase directory tree + uppercase file extension.
    let lower = Fixture::new();
    fs::remove_dir_all(lower.0.join("BDMV")).unwrap();
    fs::create_dir_all(lower.0.join("bdmv/stream")).unwrap();
    let mixed_clip = lower.0.join("bdmv/stream/00001.M2TS");
    fs::write(&mixed_clip, clear_transport_unit()).unwrap();
    let lower_ctx = DiscKeyContext::open(&lower.0, None).unwrap();
    assert_eq!(
        lower_ctx
            .resolve_clip_path(Path::new("BDMV/STREAM/00001.m2ts"))
            .unwrap(),
        mixed_clip.canonicalize().unwrap()
    );

    // Reject traversal, absolute paths, wrong directory depth, and non-M2TS files.
    for bad in [
        Path::new("BDMV/STREAM/../STREAM/00001.m2ts"),
        Path::new("../00001.m2ts"),
        Path::new("BDMV/STREAM/sub/00001.m2ts"),
        Path::new("BDMV/STREAM/00001.clpi"),
        Path::new("STREAM/00001.m2ts"),
        upper_clip.as_path(),
    ] {
        assert_eq!(
            context.resolve_clip_path(bad).unwrap_err().code,
            "source_io",
            "expected source_io rejection for {}",
            bad.display()
        );
    }

    // Symlink clip inside STREAM must be rejected even when pointing to a valid file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = fixture.0.join("outside.m2ts");
        fs::write(&outside, clear_transport_unit()).unwrap();
        let link = fixture.0.join("BDMV/STREAM/00009.m2ts");
        symlink(&outside, &link).unwrap();
        assert!(
            context
                .resolve_clip_path(Path::new("BDMV/STREAM/00009.m2ts"))
                .is_err()
        );
    }
}
