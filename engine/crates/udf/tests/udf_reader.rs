use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use uvrip_bdmv_mux::mpls::{
    CONNECTION_NON_SEAMLESS, CONNECTION_SEAMLESS, PID_DV_EL, SUB_PATH_TYPE_DV_EL,
};
use uvrip_bdmv_mux::pipeline::{
    mux_bdmv_playlist, MuxPipelineOptions, CODING_HEVC, CODING_LPCM, CODING_PGS, CODING_TRUEHD,
};
use uvrip_mkv_verify::{verify_mkv_bytes, TrackKind};
use uvrip_testgen::bdmv::{
    bdav_branch_synth, build_pes_packet, encode_clpi, encode_mpls, push_bdav_ts_packets,
    EpMapEntry, MplsSpec, PlayItemSpec, StnStream, SubPathSpec, SubPlayItemSpec,
};
use uvrip_testgen::mkv_fixtures::{
    build_hvcc_config, build_pgs_display_set, escape_hevc_ebsp, PgsCompositionObject,
};
use uvrip_testgen::mlp::{build_truehd_access_unit, SubstreamBuildConfig};
use uvrip_testgen::mock_transport::{
    MockOpticalTransport, ReadRequest, TransportError as MockTransportError, TransportFault,
};
use uvrip_testgen::udf250::{
    write_descriptor_tag, Udf250Builder, Udf250Volume, AVDP_LBA, MVDS_START_LBA,
    PARTITION_START_LBA, RVDS_START_LBA,
};
use uvrip_transport::{
    NoopIntegrityVerifier, OpticalReadTransport, RawReadOutcome, ReadFlags, RecoveringReader,
    RecoveryConfig, SenseCode, SpeedPreset, TransportError,
};
use uvrip_udf::{
    decode_cs0_bytes, parse_descriptor_tag, parse_pvd, udf_crc16, FileSectorReader, SectorReader,
    SliceSectorReader, TransportSectorReader, UdfBdmvSource, UdfError, UdfVolume, AD_TYPE_INLINE,
    AD_TYPE_LONG, FID_CHAR_DELETED, FID_CHAR_DIRECTORY, FID_CHAR_HIDDEN, FID_CHAR_PARENT,
    ICB_FT_DIRECTORY, ICB_FT_FILE, SECTOR_SIZE, TAG_AED, TAG_AVDP, TAG_EFE, TAG_FE, TAG_FID,
    TAG_FSD, TAG_LVD, TAG_PD, TAG_PVD, TAG_TD,
};

/// Flattens a sparse [`Udf250Volume`] into a contiguous ISO byte buffer.
fn flatten_udf_volume(vol: &Udf250Volume) -> Vec<u8> {
    let total_bytes = (vol.total_sectors as usize) * SECTOR_SIZE;
    let mut iso = vec![0u8; total_bytes];
    for (&lba, sector) in &vol.sectors {
        let start = (lba as usize) * SECTOR_SIZE;
        if start + SECTOR_SIZE <= iso.len() {
            iso[start..start + SECTOR_SIZE].copy_from_slice(sector);
        }
    }
    iso
}

/// Adapts [`MockOpticalTransport`] to [`OpticalReadTransport`] so tests exercise
/// the full `MockOpticalTransport` -> `RecoveringReader` -> `TransportSectorReader` -> `UdfVolume` stack.
struct MockTransportAdapter {
    inner: MockOpticalTransport,
    displacement_seeks: usize,
    speed_changes: usize,
}

impl MockTransportAdapter {
    fn new(inner: MockOpticalTransport) -> Self {
        Self {
            inner,
            displacement_seeks: 0,
            speed_changes: 0,
        }
    }
}

impl OpticalReadTransport for MockTransportAdapter {
    fn read_sectors(
        &mut self,
        lba: u64,
        sector_count: u32,
        flags: ReadFlags,
    ) -> Result<RawReadOutcome, TransportError> {
        let lba32 = u32::try_from(lba).map_err(|_| TransportError::Io("LBA > u32::MAX".into()))?;
        let req = if flags.fua {
            ReadRequest::with_fua(lba32, sector_count)
        } else {
            ReadRequest::new(lba32, sector_count)
        };
        match self.inner.read_sectors(req) {
            Ok(resp) => Ok(RawReadOutcome {
                bytes_transferred: resp.data.len(),
                data: resp.data,
                csw_residual: resp.reported_residual as u32,
            }),
            Err(MockTransportError::ScsiCheckCondition(sense)) => Err(TransportError::Sense(
                SenseCode::new(sense.sense_key, sense.asc, sense.ascq),
            )),
            Err(MockTransportError::OutOfRange {
                lba,
                sector_count,
                total_sectors,
            }) => Err(TransportError::Io(format!(
                "out of range {lba}..+{sector_count} >= {total_sectors}"
            ))),
        }
    }

    fn set_speed(&mut self, _preset: SpeedPreset) -> Result<(), TransportError> {
        self.speed_changes += 1;
        Ok(())
    }

    fn displacement_seek(&mut self, _target_lba: u64) -> Result<(), TransportError> {
        self.displacement_seeks += 1;
        Ok(())
    }

    fn reset_handle(&mut self) -> Result<(), TransportError> {
        self.inner.reconfirm_volatile_state();
        Ok(())
    }

    fn verify_identity(&mut self) -> Result<bool, TransportError> {
        Ok(true)
    }
}

/// Sector reader wrapper recording every physical LBA accessed.
struct CountingSectorReader<R> {
    inner: R,
    read_lbas: Vec<u64>,
}

impl<R: SectorReader> CountingSectorReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            read_lbas: Vec::new(),
        }
    }

    fn clear_log(&mut self) {
        self.read_lbas.clear();
    }
}

impl<R: SectorReader> SectorReader for CountingSectorReader<R> {
    fn read_sector(&mut self, lba: u64) -> Result<[u8; SECTOR_SIZE], UdfError> {
        self.read_lbas.push(lba);
        self.inner.read_sector(lba)
    }

    fn sector_count(&self) -> Option<u64> {
        self.inner.sector_count()
    }
}

#[test]
fn descriptor_tag_checksum_crc16_and_cs0_validation() {
    // Regression: verifies real CRC-ITU-T (0x1021, init 0x0000), rejects all-zero sectors,
    // catches both tag-checksum and body-CRC corruption, and decodes 8-bit Latin-1 + 16-bit UTF-16BE CS0.
    assert_eq!(udf_crc16(b"123456789"), 0x31C3);
    assert_eq!(
        udf_crc16(b"UVRIP_UDF_250"),
        uvrip_testgen::udf250::udf_crc16(b"UVRIP_UDF_250")
    );

    let zero_sector = [0u8; SECTOR_SIZE];
    assert!(
        matches!(
            parse_descriptor_tag(&zero_sector, 256),
            Err(UdfError::CorruptDescriptor { .. })
        ),
        "all-zero sector must not pass descriptor tag validation"
    );

    let vol = Udf250Builder::new("TAG_CRC_VOL").build();
    let mut pvd_sector = *vol.sector(MVDS_START_LBA).expect("PVD sector present");
    let pvd = parse_pvd(&pvd_sector, u64::from(MVDS_START_LBA)).expect("valid PVD");
    assert_eq!(pvd.volume_identifier, "TAG_CRC_VOL");

    // Flip 1 bit in tag checksum byte -> must fail checksum check.
    pvd_sector[4] ^= 0x01;
    assert!(matches!(
        parse_pvd(&pvd_sector, u64::from(MVDS_START_LBA)),
        Err(UdfError::CorruptDescriptor {
            reason: "descriptor tag checksum mismatch",
            ..
        })
    ));
    pvd_sector[4] ^= 0x01;

    // Flip 1 bit in descriptor body -> tag checksum remains valid, CRC-ITU-T must catch it.
    pvd_sector[30] ^= 0x01;
    assert!(matches!(
        parse_pvd(&pvd_sector, u64::from(MVDS_START_LBA)),
        Err(UdfError::CorruptDescriptor {
            reason: "descriptor CRC-ITU-T mismatch",
            ..
        })
    ));

    // OSTA CS0 8-bit Latin-1 (U+00E9 'é' stored as single byte 0xE9).
    let latin1 = [0x08u8, b'C', b'a', b'f', 0xE9];
    assert_eq!(decode_cs0_bytes(&latin1).expect("8-bit CS0"), "Café");

    // OSTA CS0 16-bit big-endian UTF-16BE (BMP Kanji + astral emoji surrogate pair).
    let expected_utf16 = "日本語_映画_🎬";
    let mut cs0_16 = vec![0x10u8];
    for unit in expected_utf16.encode_utf16() {
        cs0_16.extend_from_slice(&unit.to_be_bytes());
    }
    assert_eq!(
        decode_cs0_bytes(&cs0_16).expect("16-bit UTF-16BE CS0"),
        expected_utf16
    );

    // Odd-length 16-bit CS0 payload must be rejected.
    assert!(matches!(
        decode_cs0_bytes(&[0x10, 0x00, 0x41, 0x00]),
        Err(UdfError::InvalidCs0String(_))
    ));
}

#[test]
fn reads_testgen_udf250_volume_via_slice_and_file_readers() {
    // Regression: verifies UdfVolume reads uvrip_testgen::udf250 synthetic volumes
    // identically through SliceSectorReader and FileSectorReader with case-insensitive lookup.
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let disc = bdav_branch_synth();
    let udf_vol = disc.to_udf250_volume();
    let iso = flatten_udf_volume(&udf_vol);

    let mut slice_vol = UdfVolume::open(SliceSectorReader::new(&iso)).expect("open slice UDF");
    assert_eq!(slice_vol.volume_label(), "BDAV_BRANCH_SYNTH");
    assert!(!slice_vol.vds_failover_used());
    assert!(!slice_vol.metadata_failover_used());
    assert!(slice_vol.has_metadata_partition());

    // Case-insensitive directory listing skips parent FID (0x08).
    let playlist_entries = slice_vol
        .list_dir("/bdmv/playlist")
        .expect("list BDMV/PLAYLIST");
    assert_eq!(playlist_entries.len(), 11);
    assert!(playlist_entries.iter().any(|e| e.name == "00800.mpls"));
    assert!(playlist_entries.iter().all(|e| !e.name.is_empty()));

    let clip3_expected = &disc.files["BDMV/STREAM/00003.m2ts"];
    let clip3_meta = slice_vol
        .stat("BDMV/STREAM/00003.m2ts")
        .expect("stat 00003.m2ts");
    assert!(!clip3_meta.is_dir);
    assert_eq!(clip3_meta.size, clip3_expected.len() as u64);
    assert_eq!(
        slice_vol
            .read_file("bdmv/stream/00003.M2TS")
            .expect("read 00003.m2ts case-insensitively"),
        *clip3_expected
    );

    // Negative path-type checks.
    assert!(matches!(
        slice_vol.read_file("BDMV/PLAYLIST/99999.mpls"),
        Err(UdfError::FileNotFound(_))
    ));
    assert!(matches!(
        slice_vol.list_dir("BDMV/index.bdmv"),
        Err(UdfError::NotADirectory(_))
    ));
    assert!(matches!(
        slice_vol.read_file("BDMV/STREAM"),
        Err(UdfError::IsADirectory(_))
    ));

    // Write image to disk and verify FileSectorReader + UdfBdmvSource helpers.
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let iso_path: PathBuf = std::env::temp_dir().join(format!(
        "uvrip-udf-reader-test-{}-{id}.iso",
        std::process::id()
    ));
    fs::write(&iso_path, &iso).expect("write temporary ISO");
    // Device metadata may describe a zero-length file. The OS-reported capacity
    // must bound reads even if the backing object would return more data.
    let mut device = FileSectorReader::with_sector_count(fs::File::open(&iso_path).unwrap(), 257);
    assert_eq!(
        device.read_sector(256).unwrap(),
        iso[256 * SECTOR_SIZE..257 * SECTOR_SIZE]
    );
    assert!(matches!(
        device.read_sector(257),
        Err(UdfError::OutOfBounds { .. })
    ));
    let mut device = device.with_max_chunk_sectors(1);
    assert_eq!(
        device.read_sectors(255, 2).unwrap(),
        iso[255 * SECTOR_SIZE..257 * SECTOR_SIZE]
    );
    assert!(matches!(
        device.read_sectors(256, 2),
        Err(UdfError::OutOfBounds { lba: 257, .. })
    ));
    drop(device);
    let file_reader = FileSectorReader::open(&iso_path).expect("open FileSectorReader");
    let mut bdmv_src = UdfBdmvSource::open(file_reader).expect("open UdfBdmvSource");

    let playlists = bdmv_src.list_bdmv_playlists().expect("list playlists");
    assert_eq!(playlists.len(), 11);
    assert_eq!(playlists[0], "00800.mpls");
    assert_eq!(playlists[10], "00810.mpls");

    let stream_sizes = bdmv_src
        .collect_bdmv_stream_sizes()
        .expect("collect stream sizes");
    assert_eq!(stream_sizes.len(), 5);
    assert_eq!(
        stream_sizes[0],
        (
            "BDMV/STREAM/00001.m2ts".to_owned(),
            disc.files["BDMV/STREAM/00001.m2ts"].len() as u64
        )
    );
    assert_eq!(
        bdmv_src
            .read_optional_bdmv_file("index.bdmv")
            .expect("read index.bdmv"),
        Some(disc.files["BDMV/index.bdmv"].clone())
    );
    assert_eq!(
        bdmv_src
            .read_optional_bdmv_file("MovieObject.bdmv")
            .expect("missing optional file"),
        None
    );

    let _ = fs::remove_file(&iso_path);
}

#[test]
fn metadata_mirror_failover_on_corrupt_efe_and_corrupt_metadata_blocks() {
    // Regression: verifies transparent FT=250 -> FT=251 mirror failover whether corruption
    // hits FT=250's EFE, FSD block 0 during open(), or a deeper metadata block during read_file(),
    // and verifies fail-closed MetadataUnavailable when both FT=250 and FT=251 are damaged.
    let payload: Vec<u8> = (0u32..5000).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
    let mut builder = Udf250Builder::new("MIRROR_FAILOVER");
    builder.add_file("BDMV/PLAYLIST/00800.mpls", payload.clone());

    // Case 1: Primary Metadata File EFE (FT=250) corrupted.
    let mut vol_bad_efe = builder.build();
    vol_bad_efe.corrupt_primary_metadata_efe();
    let iso_bad_efe = flatten_udf_volume(&vol_bad_efe);
    let mut reader_efe = UdfVolume::open(SliceSectorReader::new(&iso_bad_efe))
        .expect("failover on corrupt FT=250 EFE");
    assert!(reader_efe.metadata_failover_used());
    assert_eq!(
        reader_efe
            .read_file("BDMV/PLAYLIST/00800.mpls")
            .expect("read file via FT=251"),
        payload
    );

    // Case 2: Primary Metadata FSD block 0 corrupted (FT=250 EFE intact).
    let mut vol_bad_fsd = builder.build();
    vol_bad_fsd.corrupt_primary_metadata_block(0);
    let iso_bad_fsd = flatten_udf_volume(&vol_bad_fsd);
    let mut reader_fsd =
        UdfVolume::open(SliceSectorReader::new(&iso_bad_fsd)).expect("failover on corrupt FSD");
    assert!(reader_fsd.metadata_failover_used());
    assert_eq!(
        reader_fsd
            .read_file("BDMV/PLAYLIST/00800.mpls")
            .expect("read file via FT=251 after FSD failover"),
        payload
    );

    // Case 3: Deeper metadata block (block 1 = root dir EFE) corrupted while FSD block 0 is healthy.
    let mut vol_bad_deep = builder.build();
    vol_bad_deep.corrupt_primary_metadata_block(1);
    let iso_bad_deep = flatten_udf_volume(&vol_bad_deep);
    let mut reader_deep =
        UdfVolume::open(SliceSectorReader::new(&iso_bad_deep)).expect("open succeeds on clean FSD");
    assert!(
        !reader_deep.metadata_failover_used(),
        "mirror should not be touched while FSD block 0 is healthy"
    );
    assert_eq!(
        reader_deep
            .read_file("BDMV/PLAYLIST/00800.mpls")
            .expect("lazy mid-read failover to FT=251"),
        payload
    );
    assert!(
        reader_deep.metadata_failover_used(),
        "corrupt deeper metadata block must trigger transparent FT=251 failover"
    );

    // Case 4: Both Primary (FT=250) and Mirror (FT=251) FSD corrupted -> fail closed.
    let mut vol_both_bad = builder.build();
    vol_both_bad.corrupt_primary_metadata_block(0);
    let mirror_fsd_lba = vol_both_bad.metadata_mirror_data_lba;
    if let Some(sec) = vol_both_bad.sectors.get_mut(&mirror_fsd_lba) {
        sec[32] ^= 0xFF;
    }
    let iso_both_bad = flatten_udf_volume(&vol_both_bad);
    assert!(matches!(
        UdfVolume::open(SliceSectorReader::new(&iso_both_bad)),
        Err(UdfError::MetadataUnavailable)
    ));
}

#[test]
fn metadata_mirror_failover_on_mock_transport_medium_error_03_11_00() {
    // Regression: verifies TransportSectorReader + RecoveringReader propagates SCSI 03/11/00
    // MediumError after Stage 3 FUA retries and triggers transparent UdfVolume FT=250 -> FT=251 failover.
    let payload = b"TRUEHD_SEAMLESS_BRANCH_PAYLOAD_BYTES_2026".to_vec();
    let mut builder = Udf250Builder::new("TRANSPORT_MIRROR");
    builder.add_file("BDMV/CLIPINF/00001.clpi", payload.clone());
    let udf_vol = builder.build();

    // Inject permanent 03/11/00 Medium Error on FT=250 block 1 (root dir EFE) so open()
    // starts on FT=250 and read_file() hits MediumError -> RecoveringReader FUA retry -> FT=251 failover!
    let bad_meta_lba = udf_vol.metadata_main_data_lba + 1;
    let mut mock = MockOpticalTransport::from_udf_volume(&udf_vol);
    mock.inject_fault(TransportFault::MediumError {
        lba: bad_meta_lba,
        sense: (0x03, 0x11, 0x00),
    });

    let recovery_cfg = RecoveryConfig {
        max_retries: 2,
        ..RecoveryConfig::default()
    };
    let recovering = RecoveringReader::new(
        MockTransportAdapter::new(mock),
        NoopIntegrityVerifier,
        recovery_cfg,
    );
    let sector_reader =
        TransportSectorReader::new(recovering, Some(u64::from(udf_vol.total_sectors)));

    let mut volume = UdfVolume::open(sector_reader).expect("open via TransportSectorReader");
    assert_eq!(volume.volume_label(), "TRANSPORT_MIRROR");
    assert!(!volume.metadata_failover_used());

    let read_back = volume
        .read_file("BDMV/CLIPINF/00001.clpi")
        .expect("FT=251 failover recovers file after 03/11/00 MediumError");
    assert_eq!(read_back, payload);
    assert!(volume.metadata_failover_used());

    let adapter = volume.reader().inner().transport();
    assert!(
        adapter.inner.fua_reads() >= 1,
        "RecoveringReader must attempt Stage 3 FUA retries on the 03/11/00 LBA before failover"
    );
    assert!(
        adapter
            .inner
            .history()
            .iter()
            .any(|req| req.lba == udf_vol.metadata_mirror_data_lba + 1),
        "UdfVolume must have read the mirror metadata block from FT=251"
    );
}

#[test]
fn main_vds_corruption_triggers_reserve_vds_failover_and_avdp_fallback() {
    // Regression: verifies Main VDS corruption fails over to Reserve VDS (vds_failover_used == true)
    // and corrupt primary AVDP at LBA 256 falls back to backup AVDP at N-257 and N-1.
    let expected = b"RESERVE_VDS_AND_AVDP_FALLBACK_OK".to_vec();
    let mut builder = Udf250Builder::new("VDS_FAILOVER_DISC");
    builder.add_file("BDMV/index.bdmv", expected.clone());
    let udf_vol = builder.build();
    let base_iso = flatten_udf_volume(&udf_vol);

    // Case 1: Corrupt Main VDS LVD sector (LBA 34) -> Reserve VDS at LBA 48..51 must take over.
    let mut iso_bad_mvds = base_iso.clone();
    let lvd_offset = ((MVDS_START_LBA + 2) as usize) * SECTOR_SIZE;
    iso_bad_mvds[lvd_offset + 100] ^= 0xFF;

    let mut vol_rvds =
        UdfVolume::open(SliceSectorReader::new(&iso_bad_mvds)).expect("Reserve VDS failover");
    assert!(vol_rvds.vds_failover_used());
    assert_eq!(vol_rvds.volume_label(), "VDS_FAILOVER_DISC");
    assert_eq!(
        vol_rvds
            .read_file("BDMV/index.bdmv")
            .expect("read via Reserve VDS"),
        expected
    );

    // Case 2: Corrupt AVDP at LBA 256 and place a valid backup AVDP at N - 257.
    let total_sectors = (base_iso.len() / SECTOR_SIZE) as u32;
    let n_minus_257 = total_sectors - 257;
    assert_ne!(n_minus_257, AVDP_LBA);
    let mut iso_avdp_n257 = base_iso.clone();
    // Corrupt primary AVDP at LBA 256.
    iso_avdp_n257[(AVDP_LBA as usize) * SECTOR_SIZE + 20] ^= 0xFF;
    // Stamp valid backup AVDP at N - 257.
    let mut backup_avdp = [0u8; SECTOR_SIZE];
    backup_avdp[16..20].copy_from_slice(&(16 * SECTOR_SIZE as u32).to_le_bytes());
    backup_avdp[20..24].copy_from_slice(&MVDS_START_LBA.to_le_bytes());
    backup_avdp[24..28].copy_from_slice(&(16 * SECTOR_SIZE as u32).to_le_bytes());
    backup_avdp[28..32].copy_from_slice(&RVDS_START_LBA.to_le_bytes());
    write_descriptor_tag(&mut backup_avdp, TAG_AVDP, n_minus_257, 496);
    let dst = (n_minus_257 as usize) * SECTOR_SIZE;
    iso_avdp_n257[dst..dst + SECTOR_SIZE].copy_from_slice(&backup_avdp);

    let mut vol_n257 = UdfVolume::open(SliceSectorReader::new(&iso_avdp_n257))
        .expect("open via N-257 backup AVDP");
    assert_eq!(vol_n257.avdp_lba(), u64::from(n_minus_257));
    assert_eq!(
        vol_n257.read_file("BDMV/index.bdmv").expect("read file"),
        expected
    );

    // Case 3: Corrupt LBA 256 and place valid backup AVDP at N - 1.
    let n_minus_1 = total_sectors - 1;
    let mut iso_avdp_n1 = base_iso;
    iso_avdp_n1[(AVDP_LBA as usize) * SECTOR_SIZE + 20] ^= 0xFF;
    let mut backup_avdp_end = [0u8; SECTOR_SIZE];
    backup_avdp_end[16..20].copy_from_slice(&(16 * SECTOR_SIZE as u32).to_le_bytes());
    backup_avdp_end[20..24].copy_from_slice(&MVDS_START_LBA.to_le_bytes());
    backup_avdp_end[24..28].copy_from_slice(&(16 * SECTOR_SIZE as u32).to_le_bytes());
    backup_avdp_end[28..32].copy_from_slice(&RVDS_START_LBA.to_le_bytes());
    write_descriptor_tag(&mut backup_avdp_end, TAG_AVDP, n_minus_1, 496);
    let dst_end = (n_minus_1 as usize) * SECTOR_SIZE;
    iso_avdp_n1[dst_end..dst_end + SECTOR_SIZE].copy_from_slice(&backup_avdp_end);

    let mut vol_n1 =
        UdfVolume::open(SliceSectorReader::new(&iso_avdp_n1)).expect("open via N-1 backup AVDP");
    assert_eq!(vol_n1.avdp_lba(), u64::from(n_minus_1));
    assert_eq!(
        vol_n1.read_file("BDMV/index.bdmv").expect("read file"),
        expected
    );
}

// --- Helpers for crafting a UDF 1.02–2.60 image exercising Tag 261 FE, Tag 258 AED,
//     fragmented/sparse extents, inline ICB (flag=3), deleted/hidden FIDs, and 16-bit CS0 UTF-16BE. ---

fn write_dstring_cs0_8(dst: &mut [u8], text: &str) {
    dst.fill(0);
    let copy_len = text.len().min(dst.len() - 2);
    dst[0] = 0x08;
    dst[1..=copy_len].copy_from_slice(&text.as_bytes()[..copy_len]);
    dst[dst.len() - 1] = (copy_len + 1) as u8;
}

fn write_long_ad_raw(dst: &mut [u8], raw_extent_len: u32, lbn: u32, part_ref: u16) {
    dst[0..4].copy_from_slice(&raw_extent_len.to_le_bytes());
    dst[4..8].copy_from_slice(&lbn.to_le_bytes());
    dst[8..10].copy_from_slice(&part_ref.to_le_bytes());
    dst[10..16].fill(0);
}

fn append_custom_fid(
    out: &mut Vec<u8>,
    characteristics: u8,
    cs0_name_bytes: &[u8],
    icb_lbn: u32,
    icb_part: u16,
    tag_loc: u32,
) {
    let unpadded = 38 + cs0_name_bytes.len();
    let padded = (unpadded + 3) & !3;
    let mut fid = vec![0u8; padded];
    fid[16..18].copy_from_slice(&1u16.to_le_bytes());
    fid[18] = characteristics;
    fid[19] = cs0_name_bytes.len() as u8;
    write_long_ad_raw(&mut fid[20..36], SECTOR_SIZE as u32, icb_lbn, icb_part);
    fid[36..38].copy_from_slice(&0u16.to_le_bytes());
    fid[38..38 + cs0_name_bytes.len()].copy_from_slice(cs0_name_bytes);
    write_descriptor_tag(&mut fid, TAG_FID, tag_loc, (padded - 16) as u16);
    out.extend_from_slice(&fid);
}

#[allow(clippy::too_many_lines)]
#[test]
fn fragmented_extents_aed_continuation_range_reads_inline_icb_and_utf16be_filenames() {
    // Regression: verifies Tag 261 FileEntry, Tag 258 AED continuation across 4 fragmented
    // (including sparse) extents, minimal-sector read_file_range(), inline ICB flag=3,
    // deleted/hidden FID filtering, and 16-bit CS0 UTF-16BE filenames on a physical-only UDF 1.02/2.01 layout.
    let part_start = PARTITION_START_LBA;
    let part_len = 128u32;
    let total_sectors = part_start + part_len + 16;
    let mut sectors: BTreeMap<u32, [u8; SECTOR_SIZE]> = BTreeMap::new();

    // Minimal PVD, PD (Partition 0), LVD (Type 1 Physical only — UDF 1.02–2.01), TD, AVDP.
    let mut pvd = [0u8; SECTOR_SIZE];
    write_dstring_cs0_8(&mut pvd[24..56], "UDF102_FEATURES");
    write_descriptor_tag(&mut pvd, TAG_PVD, MVDS_START_LBA, 496);
    sectors.insert(MVDS_START_LBA, pvd);

    let mut pd = [0u8; SECTOR_SIZE];
    pd[22..24].copy_from_slice(&0u16.to_le_bytes());
    pd[188..192].copy_from_slice(&part_start.to_le_bytes());
    pd[192..196].copy_from_slice(&part_len.to_le_bytes());
    write_descriptor_tag(&mut pd, TAG_PD, MVDS_START_LBA + 1, 496);
    sectors.insert(MVDS_START_LBA + 1, pd);

    let mut lvd = [0u8; SECTOR_SIZE];
    write_dstring_cs0_8(&mut lvd[84..212], "UDF102_FEATURES");
    lvd[212..216].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
    // FSD at partition 0, LBN 0.
    write_long_ad_raw(&mut lvd[248..264], SECTOR_SIZE as u32, 0, 0);
    lvd[264..268].copy_from_slice(&6u32.to_le_bytes()); // 1 Type 1 map = 6 bytes
    lvd[268..272].copy_from_slice(&1u32.to_le_bytes());
    lvd[440] = 1; // Type 1 Physical
    lvd[441] = 6;
    lvd[442..444].copy_from_slice(&1u16.to_le_bytes());
    lvd[444..446].copy_from_slice(&0u16.to_le_bytes());
    write_descriptor_tag(&mut lvd, TAG_LVD, MVDS_START_LBA + 2, 430);
    sectors.insert(MVDS_START_LBA + 2, lvd);

    let mut td = [0u8; SECTOR_SIZE];
    write_descriptor_tag(&mut td, TAG_TD, MVDS_START_LBA + 3, 496);
    sectors.insert(MVDS_START_LBA + 3, td);

    let mut avdp = [0u8; SECTOR_SIZE];
    avdp[16..20].copy_from_slice(&(16 * SECTOR_SIZE as u32).to_le_bytes());
    avdp[20..24].copy_from_slice(&MVDS_START_LBA.to_le_bytes());
    avdp[24..28].copy_from_slice(&(16 * SECTOR_SIZE as u32).to_le_bytes());
    avdp[28..32].copy_from_slice(&RVDS_START_LBA.to_le_bytes());
    write_descriptor_tag(&mut avdp, TAG_AVDP, AVDP_LBA, 496);
    sectors.insert(AVDP_LBA, avdp);

    // Partition 0 layout:
    //   LBN 0  : FSD -> root_icb = LBN 1
    //   LBN 1  : Root directory EFE (inline FIDs! flag=3)
    //   LBN 2  : Fragmented file FE (Tag 261, LongADs + AED continuation at LBN 3)
    //   LBN 3  : AED (Tag 258) holding continuation extents
    //   LBN 4  : Inline small file EFE (Tag 266, flag=3)
    //   LBN 5  : UTF-16BE named file FE (Tag 261, inline flag=3)
    //   LBN 20..22 : Fragmented file Extent 0 (4096 B)
    //   LBN 40..42 : Fragmented file Extent 1 (4096 B)
    //   (Extent 2 is sparse type=2: 2048 B of zeros, 0 physical sectors!)
    //   LBN 60..61 : Fragmented file Extent 3 (1500 B tail)
    let mut fsd = [0u8; SECTOR_SIZE];
    write_long_ad_raw(&mut fsd[400..416], SECTOR_SIZE as u32, 1, 0);
    write_descriptor_tag(&mut fsd, TAG_FSD, 0, 496);
    sectors.insert(part_start, fsd);

    // Build fragmented payload: 4096 + 4096 + 2048 (sparse zeros) + 1500 = 11740 bytes.
    let ext0_bytes: Vec<u8> = (0..4096u32).map(|i| ((i * 3 + 1) & 0xFF) as u8).collect();
    let ext1_bytes: Vec<u8> = (0..4096u32).map(|i| ((i * 7 + 5) & 0xFF) as u8).collect();
    let ext2_sparse_zeros = vec![0u8; 2048];
    let ext3_bytes: Vec<u8> = (0..1500u32).map(|i| ((i * 11 + 9) & 0xFF) as u8).collect();
    let mut full_frag_expected = Vec::new();
    full_frag_expected.extend_from_slice(&ext0_bytes);
    full_frag_expected.extend_from_slice(&ext1_bytes);
    full_frag_expected.extend_from_slice(&ext2_sparse_zeros);
    full_frag_expected.extend_from_slice(&ext3_bytes);

    for s in 0..2u32 {
        let mut sec = [0u8; SECTOR_SIZE];
        sec.copy_from_slice(
            &ext0_bytes[(s as usize) * SECTOR_SIZE..(s as usize + 1) * SECTOR_SIZE],
        );
        sectors.insert(part_start + 20 + s, sec);
    }
    for s in 0..2u32 {
        let mut sec = [0u8; SECTOR_SIZE];
        sec.copy_from_slice(
            &ext1_bytes[(s as usize) * SECTOR_SIZE..(s as usize + 1) * SECTOR_SIZE],
        );
        sectors.insert(part_start + 40 + s, sec);
    }
    let mut sec60 = [0u8; SECTOR_SIZE];
    sec60[..ext3_bytes.len()].copy_from_slice(&ext3_bytes);
    sectors.insert(part_start + 60, sec60);

    // Tag 261 FileEntry at LBN 2: Extent 0 + Extent 1 + NextAllocationExtent -> AED at LBN 3.
    let mut frag_fe = [0u8; SECTOR_SIZE];
    frag_fe[20..22].copy_from_slice(&4u16.to_le_bytes());
    frag_fe[27] = ICB_FT_FILE;
    frag_fe[34..36].copy_from_slice(&AD_TYPE_LONG.to_le_bytes());
    frag_fe[56..64].copy_from_slice(&(full_frag_expected.len() as u64).to_le_bytes());
    frag_fe[168..172].copy_from_slice(&0u32.to_le_bytes()); // L_EA = 0
    frag_fe[172..176].copy_from_slice(&(3u32 * 16).to_le_bytes()); // 3 LongADs
    write_long_ad_raw(&mut frag_fe[176..192], 4096, 20, 0);
    write_long_ad_raw(&mut frag_fe[192..208], 4096, 40, 0);
    write_long_ad_raw(
        &mut frag_fe[208..224],
        (3u32 << 30) | (SECTOR_SIZE as u32),
        3,
        0,
    );
    write_descriptor_tag(&mut frag_fe, TAG_FE, 2, 224 - 16);
    sectors.insert(part_start + 2, frag_fe);

    // Tag 258 Allocation Extent Descriptor at LBN 3: Sparse Extent 2 (type=2) + Tail Extent 3.
    let mut aed = [0u8; SECTOR_SIZE];
    aed[16..20].copy_from_slice(&2u32.to_le_bytes()); // previous_allocation_extent_location
    aed[20..24].copy_from_slice(&(2u32 * 16).to_le_bytes()); // 2 LongADs
    write_long_ad_raw(&mut aed[24..40], (2u32 << 30) | 2048, 0, 0); // sparse unrecorded
    write_long_ad_raw(&mut aed[40..56], 1500, 60, 0);
    write_descriptor_tag(&mut aed, TAG_AED, 3, 56 - 16);
    sectors.insert(part_start + 3, aed);

    // Inline EFE (Tag 266, icb_flags & 7 == 3) at LBN 4.
    let inline_payload = b"INLINE_ICB_FLAG_3_IMMEDIATE_DATA";
    let mut inline_efe = [0u8; SECTOR_SIZE];
    inline_efe[20..22].copy_from_slice(&4u16.to_le_bytes());
    inline_efe[27] = ICB_FT_FILE;
    inline_efe[34..36].copy_from_slice(&AD_TYPE_INLINE.to_le_bytes());
    inline_efe[56..64].copy_from_slice(&(inline_payload.len() as u64).to_le_bytes());
    inline_efe[64..72].copy_from_slice(&(inline_payload.len() as u64).to_le_bytes());
    inline_efe[208..212].copy_from_slice(&0u32.to_le_bytes());
    inline_efe[212..216].copy_from_slice(&(inline_payload.len() as u32).to_le_bytes());
    inline_efe[216..216 + inline_payload.len()].copy_from_slice(inline_payload);
    write_descriptor_tag(
        &mut inline_efe,
        TAG_EFE,
        4,
        (216 + inline_payload.len() - 16) as u16,
    );
    sectors.insert(part_start + 4, inline_efe);

    // UTF-16BE named file FE (Tag 261, inline) at LBN 5.
    let utf16_name = "日本語_データ.bin";
    let utf16_payload = b"UTF16BE_FILE_CONTENT";
    let mut utf16_fe = [0u8; SECTOR_SIZE];
    utf16_fe[20..22].copy_from_slice(&4u16.to_le_bytes());
    utf16_fe[27] = ICB_FT_FILE;
    utf16_fe[34..36].copy_from_slice(&AD_TYPE_INLINE.to_le_bytes());
    utf16_fe[56..64].copy_from_slice(&(utf16_payload.len() as u64).to_le_bytes());
    utf16_fe[168..172].copy_from_slice(&0u32.to_le_bytes());
    utf16_fe[172..176].copy_from_slice(&(utf16_payload.len() as u32).to_le_bytes());
    utf16_fe[176..176 + utf16_payload.len()].copy_from_slice(utf16_payload);
    write_descriptor_tag(
        &mut utf16_fe,
        TAG_FE,
        5,
        (176 + utf16_payload.len() - 16) as u16,
    );
    sectors.insert(part_start + 5, utf16_fe);

    // Build Root Directory inline FID stream at LBN 1:
    // - parent FID (0x08 | 0x02) -> must be skipped
    // - deleted FID (0x04) -> must be skipped
    // - fragmented.bin (normal) -> LBN 2
    // - inline.txt (hidden 0x01) -> LBN 4
    // - "日本語_データ.bin" (16-bit CS0 UTF-16BE) -> LBN 5
    let mut root_fids = Vec::new();
    append_custom_fid(
        &mut root_fids,
        FID_CHAR_PARENT | FID_CHAR_DIRECTORY,
        &[],
        1,
        0,
        1,
    );
    append_custom_fid(&mut root_fids, FID_CHAR_DELETED, b"\x08ghost.bin", 99, 0, 1);
    append_custom_fid(&mut root_fids, 0x00, b"\x08fragmented.bin", 2, 0, 1);
    append_custom_fid(&mut root_fids, FID_CHAR_HIDDEN, b"\x08inline.txt", 4, 0, 1);
    let mut cs0_utf16_name = vec![0x10u8];
    for unit in utf16_name.encode_utf16() {
        cs0_utf16_name.extend_from_slice(&unit.to_be_bytes());
    }
    append_custom_fid(&mut root_fids, 0x00, &cs0_utf16_name, 5, 0, 1);

    let mut root_efe = [0u8; SECTOR_SIZE];
    root_efe[20..22].copy_from_slice(&4u16.to_le_bytes());
    root_efe[27] = ICB_FT_DIRECTORY;
    root_efe[34..36].copy_from_slice(&AD_TYPE_INLINE.to_le_bytes());
    root_efe[56..64].copy_from_slice(&(root_fids.len() as u64).to_le_bytes());
    root_efe[64..72].copy_from_slice(&(root_fids.len() as u64).to_le_bytes());
    root_efe[208..212].copy_from_slice(&0u32.to_le_bytes());
    root_efe[212..216].copy_from_slice(&(root_fids.len() as u32).to_le_bytes());
    root_efe[216..216 + root_fids.len()].copy_from_slice(&root_fids);
    write_descriptor_tag(
        &mut root_efe,
        TAG_EFE,
        1,
        (216 + root_fids.len() - 16) as u16,
    );
    sectors.insert(part_start + 1, root_efe);

    // Flatten into ISO bytes.
    let mut iso = vec![0u8; (total_sectors as usize) * SECTOR_SIZE];
    for (&lba, sec) in &sectors {
        let off = (lba as usize) * SECTOR_SIZE;
        iso[off..off + SECTOR_SIZE].copy_from_slice(sec);
    }

    let counting = CountingSectorReader::new(SliceSectorReader::new(&iso));
    let mut vol = UdfVolume::open(counting).expect("open physical-only UDF image");
    assert_eq!(vol.volume_label(), "UDF102_FEATURES");
    assert!(!vol.has_metadata_partition());

    // Directory listing must skip parent + deleted FIDs, keep hidden flag, and decode UTF-16BE.
    let entries = vol.list_dir("/").expect("list root");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].name, "fragmented.bin");
    assert!(!entries[0].is_hidden);
    assert_eq!(entries[1].name, "inline.txt");
    assert!(entries[1].is_hidden);
    assert_eq!(entries[2].name, utf16_name);
    assert!(matches!(
        vol.stat("ghost.bin"),
        Err(UdfError::FileNotFound(_))
    ));

    // Full fragmented + AED + sparse file read.
    let frag_meta = vol.stat("fragmented.bin").expect("stat fragmented.bin");
    assert!(!frag_meta.is_inline);
    assert_eq!(frag_meta.extent_count, 4);
    assert_eq!(frag_meta.size, full_frag_expected.len() as u64);
    assert_eq!(
        vol.read_file("fragmented.bin")
            .expect("read fragmented.bin"),
        full_frag_expected
    );

    // Range read crossing Extent 0 block 1 -> Extent 1 block 0: must ONLY read those 2 data LBAs!
    vol.reader_mut().clear_log();
    let range1 = vol
        .read_file_range("fragmented.bin", 3500, 1500)
        .expect("range crossing extent 0 -> extent 1");
    assert_eq!(range1, full_frag_expected[3500..5000]);
    let data_lbas_read: Vec<u64> = vol
        .reader()
        .read_lbas
        .iter()
        .copied()
        .filter(|&lba| lba >= u64::from(part_start + 20))
        .collect();
    assert_eq!(
        data_lbas_read,
        vec![u64::from(part_start + 21), u64::from(part_start + 40)],
        "read_file_range must read only the 2 overlapping data sectors"
    );

    // Range read crossing Extent 1 -> Sparse Extent 2 -> Tail Extent 3.
    vol.reader_mut().clear_log();
    let range2 = vol
        .read_file_range("fragmented.bin", 8000, 3000)
        .expect("range crossing sparse extent into AED tail");
    assert_eq!(range2, full_frag_expected[8000..11000]);
    let data_lbas_sparse: Vec<u64> = vol
        .reader()
        .read_lbas
        .iter()
        .copied()
        .filter(|&lba| lba >= u64::from(part_start + 20))
        .collect();
    assert_eq!(
        data_lbas_sparse,
        vec![u64::from(part_start + 41), u64::from(part_start + 60)],
        "sparse extent must synthesize zeros without extra sector reads"
    );

    // Inline ICB (flag=3) full and ranged reads.
    let inline_meta = vol.stat("INLINE.TXT").expect("stat inline.txt");
    assert!(inline_meta.is_inline);
    assert_eq!(inline_meta.size, inline_payload.len() as u64);
    assert_eq!(
        vol.read_file("inline.txt").expect("read inline.txt"),
        inline_payload
    );
    assert_eq!(
        vol.read_file_range("inline.txt", 7, 10)
            .expect("range read inline.txt"),
        &inline_payload[7..17]
    );
    assert_eq!(
        vol.read_file_range("inline.txt", 999, 10)
            .expect("range past EOF"),
        Vec::<u8>::new()
    );

    // 16-bit CS0 UTF-16BE filename lookup and read.
    assert_eq!(
        vol.read_file(utf16_name).expect("read UTF-16BE filename"),
        utf16_payload
    );
}

// --- End-to-end UDF 2.50 -> UdfBdmvSource -> mux_bdmv_playlist -> uvrip-mkv-verify ---

fn build_rpu_nal(frame_idx: u8) -> Vec<u8> {
    let mut rbsp = vec![0x19, 0x08, 0x09, frame_idx, 0x00, 0x00, 0x02, 0xAA];
    let crc = crc32fast::hash(&rbsp);
    rbsp.extend_from_slice(&crc.to_be_bytes());
    let escaped = escape_hevc_ebsp(&rbsp);
    let mut nal = Vec::with_capacity(2 + escaped.len());
    nal.extend_from_slice(&[0x7C, 0x01]);
    nal.extend_from_slice(&escaped);
    nal
}

fn annex_b_au(nals: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for nal in nals {
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        out.extend_from_slice(nal);
    }
    out
}

fn push_pes(
    out: &mut Vec<u8>,
    pid: u16,
    stream_id: u8,
    pts_90khz: u64,
    payload: &[u8],
    cc: &mut u8,
    arrival: &mut u32,
) {
    let pes = build_pes_packet(stream_id, pts_90khz, payload);
    push_bdav_ts_packets(out, pid, cc, arrival, &pes);
}

fn build_minimal_ac3_frame() -> Vec<u8> {
    let mut frame = vec![0x55u8; 128];
    frame[0] = 0x0B;
    frame[1] = 0x77;
    frame[4] = 0x00;
    frame
}

fn build_bd_lpcm_6ch_16bit_pes(sample_frames: usize) -> Vec<u8> {
    let payload_len = (sample_frames * 6 * 2) as u16;
    let mut out = Vec::with_capacity(4 + usize::from(payload_len));
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.push((9u8 << 4) | 1u8); // 5.1 (6ch), 48 kHz
    out.push(1u8 << 6); // 16-bit
    for f in 0..sample_frames {
        for ch in 0u16..6 {
            let sample = ((f as u16) << 4) | (ch + 1);
            out.extend_from_slice(&sample.to_be_bytes());
        }
    }
    out
}

#[allow(clippy::too_many_lines)]
fn build_synthetic_bdmv_udf250() -> Udf250Volume {
    const PID_VIDEO_BL: u16 = 0x1011;
    const PID_TRUEHD: u16 = 0x1100;
    const PID_LPCM: u16 = 0x1101;
    const PID_PGS_MIXED: u16 = 0x1200;
    const PID_PGS_NORMAL_ONLY: u16 = 0x1201;

    let mut m2ts_01 = Vec::new();
    let mut m2ts_01_el = Vec::new();
    let mut video_cc = 0u8;
    let mut dv_el_cc = 0u8;
    let mut truehd_cc = 0u8;
    let mut lpcm_cc = 0u8;
    let mut pgs_mixed_cc = 0u8;
    let mut pgs_plain_cc = 0u8;
    let mut arr_01 = 0u32;
    let mut arr_01_el = 0u32;

    // Skipped intro frame before CLPI EP_map entry point.
    let intro_bl = annex_b_au(&[&[0x26, 0x01, 0xDE, 0xAD]]);
    push_pes(
        &mut m2ts_01,
        PID_VIDEO_BL,
        0xE0,
        90_000,
        &intro_bl,
        &mut video_cc,
        &mut arr_01,
    );
    let ep_start_spn = (m2ts_01.len() / 192) as u32;

    for i in 0..2u8 {
        let pts = 180_000 + u64::from(i) * 3_753;
        let bl_nal: &[u8] = if i == 0 {
            &[0x26, 0x01, 0x11, 0x22, 0x33]
        } else {
            &[0x02, 0x01, 0x44, 0x55, 0x66]
        };
        let bl_au = annex_b_au(&[bl_nal]);
        push_pes(
            &mut m2ts_01,
            PID_VIDEO_BL,
            0xE0,
            pts,
            &bl_au,
            &mut video_cc,
            &mut arr_01,
        );

        let el_aud = [0x46, 0x01, 0x10];
        let mut el_slice = vec![0x02, 0x01];
        el_slice.extend_from_slice(&escape_hevc_ebsp(&[0x00, 0x00, 0x01, i]));
        let rpu_nal = build_rpu_nal(i);
        let el_au = annex_b_au(&[&el_aud, &el_slice, &rpu_nal]);
        push_pes(
            &mut m2ts_01_el,
            PID_DV_EL,
            0xE0,
            pts,
            &el_au,
            &mut dv_el_cc,
            &mut arr_01_el,
        );
    }

    let mut thd_clip1 = Vec::new();
    thd_clip1.extend_from_slice(&build_minimal_ac3_frame());
    let advance = 320u16;
    for idx in 0..4u16 {
        let input_timing = 1000u16.wrapping_add(idx * 40);
        let output_timing = input_timing.wrapping_add(40).wrapping_add(advance);
        let au = build_truehd_access_unit(
            idx == 0,
            0,
            input_timing,
            SubstreamBuildConfig {
                has_restart_header: true,
                output_timing,
                max_matrix_chan: 1,
                crc_present: true,
                corrupt_restart_crc_xor: 0,
                corrupt_parity_xor: 0,
                corrupt_substream_crc_xor: 0,
            },
            0,
        );
        thd_clip1.extend_from_slice(&au);
    }
    push_pes(
        &mut m2ts_01,
        PID_TRUEHD,
        0xBD,
        180_000,
        &thd_clip1,
        &mut truehd_cc,
        &mut arr_01,
    );

    let lpcm_pes = build_bd_lpcm_6ch_16bit_pes(8);
    push_pes(
        &mut m2ts_01,
        PID_LPCM,
        0xBD,
        180_000,
        &lpcm_pes,
        &mut lpcm_cc,
        &mut arr_01,
    );

    let ds_mixed = build_pgs_display_set(
        1,
        0x80,
        &[
            PgsCompositionObject {
                object_id: 1,
                window_id: 0,
                cropped: false,
                forced: false,
                x: 100,
                y: 800,
            },
            PgsCompositionObject {
                object_id: 2,
                window_id: 0,
                cropped: true,
                forced: true,
                x: 200,
                y: 900,
            },
        ],
    );
    push_pes(
        &mut m2ts_01,
        PID_PGS_MIXED,
        0xBD,
        185_000,
        &ds_mixed,
        &mut pgs_mixed_cc,
        &mut arr_01,
    );
    let ds_clear = build_pgs_display_set(
        2,
        0x00,
        &[PgsCompositionObject {
            object_id: 3,
            window_id: 0,
            cropped: false,
            forced: false,
            x: 100,
            y: 800,
        }],
    );
    push_pes(
        &mut m2ts_01,
        PID_PGS_MIXED,
        0xBD,
        200_000,
        &ds_clear,
        &mut pgs_mixed_cc,
        &mut arr_01,
    );

    let ds_only_normal = build_pgs_display_set(
        1,
        0x80,
        &[PgsCompositionObject {
            object_id: 4,
            window_id: 0,
            cropped: false,
            forced: false,
            x: 100,
            y: 800,
        }],
    );
    push_pes(
        &mut m2ts_01,
        PID_PGS_NORMAL_ONLY,
        0xBD,
        185_000,
        &ds_only_normal,
        &mut pgs_plain_cc,
        &mut arr_01,
    );

    let clpi_01 = encode_clpi(
        PID_VIDEO_BL,
        &[
            EpMapEntry {
                pts_45khz: 45_000,
                spn: 0,
            },
            EpMapEntry {
                pts_45khz: 90_000,
                spn: ep_start_spn,
            },
        ],
    );

    let mpls = encode_mpls(&MplsSpec {
        play_items: vec![PlayItemSpec {
            clip_name: "00001".to_owned(),
            connection_condition: CONNECTION_NON_SEAMLESS,
            in_time: 90_000,
            out_time: 180_000,
            video_streams: vec![StnStream {
                pid: PID_VIDEO_BL,
                coding_type: CODING_HEVC,
                lang: *b"und",
            }],
            audio_streams: vec![
                StnStream {
                    pid: PID_TRUEHD,
                    coding_type: CODING_TRUEHD,
                    lang: *b"eng",
                },
                StnStream {
                    pid: PID_LPCM,
                    coding_type: CODING_LPCM,
                    lang: *b"jpn",
                },
            ],
            pg_streams: vec![
                StnStream {
                    pid: PID_PGS_MIXED,
                    coding_type: CODING_PGS,
                    lang: *b"eng",
                },
                StnStream {
                    pid: PID_PGS_NORMAL_ONLY,
                    coding_type: CODING_PGS,
                    lang: *b"fra",
                },
            ],
        }],
        sub_paths: vec![SubPathSpec {
            sub_path_type: SUB_PATH_TYPE_DV_EL,
            is_repeat: false,
            sub_play_items: vec![SubPlayItemSpec {
                clip_name: "00011".to_owned(),
                connection_condition: CONNECTION_SEAMLESS,
                in_time: 90_000,
                out_time: 180_000,
                sync_play_item_id: 0,
                sync_start_pts: 90_000,
            }],
        }],
    });

    let mut builder = Udf250Builder::new("UHD_BDMV_SYNTH");
    builder.add_file("BDMV/PLAYLIST/00100.mpls", mpls);
    builder.add_file("BDMV/CLIPINF/00001.clpi", clpi_01);
    builder.add_file("BDMV/STREAM/00001.m2ts", m2ts_01);
    builder.add_file("BDMV/STREAM/00011.m2ts", m2ts_01_el);
    builder.add_file("BDMV/index.bdmv", b"INDX0200SYNTH".to_vec());
    builder.build()
}

#[test]
fn end_to_end_udf250_to_bdmv_to_mkv_passes_mkv_verify() {
    // Regression: verifies zero-mount end-to-end UDF 2.50 -> UdfBdmvSource ->
    // mux_bdmv_playlist() -> uvrip-mkv-verify pass on both healthy metadata
    // and FT=250 -> FT=251 mirror-failover images.
    let mut udf_vol = build_synthetic_bdmv_udf250();
    let healthy_iso = flatten_udf_volume(&udf_vol);

    let volume = UdfVolume::open(SliceSectorReader::new(&healthy_iso)).expect("open UDF 2.50");
    let mut udf_source = UdfBdmvSource::new(volume);
    assert_eq!(udf_source.volume_label(), "UHD_BDMV_SYNTH");
    assert_eq!(
        udf_source.list_bdmv_playlists().expect("list playlists"),
        vec!["00100.mpls".to_owned()]
    );
    let stream_sizes = udf_source
        .collect_bdmv_stream_sizes()
        .expect("collect stream sizes");
    assert_eq!(stream_sizes.len(), 2);
    assert_eq!(stream_sizes[0].0, "BDMV/STREAM/00001.m2ts");
    assert_eq!(stream_sizes[1].0, "BDMV/STREAM/00011.m2ts");

    let opts = MuxPipelineOptions {
        video_hvcc: build_hvcc_config(),
        ..MuxPipelineOptions::default()
    };

    let summary = mux_bdmv_playlist(&udf_source, "00100.mpls", Cursor::new(Vec::new()), &opts)
        .expect("mux BDMV playlist directly from UDF 2.50 volume");
    assert_eq!(summary.play_items_muxed, 1);
    assert_eq!(summary.ep_map_seeks_used, 1);
    assert_eq!(summary.video_frames_written, 2);
    assert_eq!(summary.dv_frames_interleaved, 2);
    assert_eq!(summary.ac3_core_frames_written, 1);
    assert_eq!(summary.lpcm_packets_written, 1);
    assert_eq!(summary.pgs_forced_packets_written, 2);
    assert_eq!(summary.finish.pruned_tracks.len(), 1);
    assert!(!udf_source.metadata_failover_used());

    let mkv_bytes = summary.finish.writer.into_inner();
    let report = verify_mkv_bytes(&mkv_bytes).expect("verify muxed MKV");
    assert!(
        report.passed,
        "end-to-end UDF->BDMV->MKV must pass uvrip-mkv-verify cleanly; issues: {:?}",
        report.issues
    );
    assert_eq!(
        report
            .tracks
            .iter()
            .filter(|t| t.track_type == TrackKind::Video)
            .count(),
        1
    );
    assert!(report.tracks.iter().any(|t| t.codec_id == "A_TRUEHD"));
    assert!(report.tracks.iter().any(|t| t.codec_id == "A_AC3"));
    assert!(report.tracks.iter().any(|t| t.codec_id == "A_PCM/INT/LIT"));
    assert_eq!(
        report
            .tracks
            .iter()
            .filter(|t| t.codec_id == "S_HDMV/PGS" && t.flag_forced)
            .count(),
        1
    );

    // Repeat after corrupting FT=250 metadata -> FT=251 mirror must produce byte-identical verified MKV!
    udf_vol.corrupt_primary_metadata_block(0);
    let failover_iso = flatten_udf_volume(&udf_vol);
    let failover_source =
        UdfBdmvSource::open(SliceSectorReader::new(&failover_iso)).expect("open with FT=251");
    let failover_mkv = mux_bdmv_playlist(&failover_source, "00100", Cursor::new(Vec::new()), &opts)
        .expect("mux via FT=251 mirror")
        .finish
        .writer
        .into_inner();
    assert!(failover_source.metadata_failover_used());
    assert_eq!(failover_mkv, mkv_bytes);
    assert!(
        verify_mkv_bytes(&failover_mkv)
            .expect("verify mirror MKV")
            .passed
    );
}

#[test]
fn udf_read_aacs_metadata_handles_unencrypted_primary_duplicate_and_bd_plus() {
    // Regression: verifies UdfBdmvSource::read_aacs_metadata returns Ok(None) on unencrypted
    // volumes, reads bounded 12-byte MKB header + full size, falls back to AACS/DUPLICATE,
    // and surfaces BD+ markers under / and /BDMV.
    let mut plain_builder = Udf250Builder::new("PLAIN_DISC");
    plain_builder.add_file("BDMV/PLAYLIST/00100.mpls", b"MPLS0300".to_vec());
    let plain_iso = flatten_udf_volume(&plain_builder.build());
    let plain_src = UdfBdmvSource::open(SliceSectorReader::new(&plain_iso)).expect("open plain");
    assert_eq!(plain_src.read_aacs_metadata().expect("read plain"), None);

    // Primary AACS/Unit_Key_RO.inf + multi-sector AACS/MKB_RO.inf (only 12-byte header read).
    let unit_key = vec![0xABu8; 112];
    let mut big_mkb = vec![0x55u8; 8192];
    let expected_header = [0x10, 0x00, 0x00, 0x0C, 0x48, 0x14, 0x10, 0x03, 1, 2, 3, 4];
    big_mkb[..12].copy_from_slice(&expected_header);
    let mut aacs_builder = Udf250Builder::new("AACS_DISC");
    aacs_builder.add_file("AACS/Unit_Key_RO.inf", unit_key.clone());
    aacs_builder.add_file("AACS/MKB_RO.inf", big_mkb.clone());
    let aacs_iso = flatten_udf_volume(&aacs_builder.build());
    let aacs_src = UdfBdmvSource::open(SliceSectorReader::new(&aacs_iso)).expect("open aacs");
    let meta = aacs_src
        .read_aacs_metadata()
        .expect("read aacs")
        .expect("aacs metadata present");
    assert_eq!(meta.unit_key_ro, unit_key);
    assert_eq!(meta.mkb_header, expected_header);
    assert_eq!(meta.mkb_len, big_mkb.len() as u64);
    assert!(!meta.has_bd_plus);

    // Fallback to AACS/DUPLICATE when primary files are absent.
    let mut dup_builder = Udf250Builder::new("AACS_DUP");
    dup_builder.add_file("AACS/DUPLICATE/Unit_Key_RO.inf", unit_key.clone());
    dup_builder.add_file("AACS/DUPLICATE/MKB_RO.inf", expected_header.to_vec());
    let dup_iso = flatten_udf_volume(&dup_builder.build());
    let dup_src = UdfBdmvSource::open(SliceSectorReader::new(&dup_iso)).expect("open dup");
    let dup_meta = dup_src
        .read_aacs_metadata()
        .expect("read dup")
        .expect("duplicate metadata present");
    assert_eq!(dup_meta.unit_key_ro, unit_key);
    assert_eq!(dup_meta.mkb_header, expected_header);
    assert_eq!(dup_meta.mkb_len, 12);
    assert!(!dup_meta.has_bd_plus);

    // BD+ marker under /BDMV sets has_bd_plus even without AACS directory.
    let mut bdplus_builder = Udf250Builder::new("BDPLUS_DISC");
    bdplus_builder.add_file("BDMV/BDPLUS/00000.svm", vec![0u8; 16]);
    let bdplus_iso = flatten_udf_volume(&bdplus_builder.build());
    let bdplus_src = UdfBdmvSource::open(SliceSectorReader::new(&bdplus_iso)).expect("open bdplus");
    let bdplus_meta = bdplus_src
        .read_aacs_metadata()
        .expect("read bdplus")
        .expect("bdplus metadata present");
    assert!(bdplus_meta.has_bd_plus);

    // BD+ marker at root (BDSVM) sets has_bd_plus alongside AACS metadata.
    let mut bdsvm_builder = Udf250Builder::new("BDSVM_DISC");
    bdsvm_builder.add_file("BDSVM/00000.svm", vec![0u8; 16]);
    bdsvm_builder.add_file("AACS/Unit_Key_RO.inf", unit_key);
    bdsvm_builder.add_file("AACS/MKB_RO.inf", expected_header.to_vec());
    let bdsvm_iso = flatten_udf_volume(&bdsvm_builder.build());
    let bdsvm_src = UdfBdmvSource::open(SliceSectorReader::new(&bdsvm_iso)).expect("open bdsvm");
    let bdsvm_meta = bdsvm_src
        .read_aacs_metadata()
        .expect("read bdsvm")
        .expect("bdsvm metadata present");
    assert!(bdsvm_meta.has_bd_plus);
}

struct RecordingTransport {
    iso: Vec<u8>,
    requests: Vec<(u64, u32)>,
}

impl OpticalReadTransport for RecordingTransport {
    fn read_sectors(
        &mut self,
        lba: u64,
        sector_count: u32,
        _flags: ReadFlags,
    ) -> Result<RawReadOutcome, TransportError> {
        self.requests.push((lba, sector_count));
        let start = (lba as usize) * SECTOR_SIZE;
        let len = (sector_count as usize) * SECTOR_SIZE;
        let data = self.iso[start..start + len].to_vec();
        Ok(RawReadOutcome {
            bytes_transferred: data.len(),
            data,
            csw_residual: 0,
        })
    }

    fn set_speed(&mut self, _preset: SpeedPreset) -> Result<(), TransportError> {
        Ok(())
    }

    fn displacement_seek(&mut self, _target_lba: u64) -> Result<(), TransportError> {
        Ok(())
    }

    fn reset_handle(&mut self) -> Result<(), TransportError> {
        Ok(())
    }

    fn verify_identity(&mut self) -> Result<bool, TransportError> {
        Ok(true)
    }
}

#[test]
fn udf_bdmv_source_read_profile_caps_transport_chunks_and_preserves_aacs_alignment() {
    // Regression: chunk_sectors = 16 (not divisible by 3 sectors / 6144 B AACS unit)
    // and chunk_sectors = 1 (< 1 AACS unit) must still issue <= chunk_sectors transport
    // reads while delivering exact 6144-byte AACS-aligned chunks to stream_m2ts.
    use uvrip_bdmv_mux::pipeline::BdmvSource;
    use uvrip_transport::{ReadCommand, ReadProfile};

    const AACS_UNIT_BYTES: usize = 6144;

    // 60 sectors = 122,880 bytes = 20 AACS units (6144 B each).
    let clip: Vec<u8> = (0..(60 * SECTOR_SIZE))
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xff) as u8)
        .collect();
    let mut builder = Udf250Builder::new("CHUNK_PROFILE_TEST");
    builder.add_file("BDMV/STREAM/00001.m2ts", clip.clone());
    let vol = builder.build();
    let iso = flatten_udf_volume(&vol);
    let total_sectors = u64::from(vol.total_sectors);

    // Case 1: Compact profile (16 sectors — not a multiple of 3).
    let compact = ReadProfile::COMPACT;
    let reader = TransportSectorReader::from_transport(
        RecordingTransport {
            iso: iso.clone(),
            requests: Vec::new(),
        },
        NoopIntegrityVerifier,
        compact.recovery_config(),
        Some(total_sectors),
    );
    let mut src = UdfBdmvSource::open(reader)
        .expect("open transport UDF")
        .with_read_profile(compact);
    assert_eq!(src.stream_chunk_sectors(), Some(16));
    src.volume_mut()
        .reader_mut()
        .inner_mut()
        .transport_mut()
        .requests
        .clear();

    let mut collected = Vec::new();
    let mut chunk_sizes = Vec::new();
    src.stream_m2ts("00001", &mut |chunk, done, total| {
        assert_ne!(chunk.len(), 0);
        assert_eq!(chunk.len() % AACS_UNIT_BYTES, 0);
        collected.extend_from_slice(chunk);
        chunk_sizes.push(chunk.len());
        assert_eq!(done, collected.len() as u64);
        assert_eq!(total, clip.len() as u64);
        Ok(())
    })
    .expect("stream compact clip");
    assert_eq!(collected, clip);
    assert!(chunk_sizes.len() >= 3);

    let reqs = &src
        .volume_mut()
        .reader_mut()
        .inner_mut()
        .transport_mut()
        .requests;
    assert_ne!(reqs.len(), 0);
    assert!(reqs.iter().all(|&(_, count)| (1..=16).contains(&count)));
    assert!(reqs.iter().any(|&(_, count)| count == 16));

    // Case 2: 1-sector profile (< 1 AACS unit) merges 3 reads per 6144 B delivery.
    let single = ReadProfile::new(ReadCommand::Read12, 1).unwrap();
    let mut single_src = UdfBdmvSource::open(TransportSectorReader::from_transport(
        RecordingTransport {
            iso: iso.clone(),
            requests: Vec::new(),
        },
        NoopIntegrityVerifier,
        single.recovery_config(),
        Some(total_sectors),
    ))
    .expect("open 1-sector UDF")
    .with_read_profile(single);
    single_src
        .volume_mut()
        .reader_mut()
        .inner_mut()
        .transport_mut()
        .requests
        .clear();
    let mut single_collected = Vec::new();
    single_src
        .stream_m2ts("00001", &mut |chunk, _, _| {
            assert_eq!(chunk.len(), AACS_UNIT_BYTES);
            single_collected.extend_from_slice(chunk);
            Ok(())
        })
        .expect("stream 1-sector clip");
    assert_eq!(single_collected, clip);
    assert!(single_src
        .volume_mut()
        .reader_mut()
        .inner_mut()
        .transport_mut()
        .requests
        .iter()
        .all(|&(_, count)| count == 1));
}

#[test]
fn file_sector_reader_with_max_chunk_sectors_streams_aacs_aligned_chunks() {
    // Regression: FileSectorReader::with_max_chunk_sectors caps underlying file reads while
    // UdfBdmvSource::with_read_profile delivers AACS_UNIT_BYTES-aligned chunks byte-for-byte.
    use uvrip_bdmv_mux::pipeline::BdmvSource;
    use uvrip_transport::ReadProfile;

    const AACS_UNIT_BYTES: usize = 6144;
    static FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

    let clip: Vec<u8> = (0..(60 * SECTOR_SIZE))
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 7)) & 0xff) as u8)
        .collect();
    let mut builder = Udf250Builder::new("FILE_CHUNK_PROFILE");
    builder.add_file("BDMV/STREAM/00001.m2ts", clip.clone());
    let iso = flatten_udf_volume(&builder.build());

    let compact = ReadProfile::COMPACT;
    let id = FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let iso_path = std::env::temp_dir().join(format!(
        "uvrip-udf-chunk-profile-test-{}-{id}.iso",
        std::process::id()
    ));
    fs::write(&iso_path, &iso).expect("write temp ISO");
    let file_reader = FileSectorReader::open(&iso_path)
        .expect("open FileSectorReader")
        .with_max_chunk_sectors(compact.chunk_sectors());
    assert_eq!(file_reader.max_chunk_sectors(), Some(16));
    let file_src = UdfBdmvSource::open(file_reader)
        .expect("open file UdfBdmvSource")
        .with_read_profile(compact);
    let mut file_collected = Vec::new();
    file_src
        .stream_m2ts("00001", &mut |chunk, _, _| {
            assert_eq!(chunk.len() % AACS_UNIT_BYTES, 0);
            file_collected.extend_from_slice(chunk);
            Ok(())
        })
        .expect("stream file clip");
    let _ = fs::remove_file(&iso_path);
    assert_eq!(file_collected, clip);
}

#[test]
fn a_chunk_rejected_as_bad_data_is_read_again_and_other_errors_are_not() {
    use uvrip_bdmv_mux::pipeline::{BdmvSource as _, PipelineError};

    let clip: Vec<u8> = (0..(60 * SECTOR_SIZE))
        .map(|i| ((i.wrapping_mul(29) ^ (i >> 5)) & 0xff) as u8)
        .collect();
    let mut builder = Udf250Builder::new("REREAD_BAD_DATA");
    builder.add_file("BDMV/STREAM/00001.m2ts", clip.clone());
    let iso = flatten_udf_volume(&builder.build());
    let src = UdfBdmvSource::open(SliceSectorReader::new(&iso)).expect("open source");
    let reject = |kind| PipelineError::Io {
        path: "00001".to_owned(),
        source: std::io::Error::new(kind, "rejected"),
    };

    // The first two offers of the first chunk are rejected as bad data.
    let mut offers = Vec::new();
    let mut collected = Vec::new();
    src.stream_m2ts("00001", &mut |chunk, done, _| {
        offers.push(done);
        if offers.len() <= 2 {
            return Err(reject(std::io::ErrorKind::InvalidData));
        }
        collected.extend_from_slice(chunk);
        Ok(())
    })
    .expect("the third read is accepted");
    assert_eq!(collected, clip);
    assert_eq!(offers[0], offers[1]);
    assert_eq!(offers[1], offers[2]);

    // Any other failure ends the stream at once.
    let mut offers = 0;
    let error = src
        .stream_m2ts("00001", &mut |_, _, _| {
            offers += 1;
            Err(reject(std::io::ErrorKind::Other))
        })
        .unwrap_err();
    assert!(matches!(error, PipelineError::Io { .. }));
    assert_eq!(offers, 1);
}

#[test]
fn a_rejected_chunk_retries_a_transient_read_but_propagates_fatal_session_errors() {
    use std::cell::Cell;
    use uvrip_bdmv_mux::pipeline::{BdmvSource as _, PipelineError};
    use uvrip_transport::RecoveryError;

    struct FaultOnce<'a> {
        image: SliceSectorReader<'a>,
        next_error: &'a Cell<Option<UdfError>>,
    }

    impl SectorReader for FaultOnce<'_> {
        fn read_sector(&mut self, lba: u64) -> Result<[u8; SECTOR_SIZE], UdfError> {
            if let Some(error) = self.next_error.take() {
                return Err(error);
            }
            self.image.read_sector(lba)
        }

        fn sector_count(&self) -> Option<u64> {
            self.image.sector_count()
        }
    }

    let mut builder = Udf250Builder::new("REREAD_FAILURE");
    let clip = vec![42; 3 * SECTOR_SIZE];
    builder.add_file("BDMV/STREAM/00001.m2ts", clip.clone());
    let iso = flatten_udf_volume(&builder.build());
    let stream = |fault| {
        let next_error = Cell::new(None);
        let source = UdfBdmvSource::open(FaultOnce {
            image: SliceSectorReader::new(&iso),
            next_error: &next_error,
        })
        .unwrap();
        let mut pending = Some(fault);
        let mut accepted = Vec::new();
        source.stream_m2ts("00001", &mut |bytes, _, _| {
            if let Some(error) = pending.take() {
                next_error.set(Some(error));
                return Err(PipelineError::Io {
                    path: "00001".into(),
                    source: std::io::ErrorKind::InvalidData.into(),
                });
            }
            accepted.extend_from_slice(bytes);
            Ok(())
        })?;
        Ok(accepted)
    };
    let fatal = |error| UdfError::Transport {
        lba: 12,
        source: RecoveryError::Transport {
            error,
            stats: Box::default(),
        },
    };
    assert!(matches!(
        stream(fatal(TransportError::Cancelled)),
        Err(PipelineError::Cancelled)
    ));
    let failed = TransportError::Io("reopen failed".into());
    let Err(PipelineError::Io { source, .. }) = stream(fatal(failed.clone())) else {
        panic!("expected the failed reopen");
    };
    assert!(matches!(
        source.get_ref().and_then(|e| e.downcast_ref::<UdfError>()),
        Some(UdfError::Transport { source: RecoveryError::Transport { error, .. }, .. }) if error == &failed
    ));
    let recovered = stream(UdfError::SectorRead {
        lba: 12,
        reason: "temporary read error".into(),
    })
    .unwrap();
    assert_eq!(recovered, clip);
}

#[derive(Debug)]
struct TargetedFaultReader<'a> {
    inner: SliceSectorReader<'a>,
    fault_lba: u64,
    fault: Option<TransportError>,
    read_lbas: Vec<u64>,
}

impl SectorReader for TargetedFaultReader<'_> {
    fn read_sector(&mut self, lba: u64) -> Result<[u8; SECTOR_SIZE], UdfError> {
        use uvrip_transport::RecoveryError;
        self.read_lbas.push(lba);
        if lba == self.fault_lba {
            if let Some(error) = self.fault.clone() {
                return Err(UdfError::Transport {
                    lba,
                    source: RecoveryError::Transport {
                        error,
                        stats: Box::default(),
                    },
                });
            }
        }
        self.inner.read_sector(lba)
    }

    fn sector_count(&self) -> Option<u64> {
        self.inner.sector_count()
    }
}

#[test]
fn fatal_transport_errors_propagate_verbatim_across_vds_metadata_and_read_mpls() {
    // Regression: DriveLost(6) and Cancelled during Main VDS, FT=250 metadata,
    // and BdmvSource::read_mpls must never be masked by Reserve VDS / FT=251
    // failover or stringified into opaque PipelineError::Io.
    use uvrip_bdmv_mux::pipeline::{BdmvSource as _, PipelineError};
    use uvrip_transport::RecoveryError;

    let mut builder = Udf250Builder::new("FATAL_PROPAGATION");
    builder.add_file("BDMV/PLAYLIST/00800.mpls", b"MPLS0300_TEST".to_vec());
    let udf_vol = builder.build();
    let iso = flatten_udf_volume(&udf_vol);

    // 1. Main VDS read errors (DriveLost(6) and Cancelled) must propagate verbatim
    // without touching Reserve VDS or returning UdfError::VdsUnavailable.
    for expected in [TransportError::DriveLost(6), TransportError::Cancelled] {
        let reader = TargetedFaultReader {
            inner: SliceSectorReader::new(&iso),
            fault_lba: u64::from(MVDS_START_LBA),
            fault: Some(expected.clone()),
            read_lbas: Vec::new(),
        };
        let err = UdfVolume::open(reader).expect_err("Main VDS fatal transport must fail open");
        assert!(
            matches!(
                err,
                UdfError::Transport {
                    lba,
                    source: RecoveryError::Transport { ref error, .. },
                } if lba == u64::from(MVDS_START_LBA) && *error == expected
            ),
            "expected verbatim {expected:?}, got {err:?}"
        );
    }

    // 2. FT=250 metadata read errors (DriveLost(6) and Cancelled) must propagate
    // verbatim without falling over to FT=251 mirror.
    let meta_block_1 = u64::from(udf_vol.metadata_main_data_lba + 1);
    let mirror_block_1 = u64::from(udf_vol.metadata_mirror_data_lba + 1);
    for expected in [TransportError::DriveLost(6), TransportError::Cancelled] {
        let reader = TargetedFaultReader {
            inner: SliceSectorReader::new(&iso),
            fault_lba: meta_block_1,
            fault: Some(expected.clone()),
            read_lbas: Vec::new(),
        };
        let mut vol = UdfVolume::open(reader).expect("open succeeds on FSD block 0");
        let err = vol
            .read_file("BDMV/PLAYLIST/00800.mpls")
            .expect_err("FT=250 fatal transport must fail read_file");
        assert!(
            matches!(
                err,
                UdfError::Transport {
                    lba,
                    source: RecoveryError::Transport { ref error, .. },
                } if lba == meta_block_1 && *error == expected
            ),
            "expected verbatim {expected:?}, got {err:?}"
        );
        assert!(!vol.metadata_failover_used());
        assert!(
            !vol.reader().read_lbas.contains(&mirror_block_1),
            "mirror block {mirror_block_1} must not be read after fatal {expected:?}"
        );
    }

    // 3. UdfBdmvSource::read_mpls maps Cancelled -> PipelineError::Cancelled and
    // preserves structured UdfError::Transport(DriveLost(6)) inside PipelineError::Io.
    {
        let reader = TargetedFaultReader {
            inner: SliceSectorReader::new(&iso),
            fault_lba: meta_block_1,
            fault: Some(TransportError::Cancelled),
            read_lbas: Vec::new(),
        };
        let src = UdfBdmvSource::open(reader).expect("open source for cancel");
        assert!(matches!(
            src.read_mpls("00800.mpls"),
            Err(PipelineError::Cancelled)
        ));
    }
    {
        let reader = TargetedFaultReader {
            inner: SliceSectorReader::new(&iso),
            fault_lba: meta_block_1,
            fault: Some(TransportError::DriveLost(6)),
            read_lbas: Vec::new(),
        };
        let src = UdfBdmvSource::open(reader).expect("open source for DriveLost");
        let Err(PipelineError::Io { path, source }) = src.read_mpls("00800.mpls") else {
            panic!("expected structured PipelineError::Io for DriveLost(6)");
        };
        assert_eq!(path, "BDMV/PLAYLIST/00800.mpls");
        assert!(matches!(
            source.get_ref().and_then(|e| e.downcast_ref::<UdfError>()),
            Some(UdfError::Transport {
                source: RecoveryError::Transport {
                    error: TransportError::DriveLost(6),
                    ..
                },
                ..
            })
        ));
    }
}

#[test]
fn file_sector_reader_raw_device_default_chunk_cap_and_override_on_large_clip() {
    // Regression: raw device FileSectorReader::with_sector_count defaults to a safe
    // chunk cap (64 sectors = 128 KiB, well below 768 KiB) while preserving
    // with_max_chunk_sectors overrides and rejecting Linux char devices cleanly.
    use uvrip_bdmv_mux::pipeline::BdmvSource as _;
    use uvrip_udf::DEFAULT_RAW_DEVICE_MAX_CHUNK_SECTORS;

    static LARGE_COUNTER: AtomicU64 = AtomicU64::new(0);

    // 402 sectors = 823,296 bytes (> 768 KiB default stream chunk, exact multiple of 6144 B).
    let clip: Vec<u8> = (0..(402 * SECTOR_SIZE))
        .map(|i| ((i.wrapping_mul(19) ^ (i >> 5)) & 0xff) as u8)
        .collect();
    let mut builder = Udf250Builder::new("RAW_CAP_LARGE");
    builder.add_file("BDMV/STREAM/00001.m2ts", clip.clone());
    let vol = builder.build();
    let iso = flatten_udf_volume(&vol);
    let total_sectors = u64::from(vol.total_sectors);

    let id = LARGE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let iso_path = std::env::temp_dir().join(format!(
        "uvrip-udf-raw-cap-test-{}-{id}.iso",
        std::process::id()
    ));
    fs::write(&iso_path, &iso).expect("write temp large ISO");

    // Regular image file defaults to uncapped reads.
    let regular = FileSectorReader::open(&iso_path).expect("open regular ISO");
    assert_eq!(regular.max_chunk_sectors(), None);
    drop(regular);

    // Raw device constructor applies the safe default chunk cap and reads >768 KiB cleanly.
    let raw = FileSectorReader::with_sector_count(
        fs::File::open(&iso_path).expect("open raw handle"),
        total_sectors,
    );
    assert_eq!(
        raw.max_chunk_sectors(),
        Some(DEFAULT_RAW_DEVICE_MAX_CHUNK_SECTORS)
    );
    let src = UdfBdmvSource::open(raw).expect("open raw UdfBdmvSource");
    let mut streamed = Vec::new();
    src.stream_m2ts("00001", &mut |chunk, _, _| {
        streamed.extend_from_slice(chunk);
        Ok(())
    })
    .expect("stream >768 KiB clip with default raw cap");
    assert_eq!(streamed, clip);

    // Explicit override via with_max_chunk_sectors is preserved.
    let overridden = FileSectorReader::with_sector_count(
        fs::File::open(&iso_path).expect("open overridden raw handle"),
        total_sectors,
    )
    .with_max_chunk_sectors(128);
    assert_eq!(overridden.max_chunk_sectors(), Some(128));
    drop(overridden);

    let _ = fs::remove_file(&iso_path);

    // On Linux, opening a non-seekable character device fails cleanly with InvalidInput
    // instead of ESPIPE during later seeking, and wrapping a non-regular File sets the raw cap.
    #[cfg(target_os = "linux")]
    {
        let err = FileSectorReader::open("/dev/null").expect_err("char device must be rejected");
        assert!(matches!(
            err,
            UdfError::Io { source, .. } if source.kind() == std::io::ErrorKind::InvalidInput
        ));
        let non_reg =
            FileSectorReader::new(fs::File::open("/dev/zero").expect("open /dev/zero")).unwrap();
        assert_eq!(
            non_reg.max_chunk_sectors(),
            Some(DEFAULT_RAW_DEVICE_MAX_CHUNK_SECTORS)
        );
    }
}

#[test]
fn transport_sector_reader_from_transport_forwards_disc_sectors_for_clamping() {
    // Regression: TransportSectorReader::from_transport(..., Some(total)) must
    // forward total to RecoveringReader::with_disc_sectors so ECC block retries
    // near the end of the disc stay clamped within disc bounds.
    use uvrip_transport::PersistentRetry;

    struct BoundedRetryTransport {
        total_sectors: u64,
        fail_lba: u64,
        reads: Vec<(u64, u32)>,
    }

    impl OpticalReadTransport for BoundedRetryTransport {
        fn read_sectors(
            &mut self,
            lba: u64,
            sector_count: u32,
            _flags: ReadFlags,
        ) -> Result<RawReadOutcome, TransportError> {
            self.reads.push((lba, sector_count));
            assert!(
                lba + u64::from(sector_count) <= self.total_sectors,
                "RecoveringReader read past disc_sectors={} at {lba}+{sector_count}",
                self.total_sectors
            );
            // Fail single-sector reads at fail_lba so recovery reaches pass 2's whole-ECC-block
            // retry (`block_start = 96`), which clamps to `[96..100)` only when `disc_sectors` is set.
            if lba == self.fail_lba && sector_count == 1 {
                return Err(TransportError::Sense(SenseCode::UNRECOVERED_READ_ERROR));
            }
            let data = vec![0xA5u8; (sector_count as usize) * SECTOR_SIZE];
            Ok(RawReadOutcome {
                bytes_transferred: data.len(),
                data,
                csw_residual: 0,
            })
        }

        fn set_speed(&mut self, _preset: SpeedPreset) -> Result<(), TransportError> {
            Ok(())
        }

        fn displacement_seek(&mut self, _target_lba: u64) -> Result<(), TransportError> {
            Ok(())
        }

        fn reset_handle(&mut self) -> Result<(), TransportError> {
            Ok(())
        }

        fn verify_identity(&mut self) -> Result<bool, TransportError> {
            Ok(true)
        }
    }

    // 100 sectors with ecc_block_sectors = 32: LBA 98 sits inside block [96..128),
    // which must clamp to [96..100) (4 sectors) once disc_sectors = Some(100) is forwarded.
    let total_sectors = 100u64;
    let config = RecoveryConfig {
        chunk_sectors: 16,
        ecc_block_sectors: 32,
        max_retries: 2,
        persistent: Some(PersistentRetry {
            max_passes: 4,
            spot_budget: std::time::Duration::from_secs(5),
            session_budget: std::time::Duration::from_secs(5),
            far_read_sectors: 8,
            far_read_distance_sectors: 64,
            rest: std::time::Duration::ZERO,
            reopen_after_passes: 10,
            max_reopens: 0,
            slow_stretch_sectors: 0,
        }),
        ..RecoveryConfig::default()
    };

    let mut reader = TransportSectorReader::from_transport(
        BoundedRetryTransport {
            total_sectors,
            fail_lba: 98,
            reads: Vec::new(),
        },
        NoopIntegrityVerifier,
        config,
        Some(total_sectors),
    );
    let sector = reader
        .read_sector(98)
        .expect("clamped ECC block retry should recover LBA 98 within disc bounds");
    assert_eq!(sector, [0xA5u8; SECTOR_SIZE]);
    assert!(
        reader
            .inner()
            .transport()
            .reads
            .iter()
            .any(|&(lba, count)| lba == 96 && count == 4),
        "expected clamped ECC retry read at 96+4, saw {:?}",
        reader.inner().transport().reads
    );
}

#[test]
fn stream_m2ts_with_reread_supports_seek_away_cancel_and_stop() {
    // Regression: UdfBdmvSource::stream_m2ts_with_reread performs seek-away reads
    // before re-reading a rejected chunk, propagates cancellation returned from
    // on_reread immediately, and stops cleanly on ChunkRereadAction::Stop.
    use uvrip_bdmv_mux::pipeline::PipelineError;
    use uvrip_transport::ReadProfile;
    use uvrip_udf::ChunkRereadAction;

    // 48 sectors = 98,304 bytes = 16 AACS units.
    let clip: Vec<u8> = (0..(48 * SECTOR_SIZE))
        .map(|i| ((i.wrapping_mul(13) ^ (i >> 4)) & 0xff) as u8)
        .collect();
    let mut builder = Udf250Builder::new("REREAD_SEEK_AWAY");
    builder.add_file("BDMV/STREAM/00001.m2ts", clip.clone());
    let vol = builder.build();
    let iso = flatten_udf_volume(&vol);

    let reader = TransportSectorReader::from_transport(
        RecordingTransport {
            iso,
            requests: Vec::new(),
        },
        NoopIntegrityVerifier,
        ReadProfile::COMPACT.recovery_config(),
        Some(u64::from(vol.total_sectors)),
    );
    let mut src = UdfBdmvSource::open(reader)
        .expect("open UDF")
        .with_read_profile(ReadProfile::COMPACT);
    src.volume_mut()
        .reader_mut()
        .inner_mut()
        .transport_mut()
        .requests
        .clear();

    // Case 1: Reject the first chunk once, request seek-away to byte offset 32*2048 (16 KiB).
    let mut rejected_once = false;
    let mut seen_reread_args = Vec::new();
    let mut collected = Vec::new();
    src.stream_m2ts_with_reread(
        "00001",
        &mut |chunk, _, _| {
            if !rejected_once {
                rejected_once = true;
                return Err(PipelineError::Io {
                    path: "00001".to_owned(),
                    source: std::io::Error::new(std::io::ErrorKind::InvalidData, "bad unit"),
                });
            }
            collected.extend_from_slice(chunk);
            Ok(())
        },
        &mut |_err, attempt, start, total| {
            seen_reread_args.push((attempt, start, total));
            Ok(ChunkRereadAction::Retry {
                seek_away: Some((32 * SECTOR_SIZE as u64, 8 * SECTOR_SIZE)),
            })
        },
    )
    .expect("seek-away reread succeeds");
    assert_eq!(collected, clip);
    assert_eq!(seen_reread_args, vec![(0, 0, clip.len() as u64)]);
    let reqs = &src
        .volume_mut()
        .reader_mut()
        .inner_mut()
        .transport_mut()
        .requests;
    // Skip single-sector UDF metadata reads (path resolution / ICB load) to inspect
    // the exact clip read -> seek-away read -> rejected-chunk reread sequence.
    let first_clip_idx = reqs
        .iter()
        .position(|&(_, count)| count == 16)
        .expect("initial 16-sector clip read recorded");
    let clip_lba = reqs[first_clip_idx].0;
    assert_eq!(reqs[first_clip_idx + 1], (clip_lba + 32, 8));
    // 16 sectors (32,768 B) emits 5 aligned AACS units = 30,720 B = 15 sectors.
    assert_eq!(reqs[first_clip_idx + 2], (clip_lba, 15));

    // Case 2: on_reread returning Err(PipelineError::Cancelled) stops immediately.
    let mut calls = 0;
    let err = src
        .stream_m2ts_with_reread(
            "00001",
            &mut |_, _, _| {
                calls += 1;
                Err(PipelineError::Io {
                    path: "00001".to_owned(),
                    source: std::io::Error::new(std::io::ErrorKind::InvalidData, "bad unit"),
                })
            },
            &mut |_, _, _, _| Err(PipelineError::Cancelled),
        )
        .expect_err("cancel from on_reread must propagate");
    assert!(matches!(err, PipelineError::Cancelled));
    assert_eq!(calls, 1);

    // Case 3: ChunkRereadAction::Stop returns the consumer's error with zero retries.
    let mut stop_calls = 0;
    let err = src
        .stream_m2ts_with_reread(
            "00001",
            &mut |_, _, _| {
                stop_calls += 1;
                Err(PipelineError::Io {
                    path: "00001".to_owned(),
                    source: std::io::Error::new(std::io::ErrorKind::InvalidData, "stop now"),
                })
            },
            &mut |_, _, _, _| Ok(ChunkRereadAction::Stop),
        )
        .expect_err("Stop must propagate consumer error");
    assert!(matches!(err, PipelineError::Io { .. }));
    assert_eq!(stop_calls, 1);
}
