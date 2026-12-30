use std::sync::atomic::{AtomicU64, Ordering};

use uvrip_bdmv_mux::mpls::{CONNECTION_NON_SEAMLESS, CONNECTION_SEAMLESS, SUB_PATH_TYPE_DV_EL};
use uvrip_bdmv_mux::pipeline::CODING_HEVC;
use uvrip_domain::TrackSelectionPolicy;
use uvrip_playlist::{
    encode_index_bdmv, encode_movie_object_bdmv, BdmvVersion, HdmvCommand, IndexBdmv,
    IndexObjectRef, IndexTitleEntry, MovieObject, MovieObjectBdmv,
};
use uvrip_testgen::bdmv::{
    encode_mpls, MplsSpec, PlayItemSpec, StnStream, SubPathSpec, SubPlayItemSpec,
};
use uvrip_transport::{
    DriveLeaseRegistry, FilesystemSpace, LeaseKind, PublicationMode, RipCoordinator, SpaceLedger,
    StorageReservationTracker,
};

use super::bdmt::decode_xml_bytes;
use super::storage::{
    output_bytes_needed, same_volume_peak_bytes, scratch_bytes_needed, RipStorageConfig,
};
use super::*;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "uvrip-local-backend-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn build_two_clip_mpls(clip_a: &str, clip_b: &str) -> Vec<u8> {
    encode_mpls(&MplsSpec {
        play_items: vec![
            PlayItemSpec {
                clip_name: clip_a.to_owned(),
                connection_condition: CONNECTION_NON_SEAMLESS,
                in_time: 90_000,
                out_time: 180_000,
                video_streams: vec![StnStream {
                    pid: 0x1011,
                    coding_type: CODING_HEVC,
                    lang: *b"und",
                }],
                audio_streams: Vec::new(),
                pg_streams: Vec::new(),
            },
            PlayItemSpec {
                clip_name: clip_b.to_owned(),
                connection_condition: CONNECTION_SEAMLESS,
                in_time: 45_000,
                out_time: 135_000,
                video_streams: vec![StnStream {
                    pid: 0x1011,
                    coding_type: CODING_HEVC,
                    lang: *b"und",
                }],
                audio_streams: Vec::new(),
                pg_streams: Vec::new(),
            },
        ],
        sub_paths: Vec::new(),
    })
}

fn write_screen_pass_twin_dir(root: &Path) {
    fs::create_dir_all(root.join("BDMV/PLAYLIST")).expect("create PLAYLIST");
    fs::create_dir_all(root.join("BDMV/STREAM")).expect("create STREAM");
    fs::write(
        root.join("BDMV/PLAYLIST/00100.mpls"),
        build_two_clip_mpls("00001", "00002"),
    )
    .expect("write 00100.mpls");
    fs::write(
        root.join("BDMV/PLAYLIST/00200.mpls"),
        build_two_clip_mpls("00002", "00001"),
    )
    .expect("write 00200.mpls");
    fs::write(root.join("BDMV/STREAM/00001.m2ts"), vec![0u8; 192 * 10]).expect("write 00001");
    fs::write(root.join("BDMV/STREAM/00002.m2ts"), vec![0u8; 192 * 10]).expect("write 00002");
}

fn add_feature_playlist(root: &Path) {
    let feature = encode_mpls(&MplsSpec {
        play_items: vec![PlayItemSpec {
            clip_name: "00003".into(),
            connection_condition: CONNECTION_NON_SEAMLESS,
            in_time: 0,
            out_time: 6_943 * 45_000,
            video_streams: vec![StnStream {
                pid: 0x1011,
                coding_type: CODING_HEVC,
                lang: *b"und",
            }],
            audio_streams: vec![],
            pg_streams: vec![],
        }],
        sub_paths: vec![],
    });
    fs::write(root.join("BDMV/PLAYLIST/00800.mpls"), feature).unwrap();
    fs::write(root.join("BDMV/STREAM/00003.m2ts"), vec![0; 192 * 40]).unwrap();
}

fn write_dv_el_twin_dir(root: &Path) {
    write_screen_pass_twin_dir(root);
    fs::write(root.join("BDMV/STREAM/00011.m2ts"), vec![0u8; 192 * 10]).expect("write 00011");
    let dv_mpls = encode_mpls(&MplsSpec {
        play_items: vec![
            PlayItemSpec {
                clip_name: "00001".to_owned(),
                connection_condition: CONNECTION_NON_SEAMLESS,
                in_time: 90_000,
                out_time: 180_000,
                video_streams: vec![StnStream {
                    pid: 0x1011,
                    coding_type: CODING_HEVC,
                    lang: *b"und",
                }],
                audio_streams: Vec::new(),
                pg_streams: Vec::new(),
            },
            PlayItemSpec {
                clip_name: "00002".to_owned(),
                connection_condition: CONNECTION_SEAMLESS,
                in_time: 45_000,
                out_time: 135_000,
                video_streams: vec![StnStream {
                    pid: 0x1011,
                    coding_type: CODING_HEVC,
                    lang: *b"und",
                }],
                audio_streams: Vec::new(),
                pg_streams: Vec::new(),
            },
        ],
        sub_paths: vec![SubPathSpec {
            sub_path_type: SUB_PATH_TYPE_DV_EL,
            is_repeat: false,
            sub_play_items: vec![SubPlayItemSpec {
                clip_name: "00011".to_owned(),
                connection_condition: CONNECTION_NON_SEAMLESS,
                in_time: 90_000,
                out_time: 180_000,
                sync_play_item_id: 0,
                sync_start_pts: 90_000,
            }],
        }],
    });
    fs::write(root.join("BDMV/PLAYLIST/00100.mpls"), dv_mpls).expect("write dv mpls");
}

#[test]
fn scan_fails_closed_on_unresolved_twins_and_selects_hdmv_and_bdj_verified_playlist() {
    // Regression: ensures LocalBdmvBackend wires uvrip-playlist resolution
    // (fail-closed on Screen Pass permutations, resolved via HDMV VM or static BD-J manifest).
    let dir = TempDir::new("playlist-resolve");
    write_screen_pass_twin_dir(dir.path());

    let backend = LocalBdmvBackend::default();
    let cancel = CancelToken::new();
    let mut noop_progress = |_frame: ProgressFrame| Ok(());

    // Without navigation hints, identical-segment permutations ("1,2" vs "2,1") must fail closed.
    let ambiguous_titles = backend
        .scan(
            dir.path().to_str().expect("utf-8"),
            &ScanOptions::default(),
            &cancel,
            &mut noop_progress,
        )
        .expect("scan twin playlists");
    assert_eq!(ambiguous_titles.len(), 2);
    assert_eq!(ambiguous_titles[0].segment_map, "1,2");
    assert_eq!(ambiguous_titles[1].segment_map, "2,1");
    assert!(
        ambiguous_titles.iter().all(|t| !t.selected),
        "ambiguous Screen Pass twins must not auto-select a decoy"
    );

    // Adding a static BD-J manifest pointing to 00200.mpls resolves selection cleanly.
    fs::create_dir_all(dir.path().join("BDMV/JAR/00001")).expect("create JAR");
    fs::write(
        dir.path().join("BDMV/JAR/00001/dcx.xml"),
        "<disc><mainPlaylist>00200.mpls</mainPlaylist></disc>",
    )
    .expect("write dcx.xml");
    let bdj_titles = backend
        .scan(
            dir.path().to_str().expect("utf-8"),
            &ScanOptions::default(),
            &cancel,
            &mut noop_progress,
        )
        .expect("scan with BD-J manifest");
    assert!(!bdj_titles[0].selected);
    assert!(
        bdj_titles[1].selected,
        "00200.mpls declared in dcx.xml must be marked selected"
    );

    // Adding HDMV index.bdmv + MovieObject.bdmv selecting 00100.mpls takes Stage 2 priority.
    let index = IndexBdmv {
        version: BdmvVersion::V0200,
        first_playback: IndexObjectRef::hdmv(0),
        top_menu: IndexObjectRef::hdmv(0),
        titles: vec![IndexTitleEntry {
            access_type: 0,
            target: IndexObjectRef::hdmv(0),
        }],
    };
    let mobj = MovieObjectBdmv {
        version: BdmvVersion::V0200,
        objects: vec![MovieObject {
            resume_intention: false,
            menu_call_mask: false,
            title_search_mask: false,
            commands: vec![HdmvCommand::play_pl(100)],
        }],
    };
    fs::write(
        dir.path().join("BDMV/index.bdmv"),
        encode_index_bdmv(&index).expect("encode index.bdmv"),
    )
    .expect("write index.bdmv");
    fs::write(
        dir.path().join("BDMV/MovieObject.bdmv"),
        encode_movie_object_bdmv(&mobj).expect("encode MovieObject.bdmv"),
    )
    .expect("write MovieObject.bdmv");

    let hdmv_titles = backend
        .scan(
            dir.path().join("BDMV").to_str().expect("utf-8"),
            &ScanOptions::default(),
            &cancel,
            &mut noop_progress,
        )
        .expect("scan via BDMV subdir with HDMV VM");
    assert!(
        hdmv_titles[0].selected,
        "HDMV VM PlayPL(100) must select 00100.mpls"
    );
    assert!(!hdmv_titles[1].selected);

    // FirstPlayback can point only to an intro, before a BD-J menu takes over.
    add_feature_playlist(dir.path());
    let with_feature = backend
        .scan(
            dir.path().to_str().unwrap(),
            &ScanOptions::default(),
            &cancel,
            &mut noop_progress,
        )
        .unwrap();
    assert_eq!(with_feature.len(), 3);
    assert_eq!(
        with_feature
            .iter()
            .filter(|t| t.selected)
            .map(|t| t.playlist.as_str())
            .collect::<Vec<_>>(),
        ["00800.mpls"]
    );
}

#[test]
fn scanned_rip_preflight_reads_only_the_chosen_playlist_and_rechecks_size() {
    struct SelectedOnly(DirBdmvCatalog);
    impl BdmvSource for SelectedOnly {
        fn read_mpls(&self, name: &str) -> Result<Vec<u8>, PipelineError> {
            assert_eq!(name, "00200.mpls");
            self.0.read_mpls(name)
        }
        fn read_clpi(&self, _: &str) -> Result<Vec<u8>, PipelineError> {
            panic!("unexpected clip lookup")
        }
        fn read_m2ts(&self, _: &str) -> Result<Vec<u8>, PipelineError> {
            panic!("unexpected stream read")
        }
    }
    impl BdmvCatalogSource for SelectedOnly {
        fn disc_label(&self) -> String {
            self.0.disc_label()
        }
        fn list_playlists(&self) -> Result<Vec<String>, EngineError> {
            panic!("rip enumerated the catalog a second time")
        }
        fn m2ts_size(&self, name: &str) -> Option<u64> {
            self.0.m2ts_size(name)
        }
        fn disc_files(&self) -> Vec<(String, u64)> {
            panic!("rip walked the disc")
        }
    }

    let disc = TempDir::new("selected-only");
    write_screen_pass_twin_dir(disc.path());
    let source = DirBdmvCatalog::open(disc.path()).unwrap();
    let cancel = CancelToken::new();
    let scan = scan_bound_source(&source, &cancel, &mut |_| Ok(())).unwrap();
    let selected = scan
        .titles
        .iter()
        .find(|t| t.playlist == "00200.mpls")
        .unwrap();
    let request = RipRequest {
        device: disc.path().to_string_lossy().into_owned(),
        title_index: selected.index,
        output_dir: disc.path().join("out"),
        keydb: None,
        playlist: Some(selected.playlist.clone()),
        expected_selection: Some(scan.selection_ids[&selected.index].clone()),
        track_policy: TrackSelectionPolicy::default(),
        audio_pids: None,
        subtitle_pids: None,
    };
    fs::write(
        disc.path().join("BDMV/STREAM/00001.m2ts"),
        vec![0; 192 * 11],
    )
    .unwrap();
    let (title, scratch) = select_rip_title(&SelectedOnly(source), &request, &cancel).unwrap();
    assert_eq!(title.index, 1);
    assert_eq!(title.segment_map, "2,1");
    assert_eq!(title.size_bytes, selected.size_bytes + 192);
    assert_eq!(scratch, 0);
}

#[test]
fn rip_enforces_drive_lease_and_unlinks_partial_on_mux_error() {
    // Regression: verifies RipCoordinator DriveLeaseRegistry prevents concurrent
    // conflicts (exit 10 DriveBusy) and PartialFileGuard cleans .mkv.partial on mux failure.
    let disc = TempDir::new("lease-and-cleanup");
    let out = TempDir::new("lease-out");
    write_screen_pass_twin_dir(disc.path());

    let leases = DriveLeaseRegistry::new();
    let backend = LocalBdmvBackend::with_coordinator(RipCoordinator::new(leases.clone()));
    let drive_key = canonical_drive_key(&disc.path().join("BDMV"));

    let request = RipRequest {
        device: disc.path().to_string_lossy().into_owned(),
        title_index: 0,
        output_dir: out.path().to_path_buf(),
        keydb: None,
        playlist: None,
        expected_selection: None,
        track_policy: TrackSelectionPolicy::default(),
        audio_pids: None,
        subtitle_pids: None,
    };
    let cancel = CancelToken::new();
    let mut noop_progress = |_frame: ProgressFrame| Ok(());

    // 1. Hold an exclusive flash lease -> rip must fail fast with DriveBusy.
    let flash_guard = leases
        .acquire(drive_key, LeaseKind::ExclusiveFlash)
        .expect("acquire flash lease");
    let busy_err = backend
        .rip(&request, &cancel, &mut noop_progress)
        .expect_err("rip must fail while drive is leased");
    assert!(
        matches!(busy_err, EngineError::DriveBusy(_)),
        "expected DriveBusy, got {busy_err:?}"
    );
    drop(flash_guard);

    // 2. With lease free, corrupt/empty-payload M2TS fails during mux and leaves zero .partial files.
    let mux_err = backend
        .rip(&request, &cancel, &mut noop_progress)
        .expect_err("zero-filled M2TS must fail demux/mux");
    assert!(
        matches!(
            mux_err,
            EngineError::ReadError(_) | EngineError::MuxError(_)
        ),
        "unexpected error variant: {mux_err:?}"
    );
    let remaining: Vec<_> = fs::read_dir(out.path()).expect("read out dir").collect();
    assert_eq!(
        remaining.len(),
        0,
        "PartialFileGuard must unlink title_00.mkv.partial on mux error"
    );
}

#[test]
fn rip_capacity_preflight_allows_non_el_1x_without_requiring_scratch_space() {
    let disc = TempDir::new("cap-disc");
    write_screen_pass_twin_dir(disc.path());
    let catalog = DirBdmvCatalog::open(disc.path()).expect("open catalog");
    // Main-only title 00100.mpls: 00001.m2ts (1920 B) + 00002.m2ts (1920 B) = 3840 B,
    // with 0 B scratch needed under streaming bdmv-mux.
    let headroom = 4_096u64;

    let out_dir = TempDir::new("cap-out");
    let nonexistent_out = out_dir.path().join("nested_missing");
    let scratch_dir = TempDir::new("cap-scratch");
    let ledger_dir = TempDir::new("cap-ledger");
    let request = RipRequest {
        device: disc.path().to_string_lossy().into_owned(),
        title_index: 0,
        output_dir: nonexistent_out.clone(),
        keydb: None,
        playlist: None,
        expected_selection: None,
        track_policy: TrackSelectionPolicy::default(),
        audio_pids: None,
        subtitle_pids: None,
    };
    let cancel = CancelToken::new();
    let mut noop = |_frame: ProgressFrame| Ok(());
    let coordinator = RipCoordinator::with_config(
        DriveLeaseRegistry::new(),
        2,
        StorageReservationTracker::with_headroom(headroom),
    );

    // Non-EL streaming needs 1x (3840 B) + headroom (4096 B) = 7936 B:
    // 7000 B must reject BEFORE creating nested_missing, while 10000 B passes preflight
    // even when a tiny separate scratch dir only has 1000 B free.
    let non_el_tight = RipStorageConfig {
        scratch_dir: Some(&nonexistent_out),
        ledger: SpaceLedger::in_dir(ledger_dir.path()),
        output_override: Some(FilesystemSpace {
            mount_key: "out-fs".to_owned(),
            available_bytes: 7_000,
        }),
        scratch_override: Some(FilesystemSpace {
            mount_key: "out-fs".to_owned(),
            available_bytes: 7_000,
        }),
        publication_override: Some(PublicationMode::AtomicZeroCopy),
    };
    let tight_err = rip_bdmv_source_with_storage(
        &catalog,
        DriveKey::GenericPath("disc".to_owned()),
        &request,
        &coordinator,
        &non_el_tight,
        &cancel,
        &mut noop,
    )
    .expect_err("7000 B cannot satisfy 3840 + 4096 B");
    assert!(
        matches!(tight_err, EngineError::InsufficientSpace(_)),
        "expected InsufficientSpace, got {tight_err:?}"
    );
    assert!(
        !nonexistent_out.exists(),
        "preflight rejection must not create output directory"
    );

    let non_el_ok = RipStorageConfig {
        scratch_dir: Some(scratch_dir.path()),
        ledger: SpaceLedger::in_dir(ledger_dir.path()),
        output_override: Some(FilesystemSpace {
            mount_key: "out-fs".to_owned(),
            available_bytes: 10_000,
        }),
        scratch_override: Some(FilesystemSpace {
            mount_key: "tiny-scratch".to_owned(),
            available_bytes: 1_000,
        }),
        publication_override: Some(PublicationMode::AtomicZeroCopy),
    };
    let mux_err = rip_bdmv_source_with_storage(
        &catalog,
        DriveKey::GenericPath("disc".to_owned()),
        &request,
        &coordinator,
        &non_el_ok,
        &cancel,
        &mut noop,
    )
    .expect_err("zeroed stream should fail later in mux, not in storage preflight");
    assert!(
        !matches!(mux_err, EngineError::InsufficientSpace(_)),
        "non-EL streaming must not require space on unused scratch mount, got {mux_err:?}"
    );
    assert_eq!(coordinator.storage().total_reserved_bytes(), 0);
}

#[test]
fn rip_capacity_preflight_rejects_same_volume_low_space_and_accepts_separate_volumes() {
    let headroom = 4_096u64;
    let out_dir = TempDir::new("cap-dv-out");
    let scratch_dir = TempDir::new("cap-dv-scratch");
    let ledger_dir = TempDir::new("cap-dv-ledger");
    let cancel = CancelToken::new();
    let mut noop = |_frame: ProgressFrame| Ok(());
    let coordinator = RipCoordinator::with_config(
        DriveLeaseRegistry::new(),
        2,
        StorageReservationTracker::with_headroom(headroom),
    );

    // Out-of-mux DV EL SubPath (1920 B -> total 5760 B, scratch 1920 B).
    // Shared volume needs 5760 + 1920 + 4096 = 11776 B:
    // 10000 B must reject with "shared volume"; separate volumes (10000 out / 7000 scratch) pass!
    let dv_disc = TempDir::new("cap-dv-el-disc");
    write_dv_el_twin_dir(dv_disc.path());
    let dv_catalog = DirBdmvCatalog::open(dv_disc.path()).expect("open dv catalog");
    let dv_out = out_dir.path().join("dv_nested_missing");
    let dv_req = RipRequest {
        device: dv_disc.path().to_string_lossy().into_owned(),
        title_index: 0,
        output_dir: dv_out.clone(),
        keydb: None,
        playlist: None,
        expected_selection: None,
        track_policy: TrackSelectionPolicy::default(),
        audio_pids: None,
        subtitle_pids: None,
    };
    let same_vol_tight = RipStorageConfig {
        scratch_dir: Some(&dv_out),
        ledger: SpaceLedger::in_dir(ledger_dir.path()),
        output_override: Some(FilesystemSpace {
            mount_key: "same-fs".to_owned(),
            available_bytes: 10_000,
        }),
        scratch_override: Some(FilesystemSpace {
            mount_key: "same-fs".to_owned(),
            available_bytes: 10_000,
        }),
        publication_override: Some(PublicationMode::AtomicZeroCopy),
    };
    let err = rip_bdmv_source_with_storage(
        &dv_catalog,
        DriveKey::GenericPath("dv-disc".to_owned()),
        &dv_req,
        &coordinator,
        &same_vol_tight,
        &cancel,
        &mut noop,
    )
    .expect_err("tight same-volume DV EL rip must reject with InsufficientSpace");
    match &err {
        EngineError::InsufficientSpace(msg) => {
            assert!(msg.contains("shared volume"), "msg={msg}");
            assert!(msg.contains("10000 B"), "msg={msg}");
        }
        other => panic!("expected InsufficientSpace, got {other:?}"),
    }
    assert_eq!(err.exit_code(), 40);
    assert_eq!(err.error_code(), "insufficient_space");
    assert!(
        !dv_out.exists(),
        "must not create output directory on reject"
    );

    // 2. Separate volumes for DV EL: output needs 5760 + 4096 = 9856 B (fits in 10000 B)
    //    and scratch needs 1920 + 4096 = 6016 B (fits in 7000 B) -> preflight passes!
    let separate_ok = RipStorageConfig {
        scratch_dir: Some(scratch_dir.path()),
        ledger: SpaceLedger::in_dir(ledger_dir.path()),
        output_override: Some(FilesystemSpace {
            mount_key: "out-fs".to_owned(),
            available_bytes: 10_000,
        }),
        scratch_override: Some(FilesystemSpace {
            mount_key: "scratch-fs".to_owned(),
            available_bytes: 7_000,
        }),
        publication_override: Some(PublicationMode::AtomicZeroCopy),
    };
    let mux_err = rip_bdmv_source_with_storage(
        &dv_catalog,
        DriveKey::GenericPath("dv-disc".to_owned()),
        &dv_req,
        &coordinator,
        &separate_ok,
        &cancel,
        &mut noop,
    )
    .expect_err("zeroed stream should fail later in mux, not in storage preflight");
    assert!(
        !matches!(mux_err, EngineError::InsufficientSpace(_)),
        "separate volumes should pass storage preflight, got {mux_err:?}"
    );
    assert_eq!(coordinator.storage().total_reserved_bytes(), 0);
}

#[test]
fn rip_capacity_preflight_rejects_tight_scratch_volume_and_copy_fallback_extra_headroom() {
    let disc = TempDir::new("cap-scratch-disc");
    write_dv_el_twin_dir(disc.path());
    let catalog = DirBdmvCatalog::open(disc.path()).expect("open catalog");
    let title_bytes = 3_840u64;
    let el_bytes = 1_920u64;
    let headroom = 4_096u64;

    let out_dir = TempDir::new("cap-scratch-out");
    let scratch_dir = TempDir::new("cap-scratch-dir");
    let ledger_dir = TempDir::new("cap-scratch-ledger");
    let request = RipRequest {
        device: disc.path().to_string_lossy().into_owned(),
        title_index: 0,
        output_dir: out_dir.path().to_path_buf(),
        keydb: None,
        playlist: None,
        expected_selection: None,
        track_policy: TrackSelectionPolicy::default(),
        audio_pids: None,
        subtitle_pids: None,
    };
    let coordinator = RipCoordinator::with_config(
        DriveLeaseRegistry::new(),
        2,
        StorageReservationTracker::with_headroom(headroom),
    );
    let cancel = CancelToken::new();
    let mut noop = |_frame: ProgressFrame| Ok(());

    // EL scratch needs 1920 + 4096 = 6016 B -> 5000 B free on scratch must fail.
    let scratch_tight = RipStorageConfig {
        scratch_dir: Some(scratch_dir.path()),
        ledger: SpaceLedger::in_dir(ledger_dir.path()),
        output_override: Some(FilesystemSpace {
            mount_key: "out-fs".to_owned(),
            available_bytes: 50_000,
        }),
        scratch_override: Some(FilesystemSpace {
            mount_key: "scratch-fs".to_owned(),
            available_bytes: 5_000,
        }),
        publication_override: Some(PublicationMode::AtomicZeroCopy),
    };
    let scratch_err = rip_bdmv_source_with_storage(
        &catalog,
        DriveKey::GenericPath("disc".to_owned()),
        &request,
        &coordinator,
        &scratch_tight,
        &cancel,
        &mut noop,
    )
    .expect_err("tight scratch volume must reject");
    match scratch_err {
        EngineError::InsufficientSpace(msg) => {
            assert!(msg.contains("scratch directory"), "msg={msg}");
        }
        other => panic!("expected InsufficientSpace on scratch, got {other:?}"),
    }

    assert_eq!(
        output_bytes_needed(title_bytes, PublicationMode::CreateNewCopyFallback),
        7_680
    );
    assert_eq!(scratch_bytes_needed(el_bytes, false), 0);
    assert_eq!(scratch_bytes_needed(el_bytes, true), 1_920);
    assert_eq!(
        same_volume_peak_bytes(title_bytes, 0, PublicationMode::CreateNewCopyFallback),
        7_680
    );
    assert_eq!(
        same_volume_peak_bytes(title_bytes, el_bytes, PublicationMode::AtomicZeroCopy),
        5_760
    );
    let copy_fallback_tight = RipStorageConfig {
        scratch_dir: None,
        ledger: SpaceLedger::in_dir(ledger_dir.path()),
        output_override: Some(FilesystemSpace {
            mount_key: "out-fs".to_owned(),
            available_bytes: 12_000,
        }),
        scratch_override: None,
        publication_override: Some(PublicationMode::CreateNewCopyFallback),
    };
    // Total DV title_bytes = 5760 -> copy fallback requires 2*5760 + 4096 = 15616 B > 12000 B.
    let copy_err = rip_bdmv_source_with_storage(
        &catalog,
        DriveKey::GenericPath("disc".to_owned()),
        &request,
        &coordinator,
        &copy_fallback_tight,
        &cancel,
        &mut noop,
    )
    .expect_err("copy-fallback extra space requirement must be rejected");
    match copy_err {
        EngineError::InsufficientSpace(msg) => {
            assert!(msg.contains("safe no-clobber copy"), "msg={msg}");
        }
        other => panic!("expected InsufficientSpace for copy fallback, got {other:?}"),
    }
}

#[test]
fn scan_skips_corrupt_decoy_mpls_while_failing_when_all_mpls_are_corrupt() {
    let dir = TempDir::new("corrupt-mpls");
    write_screen_pass_twin_dir(dir.path());
    // Add a truncated/corrupt playlist 00999.mpls alongside valid 00100.mpls & 00200.mpls.
    fs::write(dir.path().join("BDMV/PLAYLIST/00999.mpls"), b"BAD_MPLS").expect("write bad mpls");

    let backend = LocalBdmvBackend::default();
    let cancel = CancelToken::new();
    let mut noop = |_frame: ProgressFrame| Ok(());
    let titles = backend
        .scan(
            dir.path().to_str().expect("utf-8"),
            &ScanOptions::default(),
            &cancel,
            &mut noop,
        )
        .expect("scan must skip corrupt 00999.mpls and return valid playlists");
    assert_eq!(titles.len(), 2);
    assert_eq!(titles[0].playlist, "00100.mpls");
    assert_eq!(titles[1].playlist, "00200.mpls");

    // Remove valid playlists so only corrupt 00999.mpls remains -> must fail with ReadError.
    fs::remove_file(dir.path().join("BDMV/PLAYLIST/00100.mpls")).unwrap();
    fs::remove_file(dir.path().join("BDMV/PLAYLIST/00200.mpls")).unwrap();
    let err = backend
        .scan(
            dir.path().to_str().expect("utf-8"),
            &ScanOptions::default(),
            &cancel,
            &mut noop,
        )
        .expect_err("disc with only corrupt playlists must error");
    assert!(matches!(err, EngineError::ReadError(_)));
}

#[test]
fn udf_catalog_reads_non_english_utf16le_bdmt_xml_metadata() {
    let dir = TempDir::new("udf-bdmt-utf16");
    let iso_path = dir.path().join("disc.iso");
    let xml = "<disclib><di:title><di:name>Spirited Away (UTF-16)</di:name></di:title></disclib>";
    let mut utf16 = vec![0xFFu8, 0xFE];
    for unit in xml.encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }

    let mut builder = uvrip_testgen::udf250::Udf250Builder::new("BDROM");
    builder.add_file(
        "BDMV/PLAYLIST/00100.mpls",
        build_two_clip_mpls("00001", "00002"),
    );
    builder.add_file("BDMV/META/DL/bdmt_jpn.xml", utf16);
    builder.add_file("BDMV/STREAM/00001.m2ts", vec![0u8; 192 * 4]);
    builder.add_file("BDMV/STREAM/00002.m2ts", vec![0u8; 192 * 4]);
    let vol = builder.build();
    let mut iso = vec![0u8; (vol.total_sectors as usize) * uvrip_testgen::udf250::SECTOR_SIZE];
    for (&lba, sector) in &vol.sectors {
        let start = (lba as usize) * uvrip_testgen::udf250::SECTOR_SIZE;
        iso[start..start + uvrip_testgen::udf250::SECTOR_SIZE].copy_from_slice(sector);
    }
    fs::write(&iso_path, &iso).expect("write udf iso");

    let backend = LocalBdmvBackend::default();
    let cancel = CancelToken::new();
    let mut noop = |_frame: ProgressFrame| Ok(());
    let output = backend
        .scan_with_metadata(
            iso_path.to_str().expect("utf-8"),
            &ScanOptions::default(),
            &cancel,
            &mut noop,
        )
        .expect("scan udf with UTF-16 bdmt_jpn.xml");
    assert_eq!(output.disc_name.as_deref(), Some("Spirited Away (UTF-16)"));
}

#[test]
fn bdmt_xml_extracts_disc_name_and_maps_toc_titles_to_playlists() {
    // Regression: prevents Windows drive-root BDMV scans from falling back to "BDMV_DISC"
    // when BDMV/META/DL/bdmt_eng.xml provides real disc and TOC title names.
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<disclib xmlns="urn:BDA:bdmv;disclib" xmlns:di="urn:BDA:bdmv;discinfo">
  <di:discinfo>
    <di:title>
      <di:name>Dune: Part Two &amp; Extras</di:name>
    </di:title>
    <di:tableOfContents>
      <di:titleName titleNumber="1">Theatrical Feature</di:titleName>
      <di:titleName titleNumber="2">Director&#39;s Featurette</di:titleName>
    </di:tableOfContents>
  </di:discinfo>
</disclib>"#;

    let parsed = parse_bdmt_xml(xml);
    assert_eq!(parsed.disc_name.as_deref(), Some("Dune: Part Two & Extras"));
    assert_eq!(
        parsed.title_names.get(&1).map(String::as_str),
        Some("Theatrical Feature")
    );
    assert_eq!(
        parsed.title_names.get(&2).map(String::as_str),
        Some("Director's Featurette")
    );

    let dir = TempDir::new("bdmt-meta");
    write_screen_pass_twin_dir(dir.path());
    fs::create_dir_all(dir.path().join("BDMV/META/DL")).expect("create META/DL");
    fs::write(dir.path().join("BDMV/META/DL/bdmt_eng.xml"), xml).expect("write bdmt_eng.xml");

    let index = IndexBdmv {
        version: BdmvVersion::V0200,
        first_playback: IndexObjectRef::hdmv(0),
        top_menu: IndexObjectRef::hdmv(0),
        titles: vec![
            IndexTitleEntry {
                access_type: 0,
                target: IndexObjectRef::hdmv(0),
            },
            IndexTitleEntry {
                access_type: 0,
                target: IndexObjectRef::hdmv(1),
            },
        ],
    };
    let mobj = MovieObjectBdmv {
        version: BdmvVersion::V0200,
        objects: vec![
            MovieObject {
                resume_intention: false,
                menu_call_mask: false,
                title_search_mask: false,
                commands: vec![HdmvCommand::play_pl(100)],
            },
            MovieObject {
                resume_intention: false,
                menu_call_mask: false,
                title_search_mask: false,
                commands: vec![HdmvCommand::play_pl(200)],
            },
        ],
    };
    fs::write(
        dir.path().join("BDMV/index.bdmv"),
        encode_index_bdmv(&index).expect("encode index.bdmv"),
    )
    .expect("write index.bdmv");
    fs::write(
        dir.path().join("BDMV/MovieObject.bdmv"),
        encode_movie_object_bdmv(&mobj).expect("encode MovieObject.bdmv"),
    )
    .expect("write MovieObject.bdmv");

    let backend = LocalBdmvBackend::default();
    let cancel = CancelToken::new();
    let mut noop_progress = |_frame: ProgressFrame| Ok(());
    let output = backend
        .scan_with_metadata(
            dir.path().to_str().expect("utf-8"),
            &ScanOptions::default(),
            &cancel,
            &mut noop_progress,
        )
        .expect("scan with bdmt_eng.xml");

    assert_eq!(output.disc_name.as_deref(), Some("Dune: Part Two & Extras"));
    assert_eq!(
        output.titles[0].name,
        "Dune: Part Two & Extras — Theatrical Feature"
    );
    assert_eq!(
        output.titles[1].name,
        "Dune: Part Two & Extras — Director's Featurette"
    );
}

#[test]
fn resolve_local_source_path_normalizes_bare_windows_drive_letters_and_linux_mounts() {
    assert_eq!(resolve_local_source_path("e:"), PathBuf::from(r"E:\"));
    assert_eq!(resolve_local_source_path("e:/"), PathBuf::from(r"E:\"));
    assert_eq!(resolve_local_source_path(r"\\.\d:"), PathBuf::from(r"D:\"));
    assert_eq!(resolve_local_source_path(r"\\.\d:\"), PathBuf::from(r"D:\"));
    assert_eq!(
        resolve_local_source_path(r"E:\BDMV"),
        PathBuf::from(r"E:\BDMV")
    );

    let mounts = parse_linux_mount_map("/dev/sr0 /media/user/Dune\\040Part\\0402 udf ro 0 0\n");
    assert_eq!(
        mounts.get("/dev/sr0"),
        Some(&PathBuf::from("/media/user/Dune Part 2"))
    );
}

#[test]
fn hybrid_backend_never_silently_returns_mock_data_for_missing_real_paths() {
    // Regression: missing/empty drive paths must return an honest error instead of
    // silently falling back to MockBackend SYNTH_DISC / /dev/sr0 data.
    let backend = HybridBackend::default();
    let cancel = CancelToken::new();
    let mut noop = |_frame: ProgressFrame| Ok(());
    let err = backend
        .scan_with_metadata(
            "/nonexistent-uvrip-drive-path",
            &ScanOptions::default(),
            &cancel,
            &mut noop,
        )
        .expect_err("missing path must fail instead of returning mock titles");
    assert!(matches!(
        err,
        EngineError::NoDisc(_) | EngineError::ReadError(_)
    ));
}

#[test]
fn decode_xml_bytes_handles_utf16_le_bom_and_skips_generic_bdmv_names() {
    let xml = "<disclib><di:title><di:name>Blade Runner 2049</di:name></di:title></disclib>";
    let mut utf16 = vec![0xFFu8, 0xFE];
    for unit in xml.encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }
    let decoded = decode_xml_bytes(&utf16);
    assert_eq!(
        parse_bdmt_xml(&decoded).disc_name.as_deref(),
        Some("Blade Runner 2049")
    );
    assert_eq!(
        parse_bdmt_xml("<di:title><di:name>BDMV</di:name></di:title>").disc_name,
        None
    );
}

#[test]
fn rip_progress_emits_on_cadence_and_smooths_bursts() {
    let total: u64 = 60_000_000_000; // 60 GB UHD title (1% = 600 MB = 24s at 25 MB/s)
    let mut tracker = RipProgressTracker::new(total);

    let init = tracker.initial_frame();
    assert!((init.fraction - 0.01).abs() < f64::EPSILON);
    assert_eq!(init.phase, "Ripping title");
    assert_eq!(init.bytes_done, Some(0));
    assert_eq!(init.total_bytes, Some(total));
    assert_eq!(init.bytes_per_sec, None);
    assert_eq!(init.eta_seconds, None);

    // Before 500ms and still at 0%, no frame should emit.
    assert!(tracker
        .on_mux_progress(1, 10_000, 5_000_000, true, Duration::from_millis(200))
        .is_none());
    assert!(tracker
        .on_mux_progress(2, 10_000, 10_000_000, true, Duration::from_millis(450))
        .is_none());

    // At 500ms (still 0% integer progress!), cadence trigger MUST emit with valid EWMA & ETA.
    let f1 = tracker
        .on_mux_progress(3, 10_000, 12_500_000, true, Duration::from_millis(500))
        .expect("500ms cadence must emit frame during slow UHD rip");
    assert_eq!(f1.phase, "Reading, decrypting & muxing");
    assert!(f1.fraction >= 0.01 && f1.fraction < 0.02);
    assert_eq!(f1.bytes_done, Some(12_500_000));
    assert_eq!(f1.total_bytes, Some(total));
    let rate1 = f1.bytes_per_sec.expect("rate populated after >=400ms");
    assert!(
        (20_000_000..=30_000_000).contains(&rate1),
        "unexpected seeded rate {rate1}"
    );
    let eta1 = f1.eta_seconds.expect("eta populated alongside rate");
    assert!(
        (2_000..=3_000).contains(&eta1),
        "unexpected initial eta {eta1}"
    );

    // 300ms later (800ms total, still 0%) -> suppressed until 1000ms.
    assert!(tracker
        .on_mux_progress(4, 10_000, 20_000_000, true, Duration::from_millis(800))
        .is_none());

    // At 1000ms -> emits again, and a sudden 1-interval spike is smoothed by EWMA (not raw 100 MB/s).
    let f2 = tracker
        .on_mux_progress(5, 10_000, 62_500_000, true, Duration::from_millis(1_000))
        .expect("second 500ms cadence tick must emit");
    assert!(f2.fraction >= f1.fraction);
    let rate2 = f2.bytes_per_sec.expect("rate2");
    assert!(
        rate2 > rate1 && rate2 < 50_000_000,
        "EWMA should smooth burst instead of jumping straight to 100 MB/s: rate1={rate1} rate2={rate2}"
    );

    // Integer percent advance (0% -> 1% at 600 MB) emits immediately even <500ms after last frame.
    let f3 = tracker
        .on_mux_progress(
            100,
            10_000,
            600_000_000,
            false,
            Duration::from_millis(1_100),
        )
        .expect("integer percent advance must emit immediately");
    assert_eq!(f3.phase, "Reading & muxing");
    assert!(f3.fraction >= f2.fraction);
}

#[test]
fn fast_rip_hides_early_rate_and_finalizes_exactly_once() {
    let mut fast = RipProgressTracker::new(10_000_000);
    let early = fast
        .on_mux_progress(1_000, 10_000, 1_000_000, false, Duration::from_millis(150))
        .expect("percent advance during ramp-up emits bytes without speed/eta");
    assert_eq!(early.bytes_done, Some(1_000_000));
    assert_eq!(early.total_bytes, Some(10_000_000));
    assert_eq!(early.bytes_per_sec, None);
    assert_eq!(early.eta_seconds, None);

    // Reaching 100% streaming, then DEMUX_END duplicate tick -> transitions to Finalizing Matroska.
    let at_100 = fast
        .on_mux_progress(
            9_990,
            10_000,
            10_000_000,
            false,
            Duration::from_millis(1_000),
        )
        .expect("100% streaming frame");
    assert_eq!(at_100.phase, "Reading & muxing");
    assert!(at_100.fraction <= 0.985);
    assert!(at_100.bytes_per_sec.is_some());
    assert_eq!(at_100.eta_seconds, Some(0));

    let finalizing = fast
        .on_mux_progress(
            9_990,
            10_000,
            10_000_000,
            false,
            Duration::from_millis(1_010),
        )
        .expect("DEMUX_END duplicate tick must emit Finalizing Matroska");
    assert_eq!(finalizing.phase, "Finalizing Matroska");
    assert!((finalizing.fraction - 0.99).abs() < f64::EPSILON);
    assert!(fast.finalizing_emitted());

    // Final TOTAL tick (10_000/10_000) is suppressed; complete_frame closes cleanly at 1.0.
    assert!(fast
        .on_mux_progress(
            10_000,
            10_000,
            10_000_000,
            false,
            Duration::from_millis(1_050)
        )
        .is_none());
    let done = fast.complete_frame(10_000_000, Duration::from_millis(1_100));
    assert!((done.fraction - 1.0).abs() < f64::EPSILON);
    assert_eq!(done.phase, "Rip complete");
    assert_eq!(done.bytes_done, Some(10_000_000));
    assert_eq!(done.total_bytes, Some(10_000_000));
    assert_eq!(done.eta_seconds, Some(0));
}

#[test]
fn optical_device_path_filter_excludes_folders_isos_and_unc_shares() {
    for optical in [
        "L:",
        "L:\\",
        "l:/",
        r"\\.\L:",
        r"\\.\L:\",
        "/dev/sr0",
        "/dev/sg2",
        "/dev/cdrom",
        "/dev/dvd",
        "/dev/cdrw",
        "/dev/dvdrw",
        "/dev/bdrom",
        "/dev/rdisk4",
    ] {
        assert!(
            is_optical_device_path(optical),
            "expected optical: {optical}"
        );
    }
    for non_optical in [
        "",
        r"C:\Media\example\BDMV",
        r"D:\rips\movie.iso",
        r"\\nas.example\share\rips",
        "/dev/sda1",
        "/dev/disk/by-uuid/1234-5678",
        "/tmp/disc/BDMV",
        "/mnt/movie.iso",
    ] {
        assert!(
            !is_optical_device_path(non_optical),
            "expected non-optical: {non_optical}"
        );
    }
}

#[test]
fn linux_mount_path_resolves_longest_prefix_backing_optical_device() {
    let mounts = parse_linux_mount_map(
        "/dev/sda1 / ext4 rw 0 0\n\
         /dev/disk/by-uuid/1234-5678 /home ext4 rw 0 0\n\
         /dev/sr0 /media/user/MOVIE\\040DISC udf ro 0 0\n\
         /dev/nvme0n1p2 /media/user/MOVIE\\040DISC/overlay ext4 rw 0 0\n\
         /dev/sr1 /media/user/nested/DISC2 udf ro 0 0\n",
    );
    assert_eq!(
        linux_optical_device_for_mount_path_in_map(Path::new("/media/user/MOVIE DISC"), &mounts)
            .as_deref(),
        Some("/dev/sr0")
    );
    assert_eq!(
        linux_optical_device_for_mount_path_in_map(
            Path::new("/media/user/MOVIE DISC/BDMV/PLAYLIST"),
            &mounts
        )
        .as_deref(),
        Some("/dev/sr0")
    );
    assert_eq!(
        linux_optical_device_for_mount_path_in_map(
            Path::new("/media/user/MOVIE DISC2/BDMV"),
            &mounts
        ),
        None
    );
    assert_eq!(
        linux_optical_device_for_mount_path_in_map(
            Path::new("/media/user/MOVIE DISC/overlay/BDMV"),
            &mounts
        ),
        None
    );
    assert_eq!(
        linux_optical_device_for_mount_path_in_map(
            Path::new("/media/user/nested/DISC2/BDMV"),
            &mounts
        )
        .as_deref(),
        Some("/dev/sr1")
    );
    assert_eq!(
        linux_optical_device_for_mount_path_in_map(Path::new("/var/media/rips/DISC"), &mounts),
        None
    );
}

#[test]
fn linux_sr_names_sort_numerically() {
    let mut names: Vec<String> = ["sr10", "sr2", "sr0", "sr1", "sr11"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    sort_linux_sr_names(&mut names);
    assert_eq!(names, ["sr0", "sr1", "sr2", "sr10", "sr11"]);
    assert_eq!(parse_linux_sr_index("sr"), None);
    assert_eq!(parse_linux_sr_index("sr0a"), None);
    assert_eq!(parse_linux_sr_index("sda"), None);
}

#[test]
fn codec_label_maps_secondary_eac3_coding_type() {
    assert_eq!(codec_label(0x84), "E-AC-3");
    assert_eq!(codec_label(0xA1), "E-AC-3");
}

#[rustfmt::skip]
const TEST_AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

fn test_aes128_block(key: &[u8; 16], input: &[u8; 16]) -> [u8; 16] {
    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    let xtime = |b: u8| (b << 1) ^ if b & 0x80 != 0 { 0x1b } else { 0 };
    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    for round in 1..=10 {
        let prev = rk[round - 1];
        let mut next = [0u8; 16];
        next[0] = prev[0] ^ TEST_AES_SBOX[usize::from(prev[13])] ^ RCON[round - 1];
        next[1] = prev[1] ^ TEST_AES_SBOX[usize::from(prev[14])];
        next[2] = prev[2] ^ TEST_AES_SBOX[usize::from(prev[15])];
        next[3] = prev[3] ^ TEST_AES_SBOX[usize::from(prev[12])];
        for i in 4..16 {
            next[i] = prev[i] ^ next[i - 4];
        }
        rk[round] = next;
    }
    let mut s = *input;
    for (byte, k) in s.iter_mut().zip(&rk[0]) {
        *byte ^= *k;
    }
    for (round, round_key) in rk.iter().enumerate().skip(1) {
        for byte in &mut s {
            *byte = TEST_AES_SBOX[usize::from(*byte)];
        }
        s = [
            s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12],
            s[1], s[6], s[11],
        ];
        if round < 10 {
            for col in 0..4 {
                let c = col * 4;
                let (a0, a1, a2, a3) = (s[c], s[c + 1], s[c + 2], s[c + 3]);
                let t = a0 ^ a1 ^ a2 ^ a3;
                s[c] = a0 ^ t ^ xtime(a0 ^ a1);
                s[c + 1] = a1 ^ t ^ xtime(a1 ^ a2);
                s[c + 2] = a2 ^ t ^ xtime(a2 ^ a3);
                s[c + 3] = a3 ^ t ^ xtime(a3 ^ a0);
            }
        }
        for (byte, k) in s.iter_mut().zip(round_key) {
            *byte ^= *k;
        }
    }
    s
}

fn encrypt_test_aacs_unit(
    unit_key: &[u8; 16],
    clear: &[u8; uvrip_disc_keys::AACS_UNIT_BYTES],
) -> [u8; uvrip_disc_keys::AACS_UNIT_BYTES] {
    const CBC_IV: [u8; 16] = [
        0x0b, 0xa0, 0xf8, 0xdd, 0xfe, 0xa6, 0x1f, 0xb3, 0xd8, 0xdf, 0x9f, 0x56, 0x6a, 0x05, 0x0f,
        0x78,
    ];
    let mut encrypted = *clear;
    for pkt in encrypted.as_chunks_mut::<192>().0 {
        pkt[0] |= 0x40;
    }
    let seed: [u8; 16] = encrypted[..16].try_into().unwrap();
    let mut block_key = test_aes128_block(unit_key, &seed);
    for (dst, src) in block_key.iter_mut().zip(&seed) {
        *dst ^= *src;
    }
    let mut prev = CBC_IV;
    for block in encrypted[16..].as_chunks_mut::<16>().0 {
        let mut plain = *block;
        for (dst, src) in plain.iter_mut().zip(&prev) {
            *dst ^= *src;
        }
        prev = test_aes128_block(&block_key, &plain);
        *block = prev;
    }
    encrypted
}

struct UnmountedAacsCatalog {
    mpls: Vec<u8>,
    encrypted_clip: Vec<u8>,
    unit_key_ro: Vec<u8>,
    mkb_header: [u8; 12],
}

impl BdmvSource for UnmountedAacsCatalog {
    fn read_mpls(&self, _playlist_name: &str) -> Result<Vec<u8>, PipelineError> {
        Ok(self.mpls.clone())
    }

    fn read_clpi(&self, _clip_name: &str) -> Result<Vec<u8>, PipelineError> {
        Ok(Vec::new())
    }

    fn read_m2ts(&self, _clip_name: &str) -> Result<Vec<u8>, PipelineError> {
        Ok(self.encrypted_clip.clone())
    }

    fn stream_m2ts(
        &self,
        _clip_name: &str,
        on_chunk: &mut ClipChunkSink<'_>,
    ) -> Result<(), PipelineError> {
        let total = self.encrypted_clip.len() as u64;
        on_chunk(&self.encrypted_clip, total, total)
    }
}

impl BdmvCatalogSource for UnmountedAacsCatalog {
    fn supports_disc_key_context(&self) -> bool {
        true
    }

    fn open_disc_key_context(&self) -> Result<Option<DiscKeyContext>, EngineError> {
        let ctx = DiscKeyContext::from_media_bytes(
            self.unit_key_ro.clone(),
            self.mkb_header,
            self.mkb_header.len() as u64,
            false,
            None,
        )
        .map_err(key_error)?;
        Ok(Some(ctx))
    }

    fn disc_label(&self) -> String {
        "RAW_UDF_DISC".to_owned()
    }

    fn list_playlists(&self) -> Result<Vec<String>, EngineError> {
        Ok(vec!["00100.mpls".to_owned()])
    }

    fn m2ts_size(&self, _clip_name: &str) -> Option<u64> {
        Some(self.encrypted_clip.len() as u64)
    }

    fn disc_files(&self) -> Vec<(String, u64)> {
        vec![(
            "BDMV/STREAM/00001.m2ts".to_owned(),
            self.encrypted_clip.len() as u64,
        )]
    }
}

#[test]
fn unmounted_rip_source_decrypts_aacs_unit_and_matches_scan_selection_id() {
    // Regression: unmounted catalogs (raw /dev/sr0 or ISO via UdfBdmvCatalog) must bind the
    // exact same selection_id during scan and rip, resolve keys, and decrypt streamed 6144-byte
    // AACS units to cleartext packets.
    use uvrip_disc_keys::AACS_UNIT_BYTES;

    let unit_key = [0x36u8; 16];
    let mut unit_key_ro = vec![0u8; 112];
    unit_key_ro[..4].copy_from_slice(&48_u32.to_be_bytes());
    unit_key_ro[16..18].copy_from_slice(&[1, 1]);
    unit_key_ro[24..26].copy_from_slice(&1_u16.to_be_bytes());
    unit_key_ro[48..50].copy_from_slice(&1_u16.to_be_bytes());
    let mkb_header = [0x10, 0, 0, 12, 0x00, 0x04, 0x10, 0x03, 0, 0, 0, 0];

    let mut clear_unit = [0x32u8; AACS_UNIT_BYTES];
    for pkt in clear_unit.as_chunks_mut::<192>().0 {
        pkt[..9].copy_from_slice(&[0x03, 0, 0, 0, 0x47, 0x40, 0x11, 0x10, 0]);
    }
    let encrypted_unit = encrypt_test_aacs_unit(&unit_key, &clear_unit);

    let catalog = UnmountedAacsCatalog {
        mpls: build_two_clip_mpls("00001", "00001"),
        encrypted_clip: encrypted_unit.to_vec(),
        unit_key_ro,
        mkb_header,
    };
    assert!(catalog.mounted_bdmv_root().is_none());

    let cancel = CancelToken::new();
    let scan = scan_bound_source(&catalog, &cancel, &mut |_| Ok(())).expect("scan unmounted");
    let scanned_selection = scan
        .selection_ids
        .get(&0)
        .expect("selection id for title 0")
        .clone();
    assert_ne!(
        scanned_selection,
        selection_id("00100.mpls", &catalog.mpls, None)
    );

    let ctx = catalog
        .open_disc_key_context()
        .expect("open context")
        .expect("context present");
    let temp = TempDir::new("unmounted-aacs-keydb");
    let keydb_path = temp.path().join("KEYDB.cfg");
    let mut disc_id_hex = String::new();
    for b in ctx.disc_id() {
        let _ = write!(disc_id_hex, "{b:02x}");
    }
    let mut key_hex = String::new();
    for b in &unit_key {
        let _ = write!(key_hex, "{b:02x}");
    }
    fs::write(
        &keydb_path,
        format!("0x{disc_id_hex} = Synthetic Raw UDF | U | 1-0x{key_hex}\n"),
    )
    .expect("write KEYDB.cfg");

    let coordinator = RipCoordinator::new(DriveLeaseRegistry::new());
    let job = coordinator
        .acquire_rip_job(
            DriveKey::GenericPath("/dev/sr0".to_owned()),
            "test-mount",
            0,
            4 * 1024 * 1024 * 1024,
        )
        .expect("acquire job");
    let request = RipRequest {
        device: "/dev/sr0".to_owned(),
        title_index: 0,
        output_dir: temp.path().to_path_buf(),
        track_policy: TrackSelectionPolicy::default(),
        audio_pids: None,
        subtitle_pids: None,
        playlist: None,
        expected_selection: Some(scanned_selection),
        keydb: Some(keydb_path),
    };
    let rip_source =
        RipSource::open(&catalog, "00100.mpls", &request, &cancel, &job).expect("open RipSource");
    assert!(rip_source.has_disc_context());

    let mut decrypted = Vec::new();
    rip_source
        .stream_m2ts("00001", &mut |chunk, _done, _total| {
            decrypted.extend_from_slice(chunk);
            Ok(())
        })
        .expect("stream and decrypt unmounted AACS clip");
    assert_eq!(decrypted.as_slice(), clear_unit.as_slice());
    assert!(rip_source.is_decrypting());
    assert_eq!(rip_source.bytes_read(), AACS_UNIT_BYTES as u64);
    assert!(rip_source.verify_current().is_ok());
}

#[test]
fn map_udf_open_error_labels_optical_drives_separately_from_udf_images() {
    let io_err = |msg: &str| UdfError::Io {
        lba: None,
        source: io::Error::other(msg),
    };
    let drive = map_udf_open_error(Path::new(r"E:\"), &io_err("device gone"));
    assert_eq!(
        drive.to_string(),
        r"failed to open optical drive E:\: device gone"
    );
    let linux_drive = map_udf_open_error(Path::new("/dev/sr0"), &io_err("device gone"));
    assert_eq!(
        linux_drive.to_string(),
        "failed to open optical drive /dev/sr0: device gone"
    );
    let iso = map_udf_open_error(Path::new("movie.iso"), &io_err("corrupt"));
    assert!(iso
        .to_string()
        .starts_with("failed to open UDF image movie.iso:"));
    assert!(iso.to_string().contains("corrupt"));
}
