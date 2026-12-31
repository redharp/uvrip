//! First-party mounted-disc key checks and whole-clip M2TS export.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use sha2::{Digest, Sha256};
use uvrip_disc_keys::{
    resolve_hk_cache, resolve_keydb, validate_m2ts_sample, DiscKeyContext, Error as KeyError,
    HkCacheSummary, UnitKeyCandidates, AACS_UNIT_BYTES,
};
use uvrip_udf::{SectorReader, UdfBdmvSource, UdfError};

use crate::protocol::{CancelToken, EngineError, NdjsonWriter, ProgressFrame};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    KeyDb(PathBuf),
    HkCache(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub device: PathBuf,
    pub clip: PathBuf,
    pub source: Source,
    pub output: Option<PathBuf>,
    pub expected_unit_key_sha256: Option<String>,
    pub json: bool,
    pub cancel_on_stdin_eof: bool,
}

fn arguments(message: &str) -> EngineError {
    EngineError::InvalidArguments(message.to_owned())
}

pub fn parse(args: &[String], export: bool) -> Result<Options, EngineError> {
    let (mut device, mut clip, mut source, mut output, mut expected) =
        (None, None, None, None, None);
    let (mut json, mut cancel_on_stdin_eof) = (false, false);
    let mut iter = args.iter();
    while let Some(raw) = iter.next() {
        let (flag, inline) = raw
            .split_once('=')
            .map_or((raw.as_str(), None), |(k, v)| (k, Some(v)));
        if flag == "--json" && inline.is_none() {
            json = true;
            continue;
        }
        if flag == "--cancel-on-stdin-eof" && inline.is_none() {
            cancel_on_stdin_eof = true;
            continue;
        }
        if !matches!(
            flag,
            "--device"
                | "--clip"
                | "--keydb"
                | "--hk-cache"
                | "--output"
                | "--expected-unit-key-sha256"
        ) {
            return Err(arguments(
                "unexpected option for the mounted-disc key operation",
            ));
        }
        let value = inline
            .or_else(|| iter.next().map(String::as_str))
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| arguments("missing option value for the mounted-disc key operation"))?;
        let duplicate = match flag {
            "--device" => device.replace(PathBuf::from(value)).is_some(),
            "--clip" => clip.replace(PathBuf::from(value)).is_some(),
            "--output" => output.replace(PathBuf::from(value)).is_some(),
            "--keydb" => source.replace(Source::KeyDb(value.into())).is_some(),
            "--hk-cache" => source.replace(Source::HkCache(value.into())).is_some(),
            "--expected-unit-key-sha256" => {
                if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(arguments(
                        "expected unit-key SHA-256 must contain 64 hexadecimal digits",
                    ));
                }
                expected.replace(value.to_ascii_lowercase()).is_some()
            }
            _ => unreachable!(),
        };
        if duplicate {
            return Err(arguments(
                "duplicate option; supply exactly one of --keydb or --hk-cache",
            ));
        }
    }
    if export != output.is_some() {
        return Err(arguments("--output is required only for decrypt-clip"));
    }
    if output.as_ref().is_some_and(|p: &PathBuf| {
        !p.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("m2ts"))
    }) {
        return Err(arguments("decrypt-clip requires an .m2ts output filename"));
    }
    Ok(Options {
        device: device.ok_or_else(|| arguments("--device is required"))?,
        clip: clip.ok_or_else(|| arguments("--clip is required"))?,
        source: source.ok_or_else(|| arguments("supply --keydb or --hk-cache"))?,
        output,
        expected_unit_key_sha256: expected,
        json,
        cancel_on_stdin_eof,
    })
}

pub(crate) fn key_error(error: uvrip_disc_keys::Error) -> EngineError {
    if error.code == "cancelled" {
        EngineError::Cancelled
    } else {
        EngineError::KeySource {
            code: error.code,
            message: error.message,
        }
    }
}

fn io_error(_: std::io::Error) -> EngineError {
    EngineError::ReadError("cannot read or write the selected clip".to_owned())
}

fn check_cancel(cancel: &CancelToken) -> Result<(), EngineError> {
    if cancel.is_cancelled() {
        Err(EngineError::Cancelled)
    } else {
        Ok(())
    }
}

#[derive(Serialize)]
struct CacheReport {
    members: usize,
    direct_unit_records: usize,
    plain_multi_records: usize,
    wrapped_volume_records: usize,
    decoded_wrapped_records: usize,
    unsupported_wrapped_records: usize,
    matching_wrapped_records: usize,
    unsupported_other_records: usize,
}

impl From<HkCacheSummary> for CacheReport {
    fn from(value: HkCacheSummary) -> Self {
        Self {
            members: value.members,
            direct_unit_records: value.direct_unit_records,
            plain_multi_records: value.plain_multi_records,
            wrapped_volume_records: value.wrapped_volume_records,
            decoded_wrapped_records: value.decoded_wrapped_records,
            unsupported_wrapped_records: value.wrapped_records - value.wrapped_volume_records,
            matching_wrapped_records: value.matching_wrapped_records,
            unsupported_other_records: value.other_records,
        }
    }
}

#[derive(Serialize)]
struct ResultReport {
    v: u8,
    #[serde(rename = "type")]
    kind: &'static str,
    source: &'static str,
    candidates: usize,
    unit_key_sha256: String,
    sampled_bytes: u64,
    validated_packets: u64,
    protected_units_validated: u64,
    protected_sample_verified: bool,
    full_clip_verified: bool,
    full_disc_verified: bool,
    hk_cache: Option<CacheReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes_written: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

fn resolve_key_device_path(device: &Path) -> PathBuf {
    let Some(raw) = device.to_str() else {
        return device.to_path_buf();
    };
    let trimmed = raw.trim();
    let resolved = crate::local_backend::resolve_local_source_path(trimmed);
    if resolved.is_dir() {
        return resolved;
    }
    if let Ok(mounted) = uvrip_disc_keys::mounted_source(Path::new(trimmed)) {
        return mounted;
    }
    resolved
}

fn normalize_udf_clip_rel_path(clip: &Path) -> Result<(String, String), EngineError> {
    let mut parts = Vec::new();
    for component in clip.components() {
        match component {
            std::path::Component::Normal(part) => {
                let text = part.to_str().ok_or_else(|| {
                    key_error(KeyError::new(
                        "invalid_clip",
                        "clip path must be valid UTF-8",
                    ))
                })?;
                parts.push(text);
            }
            _ => {
                return Err(key_error(KeyError::new(
                    "invalid_clip",
                    "clip path must be a relative BDMV/STREAM/*.m2ts path",
                )));
            }
        }
    }
    let file_name = match parts.as_slice() {
        [bdmv, stream, file]
            if bdmv.eq_ignore_ascii_case("BDMV") && stream.eq_ignore_ascii_case("STREAM") =>
        {
            *file
        }
        [stream, file] if stream.eq_ignore_ascii_case("STREAM") => *file,
        _ => {
            return Err(key_error(KeyError::new(
                "invalid_clip",
                "clip path must stay inside BDMV/STREAM",
            )));
        }
    };
    if !Path::new(file_name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("m2ts"))
    {
        return Err(key_error(KeyError::new(
            "invalid_clip",
            "selected clip must be an .m2ts file",
        )));
    }
    Ok((
        format!("BDMV/STREAM/{file_name}"),
        format!("STREAM/{file_name}"),
    ))
}

fn open_udf_disc_key_context<R: SectorReader>(
    source: &UdfBdmvSource<R>,
    expected_unit_key_sha256: Option<&str>,
    path: &Path,
) -> Result<DiscKeyContext, EngineError> {
    let meta = match source.read_aacs_metadata() {
        Ok(Some(meta)) => meta,
        Ok(None) | Err(UdfError::FileNotFound(_)) => {
            return Err(key_error(KeyError::new(
                "aacs_metadata_missing",
                "cannot find AACS/Unit_Key_RO.inf on the selected disc",
            )));
        }
        Err(err) => {
            return Err(EngineError::ReadError(format!(
                "cannot read UDF AACS metadata from {}: {err}",
                path.display()
            )));
        }
    };
    DiscKeyContext::from_media_bytes(
        meta.unit_key_ro,
        meta.mkb_header,
        meta.mkb_len,
        meta.has_bd_plus,
        expected_unit_key_sha256,
    )
    .map_err(key_error)
}

fn stat_udf_clip<R: SectorReader>(
    source: &mut UdfBdmvSource<R>,
    primary: String,
    fallback: String,
) -> Result<(String, u64), EngineError> {
    let vol = source.volume_mut();
    match vol.stat(&primary) {
        Ok(meta) if !meta.is_dir => Ok((primary, meta.size)),
        Ok(_) => Err(key_error(KeyError::new(
            "source_io",
            "selected clip path is a directory",
        ))),
        Err(UdfError::FileNotFound(_)) => match vol.stat(&fallback) {
            Ok(meta) if !meta.is_dir => Ok((fallback, meta.size)),
            Ok(_) | Err(UdfError::FileNotFound(_)) => Err(key_error(KeyError::new(
                "source_io",
                "cannot open the selected M2TS clip",
            ))),
            Err(_) => Err(key_error(KeyError::new(
                "source_io",
                "cannot inspect the selected M2TS clip",
            ))),
        },
        Err(_) => Err(key_error(KeyError::new(
            "source_io",
            "cannot inspect the selected M2TS clip",
        ))),
    }
}

fn run_udf_check_keys_with_source<R: SectorReader>(
    options: &Options,
    path: &Path,
    source: &mut UdfBdmvSource<R>,
    stdout: &mut impl Write,
    cancel: &CancelToken,
) -> Result<(), EngineError> {
    const PACKET_BYTES: u64 = 192;
    const SAMPLE_BYTES: usize = AACS_UNIT_BYTES * 2;

    check_cancel(cancel)?;
    let context =
        open_udf_disc_key_context(source, options.expected_unit_key_sha256.as_deref(), path)?;
    let (keys, cache, source_name) = match &options.source {
        Source::KeyDb(keydb_path) => (
            resolve_keydb(&context, keydb_path).map_err(key_error)?,
            None,
            "keydb",
        ),
        Source::HkCache(hk_path) => {
            let (keys, summary) = resolve_hk_cache(&context, hk_path).map_err(key_error)?;
            (keys, Some(CacheReport::from(summary)), "hk_cache")
        }
    };
    check_cancel(cancel)?;

    let (primary, fallback) = normalize_udf_clip_rel_path(&options.clip)?;
    let mut decryptor = context.decryptor(&keys).map_err(key_error)?;
    let (udf_clip_path, total) = stat_udf_clip(source, primary, fallback)?;
    let alignment = AACS_UNIT_BYTES as u64;
    if total == 0 || !total.is_multiple_of(alignment) {
        return Err(key_error(KeyError::new(
            "invalid_stream",
            "the clip does not contain whole aligned AACS transport units",
        )));
    }
    let sample_size = SAMPLE_BYTES as u64;
    let sample_offsets = if total <= 3 * sample_size {
        (0..total).step_by(SAMPLE_BYTES).collect::<Vec<_>>()
    } else {
        let last = total - sample_size;
        vec![0, ((last / 2) / alignment) * alignment, last]
    };

    let mut sampled_bytes = 0u64;
    let mut protected_units_validated = 0u64;
    for offset in sample_offsets {
        check_cancel(cancel)?;
        let len = (total - offset).min(sample_size) as usize;
        let mut buffer = source
            .volume_mut()
            .read_file_range(&udf_clip_path, offset, len)
            .map_err(|_| key_error(KeyError::new("source_io", "cannot read the M2TS sample")))?;
        if buffer.len() != len {
            return Err(key_error(KeyError::new(
                "source_io",
                "cannot read the M2TS sample",
            )));
        }
        for unit in buffer.as_chunks_mut::<AACS_UNIT_BYTES>().0 {
            protected_units_validated += u64::from(
                decryptor
                    .clear_unit(unit, cancel.as_atomic())
                    .map_err(key_error)?,
            );
        }
        sampled_bytes += len as u64;
    }

    let current = open_udf_disc_key_context(source, Some(context.unit_key_sha256()), path)?;
    if current.unit_key_sha256() != context.unit_key_sha256() {
        return Err(key_error(KeyError::new(
            "stale_media",
            "disc key metadata changed during sampling",
        )));
    }
    check_cancel(cancel)?;

    let report = ResultReport {
        v: 1,
        kind: "result",
        source: source_name,
        candidates: keys.len(),
        unit_key_sha256: context.unit_key_sha256().to_owned(),
        sampled_bytes,
        validated_packets: sampled_bytes / PACKET_BYTES,
        protected_units_validated,
        protected_sample_verified: protected_units_validated > 0,
        full_clip_verified: false,
        full_disc_verified: false,
        hk_cache: cache,
        path: None,
        bytes_written: None,
        sha256: None,
    };
    write_result_report(stdout, options.json, source_name, report)
}

fn write_result_report(
    stdout: &mut impl Write,
    json: bool,
    source_name: &'static str,
    report: ResultReport,
) -> Result<(), EngineError> {
    if json {
        NdjsonWriter::new(stdout).write_frame(&report)?;
    } else {
        writeln!(
            stdout,
            "{}: {} candidate(s); {} protected unit(s) verified{}",
            source_name,
            report.candidates,
            report.protected_units_validated,
            if report.full_clip_verified {
                "; whole M2TS clip exported"
            } else {
                "; sample only"
            }
        )
        .map_err(io_error)?;
        if let Some(cache) = report.hk_cache {
            writeln!(
                stdout,
                "HK coverage: {} direct and {} plaintext multi-block records; {} matching wrapped volumes decoded; {} wrapped and {} other records unsupported",
                cache.direct_unit_records,
                cache.plain_multi_records,
                cache.decoded_wrapped_records,
                cache.unsupported_wrapped_records,
                cache.unsupported_other_records
            )
            .map_err(io_error)?;
        }
    }
    Ok(())
}

fn run_udf_check_keys(
    options: &Options,
    resolved: &Path,
    stdout: &mut impl Write,
    cancel: &CancelToken,
) -> Result<(), EngineError> {
    #[cfg(target_os = "linux")]
    if crate::local_backend::is_linux_optical_device_path(resolved) {
        let device_str = options.device.to_string_lossy();
        let catalog =
            crate::local_backend::open_scsi_udf_catalog_for_scan(device_str.trim(), Some(cancel))?;
        let mut inner = catalog.into_inner();
        return run_udf_check_keys_with_source(options, resolved, &mut inner, stdout, cancel);
    }
    #[cfg(target_os = "macos")]
    if crate::local_backend::is_macos_ioreg_selector(&resolved.to_string_lossy()) {
        let scsi_target = resolved.to_string_lossy();
        let catalog =
            crate::local_backend::open_scsi_udf_catalog_for_scan(&scsi_target, Some(cancel))?;
        let mut inner = catalog.into_inner();
        return run_udf_check_keys_with_source(options, resolved, &mut inner, stdout, cancel);
    }
    match crate::local_backend::open_udf_reader_for_path(resolved) {
        Ok(reader) => {
            let catalog =
                crate::local_backend::UdfBdmvCatalog::open_with_reader(reader, resolved, None)?;
            let mut inner = catalog.into_inner();
            run_udf_check_keys_with_source(options, resolved, &mut inner, stdout, cancel)
        }
        #[cfg(target_os = "macos")]
        Err(err)
            if crate::local_backend::should_fallback_macos_udf_scan_to_scsi(resolved, &err) =>
        {
            let scsi_target = resolved.to_string_lossy();
            let catalog =
                crate::local_backend::open_scsi_udf_catalog_for_scan(&scsi_target, Some(cancel))?;
            let mut inner = catalog.into_inner();
            run_udf_check_keys_with_source(options, resolved, &mut inner, stdout, cancel)
        }
        Err(err) => Err(crate::local_backend::map_udf_open_error_for_path(
            resolved, &err,
        )),
    }
}

pub fn run(
    options: &Options,
    stdout: &mut impl Write,
    cancel: &CancelToken,
) -> Result<(), EngineError> {
    check_cancel(cancel)?;
    let resolved = resolve_key_device_path(&options.device);
    let context = match DiscKeyContext::open(&resolved, options.expected_unit_key_sha256.as_deref())
    {
        Ok(context) => context,
        Err(open_err)
            if options.output.is_none()
                && open_err.code == "mounted_source_required"
                && !resolved.is_dir()
                && (crate::local_backend::is_udf_image_file(&resolved)
                    || crate::local_backend::is_optical_device_path(
                        &resolved.to_string_lossy(),
                    )) =>
        {
            return run_udf_check_keys(options, &resolved, stdout, cancel);
        }
        Err(open_err) => return Err(key_error(open_err)),
    };
    let (keys, cache, source_name) = match &options.source {
        Source::KeyDb(path) => (
            resolve_keydb(&context, path).map_err(key_error)?,
            None,
            "keydb",
        ),
        Source::HkCache(path) => {
            let (keys, summary) = resolve_hk_cache(&context, path).map_err(key_error)?;
            (keys, Some(CacheReport::from(summary)), "hk_cache")
        }
    };
    check_cancel(cancel)?;
    let sample = if options.output.is_none() {
        Some(
            validate_m2ts_sample(&context, &options.clip, &keys, cancel.as_atomic())
                .map_err(key_error)?,
        )
    } else {
        None
    };
    check_cancel(cancel)?;
    let mut report = ResultReport {
        v: 1,
        kind: "result",
        source: source_name,
        candidates: keys.len(),
        unit_key_sha256: context.unit_key_sha256().to_owned(),
        sampled_bytes: sample.as_ref().map_or(0, |value| value.sampled_bytes),
        validated_packets: sample.as_ref().map_or(0, |value| value.validated_packets),
        protected_units_validated: sample
            .as_ref()
            .map_or(0, |value| value.protected_units_validated),
        protected_sample_verified: sample
            .as_ref()
            .is_some_and(|value| value.protected_units_validated > 0),
        full_clip_verified: false,
        full_disc_verified: false,
        hk_cache: cache,
        path: None,
        bytes_written: None,
        sha256: None,
    };
    if let Some(output) = &options.output {
        let exported = export_clip(
            &context,
            &keys,
            &options.clip,
            output,
            stdout,
            options.json,
            cancel,
        )?;
        report.full_clip_verified = true;
        report.path = Some(exported.path);
        report.bytes_written = Some(exported.bytes);
        report.sha256 = Some(exported.sha256);
        report.protected_units_validated = exported.protected_units;
        report.validated_packets = exported.bytes / 192;
    }
    write_result_report(stdout, options.json, source_name, report)
}

struct Exported {
    path: PathBuf,
    bytes: u64,
    protected_units: u64,
    sha256: String,
}

struct Stage(PathBuf);
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn stage_file(output: &Path) -> Result<(Stage, File, PathBuf), EngineError> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    match fs::symlink_metadata(output) {
        Ok(_) => return Err(arguments("the output file already exists")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error(error)),
    }
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = parent.canonicalize().map_err(io_error)?;
    let name = output
        .file_name()
        .ok_or_else(|| arguments("invalid output filename"))?;
    let destination = parent.join(name);
    for _ in 0..16 {
        let path = parent.join(format!(
            ".uvrip-{}-{}.m2ts.partial",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        match options.open(&path) {
            Ok(file) => return Ok((Stage(path), file, destination)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(io_error(error)),
        }
    }
    Err(EngineError::ReadError(
        "cannot allocate an output staging file".to_owned(),
    ))
}

#[allow(clippy::too_many_arguments)]
fn export_clip(
    context: &DiscKeyContext,
    keys: &UnitKeyCandidates,
    clip: &Path,
    output: &Path,
    stdout: &mut impl Write,
    json: bool,
    cancel: &CancelToken,
) -> Result<Exported, EngineError> {
    let source_path = context.resolve_clip_path(clip).map_err(key_error)?;
    let mut source =
        uvrip_disc_keys::content_file::ContentFile::open(&source_path).map_err(io_error)?;
    let initial = source.metadata().map_err(io_error)?;
    let total = initial.len();
    let modified = initial.modified().map_err(io_error)?;
    if !initial.is_file() || total == 0 || !total.is_multiple_of(AACS_UNIT_BYTES as u64) {
        return Err(EngineError::ReadError(
            "clip must contain whole aligned AACS transport units".to_owned(),
        ));
    }
    let (stage, mut target, destination) = stage_file(output)?;
    let mut decryptor = context.decryptor(keys).map_err(key_error)?;
    let mut hasher = Sha256::new();
    let mut protected_units = 0;
    let mut unit = [0; AACS_UNIT_BYTES];
    let mut done = 0;
    let mut last_percent = 101;
    while done < total {
        check_cancel(cancel)?;
        source.read_exact(&mut unit).map_err(io_error)?;
        protected_units += u64::from(
            decryptor
                .clear_unit(&mut unit, cancel.as_atomic())
                .map_err(key_error)?,
        );
        target.write_all(&unit).map_err(io_error)?;
        hasher.update(unit);
        done += AACS_UNIT_BYTES as u64;
        let percent = ((done as u128 * 100) / u128::from(total)) as u64;
        if json && percent != last_percent {
            NdjsonWriter::new(&mut *stdout).write_frame(&ProgressFrame::new(
                done as f64 / total as f64,
                "decrypting",
            ))?;
            last_percent = percent;
        }
    }
    let mut extra = [0; 1];
    if source.read(&mut extra).map_err(io_error)? != 0 {
        return Err(EngineError::ReadError("clip grew during export".to_owned()));
    }
    let current = source.metadata().map_err(io_error)?;
    let current_path = fs::metadata(&source_path).map_err(io_error)?;
    if [current, current_path]
        .iter()
        .any(|m| m.len() != total || m.modified().ok() != Some(modified))
    {
        return Err(EngineError::ReadError(
            "clip changed during export".to_owned(),
        ));
    }
    context.verify_current().map_err(key_error)?;
    check_cancel(cancel)?;
    target.sync_all().map_err(io_error)?;
    drop(target);
    check_cancel(cancel)?;
    // Publish without overwriting an existing destination, using OS-native
    // non-clobber rename or hard link with create_new copy fallback on exFAT/FAT/SMB.
    uvrip_transport::publish_file_no_clobber(&stage.0, &destination).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            arguments("the output file already exists")
        } else {
            EngineError::ReadError(format!(
                "cannot publish output without replacement to {}: {error}",
                destination.display()
            ))
        }
    })?;
    Ok(Exported {
        path: destination,
        bytes: done,
        protected_units,
        sha256: format!("{:x}", hasher.finalize()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn requires_exactly_one_supplied_source_and_honest_output_format() {
        let base = ["--device", "mount", "--clip", "BDMV/STREAM/00001.m2ts"];
        let mut input = args(&base);
        assert!(parse(&input, false).is_err());
        input.extend(args(&["--hk-cache", "keys.tar"]));
        assert!(parse(&input, false).is_ok());
        input.extend(args(&["--keydb", "KEYDB.cfg"]));
        assert!(parse(&input, false).is_err());
        let mut input = args(&base);
        input.extend(args(&["--keydb", "KEYDB.cfg", "--output", "movie.mkv"]));
        assert!(parse(&input, true).is_err());
        *input.last_mut().unwrap() = "movie.m2ts".to_owned();
        assert!(parse(&input, true).is_ok());
        assert!(parse(&input, false).is_err());
    }

    #[test]
    fn resolve_key_device_path_normalizes_windows_bare_and_device_drive_selectors() {
        assert_eq!(
            resolve_key_device_path(Path::new("e:")),
            PathBuf::from(r"E:\")
        );
        assert_eq!(
            resolve_key_device_path(Path::new(r"\\.\d:")),
            PathBuf::from(r"D:\")
        );
    }

    #[cfg(unix)]
    #[test]
    fn stage_file_rejects_dangling_symlink_immediately_and_uses_umask_permissions() {
        use std::os::unix::fs::{symlink, MetadataExt};

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "uvrip-key-stage-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let dangling = dir.join("dangling.m2ts");
        symlink(dir.join("missing-target.m2ts"), &dangling).unwrap();
        let Err(err) = stage_file(&dangling) else {
            panic!("dangling symlink must fail before decrypting");
        };
        assert_eq!(err.error_code(), "invalid_arguments");
        assert!(err.to_string().contains("already exists"));

        // Staged file mode must match default umask-derived creation rather than hardcoded 0o600.
        let reference = dir.join("reference.m2ts");
        let _ref_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&reference)
            .unwrap();
        let expected_mode = fs::metadata(&reference).unwrap().mode() & 0o777;

        let dest = dir.join("out.m2ts");
        let (stage, _file, _) = stage_file(&dest).unwrap();
        let staged_mode = fs::metadata(&stage.0).unwrap().mode() & 0o777;
        assert_eq!(staged_mode, expected_mode);

        drop(stage);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_udf_clip_rel_path_accepts_bdmv_stream_and_rejects_traversal() {
        assert_eq!(
            normalize_udf_clip_rel_path(Path::new("BDMV/STREAM/00001.m2ts")).unwrap(),
            (
                "BDMV/STREAM/00001.m2ts".to_owned(),
                "STREAM/00001.m2ts".to_owned(),
            )
        );
        assert_eq!(
            normalize_udf_clip_rel_path(Path::new("bdmv/stream/00001.M2TS")).unwrap(),
            (
                "BDMV/STREAM/00001.M2TS".to_owned(),
                "STREAM/00001.M2TS".to_owned(),
            )
        );
        assert!(normalize_udf_clip_rel_path(Path::new("../00001.m2ts")).is_err());
        assert!(normalize_udf_clip_rel_path(Path::new("/BDMV/STREAM/00001.m2ts")).is_err());
        assert!(normalize_udf_clip_rel_path(Path::new("BDMV/PLAYLIST/00100.mpls")).is_err());
    }
}
