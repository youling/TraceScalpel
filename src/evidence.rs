use crate::etw;
use crate::etw::live_survey::target;
use crate::fixture;
use crate::startup::evidence_directory;
use crate::storage::{Backend, Row, Window};
use crate::timebase::{self, Clock};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

pub(crate) mod action;
pub(crate) mod calibration;
pub(crate) mod owned;
pub(crate) mod receipt;
pub(crate) mod runtime;
pub(crate) mod session;

pub(crate) fn error_data(failure: &io::Error) -> Value {
    let mut data = runtime::conflict(failure).unwrap_or_else(|| json!({}));
    data["kind"] = json!(format!("{:?}", failure.kind()));
    data["os_error"] = json!(failure.raw_os_error());
    data["detail"] = json!(failure.to_string());
    data
}

#[cfg(test)]
mod validation;

const SCHEMA_VERSION: u32 = 1;
const MAX_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_REDB_INDEX_BYTES: u64 = 32 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 32 * 1024;
const MAX_PAGE_ROWS: usize = 128;
const ETW_RECEIPT_FILE: &str = "etw-receipt.json";
const TARGET_METADATA_PROVENANCE: &str = "native_etw_selected_metadata";

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FixtureSource {
    #[default]
    FixtureSelfReport,
    EtwOwned,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Source {
    FixtureSelfReport,
    EtwOwned,
    EtwTarget,
}

impl Source {
    fn filename(self) -> &'static str {
        match self {
            Self::FixtureSelfReport => "source.json",
            Self::EtwOwned => "source.etl",
            Self::EtwTarget => "source.jsonl",
        }
    }

    fn profile(self) -> &'static str {
        match self {
            Self::FixtureSelfReport => "fixture-self-report.v1",
            Self::EtwOwned => "owned-etw-marker.v1",
            Self::EtwTarget => "target-etw-metadata.v1",
        }
    }

    fn receipt(self) -> Option<&'static str> {
        match self {
            Self::FixtureSelfReport => None,
            Self::EtwOwned | Self::EtwTarget => Some(ETW_RECEIPT_FILE),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordRequest {
    backend: Backend,
    #[serde(default)]
    source: FixtureSource,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetRecordRequest {
    pub(crate) backend: Backend,
    pub(crate) capture: target::Request,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureRequest {
    capture_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryRequest {
    capture_id: String,
    qpc_start: Option<String>,
    qpc_end: Option<String>,
    marker_range: Option<MarkerRange>,
    process_id: Option<u32>,
    limit: Option<usize>,
    cursor: Option<Cursor>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MarkerRange {
    start: String,
    end: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    query_id: String,
    qpc: String,
    sequence: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct Artifact {
    filename: String,
    sha256: String,
    bytes: u64,
}

#[derive(Deserialize, Serialize)]
struct Manifest {
    version: u32,
    capture_id: String,
    backend: Backend,
    source: Source,
    analysis_profile: String,
    qpc_clock_domain: String,
    frequency_hz: String,
    utc_anchors: Vec<Clock>,
    qpc_start: String,
    qpc_end: String,
    coverage_complete: bool,
    native_loss: Option<NativeLoss>,
    rows: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw: Option<Artifact>,
    index: Artifact,
    etw_receipt: Option<Artifact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retained_metadata: Option<Artifact>,
}

impl Manifest {
    fn source_artifact(&self) -> io::Result<&Artifact> {
        match (self.source, &self.raw, &self.retained_metadata) {
            (Source::EtwTarget, None, Some(metadata)) => Ok(metadata),
            (Source::FixtureSelfReport | Source::EtwOwned, Some(raw), None) => Ok(raw),
            _ => Err(invalid_data("invalid evidence source artifact")),
        }
    }
}

#[derive(Deserialize, Serialize)]
struct NativeLoss {
    session_events_lost: u32,
    log_buffers_lost: u32,
    etl_events_lost: u32,
    etl_buffers_lost: u32,
}

#[derive(Deserialize)]
struct TargetReceipt {
    selectors: target::Request,
    observation: Option<Value>,
}

#[derive(Deserialize)]
struct ObservationReceipt {
    schema_version: u32,
    observation_id: String,
    ready_qpc: String,
    stop_qpc: String,
    markers: Vec<ObservationMarker>,
}

#[derive(Deserialize)]
struct ObservationMarker {
    marker_id: String,
    label: Option<String>,
    qpc: String,
}

fn marker_window(receipt: &TargetReceipt, range: &MarkerRange) -> io::Result<(i64, i64)> {
    let value = receipt
        .observation
        .as_ref()
        .ok_or_else(|| input_error("capture has no compatible observation markers"))?;
    let observation: ObservationReceipt = serde_json::from_value(value.clone())
        .map_err(|_| invalid_data("invalid observation receipt"))?;
    if observation.schema_version != 1 || observation.observation_id.is_empty() {
        return Err(invalid_data("unsupported observation receipt"));
    }
    let ready =
        ticks(&observation.ready_qpc).map_err(|_| invalid_data("invalid observation QPC"))?;
    let stop = ticks(&observation.stop_qpc).map_err(|_| invalid_data("invalid observation QPC"))?;
    if ready > stop {
        return Err(invalid_data("invalid observation window"));
    }
    let mut ids = std::collections::HashSet::new();
    let mut start = None;
    let mut end = None;
    for marker in &observation.markers {
        let qpc = ticks(&marker.qpc).map_err(|_| invalid_data("invalid marker QPC"))?;
        if marker.marker_id.is_empty()
            || !ids.insert(&marker.marker_id)
            || !(ready..=stop).contains(&qpc)
        {
            return Err(invalid_data("invalid observation marker"));
        }
        let _ = &marker.label;
        if marker.marker_id == range.start {
            start = Some(qpc);
        }
        if marker.marker_id == range.end {
            end = Some(qpc);
        }
    }
    let lo = start.ok_or_else(|| input_error("start marker not found"))?;
    let hi = end.ok_or_else(|| input_error("end marker not found"))?;
    if lo >= hi {
        return Err(input_error("invalid marker window"));
    }
    Ok((lo, hi))
}

fn input_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn capture_path(capture_id: &str) -> io::Result<PathBuf> {
    if capture_id.len() > 96
        || !(capture_id.starts_with("fixture-") || capture_id.starts_with("etw-"))
        || capture_id
            .bytes()
            .any(|ch| !ch.is_ascii_alphanumeric() && ch != b'-')
    {
        return Err(input_error("invalid capture ID"));
    }
    Ok(evidence_directory()?.join(capture_id))
}

fn plain_file(path: &Path, max_bytes: u64) -> io::Result<File> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.len() > max_bytes
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid or oversized evidence artifact",
        ));
    }
    File::open(path)
}

fn write_json_line(
    writer: &mut impl Write,
    value: &impl Serialize,
    remaining: &mut u64,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    let count = bytes.len() as u64 + 1;
    if count > *remaining {
        return Err(invalid_data("evidence artifact exceeds its size limit"));
    }
    writer.write_all(&bytes)?;
    writer.write_all(b"\n")?;
    *remaining -= count;
    Ok(())
}

fn save_json(path: &Path, value: &impl Serialize, max_bytes: u64) -> io::Result<()> {
    let mut file = File::create_new(path)?;
    let mut remaining = max_bytes;
    write_json_line(&mut file, value, &mut remaining)?;
    file.sync_all()
}

fn digest_artifact(dir: &Path, filename: &str) -> io::Result<Artifact> {
    // The page allocator can extend a 6 MiB payload past 16 MiB with redb's
    // second index. Only that fixed backend filename gets a larger disk limit.
    let limit = if filename == Backend::Redb.filename() {
        MAX_REDB_INDEX_BYTES
    } else {
        MAX_ARTIFACT_BYTES
    };
    let file = plain_file(&dir.join(filename), limit)?;
    let mut reader = file.take(limit + 1);
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 16384];
    let mut bytes = 0u64;
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        bytes += n as u64;
        hash.update(&buffer[..n]);
    }
    if bytes > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "evidence artifact grew beyond its size limit",
        ));
    }
    Ok(Artifact {
        filename: filename.to_owned(),
        sha256: format!("{:x}", hash.finalize()),
        bytes,
    })
}

struct Collected {
    rows: target::Batches,
    frequency_hz: String,
    utc_anchors: Vec<Clock>,
    coverage_qpc: (i64, i64),
    coverage_complete: bool,
    native_loss: Option<NativeLoss>,
}

fn prepare_capture(
    root: &Path,
    source: FixtureSource,
) -> io::Result<(String, PathBuf, Source, Collected)> {
    match source {
        FixtureSource::FixtureSelfReport => {
            let source = Source::FixtureSelfReport;
            let capture = fixture::run().map_err(|failure| failure.cause)?;
            let capture_id = capture.id().to_owned();
            let dir = root.join(&capture_id);
            fs::create_dir(&dir)?;
            save_json(&dir.join(source.filename()), &capture, MAX_ARTIFACT_BYTES)?;
            let rows = capture.rows()?;
            let coverage_qpc = (rows[0].qpc, capture.coverage_end()?);
            Ok((
                capture_id,
                dir,
                source,
                Collected {
                    rows: rows.into(),
                    frequency_hz: capture.clock().frequency_hz.clone(),
                    utc_anchors: vec![capture.clock().clone()],
                    coverage_qpc,
                    coverage_complete: true,
                    native_loss: None,
                },
            ))
        }
        FixtureSource::EtwOwned => {
            let source = Source::EtwOwned;
            let capture_id = fixture::new_etw_capture_id()?;
            let dir = root.join(&capture_id);
            fs::create_dir(&dir)?;
            let before = timebase::sample()?;
            let trace = etw::run_owned_in(&dir)?;
            let after = timebase::sample()?;
            let coverage_qpc = (
                trace.events.iter().map(|event| event.qpc_before).min(),
                trace.events.iter().map(|event| event.qpc_after).max(),
            );
            let (Some(start), Some(end)) = coverage_qpc else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty owned ETL",
                ));
            };
            let end = end
                .checked_add(1)
                .ok_or_else(|| input_error("ETW interval overflow"))?;
            let rows = trace
                .events
                .iter()
                .map(|event| {
                    Ok(Row {
                        sequence: i64::from(event.sequence),
                        qpc: event.qpc,
                        process_id: event.process_id,
                        kind: "etw_owned_marker".to_owned(),
                        data: serde_json::to_vec(&json!({
                            "emission_qpc_before": event.qpc_before.to_string(),
                            "emission_qpc_after": event.qpc_after.to_string()
                        }))?,
                    })
                })
                .collect::<io::Result<Vec<_>>>()?;
            save_json(&dir.join(ETW_RECEIPT_FILE), &trace, MAX_ARTIFACT_BYTES)?;
            Ok((
                capture_id,
                dir,
                source,
                Collected {
                    rows: rows.into(),
                    frequency_hz: trace.qpc_frequency_hz.to_string(),
                    utc_anchors: vec![before, after],
                    coverage_qpc: (start, end),
                    coverage_complete: trace.events_lost == 0
                        && trace.log_buffers_lost == 0
                        && trace.etl_events_lost == 0
                        && trace.etl_buffers_lost == 0,
                    native_loss: Some(NativeLoss {
                        session_events_lost: trace.events_lost,
                        log_buffers_lost: trace.log_buffers_lost,
                        etl_events_lost: trace.etl_events_lost,
                        etl_buffers_lost: trace.etl_buffers_lost,
                    }),
                },
            ))
        }
    }
}

pub fn record(request: RecordRequest) -> io::Result<Value> {
    let (capture_id, dir, source, collected) =
        prepare_capture(&evidence_directory()?, request.source)?;
    seal_capture(&dir, capture_id, source, request.backend, collected)
}

pub fn record_target(request: TargetRecordRequest) -> io::Result<Value> {
    request.capture.validate()?;
    let root = evidence_directory()?;
    let captured = target::capture(request.capture)?;
    seal_target_capture(&root, request.backend, captured)
}

#[derive(Serialize)]
struct TargetLine<'a> {
    sequence: String,
    qpc: String,
    process_id: u32,
    kind: &'a str,
    provenance: &'static str,
    details: &'a serde_json::value::RawValue,
}

struct MetadataWriter {
    writer: BufWriter<File>,
    remaining: u64,
    buffer: Vec<u8>,
}

impl MetadataWriter {
    fn create(path: &Path) -> io::Result<Self> {
        Ok(Self {
            writer: BufWriter::new(File::create_new(path)?),
            remaining: MAX_ARTIFACT_BYTES,
            buffer: Vec::new(),
        })
    }

    fn append(&mut self, rows: &[Row], (start, end): (i64, i64)) -> io::Result<()> {
        for row in rows {
            if row.sequence < 0 || !(start..end).contains(&row.qpc) {
                return Err(invalid_data(
                    "target row is outside the capture interval or sequence domain",
                ));
            }
            if row.data.len() as u64 > self.remaining {
                return Err(invalid_data("evidence artifact exceeds its size limit"));
            }
            let line = TargetLine {
                sequence: row.sequence.to_string(),
                qpc: row.qpc.to_string(),
                process_id: row.process_id,
                kind: &row.kind,
                provenance: TARGET_METADATA_PROVENANCE,
                details: serde_json::from_slice(&row.data)?,
            };
            self.buffer.clear();
            serde_json::to_writer(&mut self.buffer, &line)?;
            self.buffer.push(b'\n');
            self.remaining = self
                .remaining
                .checked_sub(self.buffer.len() as u64)
                .ok_or_else(|| invalid_data("evidence artifact exceeds its size limit"))?;
            self.writer.write_all(&self.buffer)?;
        }
        Ok(())
    }

    fn finish(mut self) -> io::Result<()> {
        self.writer.flush()?;
        self.writer.get_ref().sync_all()
    }
}

pub(crate) fn seal_target_capture(
    root: &Path,
    backend: Backend,
    captured: target::Capture,
) -> io::Result<Value> {
    let source = Source::EtwTarget;
    let capture_id = fixture::new_etw_capture_id()?;
    let dir = root.join(&capture_id);
    fs::create_dir(&dir)?;
    let result = (|| {
        if captured.coverage_qpc.0 >= captured.coverage_qpc.1 {
            return Err(invalid_data("invalid target capture interval"));
        }
        save_json(
            &dir.join(ETW_RECEIPT_FILE),
            &captured.receipt,
            MAX_ARTIFACT_BYTES,
        )?;
        seal_capture(
            &dir,
            capture_id,
            source,
            backend,
            Collected {
                rows: captured.rows,
                frequency_hz: captured.frequency_hz,
                utc_anchors: captured.utc_anchors,
                coverage_qpc: captured.coverage_qpc,
                coverage_complete: captured.coverage_complete,
                native_loss: None,
            },
        )
    })();
    if result.is_err() {
        for filename in [
            source.filename(),
            ETW_RECEIPT_FILE,
            backend.filename(),
            "events.sqlite-wal",
            "events.sqlite-shm",
            "events.sqlite-journal",
            "manifest.pending",
        ] {
            let _ = fs::remove_file(dir.join(filename));
        }
        let _ = fs::remove_dir(dir);
    }
    result
}

fn seal_capture(
    dir: &Path,
    capture_id: String,
    source: Source,
    backend: Backend,
    mut collected: Collected,
) -> io::Result<Value> {
    let index_file = backend.filename();
    let index_path = dir.join(index_file);
    let mut store = backend.create(&index_path)?;
    let mut metadata = if matches!(source, Source::EtwTarget) {
        Some(MetadataWriter::create(&dir.join(source.filename()))?)
    } else {
        None
    };
    let mut rows = 0;
    collected.rows.visit(|batch| {
        if let Some(writer) = &mut metadata {
            writer.append(batch, collected.coverage_qpc)?;
        }
        store.append(batch)?;
        rows += batch.len();
        Ok(())
    })?;
    if let Some(writer) = metadata {
        writer.finish()?;
    }
    store.seal()?;
    backend.validate_sealed(&index_path)?;
    let index = digest_artifact(dir, index_file)?;
    let source_artifact = digest_artifact(dir, source.filename())?;
    let (raw, retained_metadata) = match source {
        Source::EtwTarget => (None, Some(source_artifact)),
        Source::FixtureSelfReport | Source::EtwOwned => (Some(source_artifact), None),
    };
    let etw_receipt = source
        .receipt()
        .map(|filename| digest_artifact(dir, filename))
        .transpose()?;
    let manifest = Manifest {
        version: SCHEMA_VERSION,
        qpc_clock_domain: format!("{capture_id}:qpc"),
        capture_id,
        backend,
        source,
        analysis_profile: source.profile().to_owned(),
        frequency_hz: collected.frequency_hz,
        utc_anchors: collected.utc_anchors,
        qpc_start: collected.coverage_qpc.0.to_string(),
        qpc_end: collected.coverage_qpc.1.to_string(),
        coverage_complete: collected.coverage_complete,
        native_loss: collected.native_loss,
        rows,
        raw,
        index,
        etw_receipt,
        retained_metadata,
    };
    let response = serde_json::to_value(&manifest)?;
    let staged = dir.join("manifest.pending");
    save_json(&staged, &manifest, MAX_MANIFEST_BYTES)?;
    fs::rename(staged, dir.join("manifest.json"))?;
    Ok(response)
}

fn load_manifest(dir: &Path, capture_id: &str) -> io::Result<Manifest> {
    manifest_with_digest(dir, capture_id).map(|(m, _)| m)
}

fn manifest_with_digest(dir: &Path, capture_id: &str) -> io::Result<(Manifest, String)> {
    let metadata = fs::symlink_metadata(dir)?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid evidence directory",
        ));
    }
    let mut bytes = Vec::new();
    plain_file(&dir.join("manifest.json"), MAX_MANIFEST_BYTES)?
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(invalid_data("oversized manifest"));
    }
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    if manifest.version != SCHEMA_VERSION
        || manifest.capture_id != capture_id
        || manifest.qpc_clock_domain != format!("{capture_id}:qpc")
        || manifest.analysis_profile != manifest.source.profile()
        || manifest.source_artifact()?.filename != manifest.source.filename()
        || manifest.index.filename != manifest.backend.filename()
        || manifest
            .etw_receipt
            .as_ref()
            .map(|artifact| artifact.filename.as_str())
            != manifest.source.receipt()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid evidence manifest",
        ));
    }
    Ok((manifest, format!("{:x}", Sha256::digest(bytes))))
}

fn load_capture(capture_id: &str) -> io::Result<(PathBuf, Manifest)> {
    let dir = capture_path(capture_id)?;
    let manifest = load_manifest(&dir, capture_id)?;
    Ok((dir, manifest))
}

fn verify_artifact(dir: &Path, artifact: &Artifact) -> io::Result<()> {
    if digest_artifact(dir, &artifact.filename)? != *artifact {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "evidence digest mismatch",
        ));
    }
    Ok(())
}

fn verify_sealed(dir: &Path, manifest: &Manifest) -> io::Result<()> {
    manifest
        .backend
        .validate_sealed(&dir.join(&manifest.index.filename))?;
    verify_artifact(dir, manifest.source_artifact()?)?;
    verify_artifact(dir, &manifest.index)?;
    if let Some(receipt) = &manifest.etw_receipt {
        verify_artifact(dir, receipt)?;
    }
    Ok(())
}

pub fn verify(request: CaptureRequest) -> io::Result<Value> {
    let (dir, manifest) = load_capture(&request.capture_id)?;
    verify_sealed(&dir, &manifest)?;
    Ok(serde_json::to_value(manifest)?)
}

fn ticks(value: &str) -> io::Result<i64> {
    value
        .parse()
        .map_err(|_| input_error("invalid decimal QPC or sequence value"))
}

pub fn query(request: QueryRequest) -> io::Result<Value> {
    let (dir, manifest) = load_capture(&request.capture_id)?;
    query_capture(&dir, manifest, request)
}

fn query_capture(dir: &Path, manifest: Manifest, request: QueryRequest) -> io::Result<Value> {
    let start = ticks(&manifest.qpc_start)?;
    let end = ticks(&manifest.qpc_end)?;
    if request.marker_range.is_some() && (request.qpc_start.is_some() || request.qpc_end.is_some())
    {
        return Err(input_error(
            "marker range and QPC bounds are mutually exclusive",
        ));
    }
    // Do not read marker IDs or selectors until all sealed artifacts are verified.
    verify_sealed(dir, &manifest)?;
    let target_metadata = matches!(manifest.source, Source::EtwTarget);
    let receipt: Option<TargetReceipt> =
        if target_metadata && (request.marker_range.is_some() || request.process_id.is_some()) {
            Some(serde_json::from_reader(plain_file(
                &dir.join(ETW_RECEIPT_FILE),
                MAX_ARTIFACT_BYTES,
            )?)?)
        } else {
            None
        };
    let (lo, hi) = if let Some(range) = &request.marker_range {
        let receipt = receipt
            .as_ref()
            .ok_or_else(|| input_error("marker range requires target observation evidence"))?;
        marker_window(receipt, range)?
    } else {
        (
            request
                .qpc_start
                .as_deref()
                .map(ticks)
                .transpose()?
                .unwrap_or(start),
            request
                .qpc_end
                .as_deref()
                .map(ticks)
                .transpose()?
                .unwrap_or(end),
        )
    };
    let limit = request.limit.unwrap_or(MAX_PAGE_ROWS);
    if lo >= hi || !(1..=MAX_PAGE_ROWS).contains(&limit) {
        return Err(input_error("invalid query window or page limit"));
    }
    let query_id = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(
            &manifest,
            lo,
            hi,
            request.process_id,
        ))?)
    );
    let after = if let Some(cursor) = request.cursor {
        let qpc = ticks(&cursor.qpc)?;
        let sequence = ticks(&cursor.sequence)?;
        if cursor.query_id != query_id || !(lo..hi).contains(&qpc) || sequence < 0 {
            return Err(input_error("cursor does not match the sealed query"));
        }
        Some((qpc, sequence))
    } else {
        None
    };
    let outside_scope = if target_metadata && let Some(pid) = request.process_id {
        !receipt
            .as_ref()
            .expect("target receipt loaded for PID query")
            .selectors
            .contains_pid(pid)
    } else {
        false
    };
    let mut rows = if outside_scope {
        Vec::new()
    } else {
        let store = manifest.backend.open(&dir.join(&manifest.index.filename))?;
        store.query(&Window {
            qpc_start: lo,
            qpc_end: hi,
            process_id: request.process_id,
            after,
            limit: limit + 1,
        })?
    };
    let has_next = rows.len() > limit;
    rows.truncate(limit);
    let cursor = rows.last().filter(|_| has_next).map(|row| Cursor {
        query_id: query_id.clone(),
        qpc: row.qpc.to_string(),
        sequence: row.sequence.to_string(),
    });
    let source_artifact = manifest.source_artifact()?;
    let events = rows
        .into_iter()
        .map(|row| {
            let details: Value = serde_json::from_slice(&row.data)?;
            let mut locator = json!({
                "sha256": source_artifact.sha256,
                "sequence": row.sequence.to_string()
            });
            if target_metadata {
                locator["provenance"] = json!(TARGET_METADATA_PROVENANCE);
            }
            Ok(json!({
                "sequence": row.sequence.to_string(), "qpc": row.qpc.to_string(),
                "process_id": row.process_id, "kind": row.kind, "details": details,
                "locator": locator
            }))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let status = if hi <= start || lo >= end {
        "outside_capture"
    } else if outside_scope {
        "outside_scope"
    } else if manifest.coverage_complete && lo >= start && hi <= end {
        "complete"
    } else {
        "partial"
    };
    let mut coverage = json!({
        "status": status,
        "capture_qpc_start": manifest.qpc_start,
        "capture_qpc_end": manifest.qpc_end,
        "native_loss": manifest.native_loss,
    });
    if target_metadata {
        coverage["row_scope"] = json!(target::ROW_SCOPE);
        coverage["loss_scope"] = json!(target::LOSS_SCOPE);
        coverage["etw_receipt"] = json!(manifest.etw_receipt);
    }
    let mut result = json!({
        "capture_id": manifest.capture_id,
        "source": manifest.source,
        "analysis_profile": manifest.analysis_profile,
        "qpc_clock_domain": manifest.qpc_clock_domain,
        "qpc_frequency_hz": manifest.frequency_hz,
        "coverage": coverage,
        "query_id": query_id,
        "events": events,
        "next_cursor": cursor
    });
    if let Some(range) = request.marker_range {
        result["marker_range"] = serde_json::to_value(range)?;
    }
    Ok(result)
}
