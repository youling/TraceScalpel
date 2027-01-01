//! Offline timing imports are independent of ETW collection and of the original seal.
mod adapter;
mod archive;
pub(super) use archive::{ACTION, SESSION};
mod clock;
pub(super) use clock::Calibration;
mod observation;
pub(super) use observation::conflict;
use observation::{Diagnostics, Observation};
mod frida;
mod legacy;
mod query;
pub(crate) mod source;
mod stream;

use super::{
    MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES, Manifest, Source, TargetReceipt, capture_path,
    evidence_directory, input_error, invalid_data, manifest_with_digest, plain_file, ticks,
    verify_sealed,
};
use adapter::{REGISTRY, Timing};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
};

pub(crate) use query::query;
const DEFAULT_TOLERANCE: u32 = 5;
const MAX_TOLERANCE: u32 = 100;
const VERSION: &str = "trace_scalpel.runtime_timeline.v1";
const MAX_LINES: usize = 65536;
const MAX_LINE: usize = 256 * 1024;
const MAX_INPUT: u64 = 8 * 1024 * 1024;

pub(crate) fn catalog() -> Value {
    json!({"contract":VERSION,"adapters":REGISTRY.iter().map(|a|a.contract()).collect::<Vec<_>>(),
        "mode":"offline","plan":"camera.plan_runtime_import","import":"camera.import_runtime",
        "query":"camera.query_timeline","capture_sources":["etw_owned","etw_target"],
        "input":"runtime-<input_id>.jsonl","max_bytes":MAX_INPUT,"max_line_bytes":MAX_LINE,
        "max_rows":MAX_LINES,"max_page_rows":super::MAX_PAGE_ROWS,"views":["merged","unplaced"],
        "alignment":["caller_attested_same_boot_event_qpc","same_host_utc_estimate"],"requires_elevation":false})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Import {
    capture_id: String,
    adapter: String,
    input_id: String,
    clock: Option<ClockBinding>,
    #[serde(default)]
    same_host: bool,
    #[serde(default)]
    single_json: bool,
    timestamp_tolerance_ms: Option<u32>,
    anchor_tolerance_ms: Option<u32>,
    expected_sha256: Option<String>,
    reported_drops: Option<u64>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ClockBinding {
    domain: String,
    frequency_hz: String,
    same_boot: bool,
    uncertainty_ticks: Option<u64>,
}

#[derive(Deserialize, Serialize)]
struct Header {
    schema: String,
    version: String,
    capture_id: String,
    manifest_sha256: String,
    clock_state: String,
    single_json: bool,
    input_id: String,
    input_sha256: String,
    input_bytes: u64,
    adapter: String,
    clock: Option<ClockBinding>,
    reported_drops: Option<u64>,
    coverage: Coverage,
    #[serde(skip_serializing_if = "Option::is_none")]
    calibration: Option<clock::Report>,
    #[serde(skip_serializing_if = "Option::is_none")]
    diagnostics: Option<Diagnostics>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream: Option<stream::Stream>,
}

#[derive(Deserialize, Serialize, Default)]
struct Coverage {
    rows: usize,
    placed: usize,
    missing_time: usize,
    rate_limited_rows: usize,
    error_rows: usize,
    clock_unaligned: usize,
    outside_capture: usize,
    wrong_instance: usize,
    unknown_instance: usize,
    sequence_gaps: u64,
    first_placed_qpc: Option<String>,
    last_placed_qpc: Option<String>,
}

#[derive(Deserialize, Serialize, Copy, Clone, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Placement {
    Placed,
    MissingTime,
    ClockUnaligned,
    OutsideCapture,
    WrongInstance,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    line: usize,
    placement: Placement,
    instance_matched: bool,
    timing: Timing,
    #[serde(skip_serializing_if = "Option::is_none")]
    tid: Option<std::num::NonZeroU32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    diagnostic: Option<Box<Observation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    estimate: Option<(i64, i64)>,
}

impl Entry {
    fn sort_tick(&self) -> Option<u64> {
        self.estimate
            .map(|v| v.0 as u64)
            .or_else(|| self.timing.qpc.map(|v| v.0))
    }
}

struct Base {
    manifest: Manifest,
    digest: String,
    dir: PathBuf,
    target: Option<TargetReceipt>,
    target_coverage: Option<Value>,
}

impl Base {
    fn open(id: &str) -> io::Result<Self> {
        let dir = capture_path(id)?;
        let (manifest, digest) = manifest_with_digest(&dir, id)?;
        if matches!(manifest.source, Source::FixtureSelfReport) {
            return Err(input_error("runtime timelines require an ETW capture"));
        }
        verify_sealed(&dir, &manifest)?;
        let (target, target_coverage) = if matches!(manifest.source, Source::EtwTarget) {
            use io::Read;
            let mut bytes = Vec::new();
            let receipt = manifest
                .etw_receipt
                .as_ref()
                .ok_or_else(|| invalid_data("missing target receipt"))?;
            plain_file(&dir.join(super::ETW_RECEIPT_FILE), MAX_ARTIFACT_BYTES)?
                .take(MAX_ARTIFACT_BYTES + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 != receipt.bytes
                || format!("{:x}", Sha256::digest(&bytes)) != receipt.sha256
            {
                return Err(invalid_data("changed target receipt"));
            }
            let r: Value = serde_json::from_slice(&bytes)?;
            (
                Some(serde_json::from_slice(&bytes)?),
                Some({
                    let mut coverage = json!({
                        "row_scope":super::target::ROW_SCOPE,"loss_scope":super::target::LOSS_SCOPE,
                        "events_lost":r["session"]["stop_stats"]["events_lost"],
                        "log_buffers_lost":r["session"]["stop_stats"]["log_buffers_lost"],
                        "realtime_buffers_lost":r["session"]["stop_stats"]["realtime_buffers_lost"],
                        "row_budget_dropped":r["counts"]["row_budget_dropped"],
                        "byte_budget_dropped":r["counts"]["byte_budget_dropped"]
                    });
                    if let Some(count) = r["counts"].get("queue_dropped") {
                        coverage["queue_dropped"] = count.clone();
                    }
                    coverage
                }),
            )
        } else {
            (None, None)
        };
        Ok(Self {
            manifest,
            digest,
            dir,
            target,
            target_coverage,
        })
    }
}

fn open_input(name: &str, suffix: &str) -> io::Result<std::fs::File> {
    if !(1..=64).contains(&name.len())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return Err(input_error("invalid runtime input ID"));
    }
    plain_file(
        &evidence_directory()?.join(format!("runtime-{name}.{suffix}")),
        MAX_INPUT,
    )
}

fn sequence_gap(prev: &mut Option<u64>, seq: u64, line: usize) -> io::Result<u64> {
    let gap = if let Some(last) = *prev {
        seq.checked_sub(last)
            .filter(|delta| *delta > 0)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("sequence must strictly increase on line {line}"),
                )
            })?
            - 1
    } else {
        0
    };
    *prev = Some(seq);
    Ok(gap)
}

fn read_input(request: &Import, base: &Base) -> io::Result<(Header, Vec<Entry>)> {
    let mut adapter = adapter::bind(request, &base.manifest)?;
    let name = &request.input_id;
    let clock_state = adapter.clock_state;
    let aligned = matches!(clock_state, "caller_attested_qpc" | "utc_ms_estimate");
    let window = ticks(&base.manifest.qpc_start)?..ticks(&base.manifest.qpc_end)?;
    let suffix = if request.single_json { "json" } else { "jsonl" };
    let file = open_input(name, suffix)?;
    let mut reader = BufReader::new(file);
    let mut entries = Vec::new();
    let mut coverage = Coverage::default();
    let mut hash = Sha256::new();
    let mut input_bytes = 0;
    let mut bytes = Vec::new();
    let mut prev = None;
    let has_header = adapter.has_header();
    let mut stream = None;
    let mut stream_instance = None;
    loop {
        use io::Read;
        bytes.clear();
        let mut chunk = (&mut reader).take(MAX_LINE as u64 + 1);
        let count = if request.single_json {
            chunk.read_to_end(&mut bytes)?
        } else {
            chunk.read_until(b'\n', &mut bytes)?
        };
        if count == 0 {
            break;
        }
        input_bytes += count as u64;
        if count > MAX_LINE || input_bytes > MAX_INPUT || entries.len() >= MAX_LINES {
            return Err(input_error("runtime input exceeds budget"));
        }
        hash.update(&bytes);
        let line = entries.len() + 1 + usize::from(stream.is_some());
        let data = if line == 1 {
            bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes)
        } else {
            &bytes
        };
        if has_header && line == 1 {
            let meta = stream::Stream::parse(data, request.clock.as_ref())?;
            stream_instance = base.target.as_ref().map(|receipt| {
                receipt
                    .selectors
                    .contains_instance(meta.pid.get(), meta.target_creation_filetime.0)
            });
            stream = Some(meta);
            continue;
        }
        let adapter::Decoded {
            timing,
            diagnostic,
            tid,
        } = adapter.decode(data, line)?;
        coverage.sequence_gaps += sequence_gap(&mut prev, timing.seq.0, line)?;
        let instance = match (&base.target, timing.pid, timing.creation_filetime) {
            (Some(receipt), Some(pid), Some(created)) => {
                Some(receipt.selectors.contains_instance(pid, created.0))
            }
            _ => stream_instance,
        };
        if instance.is_none() {
            coverage.unknown_instance += 1;
        }
        let mut estimate = None;
        let point = if let Some(d) = &diagnostic {
            coverage.rate_limited_rows += usize::from(d.rate_limited);
            coverage.error_rows += usize::from(d.diagnostic_error);
            if let Some(stats) = &mut adapter.diagnostics {
                stats.observe(line, d);
            }
            d.epoch_ms.map(|ms| {
                estimate = adapter
                    .calibration
                    .as_mut()
                    .and_then(|c| c.observe(ms, d.bucket_ms));
                estimate.map_or(-1, |(a, _)| a)
            })
        } else {
            timing.qpc.map(|q| q.0 as i64)
        };
        let placement = match point {
            _ if instance == Some(false) => {
                coverage.wrong_instance += 1;
                Placement::WrongInstance
            }
            None => {
                coverage.missing_time += 1;
                Placement::MissingTime
            }
            Some(_) if !aligned => {
                coverage.clock_unaligned += 1;
                Placement::ClockUnaligned
            }
            Some(q) if !window.contains(&q) => {
                coverage.outside_capture += 1;
                Placement::OutsideCapture
            }
            Some(_) => {
                coverage.placed += 1;
                Placement::Placed
            }
        };
        entries.push(Entry {
            line,
            placement,
            instance_matched: instance == Some(true),
            timing,
            tid,
            diagnostic,
            estimate,
        });
    }
    // An explicit zero-row header can report source loss. An empty file cannot.
    if has_header && stream.is_none() {
        return Err(input_error("missing runtime stream header on line 1"));
    }
    let input_sha256 = format!("{:x}", hash.finalize());
    if request
        .expected_sha256
        .as_ref()
        .is_some_and(|s| s != &input_sha256)
    {
        return Err(input_error("runtime input changed since preflight"));
    }
    coverage.rows = entries.len();
    // Sort once. Ties keep source-line order, unplaced rows have no shared clock.
    entries.sort_unstable_by_key(|e| {
        (
            if e.placement == Placement::Placed {
                e.sort_tick().unwrap_or(u64::MAX)
            } else {
                u64::MAX
            },
            e.line,
        )
    });
    let placed = &entries[..coverage.placed];
    coverage.first_placed_qpc = placed
        .first()
        .and_then(|e| e.timing.qpc)
        .map(|q| q.0.to_string());
    coverage.last_placed_qpc = placed
        .last()
        .and_then(|e| e.timing.qpc)
        .map(|q| q.0.to_string());
    Ok((
        Header {
            schema: VERSION.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            capture_id: request.capture_id.clone(),
            manifest_sha256: base.digest.clone(),
            clock_state: clock_state.to_string(),
            single_json: request.single_json,
            input_id: name.clone(),
            input_sha256,
            input_bytes,
            adapter: request.adapter.clone(),
            clock: request.clock.clone(),
            reported_drops: stream
                .as_ref()
                .and_then(|s| s.events_dropped)
                .map(|n| n.0)
                .or(request.reported_drops),
            stream,
            coverage,
            calibration: adapter.calibration.map(|c| c.report()),
            diagnostics: adapter.diagnostics,
        },
        entries,
    ))
}

fn summary(header: &Header, base: &Base) -> io::Result<Value> {
    let m = &base.manifest;
    let mut result = json!({"receipt":header,"clock_state":header.clock_state,"target_coverage":base.target_coverage,
        "loss_state":if header.coverage.sequence_gaps!=0 || header.reported_drops.is_some_and(|n|n>0) {
            "gaps_or_drops"
        } else if header.reported_drops==Some(0) {"zero_reported"} else {"unknown"},
        "etw":{"source":m.source,"capture_id":m.capture_id,"rows":m.rows,"qpc_start":m.qpc_start,
            "qpc_end":m.qpc_end,"frequency_hz":m.frequency_hz,"coverage_complete":m.coverage_complete,
            "native_loss":m.native_loss,"receipt":m.etw_receipt},
        "ordering":"display_only_no_causality","runtime_window":"observed_rows_only"});
    result["source_coverage"] = observation::source_coverage(header);
    if let Some(d) = &header.diagnostics {
        result["normalization"] = d.normalization();
    }
    if let Some(c) = &header.calibration {
        result["time_overlap_scope"] = json!("source_envelope");
        result["time_overlap"] = json!(c.time_overlap);
        result["overlapping_buckets"] = json!(c.overlapping_buckets);
        result["window_delta_ms"] = json!(c.window_delta_ms);
        result["anchor_residual_ms"] = json!(c.anchor_residual_ms);
        result["anchor_tolerance_ms"] = json!(c.anchor_tolerance_ms);
        result["estimated_rows"] = json!(header.coverage.placed);
        let mut reasons = Vec::new();
        if c.time_overlap == Some(false) {
            reasons.push("no_time_overlap");
        } else if c.overlapping_buckets == Some(0) {
            reasons.push("no_bucket_in_window");
        }
        if header.clock_state != "utc_ms_estimate" {
            reasons.push(&header.clock_state);
        }
        if header.coverage.outside_capture > 0 && c.time_overlap != Some(false) {
            reasons.push("outside_capture");
        }
        if header.coverage.wrong_instance > 0 {
            reasons.push("wrong_instance");
        }
        if header.coverage.missing_time > 0 {
            reasons.push("missing_time");
        }
        result["unplaced_reasons"] = json!(reasons);
    }
    Ok(result)
}

pub(crate) fn plan(request: Import) -> io::Result<Value> {
    prepare(request, false)
}
pub(crate) fn import(request: Import) -> io::Result<Value> {
    prepare(request, true)
}

fn prepare(request: Import, persist: bool) -> io::Result<Value> {
    let base = Base::open(&request.capture_id)?;
    let (header, entries) = read_input(&request, &base)?;
    let mut result = summary(&header, &base)?;
    let (id, bytes) = archive::encode(&header, &entries, persist)?;
    result["state"] = json!(if persist { "sealed" } else { "planned" });
    if persist {
        archive::TIMELINE.publish(&id, &bytes)?;
        result["timeline_id"] = json!(id);
    } else {
        result["planned_timeline_id"] = json!(id);
    }
    Ok(result)
}
