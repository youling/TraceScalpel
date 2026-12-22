use super::super::{MAX_PAGE_ROWS, MarkerRange, marker_window};
use super::{
    Base, Entry, Header,
    archive::{self, Archive},
    input_error, invalid_data, summary, ticks,
};
use crate::storage::{Row, Window};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io;

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum View {
    #[default]
    Merged,
    Unplaced,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    timeline_id: String,
    #[serde(default)]
    view: View,
    qpc_start: Option<String>,
    qpc_end: Option<String>,
    marker_range: Option<MarkerRange>,
    limit: Option<usize>,
    cursor: Option<Cursor>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    query_id: String,
    qpc: String,
    runtime: bool,
    position: String,
}

impl Request {
    fn window(&self, base: &Base) -> io::Result<(i64, i64)> {
        let explicit = self.qpc_start.is_some() || self.qpc_end.is_some();
        if self.view == View::Unplaced && (explicit || self.marker_range.is_some()) {
            return Err(input_error(
                "unplaced events do not support a shared time range",
            ));
        }
        if let Some(range) = &self.marker_range {
            if explicit {
                return Err(input_error("choose either QPC or marker bounds"));
            }
            return marker_window(
                base.target
                    .as_ref()
                    .ok_or_else(|| input_error("capture has no markers"))?,
                range,
            );
        }
        let m = &base.manifest;
        let lo = ticks(self.qpc_start.as_ref().unwrap_or(&m.qpc_start))?;
        let hi = ticks(self.qpc_end.as_ref().unwrap_or(&m.qpc_end))?;
        if lo < 0 || lo >= hi {
            return Err(input_error("invalid timeline range"));
        }
        Ok((lo, hi))
    }
}

fn runtime_event(e: &Entry, header: &Header) -> Value {
    let instance = if e.instance_matched {
        "matched"
    } else if e.placement == super::Placement::WrongInstance {
        "mismatched"
    } else {
        "unknown"
    };
    let mut value = json!({"source":header.adapter,"kind":"runtime_timing","placement":e.placement,
        "time_quality":if e.placement!=super::Placement::Placed{"unplaced"}else{header.clock_state.as_str()},
        "qpc":e.timing.qpc.map(|v|v.0.to_string()),"sequence":e.timing.seq.0.to_string(),
        "process_id":e.timing.pid,"creation_filetime":e.timing.creation_filetime.map(|v|v.0.to_string()),
        "instance":instance,"relative_ms":e.timing.relative_ms.map(|v|v.0.to_string()),
        "event_id":e.timing.event_id,
        "locator":{"sha256":header.input_sha256,"line":e.line}});
    if let Some(stream) = &header.stream {
        value["kind"] = json!("runtime_event");
        value["source_id"] = json!(stream.source_id);
        value["producer"] = json!(stream.source);
        value["tid"] = json!(e.tid);
        value["process_id"] = json!(stream.pid);
        value["creation_filetime"] = json!(stream.target_creation_filetime);
        value["sequence_scope"] = json!("stream");
    }
    if let Some(d) = &e.diagnostic {
        value["kind"] = json!(d.category);
        value["epoch_ms"] = json!(d.epoch_ms.map(|v| v.to_string()));
        if let Some(c) = &header.calibration {
            if e.placement == super::Placement::Placed {
                value["confidence"] = json!("low");
                value["time_basis"] = json!("estimated_utc_from_anchor");
                value["uncertainty_ms"] = json!(
                    c.anchor_residual_ms
                        .zip(c.max_anchor_span_ms)
                        .map(|(ms, span)| ms
                            + span
                            + f64::from(d.bucket_ms)
                            + d.epoch_jitter() as f64)
                );
            } else if matches!(
                e.placement,
                super::Placement::OutsideCapture | super::Placement::ClockUnaligned
            ) {
                value["reason"] = json!(if e.placement == super::Placement::ClockUnaligned {
                    &header.clock_state
                } else if c.time_overlap == Some(false) {
                    "no_time_overlap"
                } else {
                    "outside_capture"
                });
            }
        }
        value["diagnostic"] = json!(d);
        value["sequence_scope"] = json!("input_line");
        value["estimated_bucket_qpc"] =
            json!(e.estimate.map(|(a, b)| [a.to_string(), b.to_string()]));
    }
    value
}

fn etw_event(base: &Base, r: &Row) -> io::Result<Value> {
    let details: Value = serde_json::from_slice(&r.data)?;
    let mut value = json!({"source":base.manifest.source,"time_quality":"native_qpc","kind":r.kind,"qpc":r.qpc.to_string(),
        "process_id":r.process_id,"creation_filetime":details.get("process_creation_filetime"),
        "sequence":r.sequence.to_string(),
        "locator":{"sha256":base.manifest.source_artifact()?.sha256,"sequence":r.sequence.to_string()}});
    if base.target.is_some() {
        value["locator"]["provenance"] = json!(super::super::TARGET_METADATA_PROVENANCE);
    }
    Ok(value)
}

// ETW comes first at the same tick. This order is for stable paging, never an inference of cause.
type Key = (i64, bool, i64);

fn page(
    index: &Archive<'_>,
    base: &Base,
    request: &Request,
    lo: i64,
    hi: i64,
    limit: usize,
    query_id: &str,
) -> io::Result<Vec<(Key, Value)>> {
    let merged = request.view == View::Merged;
    let mut after = None;
    let mut runtime_key = (lo as u64, 0);
    let mut unplaced = index.header.coverage.placed;
    if let Some(c) = &request.cursor {
        let q = ticks(&c.qpc)?;
        let pos = ticks(&c.position)?;
        if c.query_id != query_id || pos < 0 || (merged && !(lo..hi).contains(&q)) {
            return Err(input_error("cursor does not match this timeline query"));
        }
        if !merged {
            if !c.runtime
                || q != 0
                || (pos as usize) < unplaced
                || pos as usize >= index.header.coverage.rows
            {
                return Err(input_error("invalid unplaced position"));
            }
            unplaced = pos as usize + 1;
        } else if c.runtime {
            let offset = usize::from(index.header.stream.is_some());
            if pos as usize <= offset || pos as usize > index.header.coverage.rows + offset {
                return Err(input_error("invalid runtime position"));
            }
            after = Some((q, i64::MAX));
            runtime_key = (q as u64, pos as usize + 1);
        } else {
            after = Some((q, pos));
            runtime_key = (q as u64, 0);
        }
    }

    let mut results = Vec::with_capacity((limit + 1) * 2);
    if !merged {
        for i in unplaced..index.header.coverage.rows.min(unplaced + limit + 1) {
            results.push((
                (0, true, i as i64),
                runtime_event(&index.entry(i)?, &index.header),
            ));
        }
        return Ok(results);
    }
    let m = &base.manifest;
    let store = m.backend.open(&base.dir.join(&m.index.filename))?;
    let rows = store.query(&Window {
        qpc_start: lo,
        qpc_end: hi,
        process_id: None,
        after,
        limit: limit + 1,
    })?;
    for row in rows {
        results.push(((row.qpc, false, row.sequence), etw_event(base, &row)?));
    }
    let start = index.lower_bound(runtime_key)?;
    for i in start..index.header.coverage.placed.min(start + limit + 1) {
        let e = index.entry(i)?;
        let q = e
            .sort_tick()
            .ok_or_else(|| invalid_data("missing runtime time"))? as i64;
        if q >= hi {
            break;
        }
        results.push(((q, true, e.line as i64), runtime_event(&e, &index.header)));
    }
    results.sort_unstable_by_key(|(k, _)| *k);
    Ok(results)
}

pub(crate) fn query(request: Request) -> io::Result<Value> {
    let limit = request.limit.unwrap_or(MAX_PAGE_ROWS);
    if !(1..=MAX_PAGE_ROWS).contains(&limit) {
        return Err(input_error("invalid timeline page limit"));
    }
    let bytes = archive::TIMELINE.open(&request.timeline_id)?;
    let index = Archive::parse(&bytes)?;
    let base = Base::open(&index.header.capture_id)?;
    if base.digest != index.header.manifest_sha256 {
        return Err(invalid_data("parent capture manifest changed"));
    }
    let (lo, hi) = request.window(&base)?;
    let query_id = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(
            &request.timeline_id,
            request.view,
            lo,
            hi,
            &request.marker_range
        ))?)
    );
    let mut rows = page(&index, &base, &request, lo, hi, limit, &query_id)?;
    let has_next = rows.len() > limit;
    rows.truncate(limit);
    let cursor = rows
        .last()
        .filter(|_| has_next)
        .map(|((q, runtime, pos), _)| Cursor {
            query_id: query_id.clone(),
            qpc: q.to_string(),
            runtime: *runtime,
            position: pos.to_string(),
        });
    let mut response = summary(&index.header, &base)?;
    let window = (request.view == View::Merged)
        .then(|| json!({"qpc_start":lo.to_string(),"qpc_end":hi.to_string()}));
    if request.view == View::Merged {
        let m = &base.manifest;
        let (start, end) = (ticks(&m.qpc_start)?, ticks(&m.qpc_end)?);
        let etw_status = if hi <= start || lo >= end {
            "outside_capture"
        } else if !m.coverage_complete || lo < start || hi > end {
            "partial"
        } else {
            "complete"
        };
        let n = index.lower_bound((hi as u64, 0))? - index.lower_bound((lo as u64, 0))?;
        response["window_coverage"] = json!({"etw":etw_status,"runtime_placed_in_window":n,
            "runtime_complete":null,"counts_scope":"window_across_pages","membership":"sort_point","bucket_overlap_at_boundaries":"unknown"});
    }
    response["timeline_id"] = json!(request.timeline_id);
    response["view"] = json!(request.view);
    response["window"] = json!(window);
    response["integrity"] = json!("verified");
    response["query_id"] = json!(query_id);
    response["events"] = Value::Array(rows.into_iter().map(|(_, event)| event).collect());
    response["next_cursor"] = json!(cursor);
    Ok(response)
}
