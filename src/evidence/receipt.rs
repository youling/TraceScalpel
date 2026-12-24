//! Read-only projections of verified evidence. Loss counters never belong to a slice.
use super::{
    ETW_RECEIPT_FILE, MAX_ARTIFACT_BYTES, Source, TARGET_METADATA_PROVENANCE, Window, capture_path,
    input_error, invalid_data, manifest_with_digest, plain_file, runtime, target, ticks,
    verify_sealed,
};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{self, Read};

const SCHEMA: &str = "trace_scalpel.observation_receipt.v1";
type Range = (i64, i64);

fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    #[serde(default, deserialize_with = "present")]
    capture_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    source_seal_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    timeline_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    qpc_start: Option<String>,
    #[serde(default, deserialize_with = "present")]
    qpc_end: Option<String>,
}

fn window(range: Option<Range>) -> Value {
    json!({"qpc_start":range.map(|v| v.0.to_string()),"qpc_end":range.map(|v| v.1.to_string())})
}

pub(crate) fn read(request: Request) -> io::Result<Value> {
    let range = match (&request.qpc_start, &request.qpc_end) {
        (None, None) => None,
        (Some(a), Some(b)) if [a, b].iter().all(|s| s.bytes().all(|b| b.is_ascii_digit())) => {
            let (lo, hi) = (ticks(a)?, ticks(b)?);
            if lo >= hi || lo.to_string() != *a || hi.to_string() != *b {
                return Err(input_error("invalid receipt QPC range"));
            }
            Some((lo, hi))
        }
        _ => {
            return Err(input_error(
                "supply both unsigned decimal QPC bounds or neither",
            ));
        }
    };
    let mut response = json!({"schema":SCHEMA,"integrity":"verified","window":window(range)});
    match (
        request.capture_id,
        request.timeline_id,
        request.source_seal_id,
    ) {
        (Some(id), None, None) => {
            let (source, effective) = capture(&id, range, None)?;
            response["capture_id"] = json!(id);
            response["window"] = window(Some(effective));
            response["sources"] = json!([source]);
        }
        (None, Some(id), None) => {
            // The timeline query verifies the archive and its parent binding and
            // counts all placed points. Discard the single page item.
            let mut params = window(range);
            params["timeline_id"] = json!(id);
            params["limit"] = json!(1);
            let page = runtime::query(serde_json::from_value(params)?)?;
            let h = &page["receipt"];
            let parent = h["capture_id"]
                .as_str()
                .ok_or_else(|| invalid_data("missing timeline parent"))?;
            let digest = h["manifest_sha256"]
                .as_str()
                .ok_or_else(|| invalid_data("missing parent digest"))?;
            let (etw, effective) = capture(parent, range, Some(digest))?;
            response["timeline_id"] = json!(id);
            response["window"] = window(Some(effective));
            response["sources"] = json!([etw, imported(&page)]);
        }
        (None, None, Some(id)) => {
            let (summary, count) = runtime::source::receipt(&id, range)?;
            response["source_seal_id"] = json!(id);
            response["sources"] = json!([standalone(&summary, count)]);
        }
        _ => {
            return Err(input_error(
                "select exactly one capture_id, timeline_id or source_seal_id",
            ));
        }
    }
    if serde_json::to_vec(&response)?.len() > 64 * 1024 {
        return Err(invalid_data("observation receipt exceeds summary budget"));
    }
    Ok(response)
}

fn capture(
    id: &str,
    range: Option<Range>,
    parent_digest: Option<&str>,
) -> io::Result<(Value, Range)> {
    let dir = capture_path(id)?;
    let (m, digest) = manifest_with_digest(&dir, id)?;
    if parent_digest.is_some_and(|expected| expected != digest) {
        return Err(invalid_data("timeline parent changed during receipt read"));
    }
    verify_sealed(&dir, &m)?;
    let (start, end) = (ticks(&m.qpc_start)?, ticks(&m.qpc_end)?);
    if start < 0 || start >= end {
        return Err(invalid_data("invalid sealed capture interval"));
    }
    let (lo, hi) = range.unwrap_or((start, end));
    let r = if matches!(m.source, Source::EtwTarget) {
        let artifact = m
            .etw_receipt
            .as_ref()
            .ok_or_else(|| invalid_data("missing target receipt"))?;
        let mut bytes = Vec::new();
        plain_file(&dir.join(ETW_RECEIPT_FILE), MAX_ARTIFACT_BYTES)?
            .take(MAX_ARTIFACT_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 != artifact.bytes
            || format!("{:x}", Sha256::digest(&bytes)) != artifact.sha256
        {
            return Err(invalid_data("changed target receipt"));
        }
        serde_json::from_slice(&bytes)?
    } else {
        Value::Null
    };
    let obs = &r["observation"];
    let ready = if obs.is_null() {
        start
    } else {
        let read_tick = |name: &str| {
            obs[name]
                .as_str()
                .and_then(|v| v.parse::<i64>().ok())
                .ok_or_else(|| invalid_data("invalid observation bounds"))
        };
        let ready = read_tick("ready_qpc")?;
        if obs["schema_version"] != 1
            || !(start..end).contains(&ready)
            || read_tick("stop_qpc")? != end
        {
            return Err(invalid_data("observation outside sealed interval"));
        }
        ready
    };
    let outside = hi <= start || lo >= end;
    let in_window = if outside {
        0
    } else if lo <= start && hi >= end {
        m.rows
    } else {
        // At most one bounded target capture, including segmented storage.
        let store = m.backend.open(&dir.join(&m.index.filename))?;
        let rows = store.query(&Window {
            qpc_start: lo,
            qpc_end: hi,
            process_id: None,
            after: None,
            limit: 24_577,
        })?;
        if rows.len() > 24_576 || rows.len() > m.rows {
            return Err(invalid_data("capture exceeds sealed row count"));
        }
        rows.len()
    };
    let (scope, kind) = match m.source {
        Source::EtwTarget => (target::ROW_SCOPE, TARGET_METADATA_PROVENANCE),
        Source::EtwOwned => ("owned_marker_emissions", "native_etl"),
        Source::FixtureSelfReport => ("fixture_operations", "fixture_self_report"),
    };
    let c = &r["counts"];
    let system = match m.source {
        Source::EtwTarget => r["session"]["stop_stats"].clone(),
        _ => json!(m.native_loss),
    };
    let partial = [
        &c["row_budget_dropped"],
        &c["byte_budget_dropped"],
        &c["queue_dropped"],
        &system["events_lost"],
        &system["session_events_lost"],
        &system["log_buffers_lost"],
        &system["realtime_buffers_lost"],
        &system["etl_events_lost"],
        &system["etl_buffers_lost"],
    ]
    .iter()
    .any(|v| v.as_u64().is_some_and(|n| n > 0));
    let coverage = if outside {
        "unknown"
    } else if m.coverage_complete
        && lo >= ready
        && hi <= end
        && !partial
        && r["coverage_complete"] != false
        && r["session"]["complete"] != false
        && r["partial_reasons"].as_array().is_none_or(|v| v.is_empty())
    {
        "complete"
    } else {
        "partial"
    };
    let mut result = json!({
        "source":m.source,"scope":scope,"outside_scope":outside,"coverage":coverage,
        "filters":r["selectors"],"rows":{"total":m.rows,"in_window":in_window},
        "bounds":{"qpc_start":m.qpc_start,"qpc_end":m.qpc_end,"ready_qpc":obs["ready_qpc"],"stop_qpc":obs["stop_qpc"],
            "observed_qpc_min":null,"observed_qpc_max":null},
        "provenance":{"capture_id":id,"manifest_sha256":digest,"kind":kind,"artifact":m.source_artifact()?,
            "receipt":m.etw_receipt,"query":"camera.query_events","observation_id":obs["observation_id"],"segment_index":obs["segment_index"]},
        "clock":{"state":"native","basis":"capture_qpc","domain":m.qpc_clock_domain,"frequency_hz":m.frequency_hz,
            "uncertainty_ticks":null,"utc_anchors":m.utc_anchors},
        "loss":{"scope":"capture","row_budget_dropped":c["row_budget_dropped"],"byte_budget_dropped":c["byte_budget_dropped"],
            "queue_dropped":c["queue_dropped"],"system_scope":(!matches!(m.source,Source::FixtureSelfReport)).then_some(target::LOSS_SCOPE),
            "system":system,"reported_drops":null,"samples_dropped":null},
        "gaps":{"scope":"capture","reasons":r["partial_reasons"],"unobserved_event_kinds":r["unobserved_event_kinds"],
            "decoder_gap":c["decoder_gap"],"unknown_owner":c["unknown_owner"],"visibility_clock_failure":c["visibility_clock_failure"],
            "before_ready":(!obs.is_null()).then_some(lo<ready && hi>start),"outside_bounds":lo<start || hi>end}
    });
    if matches!(m.source, Source::EtwTarget) {
        result["process_status"] = r["process_status"].clone();
        result["filtered"] = json!({"scope":"capture","outside_selectors":c["outside_selectors"],
            "unselected":c["unselected"],"file_path_filtered":c["file_path_filtered"],"module_path_filtered":c["module_path_filtered"],
            "unmatched_initial_thread":c["unmatched_initial_thread"],"after_cutoff":r["rows_discarded_after_cutoff"]});
    }
    Ok((result, (lo, hi)))
}

fn standalone(summary: &Value, count: usize) -> Value {
    let h = &summary["receipt"];
    let c = &h["coverage"];
    let stream = &h["stream"];
    let positive = |v: &Value| v.as_str().is_some_and(|s| s != "0");
    let truncated = stream["count"]
        .as_str()
        .zip(stream["sample_count"].as_str())
        .is_some_and(|(a, b)| a != b);
    let partial = positive(&c["sequence_gaps_decimal"])
        || positive(&stream["events_dropped"])
        || positive(&stream["samples_dropped"])
        || stream["rate_limited"] == true
        || truncated;
    json!({
        "source":h["adapter"],"scope":"saved_source_stream","outside_scope":null,
        "coverage":if partial{"partial"}else{"unknown"},"filters":null,
        "bounds":{"qpc_start":null,"qpc_end":null,"ready_qpc":null,"stop_qpc":null,
            "observed_qpc_min":c["observed_qpc_min"],"observed_qpc_max":c["observed_qpc_max"]},
        "rows":{"total":c["rows"],"in_window":count},
        "loss":{"scope":"stream","reported_drops":stream["events_dropped"],"samples_dropped":stream["samples_dropped"],
            "row_budget_dropped":null,"byte_budget_dropped":null,"queue_dropped":null,"system_scope":null,"system":null},
        "gaps":{"scope":"stream","sequence_gaps_decimal":c["sequence_gaps_decimal"],"rate_limited":stream["rate_limited"],
            "count":stream["count"],"sample_count":stream["sample_count"]},
        "clock":{"state":"unattested","basis":"source_clock","domain":stream["clock_domain"],"frequency_hz":stream["frequency_hz"],
            "uncertainty_ticks":null,"utc_anchors":null},
        "provenance":{"source_seal_id":summary["source_seal_id"],"input_sha256":h["input_sha256"],
            "stream":stream,"query":"camera.query_source"}
    })
}

fn imported(page: &Value) -> Value {
    let h = &page["receipt"];
    let c = &h["coverage"];
    let stream = &h["stream"];
    let binding = &h["clock"];
    let report = &page["source_coverage"];
    let state = match h["clock_state"].as_str() {
        Some("caller_attested_qpc") => "native",
        Some("utc_ms_estimate") => "estimated",
        _ => "unattested",
    };
    let outside = page["window_coverage"]["etw"] == "outside_capture"
        || (c["rows"] != 0 && c["wrong_instance"] == c["rows"]);
    let placed = &page["window_coverage"]["runtime_placed_in_window"];
    let coverage = if report["state"] == "partial" || c["placed"] != c["rows"] {
        "partial"
    } else {
        "unknown"
    };
    json!({
        "source":h["adapter"],"scope":"runtime_placed_sort_points",
        "outside_scope":if outside {Some(true)}else if placed!=0 {Some(false)}else{None},
        "coverage":coverage,"filters":{"capture_id":h["capture_id"],"membership":"sort_point"},
        "bounds":{"qpc_start":null,"qpc_end":null,"ready_qpc":null,"stop_qpc":null,
            "observed_qpc_min":c["first_placed_qpc"],"observed_qpc_max":c["last_placed_qpc"]},
        "rows":{"total":c["rows"],"placed":c["placed"],"in_window":placed},
        "loss":{"scope":"input","reported_drops":h["reported_drops"].as_u64().map(|n|n.to_string()),
            "samples_dropped":report["counters"]["samples_dropped"].as_u64().map(|n|n.to_string()),
            "row_budget_dropped":null,"byte_budget_dropped":null,"queue_dropped":null,"system_scope":null,"system":null},
        "gaps":{"scope":"input","reasons":report["reasons"],"sequence_gaps_decimal":c["sequence_gaps"].as_u64().map(|n|n.to_string()),
            "clock_unaligned":c["clock_unaligned"],"missing_time":c["missing_time"],"outside_capture":c["outside_capture"],
            "wrong_instance":c["wrong_instance"],"unknown_instance":c["unknown_instance"],
            "rate_limited_rows":c["rate_limited_rows"],"error_rows":c["error_rows"]},
        "clock":{"state":state,"basis":h["clock_state"],"domain":binding.get("domain").unwrap_or(&stream["clock_domain"]),
            "frequency_hz":binding.get("frequency_hz").unwrap_or(&stream["frequency_hz"]),
            "uncertainty_ticks":binding["uncertainty_ticks"].as_u64().map(|n|n.to_string()),
            "uncertainty_ms":null,"uncertainty_scope":(state=="estimated").then_some("per_event"),
            "utc_anchors":null,"calibration":h["calibration"]},
        "provenance":{"timeline_id":page["timeline_id"],"capture_id":h["capture_id"],"manifest_sha256":h["manifest_sha256"],"input_sha256":h["input_sha256"],
            "stream":stream,"query":"camera.query_timeline","unplaced_view":"unplaced"}
    })
}
