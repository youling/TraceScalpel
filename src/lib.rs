mod capabilities;
mod etw;
mod event_log;
mod evidence;
mod fixture;
mod observation;
mod startup;
mod storage;
mod survey;
mod timebase;

use etw::live_survey;
use evidence::runtime;
use serde::de::DeserializeOwned;
use serde_json::{Value, json, value::RawValue};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

pub use startup::capture_preflight;

#[doc(hidden)]
pub fn owned_child() -> io::Result<()> {
    evidence::owned::child()
}

#[cfg(feature = "service")]
pub fn service_record(request_json: &str) -> io::Result<Value> {
    startup::capture_preflight()?;
    let request: evidence::TargetRecordRequest = serde_json::from_str(request_json)?;
    let plan = request.capture.plan()?;
    if plan["processes"].as_array().map(Vec::len) != Some(1)
        || !plan["modules"].as_array().is_some_and(|modules| {
            !modules.is_empty()
                && modules.iter().all(|m| {
                    matches!(
                        m["id"].as_str(),
                        Some("windows.etw.tcp" | "windows.etw.udp")
                    )
                })
        })
        || plan["seconds"].as_u64().is_none_or(|n| n > 60)
        || plan["max_rows"].as_u64().is_none_or(|n| n > 8192)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "service scope rejected",
        ));
    }
    evidence::record_target(request)
}

// Bound memory use even when a peer sends a line without a newline.
const MAX_LINE_BYTES: usize = 64 * 1024;

enum Line {
    Data(Vec<u8>),
    TooLong,
    Eof,
}

fn read_line<R: BufRead>(reader: &mut R) -> io::Result<Line> {
    let mut line = Vec::new();
    let mut too_long = false;
    let mut saw_bytes = false;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(if !saw_bytes {
                Line::Eof
            } else if too_long {
                Line::TooLong
            } else {
                Line::Data(line)
            });
        }
        let end = buf.iter().position(|&b| b == b'\n');
        let count = end.unwrap_or(buf.len());
        saw_bytes = true;
        if !too_long {
            if line.len() + count > MAX_LINE_BYTES {
                too_long = true;
                line.clear();
            } else {
                line.extend_from_slice(&buf[..count]);
            }
        }
        let consumed = count + usize::from(end.is_some());
        reader.consume(consumed);
        if end.is_some() {
            return Ok(if too_long {
                Line::TooLong
            } else {
                Line::Data(line)
            });
        }
    }
}

fn error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0", "id":id, "error":{"code":code, "message":message}})
}

fn evidence_response<T: DeserializeOwned>(
    id: Value,
    params: Option<&&RawValue>,
    call: impl FnOnce(T) -> io::Result<Value>,
) -> Value {
    let Some(request) = params.and_then(|value| serde_json::from_str::<T>(value.get()).ok()) else {
        return error(id, -32602, "Invalid evidence parameters");
    };
    operation_response(id, call(request))
}

fn operation_response(id: Value, outcome: io::Result<Value>) -> Value {
    match outcome {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(failure) => {
            let code = if failure.kind() == io::ErrorKind::InvalidInput {
                -32602
            } else {
                -32010
            };
            let data = evidence::error_data(&failure);
            json!({
                "jsonrpc":"2.0","id":id,"error":{
                    "code":code,
                    "message":if code == -32602 {"Invalid evidence parameters"}else{"Evidence operation failed"},
                    "data":data
                }
            })
        }
    }
}

fn survey_response(id: Value, params: Option<&&RawValue>) -> Value {
    let Some(request) = params.and_then(|value| serde_json::from_str(value.get()).ok()) else {
        return error(id, -32602, "Invalid system survey parameters");
    };
    match live_survey::run(request) {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(failure) => survey_error_response(id, &failure),
    }
}

fn survey_error_response(id: Value, failure: &io::Error) -> Value {
    live_capture_error_response(id, failure, "System survey unavailable")
}

fn target_record_response(id: Value, params: Option<&&RawValue>) -> Value {
    let Some(request) = params.and_then(|value| serde_json::from_str(value.get()).ok()) else {
        return error(id, -32602, "Invalid target recording parameters");
    };
    match evidence::record_target(request) {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(failure) => live_capture_error_response(id, &failure, "Target recording failed"),
    }
}

fn live_capture_error_response(id: Value, failure: &io::Error, message: &str) -> Value {
    let start_failure = failure
        .get_ref()
        .and_then(|source| source.downcast_ref::<etw::session_capacity::StartFailure>());
    let mut data = json!({
        "kind": format!("{:?}", failure.kind()),
        "os_error": start_failure.map(|start| start.win32_status as i32).or_else(|| failure.raw_os_error()),
        "detail": failure.to_string(),
    });
    if let Some(start) = start_failure {
        data["native_failure"] = json!(start);
    }
    json!({
        "jsonrpc": "2.0", "id": id, "error": {
            "code": if start_failure.is_none() && failure.kind() == io::ErrorKind::InvalidInput { -32602 } else { -32011 },
            "message": message,
            "data": data,
        }
    })
}

fn handle(
    line: &[u8],
    survey_only: bool,
    observations: &mut observation::Observations,
) -> Option<Value> {
    let request: &RawValue = match serde_json::from_slice(line) {
        Ok(value) => value,
        Err(_) => return Some(error(Value::Null, -32700, "Parse error")),
    };
    let Ok(object) = serde_json::from_str::<BTreeMap<String, &RawValue>>(request.get()) else {
        return Some(error(Value::Null, -32600, "Invalid Request"));
    };
    let Some(method) = object
        .get("method")
        .and_then(|method| serde_json::from_str::<String>(method.get()).ok())
    else {
        return Some(error(Value::Null, -32600, "Invalid Request"));
    };
    let id = object.get("id");
    let version = object
        .get("jsonrpc")
        .and_then(|version| serde_json::from_str::<String>(version.get()).ok());
    // Validate the wire type before converting to Value. With arbitrary_precision,
    // Value also recognizes its internal number representation in JSON objects.
    if version.as_deref() != Some("2.0")
        || id.is_some_and(|id| {
            !matches!(
                id.get().as_bytes().first(),
                Some(b'n' | b'"' | b'-' | b'0'..=b'9')
            )
        })
    {
        return Some(error(Value::Null, -32600, "Invalid Request"));
    }
    let respond = id.is_some();
    let id = match id.map(|id| serde_json::from_str::<Value>(id.get())) {
        None => Value::Null,
        Some(Ok(id)) => id,
        Some(Err(_)) => return Some(error(Value::Null, -32600, "Invalid Request")),
    };
    let valid_params = object.get("params").is_none_or(|params| {
        let params = params.get();
        params
            .strip_prefix('{')
            .and_then(|contents| contents.strip_suffix('}'))
            .is_some_and(|contents| contents.trim().is_empty())
    });
    if survey_only
        && !matches!(
            method.as_str(),
            "camera.capabilities" | "camera.survey_idle"
        )
    {
        return respond.then(|| error(id, -32601, "Method not found"));
    }
    let response = match (method.as_str(), valid_params) {
        ("camera.capabilities", true) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "version": env!("CARGO_PKG_VERSION"),
                "api_contract": "tracescalpel.agent-api.v1",
                "runtime": {
                    "os": std::env::consts::OS,
                    "arch": std::env::consts::ARCH,
                    "mode": if survey_only { "survey_only" } else { "full" },
                    "token_elevated": startup::token_elevated().ok(),
                },
                "methods": if survey_only { &[
                    "camera.capabilities", "camera.survey_idle"
                ][..] } else { &[
                    "camera.capabilities", "camera.run_fixture", "camera.record_fixture",
                    "camera.verify_capture", "camera.query_events", "camera.inspect_storage",
                    "camera.survey_idle", "camera.record_target", "camera.start_capture", "camera.plan_capture",
                    "camera.capture_status", "camera.mark", "camera.stop_capture",
                    "camera.probe_event_log", "camera.query_event_log", "camera.recheck_event_log",
                    "camera.plan_runtime_import", "camera.import_runtime", "camera.query_timeline",
                    "camera.seal_source", "camera.verify_source", "camera.query_source",
                    "camera.pause_capture", "camera.resume_capture", "camera.query_session",
                    "camera.observation_receipt", "camera.align_clocks",
                    "camera.plan_sources", "camera.record_sources", "camera.action_receipt", "camera.verify_action"
                ][..] },
                "storage_backends": if survey_only { &[][..] } else { &["sqlite", "segments", "redb"][..] },
                "fixture_sources": if survey_only { &[][..] } else { &["fixture_self_report", "etw_owned"][..] },
                "evidence_root_env": (!survey_only).then_some("TRACESCALPEL_EVIDENCE_DIR"),
                "transport": "JSON-RPC 2.0 over stdio, one request per line",
                "max_request_bytes": MAX_LINE_BYTES,
                "event_log": (!survey_only).then(event_log::catalog),
                "runtime_import": (!survey_only).then(runtime::catalog),
                "owned_sources": (!survey_only).then(evidence::owned::catalog),
                "action_receipts": (!survey_only).then(evidence::action::catalog),
                "offline_source": (!survey_only).then(runtime::source::catalog),
                "system_survey": {"aggregate_only": true, "requires_elevation": true, "maximum_seconds": 120,
                    "file_activity_profiles": ["full", "initiation"], "default_file_activity": "full"},
                "target_recording": (!survey_only).then(|| json!({
                    "requires_elevation": true,
                    "event_kinds": live_survey::target::event_kind_names(),
                    "modules": live_survey::target::module_catalog(),
                    "buffering": live_survey::target::buffering_catalog(),
                    "plan_method": "camera.plan_capture",
                    "module_path_selector": "module_path_prefixes",
                    "visibility_measurement_option": "measure_visibility",
                    "source": "etw_target"
                })),
                "observation_contract": (!survey_only).then(capabilities::contract),
        "observation_sessions": (!survey_only).then(|| json!({
                    "requires_elevation": true,
                    "max_active_per_connection": 1,
        "max_segments": observation::MAX_SEGMENTS, "max_seconds_per_segment": 60, "pause_resume": true,
                    "max_markers_per_session": observation::MAX_MARKERS,
                    "marker_range_query": true
                })),
                "limitations": [
                    "Single requests only; batch requests are unsupported",
                    "Live recording requires explicit process instances and event kinds",
                    "No shell execution or socket transport"
                ],
            }
        }),
        ("camera.run_fixture", true) => match fixture::run() {
            Ok(capture) => json!({"jsonrpc": "2.0", "id": id, "result": capture}),
            Err(failure) => {
                eprintln!("camera fixture [{}]: {}", failure.stage, failure.cause);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32603,
                        "message": "Fixture failed",
                        "data": {
                            "stage": failure.stage,
                            "kind": format!("{:?}", failure.cause.kind()),
                            "os_error": failure.cause.raw_os_error(),
                        },
                    },
                })
            }
        },
        ("camera.capabilities" | "camera.run_fixture", false) => error(
            id,
            -32602,
            "Invalid params. Omit params or provide an empty object.",
        ),
        (
            "camera.import_runtime"
            | "camera.plan_runtime_import"
            | "camera.query_timeline"
            | "camera.seal_source"
            | "camera.verify_source"
            | "camera.query_source"
            | "camera.pause_capture"
            | "camera.resume_capture"
            | "camera.query_session"
            | "camera.observation_receipt"
            | "camera.plan_sources"
            | "camera.record_sources"
            | "camera.action_receipt"
            | "camera.verify_action"
            | "camera.align_clocks",
            _,
        ) if !respond => {
            return None;
        }
        ("camera.plan_runtime_import", _) => {
            evidence_response(id, object.get("params"), runtime::plan)
        }
        ("camera.import_runtime", _) => {
            evidence_response(id, object.get("params"), runtime::import)
        }
        ("camera.query_timeline", _) => evidence_response(id, object.get("params"), runtime::query),
        ("camera.seal_source", _) => {
            evidence_response(id, object.get("params"), runtime::source::seal)
        }
        ("camera.verify_source", _) => {
            evidence_response(id, object.get("params"), runtime::source::verify)
        }
        ("camera.query_source", _) => {
            evidence_response(id, object.get("params"), runtime::source::query)
        }
        ("camera.observation_receipt", _) => {
            evidence_response(id, object.get("params"), evidence::receipt::read)
        }
        ("camera.query_session", _) => {
            evidence_response(id, object.get("params"), evidence::session::query)
        }
        ("camera.plan_sources", _) => {
            evidence_response(id, object.get("params"), evidence::owned::plan)
        }
        ("camera.record_sources", _) => {
            evidence_response(id, object.get("params"), evidence::action::record)
        }
        ("camera.action_receipt", _) => {
            evidence_response(id, object.get("params"), evidence::action::create)
        }
        ("camera.verify_action", _) => {
            evidence_response(id, object.get("params"), evidence::action::verify)
        }
        ("camera.align_clocks", _) => {
            evidence_response(id, object.get("params"), evidence::calibration::align)
        }
        ("camera.pause_capture", _) => evidence_response(id, object.get("params"), |request| {
            observations.pause(request)
        }),
        ("camera.resume_capture", _) => evidence_response(id, object.get("params"), |request| {
            observations.resume(request)
        }),
        ("camera.record_fixture", _) => {
            evidence_response(id, object.get("params"), evidence::record)
        }
        ("camera.verify_capture", _) => {
            evidence_response(id, object.get("params"), evidence::verify)
        }
        ("camera.query_events", _) => evidence_response(id, object.get("params"), evidence::query),
        ("camera.inspect_storage", true) => operation_response(
            id,
            startup::inspect().and_then(|status| Ok(serde_json::to_value(status)?)),
        ),
        ("camera.inspect_storage", false) => error(id, -32602, "Invalid params"),
        (
            "camera.survey_idle"
            | "camera.probe_event_log"
            | "camera.query_event_log"
            | "camera.recheck_event_log"
            | "camera.record_target"
            | "camera.start_capture"
            | "camera.mark"
            | "camera.stop_capture",
            _,
        ) if !respond => return None,
        ("camera.survey_idle", _) => survey_response(id, object.get("params")),
        ("camera.probe_event_log" | "camera.query_event_log" | "camera.recheck_event_log", _)
            if observations.is_active() =>
        {
            error(id, -32011, "Use a separate connection while recording")
        }
        ("camera.probe_event_log", _) => {
            evidence_response(id, object.get("params"), event_log::probe)
        }
        ("camera.query_event_log", _) => {
            evidence_response(id, object.get("params"), event_log::query)
        }
        ("camera.recheck_event_log", _) => {
            evidence_response(id, object.get("params"), event_log::recheck)
        }
        ("camera.record_target", _) => target_record_response(id, object.get("params")),
        ("camera.plan_capture", _) => evidence_response(
            id,
            object.get("params"),
            |request: evidence::TargetRecordRequest| {
                let mut plan = request.capture.plan()?;
                plan["backend"] = json!(request.backend);
                capabilities::annotate(&mut plan);
                Ok(plan)
            },
        ),
        ("camera.start_capture", _) => evidence_response(id, object.get("params"), |request| {
            observations.start(request)
        }),
        ("camera.capture_status", _) => evidence_response(id, object.get("params"), |request| {
            observations.status(request)
        }),
        ("camera.mark", _) => evidence_response(id, object.get("params"), |request| {
            observations.mark(request)
        }),
        ("camera.stop_capture", _) => evidence_response(id, object.get("params"), |request| {
            observations.stop(request)
        }),
        _ => error(id, -32601, "Method not found"),
    };
    respond.then_some(response)
}

pub fn serve() -> io::Result<()> {
    serve_stdio(false)
}

pub fn serve_survey() -> io::Result<()> {
    startup::require_elevation()?;
    serve_stdio(true)
}

fn serve_stdio(survey_only: bool) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    let mut observations = observation::Observations::default();
    loop {
        let response = match read_line(&mut input)? {
            Line::Eof => break,
            Line::TooLong => Some(error(
                Value::Null,
                -32600,
                "Request exceeds maximum line length",
            )),
            Line::Data(line) => handle(&line, survey_only, &mut observations),
        };
        if let Some(response) = response {
            serde_json::to_writer(&mut output, &response)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
    Ok(())
}
