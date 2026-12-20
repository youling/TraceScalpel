use super::*;
use crate::{handle, observation::Observations};

const WINDOW: WindowMs = WindowMs { start: 1, end: 2 };

fn rpc(method: &str, params: Value) -> Value {
    let line = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
    handle(line.as_bytes(), false, &mut Observations::default()).unwrap()
}

fn summarize(
    window: WindowMs,
    ids: &[u16],
    rows: Vec<Header>,
    outcome: Result<bool, Failure>,
) -> Value {
    Batch::checked(window, ids, rows, outcome).coverage(ids)
}

fn header(ticks: u64) -> Header {
    Header {
        id: 4688,
        record: u64::MAX,
        ticks,
    }
}

#[test]
fn catalogue_and_notifications_do_not_open_logs() {
    let reply = rpc("camera.capabilities", json!({}));
    let catalogue = &reply["result"]["event_log"];
    assert_eq!(
        catalogue["modules"][0]["source"],
        "windows.eventlog.security"
    );
    assert_eq!(
        catalogue["modules"][1]["source"],
        "windows.eventlog.defender"
    );
    for name in ["probe_method", "query_method", "recheck_method"] {
        let method = &catalogue[name];
        assert!(
            reply["result"]["methods"]
                .as_array()
                .unwrap()
                .contains(method)
        );
        let mut input = json!({"jsonrpc":"2.0","method":method,"params":{"source":"windows.eventlog.security"}});
        let mut owner = Observations::default();
        assert!(handle(input.to_string().as_bytes(), false, &mut owner).is_none());
        input["id"] = json!(1);
        let denied = handle(input.to_string().as_bytes(), true, &mut owner).unwrap();
        assert_eq!(denied["error"]["code"], -32601);
    }
}

#[test]
fn reject_unbounded_or_untrusted_requests_before_io() {
    let source = "windows.eventlog.security";
    let valid = json!({"source":source,"event_ids":[4688],"window":{"last_seconds":60},"limit":1});
    for (key, value) in [
        ("limit", json!(0)),
        ("limit", json!(257)),
        ("limit", json!(-1)),
        ("event_ids", json!([])),
        ("event_ids", json!([4688, 4688])),
        ("event_ids", json!([5007])),
        ("event_ids", json!(["4688 or *"])),
        ("source", json!("System")),
        ("channel", json!("Application")),
        ("xpath", json!("*")),
        ("include_xml", json!(true)),
        ("window", json!({"last_seconds":0})),
        ("window", json!({"last_seconds":86401})),
        ("window", json!({"unix_ms":{"start":1,"end":1}})),
        ("window", json!({"unix_ms":{"start":2,"end":1}})),
        ("window", json!({"unix_ms":{"start":0,"end":86400001}})),
        ("window", json!({"unix_ms":{"start":MAX_MS,"end":MAX_MS+1}})),
        (
            "window",
            json!({"last_seconds":1,"unix_ms":{"start":1,"end":2}}),
        ),
    ] {
        let mut input = valid.clone();
        input[key] = value;
        assert_eq!(
            rpc("camera.query_event_log", input.clone())["error"]["code"],
            -32602,
            "{key}"
        );
        assert_eq!(
            rpc("camera.recheck_event_log", input)["error"]["code"],
            -32602,
            "{key}"
        );
    }
    assert_eq!(
        rpc(
            "camera.probe_event_log",
            json!({"source":source, "remote":"host"})
        )["error"]["code"],
        -32602
    );
    assert_eq!(
        rpc("camera.query_event_log", json!({}))["error"]["code"],
        -32602
    );
}

#[test]
fn half_open_utc_ticks_and_lossless_locator() {
    assert_eq!(native::stamp(0).unwrap(), "1970-01-01T00:00:00.000Z");
    assert_eq!(native::stamp(MAX_MS).unwrap(), "9999-12-31T23:59:59.999Z");
    let start = WindowMs::filetime(WINDOW.start);
    let end = WindowMs::filetime(WINDOW.end);
    for ticks in [start, end - 1] {
        let result = summarize(WINDOW, &[4688, 4689], vec![header(ticks)], Ok(false));
        assert_eq!(result["state"], "ok");
        assert_eq!(
            result["events"],
            json!([{"event_id":4688, "record_id":u64::MAX.to_string(),
                                              "filetime_100ns_utc":ticks.to_string()}])
        );
        assert_eq!(result["returned_counts"], json!({"4688":1,"4689":0}));
        assert_eq!(result["source_completeness"], "unknown");
    }
    for ticks in [start - 1, end] {
        let result = summarize(WINDOW, &[4688], vec![header(ticks)], Ok(false));
        assert_eq!(result["state"], "unavailable");
        assert_eq!(result["events"], json!([]));
    }
}

#[test]
fn failed_query_never_claims_zero_or_full_coverage() {
    let empty = summarize(WINDOW, &[4688], vec![], Ok(false));
    assert_eq!(empty["state"], "no_matches");
    assert_eq!(empty["returned_counts"]["4688"], 0);
    for (code, kind) in [
        (ERROR_ACCESS_DENIED, "access_denied"),
        (ERROR_EVT_CHANNEL_NOT_FOUND, "channel_missing"),
        (ERROR_EVT_QUERY_RESULT_STALE, "stale"),
        (ERROR_TIMEOUT, "timed_out"),
        (ERROR_INVALID_DATA, "unavailable"),
    ] {
        let result = summarize(WINDOW, &[4688], vec![], Err(Failure("next", code)));
        assert_eq!(result["state"], kind);
        assert_eq!(result["failure"]["win32"], code);
        assert_eq!(result["returned_counts"], Value::Null);
        assert_eq!(result["query_exhausted"], false);
    }
    for (outcome, state) in [
        (Ok(true), "truncated"),
        (Err(Failure("render", ERROR_INVALID_DATA)), "partial"),
    ] {
        let result = summarize(
            WINDOW,
            &[4688],
            vec![header(WindowMs::filetime(1))],
            outcome,
        );
        assert_eq!(result["state"], state);
        assert_eq!(result["query_exhausted"], false);
        assert_eq!(result["returned_counts"]["4688"], 1);
    }
}

#[test]
fn recheck_accepts_neither_future_windows_nor_custom_schedules() {
    let base = json!({"source":"windows.eventlog.security","event_ids":[4688],
                      "window":{"unix_ms":{"start": MAX_MS-1, "end": MAX_MS}},"limit":1});
    assert_eq!(
        rpc("camera.recheck_event_log", base.clone())["error"]["code"],
        -32602
    );
    let mut request = base;
    request["window"] = json!({"last_seconds":60});
    request["offsets_ms"] = json!([0, 1_000_000]);
    assert_eq!(
        rpc("camera.recheck_event_log", request)["error"]["code"],
        -32602
    );
}
