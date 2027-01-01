#![cfg(windows)]
// Synthetic archives only. Each RPC runs in a fresh ordinary reader process.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const METHOD: &str = "camera.observation_receipt";
const ID: &str = "etw-synthetic";
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        // Parallel tests can observe the same Windows wall-clock tick.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let index = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("receipts-{}-{nonce}-{index}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn call(&self, method: &str, params: Value) -> Value {
        let mut child = Command::new(env!("CARGO_BIN_EXE_tracescalpel"))
            .env("TRACESCALPEL_EVIDENCE_DIR", &self.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(
            child.stdin.take().unwrap(),
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":method,"params":params})
        )
        .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }
    fn ok(&self, method: &str, params: Value) -> Value {
        let mut response = self.call(method, params);
        assert!(response["result"].is_object(), "{response}");
        response["result"].take()
    }
    fn stream(&self, events: usize, drops: Option<&str>) {
        let mut header = json!({"schema":"trace_scalpel.runtime_event.v1","source":"fixture",
            "source_id":"a","clock_domain":"etw-synthetic:qpc","frequency_hz":"10000000",
            "pid":8,"target_creation_filetime":"133456789012345678"});
        if let Some(n) = drops {
            header["events_dropped"] = json!(n);
        }
        let mut file = fs::File::create(self.0.join("runtime-test.jsonl")).unwrap();
        writeln!(file, "{header}").unwrap();
        for i in 0..events {
            let seq = if i < 130 { i + 1 } else { i + 2 };
            writeln!(
                file,
                "{}",
                json!({"seq":seq.to_string(),"qpc":(120+i%2).to_string(),"tid":1,"event_id":9})
            )
            .unwrap();
        }
    }
    fn target(&self, partial: bool) {
        self.target_with(partial, |_| {})
    }

    fn target_with(&self, partial: bool, edit: impl FnOnce(&mut Value)) {
        let dir = self.0.join(ID);
        fs::create_dir(&dir).unwrap();
        let db = rusqlite::Connection::open(dir.join("events.sqlite")).unwrap();
        db.execute_batch("PRAGMA application_id=0x54535131; PRAGMA user_version=1;
            CREATE TABLE events(sequence INTEGER PRIMARY KEY,qpc INTEGER,process_id INTEGER,kind TEXT,data BLOB);
            INSERT INTO events VALUES(1,110,8,'module_load',x'7b7d'),(2,120,8,'module_load',x'7b7d');").unwrap();
        drop(db);
        let mut receipt = json!({"selectors":{"seconds":1,"processes":[{"pid":8,"creation_filetime":"133456789012345678"}],
            "event_kinds":["module_load"],"max_rows":2},"coverage_complete":!partial,
            "counts":{"row_budget_dropped":0,"byte_budget_dropped":0,"queue_dropped":if partial{3}else{0},"module_path_filtered":7},
            "session":{"stop_stats":{"events_lost":if partial{5}else{0},"log_buffers_lost":0,"realtime_buffers_lost":0}},
            "observation":{"schema_version":1,"observation_id":"observation-test","ready_qpc":"120","stop_qpc":"200","markers":[]}});
        edit(&mut receipt);
        fs::write(dir.join("etw-receipt.json"), receipt.to_string()).unwrap();
        fs::write(
            dir.join("source.jsonl"),
            "{\"sequence\":\"1\",\"qpc\":\"110\"}\n{\"sequence\":\"2\",\"qpc\":\"120\"}\n",
        )
        .unwrap();
        let artifact = |filename: &str| {
            let bytes = fs::read(dir.join(filename)).unwrap();
            json!({"filename":filename,"bytes":bytes.len(),"sha256":format!("{:x}",Sha256::digest(bytes))})
        };
        let manifest = json!({"version":1,"capture_id":ID,"backend":"sqlite","source":"etw_target",
            "analysis_profile":"target-etw-metadata.v1","qpc_clock_domain":"etw-synthetic:qpc",
            "frequency_hz":"10000000","utc_anchors":[{"source":"QueryPerformanceCounter","frequency_hz":"10000000",
            "utc_calibration":{"source":"GetSystemTimePreciseAsFileTime","qpc_before":"95","qpc_after":"97",
            "filetime_100ns_since_1601_utc":"133456789012345678"}},
            {"source":"QueryPerformanceCounter","frequency_hz":"10000000",
            "utc_calibration":{"source":"GetSystemTimePreciseAsFileTime","qpc_before":"205","qpc_after":"207",
            "filetime_100ns_since_1601_utc":"133456789012345788"}}],
            "qpc_start":"100","qpc_end":"200","coverage_complete":!partial,"rows":2,
            "index":artifact("events.sqlite"),"etw_receipt":artifact("etw-receipt.json"),"retained_metadata":artifact("source.jsonl")});
        fs::write(dir.join("manifest.json"), manifest.to_string()).unwrap();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn requires_exactly_one_seal_and_a_paired_half_open_range() {
    let s = Scratch::new();
    for params in [
        json!({}),
        json!({"capture_id":ID,"timeline_id":"timeline-test"}),
        json!({"capture_id":ID,"qpc_start":"120"}),
        json!({"capture_id":ID,"qpc_start":"120","qpc_end":"120"}),
        json!({"capture_id":ID,"qpc_start":"-1","qpc_end":"12"}),
        json!({"capture_id":ID,"qpc_start":1,"qpc_end":"12"}),
        json!({"capture_id":ID,"qpc_start":null,"qpc_end":null}),
        json!({"capture_id":ID,"path":"test"}),
        json!({"capture_id":ID,"qpc_start":"00","qpc_end":"1"}),
    ] {
        assert_eq!(s.call(METHOD, params)["error"]["code"], -32602);
    }
}

#[test]
fn standalone_counts_all_pages_and_preserves_unknown() {
    let s = Scratch::new();
    let seal = || {
        s.ok(
            "camera.seal_source",
            json!({"adapter":"runtime.events.v1","input_id":"test"}),
        )["source_seal_id"]
            .clone()
    };
    s.stream(0, None);
    let empty = s.ok(METHOD, json!({"source_seal_id":seal()}));
    assert_eq!(empty["sources"][0]["coverage"], "unknown");
    assert_eq!(empty["sources"][0]["loss"]["reported_drops"], Value::Null);
    s.stream(300, Some("2"));
    let id = seal();
    fs::remove_file(s.0.join("runtime-test.jsonl")).unwrap();
    let params = json!({"source_seal_id":id,"qpc_start":"120","qpc_end":"121"});
    let report = s.ok(METHOD, params.clone());
    assert_eq!(report, s.ok(METHOD, params.clone()));
    let source = &report["sources"][0];
    assert_eq!(source["clock"]["state"], "unattested");
    assert!(source["clock"]["uncertainty_ticks"].is_null());
    assert_eq!(source["coverage"], "partial");
    assert_eq!(source["rows"], json!({"total":300,"in_window":150}));
    assert_eq!(source["gaps"]["sequence_gaps_decimal"], "1");
    assert_eq!(source["loss"]["reported_drops"], "2");
    assert_eq!(source["loss"]["scope"], "stream");
    assert!(report.get("events").is_none());
    fs::write(
        s.0.join(id.as_str().unwrap()).join("source.jsonl"),
        "changed",
    )
    .unwrap();
    assert_eq!(s.call(METHOD, params)["error"]["code"], -32010);
}

#[test]
fn readiness_bounds_and_capture_wide_loss_survive_slicing() {
    for partial in [false, true] {
        let s = Scratch::new();
        s.target(partial);
        let report = s.ok(METHOD, json!({"capture_id":ID}));
        assert_eq!(report["sources"][0]["coverage"], "partial");
        assert_eq!(report["sources"][0]["gaps"]["before_ready"], true);
        let report = s.ok(
            METHOD,
            json!({"capture_id":ID,"qpc_start":"120","qpc_end":"200"}),
        );
        let source = &report["sources"][0];
        assert_eq!(source["bounds"]["qpc_start"], "100");
        assert_eq!(source["bounds"]["ready_qpc"], "120");
        assert_eq!(
            source["clock"]["utc_anchors"][0]["utc_calibration"]["qpc_after"],
            "97"
        );
        assert_eq!(source["clock"]["state"], "native");
        assert_eq!(source["rows"]["in_window"], 1);
        assert_eq!(
            source["coverage"],
            if partial { "partial" } else { "complete" }
        );
        assert_eq!(source["filters"]["processes"][0]["pid"], 8);
        assert_eq!(source["filtered"]["module_path_filtered"], 7);
        assert_eq!(source["loss"]["scope"], "capture");
        assert_eq!(source["loss"]["queue_dropped"], if partial { 3 } else { 0 });
        assert_eq!(source["loss"]["system_scope"], "etw_session");
        assert_eq!(
            source["loss"]["system"]["events_lost"],
            if partial { 5 } else { 0 }
        );
        let outside = s.ok(
            METHOD,
            json!({"capture_id":ID,"qpc_start":"200","qpc_end":"201"}),
        );
        assert_eq!(outside["sources"][0]["outside_scope"], true);
        assert_eq!(outside["sources"][0]["coverage"], "unknown");
        fs::write(s.0.join(ID).join("etw-receipt.json"), "{}").unwrap();
        assert_eq!(
            s.call(METHOD, json!({"capture_id":ID}))["error"]["code"],
            -32010
        );
    }
}

#[test]
fn timeline_honors_attestation_and_parent_digest() {
    let s = Scratch::new();
    s.target(false);
    s.stream(4, Some("0"));
    for attested in [false, true] {
        let mut import = json!({"capture_id":ID,"adapter":"runtime.events.v1","input_id":"test"});
        if attested {
            import["clock"] = json!({"same_boot":true,"domain":"etw-synthetic:qpc","frequency_hz":"10000000","uncertainty_ticks":7});
        }
        let id = s.ok("camera.import_runtime", import)["timeline_id"].clone();
        let params = json!({"timeline_id":id,"qpc_start":"120","qpc_end":"121"});
        let report = s.ok(METHOD, params.clone());
        assert_eq!(report["sources"][0]["rows"]["in_window"], 1);
        let runtime = &report["sources"][1];
        assert_eq!(
            runtime["clock"]["state"],
            if attested { "native" } else { "unattested" }
        );
        assert_eq!(runtime["rows"]["in_window"], if attested { 2 } else { 0 });
        assert_eq!(
            runtime["gaps"]["clock_unaligned"],
            if attested { 0 } else { 4 }
        );
        assert_ne!(runtime["coverage"], "complete");
        if attested {
            assert_eq!(runtime["clock"]["uncertainty_ticks"], "7");
            fs::OpenOptions::new()
                .append(true)
                .open(s.0.join(ID).join("manifest.json"))
                .unwrap()
                .write_all(b" ")
                .unwrap();
            assert_eq!(s.call(METHOD, params)["error"]["code"], -32010);
        }
    }
}

#[test]
fn utc_estimates_keep_bucket_uncertainty_on_the_event() {
    let s = Scratch::new();
    s.target(false);
    fs::write(s.0.join("runtime-utc.jsonl"),json!({"kind":"hook_event","event":"first_hit",
        "epoch_ms":1_701_205_301_234_u64,"driver_pid":8,"sample":{"caller_module":"NOT_IN_RECEIPT","hit_index":2}}).to_string()).unwrap();
    let import = s.ok(
        "camera.import_runtime",
        json!({"capture_id":ID,"input_id":"utc","adapter":"frida.diagnostics.v1","same_host":true}),
    );
    let params = json!({"timeline_id":import["timeline_id"]});
    let report = s.ok(METHOD, params.clone());
    let runtime = &report["sources"][1];
    assert_eq!(runtime["clock"]["state"], "estimated");
    assert_eq!(runtime["clock"]["basis"], "utc_ms_estimate");
    assert_eq!(runtime["clock"]["uncertainty_scope"], "per_event");
    assert!(runtime["clock"]["uncertainty_ticks"].is_null());
    assert_eq!(runtime["rows"]["in_window"], 1);
    assert!(!report.to_string().contains("NOT_IN_RECEIPT"));
    let page = s.ok("camera.query_timeline", params);
    assert!(
        page["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["uncertainty_ms"].as_f64().is_some_and(|n| n >= 1.0))
    );
}

#[test]
fn synchronous_legacy_receipts_do_not_invent_readiness_or_queue_counters() {
    let s = Scratch::new();
    s.target_with(false, |r| {
        r.as_object_mut().unwrap().remove("observation");
        r["counts"].as_object_mut().unwrap().remove("queue_dropped");
    });
    let report = s.ok(METHOD, json!({"capture_id":ID}));
    assert_eq!(report["schema"], "trace_scalpel.observation_receipt.v1");
    let source = &report["sources"][0];
    assert_eq!(source["bounds"]["ready_qpc"], Value::Null);
    assert_eq!(source["loss"].get("queue_dropped"), Some(&Value::Null));
    assert_eq!(source["loss"]["byte_budget_dropped"], 0);
    assert_eq!(source["coverage"], "complete");
}

#[test]
fn inconsistent_observation_and_oversize_summary_fail_closed() {
    for edit in [false, true] {
        let s = Scratch::new();
        s.target_with(false, |r| {
            if edit {
                r["selectors"]["file_path_prefixes"] = json!(["a".repeat(65536)]);
            } else {
                r["observation"]["stop_qpc"] = json!("199");
            }
        });
        let response = s.call(METHOD, json!({"capture_id":ID}));
        assert_eq!(response["error"]["code"], -32010);
        assert!(response.to_string().len() < 1024);
    }
}

#[test]
fn clock_projection_binds_both_seals_and_does_not_imply_attribution() {
    let s = Scratch::new();
    s.target(false);
    s.stream(4, None);
    let sealed = s.ok(
        "camera.seal_source",
        json!({"adapter":"runtime.events.v1","input_id":"test"}),
    );
    let mut p = json!({"capture_id":ID,"samples":["119","120","140","161"],"basis":"source","source_seal_id":sealed["source_seal_id"],"same_boot":false});
    let method = "camera.align_clocks";
    let unknown = s.ok(method, p.clone());
    assert_eq!(unknown["state"], "unattested");
    assert_eq!(unknown["samples"][1]["capture_qpc"], Value::Null);
    p["same_boot"] = json!(true);
    let native = s.ok(method, p.clone());
    assert_eq!(native["state"], "native");
    assert_eq!(native["samples"][1]["capture_qpc"], "120");
    assert_eq!(native["event_membership_verified"], false);
    p["anchors"] = json!([{"source_qpc":"120","capture_qpc":"125","uncertainty_ticks":"2"},{"source_qpc":"160","capture_qpc":"165","uncertainty_ticks":"1"}]);
    assert!(s.call(method, p.clone())["error"].is_object());
    p["same_boot"] = json!(false);
    let calibrated = s.ok(method, p.clone());
    assert_eq!(calibrated["state"], "calibrated");
    assert_eq!(calibrated["samples"][0]["capture_qpc"], Value::Null);
    assert_eq!(calibrated["samples"][2]["capture_qpc"], "145");
    assert_eq!(calibrated["samples"][3]["capture_qpc"], Value::Null);
    assert_eq!(calibrated["uncertainty_ticks"], "3");
    p["samples"] = json!(vec!["120"; 129]);
    assert!(s.call(method, p)["error"].is_object());
    let utc = s.ok(
        method,
        json!({"capture_id":ID,"basis":"utc_ms","same_host":false,"samples":["123"]}),
    );
    assert_eq!(utc["state"], "unattested");
}
