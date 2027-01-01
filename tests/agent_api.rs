#![cfg(windows)]

use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        fs::create_dir_all(&root).unwrap();
        // Parallel tests can observe the same Windows wall-clock tick.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let index = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = root.join(format!(
            "camera-agent-test-{}-{unique}-{index}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn decimal(value: &Value) -> u128 {
    let s = value.as_str().expect("decimal string");
    assert!(
        !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()),
        "invalid decimal: {s}"
    );
    s.parse().expect("decimal within u128")
}

#[test]
fn stdio_protocol_and_owned_fixture_end_to_end() {
    let scratch = Scratch::new();
    let mut child = OwnedChild(
        Command::new(env!("CARGO_BIN_EXE_tracescalpel"))
            .env("TRACESCALPEL_FIXTURE_DIR", &scratch.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn camera"),
    );
    let stdout = child.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut input = child.0.stdin.take().unwrap();
    writeln!(input, "{{bad json").unwrap();
    writeln!(input, "{{\"jsonrpc\":\"2.0\",\"id\":1}} ").unwrap();
    writeln!(input, "{}", "x".repeat(65537)).unwrap();
    let bad_id = r#"{"jsonrpc":"2.0","id":{"$serde_json::private::Number":"7"},"method":"camera.capabilities"}"#;
    writeln!(input, "{bad_id}").unwrap();
    let notification = r#"{"jsonrpc":"2.0","method":"camera.capabilities"}"#;
    for _ in 0..2 {
        writeln!(input, "{notification}").unwrap();
    }
    writeln!(
        input,
        r#"{{"jsonrpc":"2.0","method":"camera.record_target","params":{{}}}}"#
    )
    .unwrap();
    let capabilities = r#"{"jsonrpc":"2.0","id":9007199254740993123456789,"method":"camera.capabilities","params":{ }}"#;
    let pad = " ".repeat(65536 - capabilities.len());
    writeln!(input, "{capabilities}{pad}").unwrap();
    writeln!(input, "{capabilities}").unwrap();
    writeln!(input, "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"camera.run_fixture\",\"params\":{{\"unexpected\":true}}}}").unwrap();
    writeln!(
        input,
        "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"camera.run_fixture\",\"params\":{{}}}}"
    )
    .unwrap();
    drop(input);
    let mut rows = Vec::new();
    loop {
        match rx.recv_timeout(Duration::from_secs(20)) {
            Ok(line) => rows.push(serde_json::from_str::<Value>(&line.unwrap()).unwrap()),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(e) => panic!("camera output timed out: {e}"),
        }
    }
    assert!(child.0.wait().unwrap().success());
    assert_eq!(rows.len(), 8, "notifications must not respond: {rows:?}");
    for (i, code) in [-32700, -32600, -32600, -32600].into_iter().enumerate() {
        assert_eq!(rows[i]["error"]["code"], code);
        assert!(rows[i]["id"].is_null());
    }
    assert_eq!(rows[4], rows[5], "repeated IDs identify separate calls");
    assert_eq!(rows[4]["id"].to_string(), "9007199254740993123456789");
    let capabilities = &rows[4]["result"];
    assert_eq!(capabilities["api_contract"], "tracescalpel.agent-api.v1");
    assert_eq!(capabilities["runtime"]["os"], "windows");
    assert_eq!(capabilities["runtime"]["arch"], std::env::consts::ARCH);
    assert_eq!(capabilities["runtime"]["mode"], "full");
    assert!(capabilities["runtime"]["token_elevated"].is_boolean());
    assert_eq!(capabilities["target_recording"]["requires_elevation"], true);
    assert!(
        capabilities["methods"]
            .as_array()
            .unwrap()
            .contains(&json!("camera.record_target"))
    );
    assert_eq!(
        capabilities["system_survey"]["default_file_activity"],
        "full"
    );
    assert_eq!(
        capabilities["system_survey"]["file_activity_profiles"],
        json!(["full", "initiation"])
    );
    assert!(
        rows[4]["result"]["methods"]
            .as_array()
            .unwrap()
            .contains(&json!("camera.run_fixture"))
    );
    assert_eq!(rows[6]["id"], 2);
    assert_eq!(rows[6]["error"]["code"], -32602);
    assert_eq!(rows[7]["id"], 3);
    assert!(
        rows[7].get("error").is_none(),
        "fixture failed: {}",
        rows[7]
    );
    let result = &rows[7]["result"];
    assert!(!result["capture_id"].as_str().unwrap().is_empty());
    assert!(!result["schema_version"].as_str().unwrap().is_empty());
    assert!(decimal(&result["clock"]["frequency_hz"]) > 0);
    let cal = &result["clock"]["utc_calibration"];
    assert!(decimal(&cal["qpc_before"]) <= decimal(&cal["qpc_after"]));
    assert!(decimal(&cal["filetime_100ns_since_1601_utc"]) > 0);
    let events = result["events"].as_array().unwrap();
    assert_eq!(events.len(), 5);
    let mut kinds: Vec<_> = events
        .iter()
        .map(|e| {
            assert!(decimal(&e["qpc_start"]) <= decimal(&e["qpc_end"]));
            assert_eq!(e["source"], "fixture_self_report");
            assert_eq!(e["process_id"], child.0.id());
            e["kind"].as_str().unwrap()
        })
        .collect();
    kinds.sort_unstable();
    assert_eq!(
        kinds,
        [
            "anonymous_pipe_exchange",
            "dynamic_marker",
            "executable_fingerprint",
            "loopback_tcp_exchange",
            "temporary_file_exchange"
        ]
    );
    assert_eq!(
        fs::read_dir(&scratch.0).unwrap().count(),
        0,
        "fixture must clean its owned files"
    );
}

struct EvidenceClient {
    _child: OwnedChild,
    input: ChildStdin,
    output: mpsc::Receiver<String>,
}

#[test]
fn capture_module_selection_is_explicit_and_plans_without_starting() {
    let scratch = Scratch::new();
    let mut client = EvidenceClient::start(&scratch);
    let capability = client.call("camera.capabilities", json!({}));
    let capability = &capability["result"];
    let modules = capability["target_recording"]["modules"]
        .as_array()
        .unwrap();
    assert_eq!(modules.len(), 4);
    assert!(modules.iter().all(|item| {
        item["version"] == 1
            && item["adapter"] == "windows.etw.system_logger"
            && item["requires_elevation"] == true
    }));
    assert_eq!(
        capability["target_recording"]["plan_method"],
        "camera.plan_capture"
    );
    let path = r"\??\C:\synthetic";
    let base = json!({
        "backend": "segments",
        "capture": {
            "seconds": 5,
            "processes": [{"pid": 19, "creation_filetime": "1234"}],
            "max_rows": 64
        }
    });
    let mut explicit = base.clone();
    explicit["capture"]["modules"] = json!([
        {"id": "windows.etw.udp"},
        {"id": "windows.etw.file_open", "options": {"path_prefixes": [path]}}
    ]);
    let mut legacy = base.clone();
    legacy["capture"]["event_kinds"] = json!(["udp", "file_open"]);
    legacy["capture"]["file_path_prefixes"] = json!([path]);
    let planned = client.call("camera.plan_capture", explicit.clone());
    assert_eq!(client.call("camera.plan_capture", legacy), planned);
    let plan = &planned["result"];
    assert_eq!(plan["state"], "planned");
    assert_eq!(plan["backend"], "segments");
    assert_eq!(
        plan["capture_permission"],
        if capability["runtime"]["token_elevated"] == true {
            "elevated"
        } else {
            "needs_elevation"
        }
    );
    assert_eq!(plan["max_rows"], 64);
    assert_eq!(
        plan["modules"],
        json!([
            {"id": "windows.etw.udp", "version": 1, "options": {}},
            {"id": "windows.etw.file_open", "version": 1, "options": {"path_prefixes": [path]}}
        ])
    );
    explicit["capture"]["event_kinds"] = json!(["udp"]);
    assert_eq!(
        client.call("camera.plan_capture", explicit)["error"]["code"],
        -32602
    );
    for selection in [
        json!([]),
        json!([{"id": "windows.uia.window"}]),
        json!([{"id": "windows.etw.tcp"}, {"id": "windows.etw.tcp"}]),
        json!([{"id": "windows.etw.udp", "options": {"path_prefixes": [path]}}]),
        json!([{"id": "windows.etw.udp", "options": []}]),
        json!([{"id": "windows.etw.file_open"}]),
        json!([{"id": "windows.etw.file_open", "options": {"path_prefixes": ["*"]}}]),
    ] {
        let mut invalid = base.clone();
        invalid["capture"]["modules"] = selection;
        assert_eq!(
            client.call("camera.plan_capture", invalid.clone())["error"]["code"],
            -32602
        );
        assert_eq!(
            client.call("camera.start_capture", invalid)["error"]["code"],
            -32602
        );
    }
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 0);
}

impl EvidenceClient {
    fn start(root: &Scratch) -> Self {
        let mut child = OwnedChild(
            Command::new(env!("CARGO_BIN_EXE_tracescalpel"))
                .env("TRACESCALPEL_EVIDENCE_DIR", &root.0)
                .env("TRACESCALPEL_FIXTURE_DIR", &root.0)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let input = child.0.stdin.take().unwrap();
        let stdout = child.0.stdout.take().unwrap();
        let (sender, output) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            _child: child,
            input,
            output,
        }
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        writeln!(
            self.input,
            "{}",
            json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })
        )
        .unwrap();
        let line = self.output.recv_timeout(Duration::from_secs(20)).unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], 1);
        reply
    }

    fn ok(&mut self, method: &str, params: Value) -> Value {
        let reply = self.call(method, params);
        assert!(reply.get("error").is_none(), "{method}: {reply}");
        reply["result"].clone()
    }
}

#[test]
fn native_etl_evidence_reopens_and_pages_across_all_backends() {
    let scratch = Scratch::new();
    let mut recorder = EvidenceClient::start(&scratch);
    let storage = recorder.ok("camera.inspect_storage", json!({}));
    assert!(storage["token_elevated"].is_boolean());
    let volume = &storage["volume"];
    assert_eq!(volume["drive_type"], "fixed");
    assert!(
        volume["filesystem"]
            .as_str()
            .is_some_and(|name| !name.is_empty())
    );
    assert!(
        volume["allocation_unit_bytes"]
            .as_u64()
            .is_some_and(|size| size > 0)
    );
    let sealed: Vec<Value> = ["sqlite", "segments", "redb"]
        .into_iter()
        .map(|backend| {
            let manifest = recorder.ok(
                "camera.record_fixture",
                json!({ "backend": backend, "source": "etw_owned" }),
            );
            assert_eq!(manifest["backend"], backend);
            assert_eq!(manifest["rows"], 64);
            assert_eq!(manifest["source"], "etw_owned");
            assert_eq!(manifest["raw"]["filename"], "source.etl");
            assert_eq!(manifest["coverage_complete"], true);
            let anchors = manifest["utc_anchors"].as_array().unwrap();
            assert_eq!(anchors.len(), 2);
            for anchor in anchors {
                assert_eq!(anchor["frequency_hz"], manifest["frequency_hz"]);
                let sample = &anchor["utc_calibration"];
                assert!(decimal(&sample["qpc_before"]) <= decimal(&sample["qpc_after"]));
                assert!(decimal(&sample["filetime_100ns_since_1601_utc"]) > 0);
            }
            manifest
        })
        .collect();
    drop(recorder);

    let mut reader = EvidenceClient::start(&scratch);
    for manifest in sealed {
        let id = manifest["capture_id"].as_str().unwrap();
        let params = json!({ "capture_id": id });
        assert_eq!(reader.ok("camera.verify_capture", params.clone()), manifest);
        let mut cursor = Value::Null;
        let mut seen = Vec::new();
        for _ in 0..4 {
            let page = reader.ok(
                "camera.query_events",
                json!({ "capture_id": id, "limit": 17, "cursor": cursor }),
            );
            assert_eq!(page["coverage"]["status"], "complete");
            assert_eq!(page["coverage"]["native_loss"]["session_events_lost"], 0);
            for event in page["events"].as_array().unwrap() {
                assert_eq!(event["locator"]["sha256"], manifest["raw"]["sha256"]);
                let qpc = decimal(&event["qpc"]);
                assert!(decimal(&event["details"]["emission_qpc_before"]) <= qpc);
                assert!(qpc <= decimal(&event["details"]["emission_qpc_after"]));
                seen.push(decimal(&event["sequence"]));
            }
            cursor = page["next_cursor"].clone();
        }
        assert!(cursor.is_null());
        assert_eq!(seen, (1..=64).collect::<Vec<_>>());

        let empty = reader.ok(
            "camera.query_events",
            json!({ "capture_id": id, "process_id": 0 }),
        );
        assert_eq!(empty["events"], json!([]));
        assert_eq!(empty["coverage"]["status"], "complete");
        let early = (decimal(&manifest["qpc_start"]) - 1).to_string();
        let partial = reader.ok(
            "camera.query_events",
            json!({ "capture_id": id, "process_id": 0, "qpc_start": early }),
        );
        assert_eq!(partial["events"], json!([]));
        assert_eq!(partial["coverage"]["status"], "partial");

        let first = reader.ok(
            "camera.query_events",
            json!({ "capture_id": id, "limit": 1 }),
        );
        let stale = reader.call(
            "camera.query_events",
            json!({ "capture_id": id, "process_id": 0, "cursor": first["next_cursor"] }),
        );
        assert_eq!(stale["error"]["code"], -32602);
        assert_eq!(reader.ok("camera.verify_capture", params.clone()), manifest);
        if manifest["backend"] == "sqlite" {
            let wal = scratch.0.join(id).join("events.sqlite-wal");
            fs::write(&wal, b"unexpected WAL").unwrap();
            let unexpected_wal = reader.call("camera.query_events", params.clone());
            assert_eq!(unexpected_wal["error"]["data"]["kind"], "InvalidData");
            fs::remove_file(wal).unwrap();
        }

        let etl = scratch.0.join(id).join("source.etl");
        fs::OpenOptions::new()
            .append(true)
            .open(etl)
            .unwrap()
            .write_all(b"changed")
            .unwrap();
        let unverified = reader.call("camera.verify_capture", params);
        assert_eq!(unverified["error"]["data"]["kind"], "InvalidData");
        let unqueryable = reader.call("camera.query_events", json!({ "capture_id": id }));
        assert_eq!(unqueryable["error"]["data"]["kind"], "InvalidData");
    }
}

#[test]
fn runtime_timeline_rpc_boundaries_and_sealed_replay() {
    let scratch = Scratch::new();
    let mut client = EvidenceClient::start(&scratch);
    let manifest = client.ok(
        "camera.record_fixture",
        json!({"backend":"sqlite", "source":"etw_owned"}),
    );
    assert_eq!(manifest["rows"], 64);
    let capture = manifest["capture_id"].as_str().unwrap();
    let first = client.ok(
        "camera.query_events",
        json!({"capture_id":capture, "limit":1}),
    );
    let tick = decimal(&first["events"][0]["qpc"]);
    let tick_s = tick.to_string();
    let end = (tick + 1).to_string();
    let outside = (decimal(&manifest["qpc_start"]) - 1).to_string();
    fs::write(
        scratch.0.join("runtime-sample.jsonl"),
        format!(
            "{}\n{}\n{}\n",
            json!({"seq":1,"qpc":tick_s}),
            json!({"type":"send","payload":{"seq":2,"qpc":tick_s}}),
            json!({"seq":3,"qpc":outside})
        ),
    )
    .unwrap();
    let clock = json!({"domain":manifest["qpc_clock_domain"], "frequency_hz":manifest["frequency_hz"], "same_boot":true});
    let params =
        json!({"capture_id":capture,"adapter":"frida.timing.v1","input_id":"sample","clock":clock});
    fn tree(root: &std::path::Path) -> Vec<PathBuf> {
        fn visit(root: &std::path::Path, out: &mut Vec<PathBuf>) {
            for entry in fs::read_dir(root).unwrap() {
                let path = entry.unwrap().path();
                out.push(path.clone());
                if path.is_dir() {
                    visit(&path, out);
                }
            }
        }
        let mut paths = Vec::new();
        visit(root, &mut paths);
        paths.sort();
        paths
    }
    let before = tree(&scratch.0);
    client.ok("camera.plan_runtime_import", params.clone());
    assert_eq!(tree(&scratch.0), before, "preflight created derived files");
    let imported = client.ok("camera.import_runtime", params.clone());
    let timeline = imported["timeline_id"].as_str().unwrap();
    let query = json!({"timeline_id":timeline,"qpc_start":tick_s,"qpc_end":end});
    let mut cursor = Value::Null;
    let mut paged = Vec::new();
    for _ in 0..67 {
        let mut request = query.clone();
        request["limit"] = json!(1);
        request["cursor"] = cursor.clone();
        let page = client.ok("camera.query_timeline", request);
        let events = page["events"].as_array().unwrap();
        assert!(events.len() <= 1);
        paged.extend(events.iter().cloned());
        let next = page["next_cursor"].clone();
        if next.is_null() {
            break;
        }
        assert_ne!(next, cursor);
        cursor = next;
    }
    let mut all_request = query.clone();
    all_request["limit"] = json!(100);
    let all = client.ok("camera.query_timeline", all_request);
    assert_eq!(paged, *all["events"].as_array().unwrap());
    assert_eq!(
        paged
            .iter()
            .filter(|event| event["source"] == "frida.timing.v1")
            .count(),
        2
    );
    assert!(paged.iter().any(|event| event["source"] == "etw_owned"));
    assert!(paged.iter().all(|event| decimal(&event["qpc"]) == tick));
    let mut first_request = query.clone();
    first_request["limit"] = json!(1);
    let first_page = client.ok("camera.query_timeline", first_request);
    let saved_cursor = first_page["next_cursor"].clone();
    assert!(!saved_cursor.is_null());
    let mut wrong_window = query.clone();
    wrong_window["qpc_end"] = json!((tick + 2).to_string());
    wrong_window["cursor"] = saved_cursor.clone();
    assert!(
        client
            .call("camera.query_timeline", wrong_window)
            .get("error")
            .is_some()
    );
    fs::copy(
        scratch.0.join("runtime-sample.jsonl"),
        scratch.0.join("runtime-second.jsonl"),
    )
    .unwrap();
    let mut second_params = params.clone();
    second_params["input_id"] = json!("second");
    let second = client.ok("camera.import_runtime", second_params);
    assert_ne!(second["timeline_id"], imported["timeline_id"]);
    let mut wrong_timeline = query.clone();
    wrong_timeline["timeline_id"] = second["timeline_id"].clone();
    wrong_timeline["cursor"] = saved_cursor;
    assert!(
        client
            .call("camera.query_timeline", wrong_timeline)
            .get("error")
            .is_some()
    );
    let unplaced = client.ok(
        "camera.query_timeline",
        json!({"timeline_id":timeline,"view":"unplaced"}),
    );
    assert_eq!(unplaced["events"].as_array().unwrap().len(), 1);
    assert_eq!(unplaced["events"][0]["qpc"], outside);

    for (id, clock_override) in [
        ("unclocked", Value::Null),
        (
            "mismatch",
            json!({
                "domain":manifest["qpc_clock_domain"], "frequency_hz":(decimal(&manifest["frequency_hz"])+1).to_string(), "same_boot":true
            }),
        ),
    ] {
        fs::write(
            scratch.0.join(format!("runtime-{id}.jsonl")),
            format!("{}\n", json!({"seq":1,"qpc":tick_s})),
        )
        .unwrap();
        let mut request = json!({"capture_id":capture,"adapter":"frida.timing.v1","input_id":id});
        if !clock_override.is_null() {
            request["clock"] = clock_override;
        }
        let result = client.ok("camera.import_runtime", request);
        let id = &result["timeline_id"];
        let merged = client.ok(
            "camera.query_timeline",
            json!({"timeline_id":id,"limit":100}),
        );
        assert!(
            merged["events"]
                .as_array()
                .unwrap()
                .iter()
                .all(|event| event["source"] == "etw_owned")
        );
        let separate = client.ok(
            "camera.query_timeline",
            json!({"timeline_id":id,"view":"unplaced"}),
        );
        assert_eq!(separate["events"].as_array().unwrap().len(), 1);
        assert_eq!(separate["events"][0]["source"], "frida.timing.v1");
    }
    for invalid in [
        json!({"capture_id":capture,"adapter":"frida.timing.v1","input_id":"../sample"}),
        json!({"capture_id":capture,"adapter":"unknown","input_id":"sample"}),
        json!({"capture_id":capture,"adapter":"frida.timing.v1","input_id":"sample","path":"runtime-sample.jsonl"}),
    ] {
        for method in ["camera.plan_runtime_import", "camera.import_runtime"] {
            assert!(client.call(method, invalid.clone()).get("error").is_some());
        }
    }
    fs::write(scratch.0.join("runtime-bad.jsonl"), b"{not json}\n").unwrap();
    let bad = json!({"capture_id":capture,"adapter":"frida.timing.v1","input_id":"bad"});
    assert!(
        client
            .call("camera.import_runtime", bad)
            .get("error")
            .is_some()
    );
    fs::OpenOptions::new()
        .append(true)
        .open(scratch.0.join(capture).join("source.etl"))
        .unwrap()
        .write_all(b"changed")
        .unwrap();
    assert!(
        client
            .call("camera.query_timeline", json!({"timeline_id":timeline}))
            .get("error")
            .is_some()
    );
    assert!(
        client
            .call("camera.import_runtime", params)
            .get("error")
            .is_some()
    );
}

#[test]
fn runtime_import_bounds_loss_and_supplement_integrity() {
    let scratch = Scratch::new();
    let mut client = EvidenceClient::start(&scratch);
    let manifest = client.ok(
        "camera.record_fixture",
        json!({"backend":"segments","source":"etw_owned"}),
    );
    let input = scratch.0.join("runtime-probe.jsonl");
    let pid = &manifest["capture_id"];
    let mut req = json!({"capture_id":pid,"input_id":"probe","adapter":"frida.diagnostics.v1"});
    let plan = "camera.plan_runtime_import";
    let import = "camera.import_runtime";
    let query = "camera.query_timeline";
    let row=br#"{"kind":"hook_event","event":"first_hit","epoch_ms":1000,"driver_pid":123,"sample":{"caller_module":"SENTINEL","hit_index":2}}"#;
    fs::write(&input, row).unwrap();
    let preview = client.ok(plan, req.clone());
    assert_eq!(preview["clock_state"], "host_not_attested");
    assert_eq!(preview["receipt"]["coverage"]["clock_unaligned"], 1);
    req["expected_sha256"] = preview["receipt"]["input_sha256"].clone();
    fs::write(&input, [row.as_slice(), b"\n"].concat()).unwrap();
    assert!(client.call(import, req.clone())["error"].is_object());
    fs::write(&input, row).unwrap();
    let sealed = client.ok(import, req.clone());
    let id = sealed["timeline_id"].as_str().unwrap();
    assert_eq!(preview["planned_timeline_id"], id);
    assert_eq!(client.ok(import, req.clone()), sealed);
    assert_eq!(sealed["loss_state"], "unknown");
    let outside = client.ok(
        query,
        json!({"timeline_id":id,"qpc_start":"1","qpc_end":"2"}),
    );
    assert_eq!(outside["window_coverage"]["etw"], "outside_capture");
    assert_eq!(outside["events"], json!([]));
    let file = scratch.0.join(id).join("timeline.jsonl");
    let mut data = fs::read_to_string(&file).unwrap();
    assert!(!data.contains("SENTINEL"));
    data.push(' ');
    fs::write(&file, data).unwrap();
    assert!(client.call(query, json!({"timeline_id":id}))["error"].is_object());
    assert!(client.call(import, req.clone())["error"].is_object());
    req.as_object_mut().unwrap().remove("expected_sha256");
    req["adapter"] = json!("frida.timing.v1");
    for bad in [
        b"{\"seq\":1}\n{\"seq\":1}".to_vec(),
        vec![b' '; 262145],
        b"{\"seq\":1,\"data\":1}".to_vec(),
    ] {
        fs::write(&input, bad).unwrap();
        assert!(client.call(plan, req.clone())["error"].is_object());
    }
    let oversized = fs::File::create(&input).unwrap();
    oversized.set_len(8 * 1024 * 1024 + 1).unwrap();
    drop(oversized);
    assert!(client.call(import, req)["error"].is_object());
}

#[test]
fn runtime_diagnostic_compatibility_and_window_replay() {
    let scratch = Scratch::new();
    let mut client = EvidenceClient::start(&scratch);
    let parent = client.ok(
        "camera.record_fixture",
        json!({"backend":"segments","source":"etw_owned"}),
    );
    let input = scratch.0.join("runtime-drift.jsonl");
    let req = json!({"capture_id":parent["capture_id"],"adapter":"frida.diagnostics.v1","input_id":"drift","same_host":true});
    let plan = "camera.plan_runtime_import";
    let mut records = String::new();
    for line in 1..=12 {
        let delta = match line {
            1 => 2,
            6 | 7 => 1,
            _ => 0,
        };
        let time = 1000 + line;
        let row = json!({"kind":"hook_event","event":"first_hit","epoch_ms":time,"t_ms":line,
            "sample":{"epoch_ms":time+delta,"t_ms":line+delta,"ignored":"DO_NOT_KEEP"}});
        records.push_str(&format!("{row}\n"));
    }
    fs::write(&input, &records).unwrap();
    let first = client.ok(plan, req.clone());
    assert_eq!(first["receipt"]["coverage"]["rows"], 12);
    assert_eq!(first["normalization"]["count"], 3);
    assert_eq!(first["normalization"]["lines"], json!([1, 6, 7]));
    assert_eq!(first["normalization"]["deltas_ms"], json!([2, 1, 1]));
    let mut strict = req.clone();
    strict["timestamp_tolerance_ms"] = json!(0);
    let error = client.call(plan, strict);
    assert_eq!(error["error"]["code"], -32602);
    let data = &error["error"]["data"];
    assert_eq!(data["line"], 1);
    assert_eq!(data["field"], "epoch_ms");
    assert_eq!(data["outer_ms"], 1001);
    assert_eq!(data["inner_ms"], 1003);
    assert_eq!(data["delta_ms"], 2);
    assert_eq!(data["tolerance_ms"], 0);
    assert!(!error.to_string().contains("DO_NOT_KEEP"));
    assert_eq!(fs::read_to_string(&input).unwrap(), records);
    for seq in 1..=54 {
        let row = json!({"target_pid":555,"stats_seq":seq,"written_epoch_ms":2000+seq,"counts":{"x":100}});
        records.push_str(&format!("{row}\n"));
    }
    for _ in 0..10 {
        records.push_str(
            r#"{"target_pid":555,"sampled_at_local":"1970-01-01T00:00:03Z","alive":true}"#,
        );
        records.push('\n');
    }
    fs::write(&input, &records).unwrap();
    let preview = client.ok(plan, req.clone());
    let counts = &preview["receipt"]["coverage"];
    assert_eq!(counts["rows"], 76);
    assert_eq!(counts["placed"], 0);
    assert_eq!(counts["unknown_instance"], 76);
    assert_eq!(counts["error_rows"], 0);
    assert_eq!(preview["time_overlap"], false);
    assert_eq!(preview["overlapping_buckets"], 0);
    assert_eq!(preview["time_overlap_scope"], "source_envelope");
    assert!(preview["window_delta_ms"].as_f64().unwrap() > 0.0);
    let source = &preview["source_coverage"];
    assert_eq!(source["state"], "unknown");
    assert_eq!(source["loss_state"], "unknown");
    assert!(
        source["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("missing_sample_count"))
    );
    for k in ["samples_truncated", "samples_dropped", "events_dropped"] {
        assert_eq!(source["counters"].get(k), Some(&Value::Null));
    }
    let id = &preview["planned_timeline_id"];
    assert!(!scratch.0.join(id.as_str().unwrap()).exists());
    let sealed = client.ok("camera.import_runtime", req.clone());
    assert_eq!(&sealed["timeline_id"], id);
    assert_eq!(fs::read_to_string(&input).unwrap(), records);
    let file =
        fs::read_to_string(scratch.0.join(id.as_str().unwrap()).join("timeline.jsonl")).unwrap();
    assert!(!file.contains("DO_NOT_KEEP"));
    drop(client);
    let mut client = EvidenceClient::start(&scratch);
    let mut query = json!({"timeline_id":id,"view":"unplaced","limit":7});
    let mut seen = 0;
    loop {
        let page = client.ok("camera.query_timeline", query.clone());
        assert_eq!(page["normalization"], preview["normalization"]);
        assert_eq!(&page["source_coverage"], source);
        for row in page["events"].as_array().unwrap() {
            seen += 1;
            assert_eq!(row["locator"]["line"], seen);
            if row["placement"] == "clock_unaligned" {
                assert_eq!(row["reason"], preview["clock_state"]);
            } else {
                assert_eq!(row["reason"], "no_time_overlap");
            }
            assert_eq!(row["instance"], "unknown");
            if seen == 1 {
                assert_eq!(row["epoch_ms"], "1001");
                assert_eq!(row["relative_ms"], "1");
                let changes = &row["diagnostic"]["normalization"];
                assert_eq!(changes[0]["inner_ms"], 1003);
                assert_eq!(changes[1]["field"], "t_ms");
                assert_eq!(changes[1]["inner_ms"], 3);
            }
        }
        if page["next_cursor"].is_null() {
            break;
        }
        query["cursor"] = page["next_cursor"].clone();
    }
    assert_eq!(seen, 76);
    let snapshot = r#"{"stats_seq":1,"hooks":[{"count":100,"sample_count":30,"disabled":true}]}"#;
    fs::write(&input, format!("{snapshot}\n{snapshot}")).unwrap();
    let mut exact = req.clone();
    exact["reported_drops"] = json!(0);
    let partial = client.ok(plan, exact);
    let source = &partial["source_coverage"];
    assert_eq!(source["state"], "partial");
    assert_eq!(source["counters"]["samples_truncated"], 70);
    assert_eq!(source["counters"]["samples_truncated_basis"], "inferred");
    assert_eq!(source["counters"]["rate_limited"], true);
    assert_eq!(source["counters"]["events_dropped"], 0);
    assert_eq!(source["loss_state"], "exact");
    let anomaly = r#"{"kind":"hook_event","event":"first_hit","t_ms":40,"sample":{"t_ms":20}}"#;
    fs::write(&input, anomaly).unwrap();
    let error = client.call(plan, req.clone());
    assert_eq!(error["error"]["data"]["delta_ms"], 20);
    assert_eq!(error["error"]["data"]["tolerance_ms"], 5);
    let mut qpc = req;
    qpc["adapter"] = json!("frida.timing.v1");
    qpc["same_host"] = json!(false);
    qpc["anchor_tolerance_ms"] = json!(5);
    fs::write(&input, r#"{"seq":1,"qpc":1}"#).unwrap();
    assert_eq!(client.call(plan, qpc)["error"]["code"], -32602);
}

const RUNTIME_EVENT_ADAPTERS: [&str; 2] = ["runtime.events.v1", "frida.events.v1"];

fn runtime_event_stream(manifest: &Value) -> Value {
    json!({
        "schema": "trace_scalpel.runtime_event.v1",
        "source": "demo",
        "source_id": "run-1",
        "clock_domain": manifest["qpc_clock_domain"],
        "frequency_hz": manifest["frequency_hz"],
        "pid": 777,
        "target_creation_filetime": "133456789012345678",
        "events_dropped": "0",
        "samples_dropped": "2",
        "count": "100",
        "sample_count": "30",
        "rate_limited": true
    })
}

fn runtime_event_request(parent: &Value, adapter: &str, input: &str) -> Value {
    json!({
        "capture_id": parent["capture_id"],
        "adapter": adapter,
        "input_id": input,
        "clock": {
            "domain": parent["qpc_clock_domain"],
            "frequency_hz": parent["frequency_hz"],
            "same_boot": true
        }
    })
}

fn runtime_event_wire_row(adapter: &str, row: Value) -> Value {
    if adapter == "frida.events.v1" {
        json!({"type":"send","payload":row})
    } else {
        row
    }
}

#[test]
fn runtime_event_streams_reopen_and_page_after_qpc_reordering() {
    let scratch = Scratch::new();
    let mut recorder = EvidenceClient::start(&scratch);
    let parent = recorder.ok(
        "camera.record_fixture",
        json!({"backend":"segments","source":"etw_owned"}),
    );
    let first = recorder.ok(
        "camera.query_events",
        json!({"capture_id":parent["capture_id"],"limit":1}),
    );
    let tie_tick = decimal(&first["events"][0]["qpc"]);
    let first_tick = if tie_tick > decimal(&parent["qpc_start"]) {
        tie_tick - 1
    } else {
        tie_tick
    };
    let tie_tick = if first_tick == tie_tick {
        first_tick + 1
    } else {
        tie_tick
    };
    assert!(tie_tick < decimal(&parent["qpc_end"]));

    let header = runtime_event_stream(&parent);
    let mut timelines = Vec::new();
    for (index, adapter) in RUNTIME_EVENT_ADAPTERS.into_iter().enumerate() {
        let input_id = format!("event-stream-{index}");
        let path = scratch.0.join(format!("runtime-{input_id}.jsonl"));
        let mut input = fs::File::create(&path).unwrap();
        writeln!(input, "{header}").unwrap();
        for sequence in 1..=100 {
            let tick = if sequence == 100 {
                first_tick
            } else {
                tie_tick
            };
            let row = json!({
                "seq": sequence.to_string(),
                "qpc": tick.to_string(),
                "tid": 7 + sequence % 2,
                "event_id": 9
            });
            writeln!(input, "{}", runtime_event_wire_row(adapter, row)).unwrap();
        }
        drop(input);

        let mut request = runtime_event_request(&parent, adapter, &input_id);
        let preview = recorder.ok("camera.plan_runtime_import", request.clone());
        let id = preview["planned_timeline_id"].as_str().unwrap();
        assert!(!scratch.0.join(id).exists());
        let receipt = &preview["receipt"];
        assert_eq!(receipt["coverage"]["rows"], 100);
        assert_eq!(receipt["coverage"]["placed"], 100);
        assert_eq!(receipt["coverage"]["unknown_instance"], 100);
        for key in ["schema", "source", "source_id", "clock_domain", "pid"] {
            assert_eq!(receipt["stream"][key], header[key], "{adapter} {key}");
        }
        let coverage = &preview["source_coverage"];
        assert_eq!(coverage["state"], "partial");
        assert_eq!(coverage["counters"]["events_dropped"], 0);
        assert_eq!(coverage["counters"]["samples_dropped"], 2);
        assert_eq!(coverage["counters"]["samples_truncated"], 70);
        assert_eq!(coverage["counters"]["rate_limited"], true);
        request["expected_sha256"] = receipt["input_sha256"].clone();
        let sealed = recorder.ok("camera.import_runtime", request.clone());
        assert_eq!(sealed["timeline_id"], id);
        assert_eq!(sealed["receipt"]["stream"], receipt["stream"]);
        assert_eq!(recorder.ok("camera.import_runtime", request), sealed);
        fs::remove_file(path).unwrap();
        timelines.push((adapter, sealed));
    }
    drop(recorder);

    let mut reader = EvidenceClient::start(&scratch);
    for (adapter, sealed) in timelines {
        let mut request = json!({
            "timeline_id": sealed["timeline_id"],
            "qpc_start": first_tick.to_string(),
            "qpc_end": (tie_tick + 1).to_string(),
            "limit": 128
        });
        let bulk = reader.ok("camera.query_timeline", request.clone());
        assert_eq!(bulk["integrity"], "verified");
        assert_eq!(bulk["source_coverage"], sealed["source_coverage"]);
        assert_eq!(bulk["receipt"]["stream"], sealed["receipt"]["stream"]);
        assert_eq!(bulk["window_coverage"]["runtime_placed_in_window"], 100);
        assert!(bulk["next_cursor"].is_null());

        let events = bulk["events"].as_array().unwrap();
        assert!(events.iter().any(|row| row["source"] == "etw_owned"));
        let runtime: Vec<_> = events
            .iter()
            .filter(|row| row["source"] == adapter)
            .collect();
        assert_eq!(runtime.len(), 100);
        for (row, sequence) in runtime.into_iter().zip(std::iter::once(100).chain(1..100)) {
            let tick = if sequence == 100 {
                first_tick
            } else {
                tie_tick
            };
            assert_eq!(row["qpc"], tick.to_string());
            assert_eq!(row["sequence"], sequence.to_string());
            assert_eq!(row["source_id"], "run-1");
            assert_eq!(row["process_id"], 777);
            assert_eq!(row["tid"], 7 + sequence % 2);
            assert_eq!(row["creation_filetime"], "133456789012345678");
            assert_eq!(row["event_id"], 9);
            assert_eq!(row["instance"], "unknown");
            assert_eq!(row["locator"]["line"], sequence + 1);
            assert_eq!(row["locator"]["sha256"], sealed["receipt"]["input_sha256"]);
        }

        request["limit"] = json!(1);
        for (index, expected) in events.iter().enumerate() {
            let page = reader.ok("camera.query_timeline", request.clone());
            assert_eq!(
                &page["events"].as_array().unwrap()[..],
                std::slice::from_ref(expected)
            );
            let cursor = &page["next_cursor"];
            assert_eq!(cursor.is_null(), index + 1 == events.len());
            assert_ne!(*cursor, request["cursor"], "{adapter} page {index}");
            request["cursor"] = cursor.clone();
        }
    }
}

#[test]
fn runtime_event_streams_require_strict_data_and_explicit_clock_attestation() {
    let scratch = Scratch::new();
    let mut client = EvidenceClient::start(&scratch);
    let parent = client.ok(
        "camera.record_fixture",
        json!({"backend":"segments","source":"etw_owned"}),
    );
    let header = runtime_event_stream(&parent);
    let event = json!({"seq":"1","qpc":parent["qpc_start"],"tid":7,"event_id":9});
    let mut second = event.clone();
    second["seq"] = json!("2");

    for adapter in RUNTIME_EVENT_ADAPTERS {
        let id = "strict-events";
        let path = scratch.0.join(format!("runtime-{id}.jsonl"));
        let request = runtime_event_request(&parent, adapter, id);
        let wire = runtime_event_wire_row(adapter, event.clone());
        let next_wire = runtime_event_wire_row(adapter, second.clone());
        let mut schema = header.clone();
        schema["schema"] = json!("trace_scalpel.runtime_event.v2");
        let mut pid = header.clone();
        pid["pid"] = json!("invalid");
        let mut domain = header.clone();
        domain["clock_domain"] = json!("another-clock");
        let mut frequency = header.clone();
        frequency["frequency_hz"] = json!((decimal(&header["frequency_hz"]) + 1).to_string());
        let mut missing_tid = event.clone();
        missing_tid.as_object_mut().unwrap().remove("tid");
        let mut bad_qpc = event.clone();
        bad_qpc["qpc"] = json!("-1");
        let mut payload = event.clone();
        payload["data"] = json!("DO_NOT_ECHO_RUNTIME_PAYLOAD");
        let wrong_wire = if adapter == "frida.events.v1" {
            event.clone()
        } else {
            json!({"type":"send","payload":event})
        };

        let cases = [
            ("wrong schema", format!("{schema}\n{wire}\n")),
            ("wrong envelope", format!("{header}\n{wrong_wire}\n")),
            ("invalid process metadata", format!("{pid}\n{wire}\n")),
            (
                "missing thread metadata",
                format!(
                    "{header}\n{}\n",
                    runtime_event_wire_row(adapter, missing_tid)
                ),
            ),
            (
                "invalid QPC",
                format!("{header}\n{}\n", runtime_event_wire_row(adapter, bad_qpc)),
            ),
            ("duplicate sequence", format!("{header}\n{wire}\n{wire}\n")),
            (
                "decreasing sequence",
                format!("{header}\n{next_wire}\n{wire}\n"),
            ),
            (
                "extraneous payload",
                format!("{header}\n{}\n", runtime_event_wire_row(adapter, payload)),
            ),
            ("clock domain mismatch", format!("{domain}\n{wire}\n")),
            ("clock frequency mismatch", format!("{frequency}\n{wire}\n")),
        ];
        for (case, input) in cases {
            fs::write(&path, &input).unwrap();
            for method in ["camera.plan_runtime_import", "camera.import_runtime"] {
                let reply = client.call(method, request.clone());
                assert_eq!(
                    reply["error"]["code"], -32602,
                    "{adapter} {method} {case}: {reply}"
                );
                assert!(!reply.to_string().contains("DO_NOT_ECHO_RUNTIME_PAYLOAD"));
            }
            assert_eq!(fs::read_to_string(&path).unwrap(), input);
        }

        fs::write(&path, format!("{header}\n{wire}\n")).unwrap();
        let mut disallowed = request.clone();
        disallowed["reported_drops"] = json!(0);
        assert_eq!(
            client.call("camera.plan_runtime_import", disallowed)["error"]["code"],
            -32602
        );
        let mut unbound = request;
        unbound.as_object_mut().unwrap().remove("clock");
        let sealed = client.ok("camera.import_runtime", unbound);
        assert_eq!(sealed["receipt"]["coverage"]["placed"], 0);
        assert_eq!(sealed["receipt"]["coverage"]["clock_unaligned"], 1);
        let unplaced = client.ok(
            "camera.query_timeline",
            json!({"timeline_id":sealed["timeline_id"],"view":"unplaced"}),
        );
        assert_eq!(unplaced["events"].as_array().unwrap().len(), 1);
        let row = &unplaced["events"][0];
        assert_eq!(row["source"], adapter);
        assert_eq!(row["qpc"], event["qpc"]);
        assert_eq!(row["placement"], "clock_unaligned");
        assert_eq!(row["instance"], "unknown");
    }
}

#[test]
fn runtime_event_stream_empty_and_wide_counters() {
    let scratch = Scratch::new();
    let mut client = EvidenceClient::start(&scratch);
    let parent = client.ok(
        "camera.record_fixture",
        json!({"backend":"segments","source":"etw_owned"}),
    );
    let mut header = runtime_event_stream(&parent);
    header["events_dropped"] = json!("3");
    let start = &parent["qpc_start"];
    let path = scratch.0.join("runtime-empty.jsonl");
    for adapter in RUNTIME_EVENT_ADAPTERS {
        let req = runtime_event_request(&parent, adapter, "empty");
        fs::write(&path, "").unwrap();
        let err = client.call("camera.plan_runtime_import", req.clone());
        assert_eq!(err["error"]["code"], -32602);
        fs::write(&path, format!("{header}\n")).unwrap();
        let imported = client.ok("camera.import_runtime", req.clone());
        let replay = client.ok(
            "camera.query_timeline",
            json!({"timeline_id":imported["timeline_id"],"view":"unplaced"}),
        );
        assert_eq!(replay["events"], json!([]));
        assert_eq!(replay["receipt"]["coverage"]["rows"], 0);
        assert_eq!(replay["source_coverage"]["counters"]["events_dropped"], 3);
        assert_eq!(replay["source_coverage"]["state"], "partial");
        let wire = |seq: &str| {
            runtime_event_wire_row(adapter, json!({"seq":seq,"qpc":start,"tid":1,"event_id":0}))
        };
        fs::write(
            &path,
            format!(
                "{header}\n{}\n{}\n",
                wire("1"),
                wire("18446744073709551615")
            ),
        )
        .unwrap();
        let result = client.ok("camera.plan_runtime_import", req.clone());
        assert_eq!(
            result["source_coverage"]["counters"]["sequence_gaps_decimal"],
            "18446744073709551613"
        );
        let mut conflict = req;
        conflict["reported_drops"] = json!(0);
        assert_eq!(
            client.call("camera.plan_runtime_import", conflict)["error"]["code"],
            -32602
        );
    }
}
