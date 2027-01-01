#![cfg(windows)]

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const HEADER: &str = r#"{"schema":"trace_scalpel.runtime_event.v1","source":"fixture","source_id":"offline-a","clock_domain":"fixture:qpc","frequency_hz":"10000000","pid":8,"target_creation_filetime":"133456789012345678"}"#;
const SEAL: &str = "camera.seal_source";
const VERIFY: &str = "camera.verify_source";
const QUERY: &str = "camera.query_source";
const ADAPTER: &str = "runtime.events.v1";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        fs::create_dir_all(&root).unwrap();
        // Parallel tests can observe the same Windows wall-clock tick.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let index = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = root.join(format!(
            "offline-source-{}-{time}-{index}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, data: impl AsRef<[u8]>) {
        fs::write(self.0.join(format!("runtime-{name}.jsonl")), data).unwrap();
    }

    fn call(&self, method: &str, params: Value) -> Value {
        let mut process = Command::new(env!("CARGO_BIN_EXE_tracescalpel"))
            .env("TRACESCALPEL_EVIDENCE_DIR", &self.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(
            process.stdin.take().unwrap(),
            "{}",
            json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
        )
        .unwrap();
        let output = process.wait_with_output().unwrap();
        assert!(output.status.success(), "{method}: {output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn ok(&self, method: &str, params: Value) -> Value {
        let reply = self.call(method, params);
        assert!(reply["error"].is_null(), "{method}: {reply}");
        reply["result"].clone()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn source_seals_reopen_and_page_in_original_line_order() {
    let root = Scratch::new();
    let caps = root.ok("camera.capabilities", json!({}));
    for method in [SEAL, VERIFY, QUERY] {
        assert!(caps["methods"].as_array().unwrap().contains(&json!(method)));
    }
    assert_eq!(caps["offline_source"]["requires_elevation"], false);

    let data = format!(
        "\u{feff}{HEADER}\r\n{}\r\n{}\r\n{}\r\n{}\r\n{}\r\n{}",
        r#"{"seq":"1","qpc":"9007199254740993","tid":7,"event_id":9}"#,
        r#"{"seq":"2","qpc":"9007199254740994","tid":7,"event_id":9}"#,
        r#"{"seq":"4","qpc":"9007199254740992","tid":8,"event_id":9}"#,
        r#"{"seq":"5","qpc":"9007199254740993","tid":7,"event_id":0}"#,
        r#"{"seq":"6","qpc":"9007199254740993","tid":8,"event_id":9}"#,
        r#"{"seq":"18446744073709551615","qpc":"9223372036854775807","tid":8,"event_id":9}"#,
    );
    let sha256 = format!("{:x}", Sha256::digest(data.as_bytes()));
    root.write("test", &data);
    root.write("copy", &data);
    let (sealed, duplicate) = std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            root.ok(
                SEAL,
                json!({"adapter": ADAPTER, "input_id": "test", "expected_sha256": sha256}),
            )
        });
        let second = root.ok(SEAL, json!({"adapter": ADAPTER, "input_id": "copy"}));
        (first.join().unwrap(), second)
    });
    assert_eq!(duplicate, sealed);
    let id = sealed["source_seal_id"].as_str().unwrap();
    assert!(id.starts_with("source-"));
    assert_eq!(id.len(), 71);
    assert_eq!(sealed["receipt"]["input_bytes"], data.len());
    assert_eq!(sealed["receipt"]["input_sha256"], sha256);
    assert_eq!(sealed["receipt"]["stream"]["clock_domain"], "fixture:qpc");
    assert_eq!(sealed["receipt"]["stream"]["frequency_hz"], "10000000");
    assert_eq!(sealed["receipt"]["coverage"]["loss_state"], "unknown");
    assert_eq!(
        sealed["receipt"]["coverage"]["coverage_complete"],
        Value::Null
    );
    assert_eq!(
        sealed["receipt"]["coverage"]["sequence_gaps_decimal"],
        "18446744073709551609"
    );
    assert_eq!(
        sealed["receipt"]["coverage"]["observed_qpc_min"],
        "9007199254740992"
    );
    assert_eq!(
        sealed["receipt"]["coverage"]["observed_qpc_max"],
        "9223372036854775807"
    );
    assert_eq!(sealed["clock_alignment"], "unattested");
    assert_eq!(sealed["uncertainty_ticks"], Value::Null);

    for input in ["runtime-test.jsonl", "runtime-copy.jsonl"] {
        fs::remove_file(root.0.join(input)).unwrap();
    }
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
    let stored = root.0.join(id).join("source.jsonl");
    let bytes = fs::read(&stored).unwrap();
    assert!(bytes.ends_with(data.as_bytes()));
    assert_eq!(id, format!("source-{:x}", Sha256::digest(&bytes)));
    assert_eq!(root.ok(VERIFY, json!({"source_seal_id": id})), sealed);

    let filter = json!({"source_seal_id": id, "qpc_start": "9007199254740993",
        "qpc_end": "9007199254740995", "event_id": 9});
    let all = root.ok(QUERY, filter.clone());
    let all_rows = all["events"].as_array().unwrap();
    let line_numbers: Vec<_> = all_rows
        .iter()
        .map(|e| e["locator"]["line"].as_u64().unwrap())
        .collect();
    assert_eq!(line_numbers, [2, 3, 6]);
    let row = &all_rows[0];
    assert_eq!(row["sequence"], "1");
    assert_eq!(row["sequence_scope"], "stream");
    assert_eq!(row["locator"]["sha256"], sha256);
    assert_eq!(row["source_id"], "offline-a");
    assert_eq!(row["process_id"], 8);
    assert_eq!(row["creation_filetime"], "133456789012345678");

    let mut request = filter.clone();
    request["limit"] = json!(1);
    let first = root.ok(QUERY, request.clone());
    let cursor = &first["next_cursor"];
    assert_eq!(first["events"], json!([all_rows[0]]));
    assert_eq!(first["receipt"], sealed["receipt"]);
    request["cursor"] = cursor.clone();
    request["limit"] = json!(2);
    let rest = root.ok(QUERY, request.clone());
    assert_eq!(rest["events"], json!(&all_rows[1..]));
    assert_eq!(rest["next_cursor"], Value::Null);
    request["event_id"] = json!(0);
    assert_eq!(root.call(QUERY, request)["error"]["code"], -32602);
    let mut invalid_position = filter.clone();
    invalid_position["cursor"] = cursor.clone();
    invalid_position["cursor"]["line"] = json!(4);
    assert_eq!(root.call(QUERY, invalid_position)["error"]["code"], -32602);

    let no_end = root.ok(
        QUERY,
        json!({"source_seal_id":id, "qpc_start":"9223372036854775807"}),
    );
    assert_eq!(no_end["events"][0]["qpc"], "9223372036854775807");
    assert_eq!(no_end["events"][0]["sequence"], "18446744073709551615");
    assert_eq!(
        root.call("camera.query_timeline", json!({"timeline_id":id}))["error"]["code"],
        -32602
    );

    let mut changed = bytes;
    changed.push(b'\n');
    fs::write(stored, changed).unwrap();
    assert_eq!(
        root.call(VERIFY, json!({"source_seal_id": id}))["error"]["code"],
        -32010
    );
    assert_eq!(root.call(QUERY, filter)["error"]["code"], -32010);
}

#[test]
fn invalid_source_inputs_leave_no_archive() {
    let root = Scratch::new();
    let row = r#"{"seq":"1","qpc":"3","tid":7,"event_id":9}"#;
    let request = json!({"adapter": ADAPTER, "input_id": "bad"});
    for input in [
        String::new(),
        format!("{HEADER}\n{row}\n{row}\n"),
        format!(
            "{HEADER}\n{}\n{row}\n",
            row.replace(r#""seq":"1""#, r#""seq":"2""#)
        ),
        format!(
            "{HEADER}\n{}\n",
            row.replace(r#""tid":7"#, r#""tid":7,"message":"data""#)
        ),
        format!(
            "{HEADER}\n{}\n",
            row.replace(r#""seq":"1""#, r#""seq":"01""#)
        ),
        format!("{HEADER}\n{}{}\n", " ".repeat(256 * 1024), row),
        " ".repeat(8 * 1024 * 1024 + 1),
    ] {
        root.write("bad", input);
        assert!(root.call(SEAL, request.clone())["error"].is_object());
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
    }
    root.write("bad", format!("{HEADER}\n{row}\n"));
    for params in [
        json!({"adapter": "frida.timing.v1", "input_id": "bad"}),
        json!({"adapter": "frida.diagnostics.v1", "input_id": "bad"}),
        json!({"adapter": "frida.events.v1", "input_id": "bad"}),
        json!({"adapter": ADAPTER, "input_id": "bad", "expected_sha256": "00".repeat(32)}),
        json!({"adapter": ADAPTER, "input_id": "bad", "clock": {"domain":"fixture:qpc"}}),
        json!({"adapter": ADAPTER, "input_id": "../bad"}),
    ] {
        assert_eq!(root.call(SEAL, params)["error"]["code"], -32602);
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
    }
}

#[test]
fn envelope_and_header_only_sources_keep_reported_counters() {
    let root = Scratch::new();
    let header = HEADER.replace(
        r#""frequency_hz":"10000000""#,
        r#""frequency_hz":"10000000","events_dropped":"0","samples_dropped":"7","rate_limited":true"#,
    );
    root.write("empty", format!("{header}\n"));
    let empty = root.ok(SEAL, json!({"adapter": ADAPTER, "input_id": "empty"}));
    assert_eq!(empty["receipt"]["coverage"]["loss_state"], "reported");
    assert_eq!(empty["receipt"]["coverage"]["rows"], 0);
    assert_eq!(
        empty["receipt"]["coverage"]["observed_qpc_min"],
        Value::Null
    );
    assert_eq!(empty["receipt"]["stream"]["events_dropped"], "0");
    assert_eq!(empty["receipt"]["stream"]["samples_dropped"], "7");
    assert_eq!(empty["receipt"]["stream"]["rate_limited"], true);
    let page = root.ok(QUERY, json!({"source_seal_id": empty["source_seal_id"]}));
    assert_eq!(page["events"], json!([]));
    assert_eq!(page["next_cursor"], Value::Null);

    root.write(
        "envelope",
        format!(
            "{header}\n{}\n",
            r#"{"type":"send","payload":{"seq":"1","qpc":"3","tid":7,"event_id":9}}"#
        ),
    );
    let sealed = root.ok(
        SEAL,
        json!({"adapter": "frida.events.v1", "input_id": "envelope"}),
    );
    let page = root.ok(QUERY, json!({"source_seal_id": sealed["source_seal_id"]}));
    assert_eq!(page["receipt"]["adapter"], "frida.events.v1");
    assert_eq!(page["events"][0]["qpc"], "3");
    assert_eq!(page["events"][0]["locator"]["line"], 2);
}
