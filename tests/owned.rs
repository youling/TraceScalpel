#![cfg(windows)]
use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn bounded_owned_sources_reopen() {
    let dir = std::env::temp_dir().join(format!(
        "owned-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let call = |method: &str, params: Value| {
        let mut p = Command::new(env!("CARGO_BIN_EXE_tracescalpel"))
            .env("TRACESCALPEL_EVIDENCE_DIR", &dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(
            p.stdin.take().unwrap(),
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":method,"params":params})
        )
        .unwrap();
        let output = p.wait_with_output().unwrap();
        assert!(output.status.success());
        let v: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(v["error"].is_null(), "{v}");
        v["result"].clone()
    };
    let src = |name: &str, rows: usize, scenario: &str, required: bool| json!({"id":"owned.counter.v1","name":name,"rows":rows,"scenario":scenario,"required":required});
    let max = call(
        "camera.record_sources",
        json!({"action_ref":"max","sources":[src("a",256,"normal",true),src("b",256,"normal",true),src("c",256,"normal",true),src("d",256,"normal",true)]}),
    );
    assert_eq!(max["ready"], true);
    for s in max["sources"].as_array().unwrap() {
        assert_eq!(s["state"], "complete");
        assert_eq!(s["rows_received"], 256);
        assert_eq!(s["timing"]["samples"], 256);
        assert!(s.get("receive_qpc").is_none());
        assert!(s["source_seal_id"].as_str().is_some());
    }
    let replay = call(
        "camera.verify_action",
        json!({"action_id":max["action_id"]}),
    );
    assert_eq!(max, replay);
    let zero = call(
        "camera.record_sources",
        json!({"action_ref":"zero","sources":[src("a",0,"normal",true)]}),
    );
    assert_eq!(zero["sources"][0]["state"], "complete");
    assert_eq!(zero["sources"][0]["rows_received"], 0);
    assert!(zero["sources"][0]["source_seal_id"].as_str().is_some());
    let missing = call(
        "camera.record_sources",
        json!({"action_ref":"missing","sources":[src("a",5,"normal",true),src("b",5,"missing",true)]}),
    );
    assert_eq!(missing["ready"], false);
    assert_eq!(missing["sources"][0]["state"], "aborted_before_start");
    assert_eq!(missing["sources"][0]["rows_received"], 0);
    assert!(missing["sources"][0]["source_seal_id"].is_null());
    let interrupted = call(
        "camera.record_sources",
        json!({"action_ref":"partial","sources":[src("a",10,"exit",true),src("b",10,"interrupt",true),src("c",10,"missing",false)]}),
    );
    assert_eq!(interrupted["ready"], true);
    for s in &interrupted["sources"].as_array().unwrap()[..2] {
        assert!(s["state"] == "exited" || s["state"] == "interrupted");
        assert_eq!(s["rows_received"], 5);
        assert_eq!(s["coverage"], "partial");
        let page = call(
            "camera.query_source",
            json!({"source_seal_id":s["source_seal_id"]}),
        );
        assert_eq!(page["events"].as_array().unwrap().len(), 5);
    }
    assert_eq!(interrupted["sources"][2]["state"], "missing");
    let overflow = call(
        "camera.record_sources",
        json!({"action_ref":"overflow","sources":[src("a",2,"overflow",true)]}),
    );
    assert_eq!(overflow["sources"][0]["state"], "invalid_or_over_limit");
    assert_eq!(overflow["sources"][0]["coverage"], "partial");
    assert_eq!(overflow["sources"][0]["rows"]["total"], 2);
    assert!(overflow["sources"][0]["source_seal_id"].is_string());
    let version = call(
        "camera.record_sources",
        json!({"action_ref":"version","sources":[src("a",2,"normal",true),src("b",2,"version",true)]}),
    );
    assert_eq!(version["ready"], false);
    assert_eq!(version["sources"][1]["state"], "version_or_clock_mismatch");
    assert!(version["sources"][0]["source_seal_id"].is_null());
    std::fs::remove_dir_all(dir).unwrap();
}
