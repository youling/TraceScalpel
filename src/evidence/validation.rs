use super::*;
use std::io::BufRead;
use std::sync::atomic::{AtomicU64, Ordering};

const QPC_START: i64 = 9_007_199_254_740_993;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&root).unwrap();
        let id = fixture::new_etw_capture_id().unwrap();
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = root.join(format!("evidence-validation-{id}-{serial}"));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Ok(captures) = fs::read_dir(&self.0) {
            for capture in captures.flatten() {
                if let Ok(artifacts) = fs::read_dir(capture.path()) {
                    for artifact in artifacts.flatten() {
                        let _ = fs::remove_file(artifact.path());
                    }
                }
                let _ = fs::remove_dir(capture.path());
            }
        }
        let _ = fs::remove_dir(&self.0);
    }
}

fn row(sequence: i64, qpc_offset: i64, pid: u32) -> Row {
    Row {
        sequence,
        qpc: QPC_START + qpc_offset,
        process_id: pid,
        kind: "file_open".to_owned(),
        data: serde_json::to_vec(&json!({
            "process_creation_filetime": "134000000000000000",
            "open_path": r"C:\test\file.txt",
        }))
        .unwrap(),
    }
}

fn synthetic_capture(rows: Vec<Row>, complete: bool) -> target::Capture {
    let clock = timebase::sample().unwrap();
    target::Capture {
        rows: rows.into(),
        frequency_hz: clock.frequency_hz.clone(),
        utc_anchors: vec![clock],
        coverage_qpc: (QPC_START, QPC_START + 10),
        coverage_complete: complete,
        receipt: json!({
            "selectors": {
                "seconds": 1,
                "processes": [
                    {"pid": 10, "creation_filetime": "134000000000000000"},
                    {"pid": 20, "creation_filetime": "134000000000000000"}
                ],
                "event_kinds": ["file_open"],
                "max_rows": 3,
                "file_path_prefixes": [r"\??\C:\test"],
            },
            "coverage_complete": complete,
            "session": {"stop_stats": {"events_lost": 0}},
            "partial_reasons": if complete { vec![] } else { vec!["row_budget"] },
        }),
    }
}

fn read_page(root: &Path, id: &str, params: Value) -> io::Result<Value> {
    let mut params = params;
    params["capture_id"] = json!(id);
    let dir = root.join(id);
    query_capture(
        &dir,
        load_manifest(&dir, id)?,
        serde_json::from_value(params)?,
    )
}

#[test]
fn target_seals_selected_metadata_and_queries_all_backends() {
    let root = Scratch::new();
    for backend in [Backend::Sqlite, Backend::Segments, Backend::Redb] {
        let outcome = seal_target_capture(
            &root.0,
            backend,
            synthetic_capture(vec![row(1, 3, 20), row(2, 1, 10), row(3, 1, 10)], false),
        )
        .unwrap();
        let id = outcome["capture_id"].as_str().unwrap();
        let dir = root.0.join(id);
        let manifest = load_manifest(&dir, id).unwrap();
        verify_sealed(&dir, &manifest).unwrap();
        assert_eq!(serde_json::to_value(manifest).unwrap(), outcome);
        assert_eq!(outcome["source"], "etw_target");
        assert_eq!(outcome["analysis_profile"], "target-etw-metadata.v1");
        assert_eq!(outcome["coverage_complete"], false);
        assert_eq!(outcome["retained_metadata"]["filename"], "source.jsonl");
        assert!(outcome.get("raw").is_none());
        assert!(!dir.join("source.etl").exists());
        assert!(!dir.join("manifest.pending").exists());

        let file = File::open(dir.join("source.jsonl")).unwrap();
        let metadata: Vec<Value> = io::BufReader::new(file)
            .lines()
            .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
            .collect();
        assert_eq!(metadata.len(), 3);
        let page = read_page(&root.0, id, json!({"process_id":10, "limit":1})).unwrap();
        assert_eq!(page["coverage"]["status"], "partial");
        assert_eq!(
            page["coverage"]["row_scope"],
            "selected_target_process_instances"
        );
        assert_eq!(page["coverage"]["loss_scope"], "etw_session");
        assert_eq!(page["coverage"]["etw_receipt"], outcome["etw_receipt"]);
        let first = &page["events"][0];
        assert_eq!(first["sequence"], "2");
        assert_eq!(first["qpc"], (QPC_START + 1).to_string());
        assert_eq!(first["details"], metadata[1]["details"]);
        assert_eq!(first["process_id"], metadata[1]["process_id"]);
        assert_eq!(first["locator"]["sequence"], metadata[1]["sequence"]);
        assert_eq!(first["locator"]["provenance"], metadata[1]["provenance"]);
        assert_eq!(
            first["locator"]["sha256"],
            outcome["retained_metadata"]["sha256"]
        );
        let next = read_page(
            &root.0,
            id,
            json!({"process_id":10, "limit":2, "cursor":page["next_cursor"]}),
        )
        .unwrap();
        assert_eq!(next["query_id"], page["query_id"]);
        assert_eq!(next["events"][0]["sequence"], "3");
        assert!(next["next_cursor"].is_null());
        let bad_cursor = read_page(
            &root.0,
            id,
            json!({"process_id":20, "cursor":page["next_cursor"]}),
        )
        .unwrap_err();
        assert_eq!(bad_cursor.kind(), io::ErrorKind::InvalidInput);
        let outside = read_page(
            &root.0,
            id,
            json!({"qpc_start":(QPC_START - 1).to_string(), "qpc_end":QPC_START.to_string()}),
        )
        .unwrap();
        assert_eq!(outside["coverage"]["status"], "outside_capture");
        assert_eq!(outside["events"], json!([]));
        let outside = read_page(&root.0, id, json!({"process_id":30})).unwrap();
        assert_eq!(outside["coverage"]["status"], "outside_scope");
        assert_eq!(outside["events"], json!([]));

        for artifact in ["source.jsonl", ETW_RECEIPT_FILE, backend.filename()] {
            let path = dir.join(artifact);
            let mut valid = fs::read(&path).unwrap();
            valid[0] ^= 0xff;
            fs::write(&path, &valid).unwrap();
            let manifest = load_manifest(&dir, id).unwrap();
            assert_eq!(
                verify_sealed(&dir, &manifest).unwrap_err().to_string(),
                "evidence digest mismatch",
            );
            assert_eq!(
                read_page(&root.0, id, json!({})).unwrap_err().to_string(),
                "evidence digest mismatch",
            );
            valid[0] ^= 0xff;
            fs::write(&path, valid).unwrap();
        }
    }
}

#[test]
fn empty_target_can_be_complete_and_a_seal_failure_leaves_no_capture() {
    let root = Scratch::new();
    let outcome =
        seal_target_capture(&root.0, Backend::Segments, synthetic_capture(vec![], true)).unwrap();
    let id = outcome["capture_id"].as_str().unwrap();
    assert_eq!(outcome["retained_metadata"]["bytes"], 0);
    let empty = read_page(&root.0, id, json!({})).unwrap();
    assert_eq!(empty["coverage"]["status"], "complete");
    assert_eq!(empty["events"], json!([]));

    let mut oversized = row(1, 1, 10);
    oversized.data = vec![b'0'; MAX_ARTIFACT_BYTES as usize + 1];
    let error = seal_target_capture(
        &root.0,
        Backend::Sqlite,
        synthetic_capture(vec![oversized], false),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    let error = seal_target_capture(
        &root.0,
        Backend::Sqlite,
        synthetic_capture(vec![row(1, 1, 10), row(1, 2, 10)], false),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
}

#[test]
fn fixture_v1_manifest_serialization_and_source_restrictions_hold() {
    let old = br#"{"version":1,"capture_id":"fixture-123","backend":"segments","source":"fixture_self_report","analysis_profile":"fixture-self-report.v1","qpc_clock_domain":"fixture-123:qpc","frequency_hz":"10000000","utc_anchors":[],"qpc_start":"100","qpc_end":"110","coverage_complete":true,"native_loss":null,"rows":0,"raw":{"filename":"source.json","sha256":"legacy-source","bytes":13},"index":{"filename":"events.segments","sha256":"legacy-index","bytes":16},"etw_receipt":null}"#;
    let manifest: Manifest = serde_json::from_slice(old).unwrap();
    // The query ID hashes the v1 manifest's canonical serialization.
    assert_eq!(serde_json::to_vec(&manifest).unwrap(), old);
    assert_eq!(manifest.source_artifact().unwrap().filename, "source.json");
    assert!(
        serde_json::from_value::<RecordRequest>(
            json!({"backend":"segments","source":"etw_target"})
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<RecordRequest>(json!({"backend":"segments","source":"etw_owned"}))
            .is_ok()
    );
}

#[test]
fn observation_marker_range_requires_verified_receipt_and_pages_stably() {
    let root = Scratch::new();
    for backend in [Backend::Sqlite, Backend::Segments, Backend::Redb] {
        let mut capture = synthetic_capture(
            vec![row(1, 1, 10), row(2, 2, 10), row(3, 2, 10), row(4, 5, 10)],
            true,
        );
        capture.receipt["observation"] = json!({
            "schema_version": 1, "observation_id": "observation-1",
            "ready_qpc": QPC_START.to_string(), "stop_qpc": (QPC_START + 10).to_string(),
            "markers": [
                {"marker_id":"begin", "label":null, "qpc":(QPC_START + 1).to_string()},
                {"marker_id":"end", "label":"end", "qpc":(QPC_START + 5).to_string()}
            ]
        });
        let manifest = seal_target_capture(&root.0, backend, capture).unwrap();
        let id = manifest["capture_id"].as_str().unwrap();
        let range = json!({"start":"begin", "end":"end"});
        let page = read_page(
            &root.0,
            id,
            json!({"marker_range":range, "process_id":10, "limit":1}),
        )
        .unwrap();
        assert_eq!(page["events"][0]["sequence"], "1");
        assert_eq!(page["marker_range"], range);
        let next = read_page(
            &root.0,
            id,
            json!({"marker_range":range, "process_id":10, "limit":2, "cursor":page["next_cursor"]}),
        )
        .unwrap();
        assert_eq!(next["query_id"], page["query_id"]);
        assert_eq!(
            next["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v["sequence"].as_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["2", "3"]
        );
        assert!(next["next_cursor"].is_null());
        assert!(
            read_page(
                &root.0,
                id,
                json!({"marker_range":range, "qpc_start":QPC_START.to_string()})
            )
            .is_err()
        );
        assert!(
            read_page(
                &root.0,
                id,
                json!({"marker_range":{"start":"missing", "end":"end"}})
            )
            .is_err()
        );
        assert!(
            read_page(
                &root.0,
                id,
                json!({"marker_range":{"start":"end", "end":"begin"}})
            )
            .is_err()
        );
        assert_eq!(
            read_page(&root.0, id, json!({"marker_range":range, "process_id":30})).unwrap()["coverage"]
                ["status"],
            "outside_scope"
        );
        let receipt = root.0.join(id).join(ETW_RECEIPT_FILE);
        let mut bytes = fs::read(&receipt).unwrap();
        bytes[0] ^= 1;
        fs::write(receipt, bytes).unwrap();
        assert_eq!(
            read_page(&root.0, id, json!({"marker_range":range}))
                .unwrap_err()
                .to_string(),
            "evidence digest mismatch"
        );
    }
    let old =
        seal_target_capture(&root.0, Backend::Segments, synthetic_capture(vec![], true)).unwrap();
    assert!(
        read_page(
            &root.0,
            old["capture_id"].as_str().unwrap(),
            json!({"marker_range":{"start":"begin", "end":"end"}})
        )
        .is_err()
    );
}

#[test]
fn malformed_observation_markers_are_rejected() {
    let base = json!({"selectors": {"seconds":1,"processes":[{"pid":10,"creation_filetime":"134000000000000000"}],"event_kinds":["file_open"],"max_rows":3,"file_path_prefixes":[r"\??\C:\test"]}, "observation":{"schema_version":1,"observation_id":"x","ready_qpc":"1","stop_qpc":"9","markers":[{"marker_id":"a","label":null,"qpc":"2"},{"marker_id":"b","label":null,"qpc":"3"}]}});
    let range = MarkerRange {
        start: "a".into(),
        end: "b".into(),
    };
    for bad in [json!("bad"), json!("10")] {
        let mut receipt = base.clone();
        receipt["observation"]["markers"][0]["qpc"] = bad;
        assert!(marker_window(&serde_json::from_value(receipt).unwrap(), &range).is_err());
    }
    let mut receipt = base;
    receipt["observation"]["markers"][1]["marker_id"] = json!("a");
    assert!(marker_window(&serde_json::from_value(receipt).unwrap(), &range).is_err());
}

#[test]
fn staged_capture_exceeds_memory_window_and_seals_in_callback_order() {
    let root = Scratch::new();
    for backend in [Backend::Sqlite, Backend::Redb, Backend::Segments] {
        let temp = root.0.join("fixture.pending");
        let mut capture = synthetic_capture(Vec::new(), true);
        capture.receipt["selectors"]["buffering"] = json!("segmented");
        capture.receipt["selectors"]["max_rows"] = json!(24576);
        let rows = (1..=24576)
            .map(|n| {
                let mut r = row(n, if n == 8 { 10 } else { n % 10 }, 10);
                // Exactly 6 MiB in 24,576 rows before early-stop clipping.
                let end = r.data.len() - 2;
                let pad = 256 - r.data.len();
                r.data.splice(end..end, std::iter::repeat_n(b'x', pad));
                assert_eq!(r.data.len(), 256);
                r
            })
            .collect();
        capture.rows = target::Batches::staged_fixture(&temp, rows, QPC_START + 10).unwrap();
        let outcome = seal_target_capture(&root.0, backend, capture).unwrap();
        assert!(!temp.exists());
        assert_eq!(outcome["rows"], 24575);
        let id = outcome["capture_id"].as_str().unwrap();
        let dir = root.0.join(id);
        let manifest = load_manifest(&dir, id).unwrap();
        verify_sealed(&dir, &manifest).unwrap();
        let lines = io::BufReader::new(File::open(dir.join("source.jsonl")).unwrap()).lines();
        let seq: Vec<_> = lines
            .map(|l| {
                serde_json::from_str::<Value>(&l.unwrap()).unwrap()["sequence"]
                    .as_str()
                    .unwrap()
                    .parse::<i64>()
                    .unwrap()
            })
            .collect();
        assert_eq!(seq, (1..=24576).filter(|n| *n != 8).collect::<Vec<_>>());
        let page = read_page(&root.0, id, json!({"limit":2})).unwrap();
        assert_eq!(page["events"][0]["sequence"], "10");
        assert_eq!(page["events"][1]["sequence"], "20");
    }
}

#[test]
fn larger_disk_allowance_is_restricted_to_the_redb_index() {
    let root = Scratch::new();
    let file = root.0.join(Backend::Redb.filename());
    File::create_new(&file)
        .unwrap()
        .set_len(MAX_REDB_INDEX_BYTES + 1)
        .unwrap();
    assert!(digest_artifact(&root.0, Backend::Redb.filename()).is_err());
    fs::remove_file(file).unwrap();
    let file = root.0.join("source.jsonl");
    File::create_new(&file)
        .unwrap()
        .set_len(MAX_ARTIFACT_BYTES + 1)
        .unwrap();
    assert!(digest_artifact(&root.0, "source.jsonl").is_err());
    fs::remove_file(file).unwrap();
}
