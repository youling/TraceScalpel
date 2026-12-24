use super::*;

const VALID: &str = r#"{"pid":123,"creation_filetime":"134000000000000001"}"#;

fn with_root(test: impl FnOnce(&Path)) {
    let dir = std::env::temp_dir().join(format!(
        "ts-service-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    fs::create_dir(&dir).unwrap();
    fs::create_dir(dir.join("Result")).unwrap();
    fs::write(dir.join("policy.json"), VALID).unwrap();
    test(&dir);
    fs::remove_dir_all(dir).unwrap();
}

fn never(_: &str) -> io::Result<Value> {
    panic!("unapproved recorder invocation")
}

#[test]
fn profile_is_fixed_and_duplicate_fields_are_rejected() {
    let parsed: Value = serde_json::from_str(&request(VALID.as_bytes()).unwrap()).unwrap();
    assert_eq!(
        parsed,
        json!({"backend":"segments","capture":{
            "seconds":3,"max_rows":256,"event_kinds":["tcp","udp"],
            "processes":[{"pid":123,"creation_filetime":"134000000000000001"}]
        }})
    );
    for bad in [
        r#"[123,"134000000000000001"]"#,
        r#"{"pid":0,"creation_filetime":"7"}"#,
        r#"{"pid":42,"creation_filetime":"0"}"#,
        r#"{"pid":42,"creation_filetime":"+1"}"#,
        r#"{"pid":42,"creation_filetime":"18446744073709551616"}"#,
        r#"{"pid":42,"pid":7,"creation_filetime":"1"}"#,
        r#"{"pid":42,"creation_filetime":"1","output":"elsewhere"}"#,
        r#"{"pid":42,"creation_filetime":"1","seconds":60}"#,
        r#"{"pid":42,"creation_filetime":"1","event_kinds":["file_open"]}"#,
    ] {
        assert_eq!(request(bad.as_bytes()), Err(Failure::Policy));
    }
}

#[test]
fn successful_attempt_rejects_concurrent_and_later_starts() {
    with_root(|root| {
        run(root, 1, |_| {
            assert_eq!(run(root, 1, never), Err(Failure::Claim));
            Ok(json!({"capture_id":"demo"}))
        })
        .unwrap();
        assert_eq!(run(root, 1, never), Err(Failure::Claim));
        let audit: Value =
            serde_json::from_slice(&fs::read(root.join("outcome.json")).unwrap()).unwrap();
        assert_eq!(audit["manifest"]["capture_id"], "demo");
    });
}

#[test]
fn no_retry_on_arguments_invalid_policy_existing_output_or_recorder_failure() {
    for expected in [
        Failure::Arguments,
        Failure::Policy,
        Failure::Output,
        Failure::Recording,
        Failure::Audit,
    ] {
        with_root(|root| {
            let mut argc = 1;
            match expected {
                Failure::Arguments => argc = 2,
                Failure::Policy => fs::write(
                    root.join("policy.json"),
                    format!("{VALID}{}", " ".repeat(513)),
                )
                .unwrap(),
                Failure::Output => fs::create_dir(root.join("Result/Evidence")).unwrap(),
                Failure::Audit => fs::write(root.join("outcome.json"), "occupied").unwrap(),
                _ => (),
            }
            assert_eq!(
                run(root, argc, |s| {
                    if !matches!(expected, Failure::Recording | Failure::Audit) {
                        return never(s);
                    }
                    Err(io::Error::other("do not log sensitive context"))
                }),
                Err(expected)
            );
            assert_eq!(run(root, 1, never), Err(Failure::Claim));
            let audit = fs::read_to_string(root.join("outcome.json")).unwrap();
            assert!(!audit.contains("sensitive"));
            if expected != Failure::Audit {
                assert_eq!(
                    serde_json::from_str::<Value>(&audit).unwrap()["code"],
                    expected as u32
                );
            }
        });
    }
}
