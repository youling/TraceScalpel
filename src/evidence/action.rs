//! Action receipts bind a short, versioned recipe to existing seals. Verification
//! recomputes the projection without running a producer or trusting cached counts.
use super::{runtime::ACTION, *};
use std::io::Read;

const SCHEMA: &str = "trace_scalpel.action_receipt.v1";
const DECODER: &str = "action.v1";
const LIMIT: usize = 64 * 1024;

pub(crate) fn catalog() -> Value {
    json!({"schema":SCHEMA,"decoder":DECODER,"create":"camera.action_receipt",
        "replay":"camera.verify_action","max_attachments":4,"max_bytes":LIMIT,
        "scope":["marked_capture","owned_fixture"],"native_markers":["action.start","action.end"]})
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Verify {
    action_id: String,
    #[serde(default)]
    include_timing: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Create {
    capture_id: String,
    action_ref: String,
    #[serde(default)]
    sources: Vec<Attachment>,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Attachment {
    TimelineId(String),
    SourceSealId(String),
    Unavailable(String),
}
#[derive(Deserialize)]
pub(crate) struct Record {
    action_ref: String,
    #[serde(flatten)]
    plan: owned::Request,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    schema: String,
    decoder: String,
    version: String,
    input: Input,
    projection_sha256: String,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Input {
    Marked(Create),
    Owned { action_ref: String, report: Value },
}
fn validate_ref(name: &str) -> io::Result<()> {
    if !(1..=96).contains(&name.len())
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(&c))
    {
        return Err(input_error("expected a short action or source reference"));
    }
    Ok(())
}
fn digest(v: &Value) -> io::Result<String> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(v)?)))
}
fn publish(input: Input) -> io::Result<Value> {
    let mut body = input.project()?;
    let snapshot = Snapshot {
        schema: SCHEMA.into(),
        decoder: DECODER.into(),
        version: env!("CARGO_PKG_VERSION").into(),
        input,
        projection_sha256: digest(&body)?,
    };
    let bytes = serde_json::to_vec(&snapshot)?;
    let id = ACTION.id(Sha256::digest(&bytes));
    finish(&mut body, &snapshot, &id)?;
    if bytes.len() > LIMIT {
        return Err(invalid_data("action snapshot exceeds budget"));
    }
    ACTION.publish(&id, &bytes)?;
    Ok(body)
}
fn finish(body: &mut Value, s: &Snapshot, id: &str) -> io::Result<()> {
    body["schema"] = json!(SCHEMA);
    body["action_id"] = json!(id);
    body["decoder"] = json!(s.decoder);
    body["producer_version"] = json!(s.version);
    body["integrity"] = json!("verified");
    body["projection_sha256"] = json!(s.projection_sha256);
    if serde_json::to_vec(body)?.len() > LIMIT {
        return Err(invalid_data("action receipt exceeds budget"));
    }
    Ok(())
}
pub(crate) fn verify(q: Verify) -> io::Result<Value> {
    let s: Snapshot = serde_json::from_slice(&ACTION.open(&q.action_id)?)?;
    if s.schema != SCHEMA || s.decoder != DECODER {
        return Err(invalid_data("unsupported action decoder"));
    }
    let mut body = s.input.project()?;
    if digest(&body)? != s.projection_sha256 {
        return Err(invalid_data("action projection changed"));
    }
    if q.include_timing {
        let Input::Owned { report, .. } = &s.input else {
            return Err(input_error(
                "receive times are only available for owned actions",
            ));
        };
        for (i, item) in body["sources"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .enumerate()
        {
            item["receive_qpc"] = report["sources"][i]["receive_qpc"].clone();
        }
    }
    finish(&mut body, &s, &q.action_id)?;
    Ok(body)
}
pub(crate) fn create(q: Create) -> io::Result<Value> {
    publish(Input::Marked(q))
}
pub(crate) fn record(q: Record) -> io::Result<Value> {
    validate_ref(&q.action_ref)?;
    if std::env::current_exe()?
        .file_name()
        .is_none_or(|s| !s.eq_ignore_ascii_case("tracescalpel.exe"))
    {
        return Err(input_error(
            "use the portable tracescalpel.exe reader for owned sources",
        ));
    }
    evidence_directory()?;
    let report = owned::record(q.plan)?;
    publish(Input::Owned {
        action_ref: q.action_ref,
        report,
    })
}
impl Input {
    fn project(&self) -> io::Result<Value> {
        match self {
            Self::Marked(c) => c.project(),
            Self::Owned { action_ref, report } => owned_projection(action_ref, report),
        }
    }
}

fn classify(s: &Value) -> &'static str {
    if s["outside_scope"] == true {
        "outside_scope"
    } else if s["clock"]["state"] == "unattested" {
        "unaligned"
    } else if s["rows"]["in_window"].as_u64().is_some_and(|n| n > 0) {
        "observed"
    } else if s["coverage"] == "complete" && s["rows"]["in_window"] == 0 {
        "zero_match"
    } else {
        "inconclusive"
    }
}
fn read(p: Value) -> io::Result<Value> {
    receipt::read(serde_json::from_value(p)?)
}
fn owned_projection(reference: &str, report: &Value) -> io::Result<Value> {
    validate_ref(reference)?;
    let mut result = report.clone();
    result["action_ref"] = json!(reference);
    result["kind"] = json!("owned_fixture");
    let range = if report["ready"] == true {
        let lo = ticks(report["qpc_start"].as_str().unwrap_or(""))?;
        let hi = ticks(report["qpc_end"].as_str().unwrap_or(""))?;
        if lo >= hi {
            return Err(invalid_data("bad fixture interval"));
        }
        Some((lo, hi))
    } else {
        None
    };
    let list = result["sources"]
        .as_array_mut()
        .filter(|v| (1..=4).contains(&v.len()))
        .ok_or_else(|| invalid_data("invalid source list"))?;
    for s in list {
        let receive = s
            .as_object_mut()
            .and_then(|o| o.remove("receive_qpc"))
            .ok_or_else(|| invalid_data("missing receive samples"))?;
        let samples = receive
            .as_array()
            .ok_or_else(|| invalid_data("invalid receive samples"))?;
        if samples.len() > 256 || s["rows_received"] != samples.len() {
            return Err(invalid_data("wrong number of receive samples"));
        }
        s["timing"] = json!({"first_receive_qpc":samples.first(),"last_receive_qpc":samples.last(),
            "samples":samples.len(),"detail":"camera.verify_action","sha256":digest(&receive)?});
        let Some(id) = s["source_seal_id"].as_str() else {
            s["status"] = json!(if s["rows_received"] == 0 {
                "unavailable"
            } else {
                "inconclusive"
            });
            s["coverage"] = json!(if range.is_some() && s["rows_received"] != 0 {
                "partial"
            } else {
                "unknown"
            });
            s["rows"] = json!({"in_window":null,"total":null});
            continue;
        };
        let (lo, hi) = range.ok_or_else(|| invalid_data("source without action window"))?;
        let mut source =
            read(json!({"source_seal_id":id,"qpc_start":lo.to_string(),"qpc_end":hi.to_string()}))?
                ["sources"][0]
                .take();
        let stream = &source["provenance"]["stream"];
        if source["rows"]["in_window"] != s["rows_received"]
            || source["rows"]["total"] != s["rows_received"]
            || s["rows_planned"]
                .as_u64()
                .is_none_or(|n| n > 256 || n < samples.len() as u64)
            || (s["state"] == "complete" && s["rows_planned"] != s["rows_received"])
            || stream["source_id"] != s["name"]
            || stream["source"] != s["id"]
            || stream["pid"] != s["producer"]["pid"]
            || stream["frequency_hz"] != s["producer"]["frequency_hz"]
            || stream["target_creation_filetime"] != s["producer"]["creation_filetime"]
        {
            return Err(invalid_data("fixture source binding changed"));
        }
        // The host started and joined these exact children during this call.
        // An independent read of the source alone retains its unattested clock.
        source["clock"]["state"] = json!("native");
        source["clock"]["basis"] = json!("owned_child_same_boot_qpc");
        source["coverage"] = json!(
            if s["state"] == "complete" && source["coverage"] != "partial" {
                "complete"
            } else {
                "partial"
            }
        );
        source["outside_scope"] = json!(false);
        if s["state"] != "complete" {
            source["gaps"]["reason"] = s["state"].clone();
        }
        s["status"] = json!(classify(&source));
        for k in [
            "coverage",
            "rows",
            "clock",
            "provenance",
            "loss",
            "gaps",
            "outside_scope",
        ] {
            s[k] = source[k].take();
        }
    }
    Ok(result)
}
impl Create {
    fn project(&self) -> io::Result<Value> {
        validate_ref(&self.action_ref)?;
        if self.sources.len() > 4 {
            return Err(input_error("too many action attachments"));
        }
        let dir = capture_path(&self.capture_id)?;
        let (m, hash) = manifest_with_digest(&dir, &self.capture_id)?;
        let artifact = m
            .etw_receipt
            .as_ref()
            .ok_or_else(|| input_error("expected marked capture"))?;
        let mut bytes = Vec::new();
        plain_file(&dir.join(ETW_RECEIPT_FILE), MAX_ARTIFACT_BYTES)?
            .take(MAX_ARTIFACT_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 != artifact.bytes
            || format!("{:x}", Sha256::digest(&bytes)) != artifact.sha256
        {
            return Err(invalid_data("changed marker receipt"));
        }
        let r: Value = serde_json::from_slice(&bytes)?;
        let marks = r["observation"]["markers"]
            .as_array()
            .ok_or_else(|| input_error("missing action markers"))?;
        let label = format!("action:{}", self.action_ref);
        let marker = |name: &str| -> io::Result<i64> {
            let mut iter = marks.iter().filter(|x| x["marker_id"] == name);
            let point = iter
                .next()
                .filter(|p| p["label"] == label && iter.next().is_none())
                .ok_or_else(|| input_error("missing, ambiguous or mismatched action marker"))?;
            ticks(point["qpc"].as_str().unwrap_or(""))
        };
        let (lo, hi) = (marker("action.start")?, marker("action.end")?);
        if lo >= hi {
            return Err(input_error("empty action interval"));
        }
        let window = json!({"qpc_start":lo.to_string(),"qpc_end":hi.to_string()});
        let mut params = window.clone();
        params["capture_id"] = json!(self.capture_id);
        let mut parent = read(params)?["sources"][0].take();
        if parent["provenance"]["manifest_sha256"] != hash {
            return Err(invalid_data("action parent changed"));
        }
        parent["status"] = json!(classify(&parent));
        let mut sources = vec![parent];
        let mut seen = std::collections::HashSet::new();
        for link in &self.sources {
            if !seen.insert(serde_json::to_string(link)?) {
                return Err(input_error("duplicate action attachment"));
            }
            let mut s = match link {
                Attachment::TimelineId(id) => {
                    let mut p = window.clone();
                    p["timeline_id"] = json!(id);
                    let mut a = read(p)?;
                    if a["sources"][0]["provenance"]["manifest_sha256"] != hash
                        || a["sources"][0]["provenance"]["capture_id"] != self.capture_id
                    {
                        return Err(input_error("timeline belongs to a different capture"));
                    }
                    a["sources"][1].take()
                }
                Attachment::SourceSealId(id) => {
                    let mut a = read(json!({"source_seal_id":id}))?["sources"][0].take();
                    a["rows"]["in_window"] = Value::Null;
                    a
                }
                Attachment::Unavailable(name) => {
                    validate_ref(name)?;
                    sources.push(json!({"source":name,"status":"unavailable","basis":"caller_reported","coverage":"unknown","rows":{"in_window":null,"total":null}}));
                    continue;
                }
            };
            s["status"] = json!(classify(&s));
            sources.push(s);
        }
        Ok(
            json!({"kind":"marked_capture","capture_id":self.capture_id,"action_ref":self.action_ref,
        "window":window,"markers":["action.start","action.end"],"sources":sources}),
        )
    }
}
