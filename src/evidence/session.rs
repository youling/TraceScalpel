//! A small immutable snapshot links already sealed segments. No shared writer or second index.
use super::*;
use runtime::SESSION;

const SCHEMA: &str = "trace_scalpel.session.v1";
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Link {
    capture_id: String,
    manifest_sha256: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    schema: String,
    observation_id: String,
    phase: String,
    links: Vec<Link>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Position {
    query_id: String,
    segment: usize,
    qpc: String,
    sequence: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    session_id: String,
    qpc_start: Option<String>,
    qpc_end: Option<String>,
    limit: Option<usize>,
    cursor: Option<Position>,
}

pub(crate) fn publish(
    root: &Path,
    id: &str,
    captures: &[String],
    phase: &str,
) -> io::Result<String> {
    if root != evidence_directory()?
        || !(1..=crate::observation::MAX_SEGMENTS).contains(&captures.len())
    {
        return Err(invalid_data("invalid session root or length"));
    }
    let links = captures
        .iter()
        .map(|c| {
            let (_, digest) = manifest_with_digest(&capture_path(c)?, c)?;
            Ok(Link {
                capture_id: c.clone(),
                manifest_sha256: digest,
            })
        })
        .collect::<io::Result<Vec<_>>>()?;
    let s = Snapshot {
        schema: SCHEMA.into(),
        observation_id: id.into(),
        phase: phase.into(),
        links,
    };
    // Check identity and boundaries before advertising a snapshot. Re-hash all
    // data files on independent replay, not each time another segment is added.
    s.open(false)?;
    let bytes = serde_json::to_vec(&s)?;
    let name = SESSION.id(Sha256::digest(&bytes));
    SESSION.publish(&name, &bytes)?;
    Ok(name)
}

struct Segment {
    dir: PathBuf,
    manifest: Manifest,
    ready: i64,
    stop: i64,
}
impl Snapshot {
    fn open(&self, verify: bool) -> io::Result<Vec<Segment>> {
        if self.schema != SCHEMA
            || !(1..=crate::observation::MAX_SEGMENTS).contains(&self.links.len())
            || !matches!(
                self.phase.as_str(),
                "paused" | "sealed" | "failed" | "closed"
            )
            || !self.observation_id.starts_with("observation-")
        {
            return Err(invalid_data("invalid session schema or phase"));
        }
        let mut prior_end = 0;
        let mut identity = None;
        let mut result = Vec::new();
        for (idx, link) in self.links.iter().enumerate() {
            let dir = capture_path(&link.capture_id)?;
            let (m, digest) = manifest_with_digest(&dir, &link.capture_id)?;
            if !matches!(m.source, Source::EtwTarget) || digest != link.manifest_sha256 {
                return Err(invalid_data("session child manifest changed"));
            }
            if verify {
                verify_sealed(&dir, &m)?;
            } else {
                verify_artifact(
                    &dir,
                    m.etw_receipt
                        .as_ref()
                        .ok_or_else(|| invalid_data("missing ETW receipt"))?,
                )?;
            }
            let receipt: Value = serde_json::from_reader(plain_file(
                &dir.join(ETW_RECEIPT_FILE),
                MAX_ARTIFACT_BYTES,
            )?)?;
            let obs = &receipt["observation"];
            let ready = ticks(obs["ready_qpc"].as_str().unwrap_or(""))?;
            let start = ticks(&m.qpc_start)?;
            let stop = ticks(&m.qpc_end)?;
            let signature = json!([m.frequency_hz, receipt["selectors"]]);
            if start < prior_end
                || !(start..stop).contains(&ready)
                || obs["stop_qpc"] != m.qpc_end
                || obs["observation_id"] != self.observation_id
                || obs["segment_index"] != idx
                || obs["schema_version"] != 1
                || !receipt["selectors"].is_object()
                || identity.get_or_insert(signature.clone()) != &signature
            {
                return Err(invalid_data("inconsistent session or segment bounds"));
            }
            prior_end = stop;
            result.push(Segment {
                dir,
                manifest: m,
                ready,
                stop,
            });
        }
        Ok(result)
    }
}
pub(crate) fn query(q: Request) -> io::Result<Value> {
    let s: Snapshot = serde_json::from_slice(&SESSION.open(&q.session_id)?)?;
    let segments = s.open(true)?;
    page(q, &s, segments)
}

fn page(q: Request, s: &Snapshot, segments: Vec<Segment>) -> io::Result<Value> {
    let first = segments[0].ready;
    let last = segments.last().unwrap().stop;
    let lo = q
        .qpc_start
        .as_deref()
        .map(ticks)
        .transpose()?
        .unwrap_or(first);
    let hi = q.qpc_end.as_deref().map(ticks).transpose()?.unwrap_or(last);
    let limit = q.limit.unwrap_or(MAX_PAGE_ROWS);
    if lo < 0 || lo >= hi || !(1..=MAX_PAGE_ROWS).contains(&limit) {
        return Err(input_error("invalid session window or limit"));
    }
    let query_id = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(&q.session_id, lo, hi))?)
    );
    let mut summaries = vec![];
    let mut gaps = vec![];
    let mut events = vec![];
    let mut previous = None;
    let mut matched_cursor = q.cursor.is_none();
    let mut partial = lo < first || hi > last;
    for (index, segment) in segments.into_iter().enumerate() {
        let Segment {
            dir,
            manifest: m,
            ready,
            stop,
        } = segment;
        if let Some(end) = previous
            && end < ready
        {
            gaps.push(json!({"start_qpc":format!("{end}"),"end_qpc":ready.to_string(),"reason":"pause_until_ready"}));
            partial |= lo < ready && hi > end;
        }
        previous = Some(stop);
        summaries.push(json!({"capture_id":m.capture_id,"manifest_sha256":s.links[index].manifest_sha256,
       "start_qpc":m.qpc_start,"ready_qpc":ready.to_string(),"stop_qpc":m.qpc_end,
       "frequency_hz":m.frequency_hz,"coverage_complete":m.coverage_complete,"segment_index":index}));
        let (a, b) = (lo.max(ready), hi.min(stop));
        if a >= b {
            continue;
        }
        partial |= !m.coverage_complete;
        if events.len() > limit {
            continue;
        }
        let mut after = None;
        if let Some(cursor) = &q.cursor {
            if index < cursor.segment {
                continue;
            }
            if index == cursor.segment {
                let (tick, seq) = (ticks(&cursor.qpc)?, ticks(&cursor.sequence)?);
                if cursor.query_id != query_id || !(a..b).contains(&tick) || seq < 0 {
                    return Err(input_error("session cursor mismatch"));
                }
                matched_cursor = true;
                after = Some((tick, seq));
            }
        }
        let store = m.backend.open(&dir.join(&m.index.filename))?;
        let rows = store.query(&Window {
            qpc_start: a,
            qpc_end: b,
            process_id: None,
            after,
            limit: limit + 1 - events.len(),
        })?;
        for row in rows {
            let details: Value = serde_json::from_slice(&row.data)?;
            events.push(json!({"capture_id":m.capture_id,"segment_index":index,
        "qpc":row.qpc.to_string(),"sequence":row.sequence.to_string(),"process_id":row.process_id,
        "kind":row.kind,"details":details,"locator":{"sha256":m.source_artifact()?.sha256,
        "sequence":row.sequence.to_string(),"provenance":TARGET_METADATA_PROVENANCE}}));
        }
    }
    if !matched_cursor {
        return Err(input_error("session cursor outside query"));
    }
    if matches!(s.phase.as_str(), "paused" | "failed" | "closed") {
        gaps.push(json!({"start_qpc":last.to_string(),"end_qpc":null,"reason":s.phase}));
    }
    let next = if events.len() > limit {
        events.truncate(limit);
        let e = &events[limit - 1];
        json!({"query_id":query_id,"segment":e["segment_index"],"qpc":e["qpc"],"sequence":e["sequence"]})
    } else {
        Value::Null
    };
    Ok(
        json!({"schema":SCHEMA,"session_id":q.session_id,"observation_id":s.observation_id,
    "integrity":"verified","phase":s.phase,"segments":summaries,"gaps":gaps,
    "gap_scope":"session","clock_basis":"same_observation_worker",
    "window":{"qpc_start":lo.to_string(),"qpc_end":hi.to_string()},
    "coverage":if hi<=first||lo>=last{"outside_session"}else if partial{"partial"}else{"complete"},
    "events":events,"next_cursor":next}),
    )
}
