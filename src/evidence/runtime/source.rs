//! A standalone seal of one validated, saved event stream.
use super::{
    Deserialize, Digest, MAX_INPUT, MAX_LINE, MAX_LINES, MAX_MANIFEST_BYTES, Serialize, Sha256,
    Value, adapter,
    archive::SOURCE,
    input_error, invalid_data, io, json, open_input, sequence_gap,
    stream::{self, Event, Number, Stream},
};
use crate::evidence::MAX_PAGE_ROWS;
use io::Read;

const SCHEMA: &str = "trace_scalpel.offline_source.v1";

pub(crate) fn catalog() -> Value {
    json!({
        "contract": SCHEMA,
        "adapters": adapter::REGISTRY.iter().filter(|a| a.event_decoder().is_some())
            .map(|a| a.id).collect::<Vec<_>>(),
        "seal": "camera.seal_source", "verify": "camera.verify_source", "query": "camera.query_source",
        "input": "runtime-<input_id>.jsonl",
        "max_bytes": MAX_INPUT, "max_line_bytes": MAX_LINE,
        "max_rows": MAX_LINES, "max_page_rows": MAX_PAGE_ROWS,
        "filters": ["qpc_start", "qpc_end", "event_id"],
        "time_scope": "source_clock", "ordering": "input_line", "requires_elevation": false
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SealRequest {
    adapter: String,
    input_id: String,
    expected_sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifyRequest {
    source_seal_id: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    query_id: String,
    line: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct QueryRequest {
    source_seal_id: String,
    qpc_start: Option<Number>,
    qpc_end: Option<Number>,
    event_id: Option<u32>,
    limit: Option<usize>,
    cursor: Option<Cursor>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Framing<'a> {
    schema: &'a str,
    adapter: &'a str,
}

struct SourceRows {
    stream: Stream,
    events: Vec<Event>,
    sequence_gaps: u64,
    input_sha256: String,
    input_bytes: usize,
}

fn decoder(id: &str) -> io::Result<adapter::EventDecoder> {
    adapter::lookup(id)?
        .event_decoder()
        .ok_or_else(|| input_error("offline source seals require a versioned event adapter"))
}

impl SourceRows {
    fn parse(bytes: &[u8], parse: adapter::EventDecoder) -> io::Result<Self> {
        if bytes.len() as u64 > MAX_INPUT {
            return Err(input_error("runtime input exceeds budget"));
        }
        let mut lines = bytes.split_inclusive(|&b| b == b'\n');
        let header = lines
            .next()
            .ok_or_else(|| input_error("missing runtime stream header on line 1"))?;
        if header.len() > MAX_LINE {
            return Err(input_error("runtime input exceeds budget"));
        }
        let stream = Stream::parse(
            header.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(header),
            None,
        )?;
        let mut events = Vec::new();
        let mut sequence_gaps = 0;
        let mut prev = None;
        for (index, data) in lines.enumerate() {
            if index >= MAX_LINES || data.len() > MAX_LINE {
                return Err(input_error("runtime input exceeds budget"));
            }
            let line = index + 2;
            let event = adapter::decode_event(parse, data, line)?;
            sequence_gaps += sequence_gap(&mut prev, event.seq.0, line)?;
            events.push(event);
        }

        Ok(Self {
            stream,
            events,
            sequence_gaps,
            input_bytes: bytes.len(),
            input_sha256: format!("{:x}", Sha256::digest(bytes)),
        })
    }

    fn summary(&self, id: &str, adapter: &str) -> Value {
        let qpc = self.events.iter().map(|event| event.qpc.0);
        let drops = self.stream.events_dropped.map(|n| n.0);
        json!({
            "source_seal_id": id,
            "integrity": "verified",
            "receipt": {
                "schema": SCHEMA, "adapter": adapter, "stream": self.stream,
                "input_sha256": self.input_sha256, "input_bytes": self.input_bytes,
                "coverage": {
                    "rows": self.events.len(),
                    "observed_qpc_min": qpc.clone().min().map(Number),
                    "observed_qpc_max": qpc.max().map(Number),
                    "sequence_gaps_decimal": Number(self.sequence_gaps),
                    "coverage_complete": null,
                    "loss_state": if drops.is_some() { "reported" } else { "unknown" }
                }
            },
            "time_scope": "source_clock", "clock_alignment": "unattested",
            "uncertainty_ticks": null, "ordering": "input_line"
        })
    }
}

pub(crate) fn seal(request: SealRequest) -> io::Result<Value> {
    let file = open_input(&request.input_id, "jsonl")?;
    seal_from(file, &request.adapter, request.expected_sha256)
}

pub(crate) fn seal_owned(bytes: &[u8]) -> io::Result<Value> {
    seal_from(bytes, "runtime.events.v1", None)
}

fn seal_from(reader: impl Read, adapter: &str, expected: Option<String>) -> io::Result<Value> {
    let parse = decoder(adapter)?;
    let mut bytes = serde_json::to_vec(&Framing {
        schema: SCHEMA,
        adapter,
    })?;
    bytes.push(b'\n');
    let offset = bytes.len();
    reader.take(MAX_INPUT + 1).read_to_end(&mut bytes)?;
    let input = &bytes[offset..];
    let rows = SourceRows::parse(input, parse)?;
    if expected.is_some_and(|expected| expected != rows.input_sha256) {
        return Err(input_error("runtime input changed since preflight"));
    }
    let id = SOURCE.id(Sha256::digest(&bytes));
    let summary = rows.summary(&id, adapter);
    SOURCE.publish(&id, &bytes)?;
    Ok(summary)
}

fn open(bytes: &[u8]) -> io::Result<(Framing<'_>, SourceRows)> {
    let separator = bytes
        .iter()
        .take(MAX_MANIFEST_BYTES as usize + 1)
        .position(|&b| b == b'\n')
        .ok_or_else(|| invalid_data("missing offline source framing"))?;
    let header: Framing<'_> = stream::object(&bytes[..separator])
        .ok_or_else(|| invalid_data("invalid offline source framing"))?;
    if header.schema != SCHEMA {
        return Err(invalid_data("unsupported offline source schema"));
    }
    let input = &bytes[separator + 1..];
    let rows = decoder(header.adapter)
        .and_then(|parse| SourceRows::parse(input, parse))
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    Ok((header, rows))
}

pub(crate) fn verify(request: VerifyRequest) -> io::Result<Value> {
    let bytes = SOURCE.open(&request.source_seal_id)?;
    let (header, rows) = open(&bytes)?;
    Ok(rows.summary(&request.source_seal_id, header.adapter))
}

// Count across all pages after a single authenticated read. Input order need not be QPC order.
pub(crate) fn receipt(id: &str, range: Option<(i64, i64)>) -> io::Result<(Value, usize)> {
    let bytes = SOURCE.open(id)?;
    let (header, rows) = open(&bytes)?;
    let count = range.map_or(rows.events.len(), |(lo, hi)| {
        rows.events
            .iter()
            .filter(|row| (lo as u64..hi as u64).contains(&row.qpc.0))
            .count()
    });
    Ok((rows.summary(id, header.adapter), count))
}

pub(crate) fn query(request: QueryRequest) -> io::Result<Value> {
    let limit = request.limit.unwrap_or(MAX_PAGE_ROWS);
    if !(1..=MAX_PAGE_ROWS).contains(&limit) {
        return Err(input_error("invalid offline source page limit"));
    }
    let lo = request.qpc_start.map_or(0, |v| v.0);
    let hi = request.qpc_end.map_or(i64::MAX as u64 + 1, |v| v.0);
    if lo >= hi || request.qpc_end.is_some_and(|v| v.0 > i64::MAX as u64) {
        return Err(input_error("invalid offline source QPC range"));
    }

    let bytes = SOURCE.open(&request.source_seal_id)?;
    let (header, rows) = open(&bytes)?;
    let query_id = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(
            &request.source_seal_id,
            Number(lo),
            Number(hi),
            request.event_id,
        ))?)
    );
    let matches = |row: &Event| {
        (lo..hi).contains(&row.qpc.0) && request.event_id.is_none_or(|id| row.event_id == id)
    };
    let start = match request.cursor {
        Some(cursor) => {
            let previous = cursor.line.checked_sub(2).and_then(|i| rows.events.get(i));
            if cursor.query_id != query_id || !previous.is_some_and(matches) {
                return Err(input_error(
                    "cursor does not match this offline source query",
                ));
            }
            cursor.line - 1
        }
        None => 0,
    };

    let mut result = rows.summary(&request.source_seal_id, header.adapter);
    let mut matches = rows
        .events
        .iter()
        .enumerate()
        .skip(start)
        .filter(|(_, row)| matches(row))
        .map(|(i, row)| (i + 2, row));
    let page = matches.by_ref().take(limit).collect::<Vec<_>>();
    let next = page
        .last()
        .filter(|_| matches.next().is_some())
        .map(|(line, _)| Cursor {
            query_id: query_id.clone(),
            line: *line,
        });
    let events = page.into_iter().map(|(line, row)| json!({
        "kind": "runtime_event", "source": header.adapter,
        "producer": rows.stream.source, "source_id": rows.stream.source_id,
        "process_id": rows.stream.pid, "creation_filetime": rows.stream.target_creation_filetime,
        "sequence": row.seq, "sequence_scope": "stream", "qpc": row.qpc, "tid": row.tid,
        "event_id": row.event_id, "locator": {"sha256": rows.input_sha256, "line": line}
    })).collect::<Vec<_>>();
    result["window"] = json!({
        "qpc_start": request.qpc_start, "qpc_end": request.qpc_end, "event_id": request.event_id,
    });
    result["query_id"] = json!(query_id);
    result["events"] = json!(events);
    result["next_cursor"] = json!(next);
    Ok(result)
}
