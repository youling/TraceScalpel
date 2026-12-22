//! Shared scalar projections. Keep optional diagnostic state off the QPC row.
use super::{Deserialize, Serialize, Value, io, json};

#[derive(Serialize, Deserialize, Default)]
pub(super) struct Observation {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normalization: Vec<Difference>,
    pub category: String,
    pub epoch_ms: Option<u64>,
    pub bucket_ms: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_s: Option<f64>,
    pub driver_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hit_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stats_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cumulative_hits: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inferred_unretained: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample_limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub responding: Option<bool>,
    pub rate_limited: bool,
    pub diagnostic_error: bool,
}

// At most two pairs per row. Only disagreements are retained.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Difference {
    field: String,
    outer_ms: u64,
    inner_ms: u64,
    delta_ms: u64,
}
#[derive(Debug)]
pub(super) struct Conflict {
    line: usize,
    diff: Difference,
    tolerance_ms: u32,
}
impl std::fmt::Display for Conflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "conflicting {} timestamps on line {}",
            self.diff.field, self.line
        )
    }
}
impl std::error::Error for Conflict {}

impl Difference {
    pub fn new(
        line: usize,
        field: &str,
        outer_ms: u64,
        inner_ms: u64,
        tolerance_ms: u32,
    ) -> io::Result<Self> {
        let delta_ms = outer_ms.abs_diff(inner_ms);
        let diff = Self {
            field: field.to_owned(),
            outer_ms,
            inner_ms,
            delta_ms,
        };
        if delta_ms > u64::from(tolerance_ms) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                Conflict {
                    line,
                    diff,
                    tolerance_ms,
                },
            ));
        }
        Ok(diff)
    }
}

// Error projection is deliberately limited to known scalar fields.
pub(crate) fn conflict(e: &io::Error) -> Option<Value> {
    let c = e.get_ref()?.downcast_ref::<Conflict>()?;
    let mut data = json!(c.diff);
    data["line"] = json!(c.line);
    data["tolerance_ms"] = json!(c.tolerance_ms);
    Some(data)
}

impl Observation {
    pub fn epoch_jitter(&self) -> u64 {
        self.normalization
            .iter()
            .find(|x| x.field == "epoch_ms")
            .map_or(0, |x| x.delta_ms)
    }
    fn jitter(&self) -> u64 {
        self.normalization
            .iter()
            .map(|x| x.delta_ms)
            .max()
            .unwrap_or(0)
    }
}

const EXAMPLES: usize = 8;

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Diagnostics {
    timestamp_tolerance_ms: u32,
    normalized: usize,
    lines: Vec<usize>,
    deltas_ms: Vec<u64>,
    snapshots: usize,
    missing_sample_count: usize,
    latest_hits: Option<u64>,
    latest_truncated: Option<u64>,
    inferred_unretained: bool,
}
impl Diagnostics {
    pub fn new(timestamp_tolerance_ms: u32) -> Self {
        Self {
            timestamp_tolerance_ms,
            ..Default::default()
        }
    }
    pub fn observe(&mut self, line: usize, d: &Observation) {
        if !d.normalization.is_empty() {
            self.normalized += 1;
            if self.lines.len() < EXAMPLES {
                self.lines.push(line);
                self.deltas_ms.push(d.jitter());
            }
        }
        if d.stats_seq.is_some() {
            self.snapshots += 1;
            self.missing_sample_count += usize::from(d.inferred_unretained.is_none());
            self.latest_hits = d.cumulative_hits;
            self.latest_truncated = d.inferred_unretained;
            self.inferred_unretained |= d.inferred_unretained.is_some_and(|n| n > 0);
        }
    }
    pub fn normalization(&self) -> Value {
        json!({"policy":"outer-wins","count":self.normalized,"lines":self.lines,
            "deltas_ms":self.deltas_ms,"examples_truncated":self.normalized>self.lines.len(),
            "timestamp_tolerance_ms":self.timestamp_tolerance_ms,"normalization_applied":self.normalized>0})
    }
}

// Absence of a loss counter does not imply completeness. A cumulative snapshot
// describes a single input row, never a quantity to sum across rows.
pub(super) fn source_coverage(header: &super::Header) -> Value {
    let c = &header.coverage;
    let d = header.diagnostics.as_ref();
    let drops = header.reported_drops;
    let stream = header.stream.as_ref();
    let rate_limited = stream.map_or(Some(c.rate_limited_rows > 0), |s| s.rate_limited);
    let sample_drops = stream.and_then(|s| s.samples_dropped).map(|n| n.0);
    let hits = stream
        .and_then(|s| s.count)
        .map(|n| n.0)
        .or_else(|| d.and_then(|s| s.latest_hits));
    let reported = stream.and_then(|s| s.sample_count).map(|n| n.0);
    let truncated = hits
        .zip(reported)
        .and_then(|(h, r)| h.checked_sub(r))
        .or_else(|| d.and_then(|s| s.latest_truncated));
    let mut reasons = Vec::new();
    if sample_drops.is_some_and(|n| n > 0) {
        reasons.push("reported_sample_drops")
    }
    if rate_limited == Some(true) {
        reasons.push("rate_limit")
    }
    if c.error_rows > 0 {
        reasons.push("diagnostic_error")
    }
    if c.sequence_gaps > 0 {
        reasons.push("sequence_gap")
    }
    if drops.is_some_and(|n| n > 0) {
        reasons.push("reported_drops")
    }
    if d.is_some_and(|s| s.inferred_unretained) || truncated.is_some_and(|n| n > 0) {
        reasons.push("inferred_unretained")
    }
    let partial = !reasons.is_empty();
    if drops.is_none() {
        reasons.push("no_counter")
    }
    if d.is_some_and(|s| s.missing_sample_count > 0)
        || stream.is_some() && hits.is_some() && reported.is_none()
    {
        reasons.push("missing_sample_count")
    }
    let retained = hits.zip(truncated).and_then(|(h, t)| h.checked_sub(t));
    let mut report = json!({"state":if partial{"partial"}else{"unknown"},"reasons":reasons,
        "loss_state":if drops.is_some(){"exact"}else{"unknown"},
        "counters":{"events_dropped":drops,"samples_dropped":sample_drops,"rate_limited":rate_limited,
            "samples_truncated":truncated,"samples_retained":retained,
            "samples_truncated_basis":if truncated.is_some(){"inferred"}else{"unknown"},
            "cumulative_hits":hits,"snapshots":d.map(|s|s.snapshots),
            "sample_scope":if stream.is_some(){"stream"}else{"last_snapshot_in_input_order"}, "derivation":truncated.map(|_|if stream.is_some() {"count - sample_count"}else{"sum(count - sample_count)"})}});
    if stream.is_some() {
        report["counters"]["sequence_gaps_decimal"] = json!(c.sequence_gaps.to_string());
    }
    report
}
