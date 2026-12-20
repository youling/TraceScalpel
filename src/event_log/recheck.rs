//! A single request owns a frozen filter, short schedule and transient union.
use super::{BUDGET, Batch, ERROR_TIMEOUT, Failure, Header, MAX_ROWS, Query, invalid, resolve};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const OFFSETS_MS: [u64; 4] = [0, 250, 1000, 3000];
const TOTAL: Duration = Duration::from_secs(6);

pub(super) fn budgets() -> Value {
    json!({
        "offsets_ms": OFFSETS_MS,
        "cooperative_total_ms": TOTAL.as_millis(),
        "maximum_unique_rows": OFFSETS_MS.len() * MAX_ROWS,
        "limit_scope": "per_pass", "allow_future_end": false,
    })
}

fn run(spec: &super::Resolved, started: Instant) -> Value {
    let deadline = started + TOTAL;
    let mut union = Union::default();
    for offset in OFFSETS_MS {
        // A slow pass consumes the wait to the next one. Never reset the overall deadline.
        let scheduled = started + Duration::from_millis(offset);
        let wait = scheduled.saturating_duration_since(Instant::now());
        if !wait.is_zero() {
            std::thread::sleep(wait);
        }
        let begin = Instant::now();
        if begin >= deadline {
            union.failure = Some(Failure("budget", ERROR_TIMEOUT));
            break;
        }
        let batch = spec.read(deadline.min(begin + BUDGET));
        union.add(batch, begin - started, started.elapsed());
        if union.failure.is_some() {
            break;
        }
    }
    union.coverage()
}

pub(crate) fn recheck(request: Query) -> io::Result<Value> {
    let spec = resolve(request)?;
    if u128::from(spec.window.end)
        > SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_millis()
    {
        return Err(invalid());
    }
    let started = Instant::now();
    let coverage = run(&spec, started);
    let mut result = spec.receipt(started);
    result["schema_version"] = json!("trace_scalpel.event_log_recheck.v1");
    result["schedule"] = budgets();
    result["coverage"] = coverage;
    Ok(result)
}

// Channel and provider are constant within this request. A reused record number with
// different time or event ID must survive as a separate locator in the union.
#[derive(Default)]
struct Union {
    seen: BTreeMap<Header, Vec<usize>>,
    previous: BTreeSet<Header>,
    passes: Vec<Value>,
    failure: Option<Failure>,
    truncated: bool,
    observed_passes: usize,
}

impl Union {
    fn add(&mut self, batch: Batch, start: Duration, end: Duration) {
        let index = self.passes.len();
        let current: BTreeSet<_> = batch.rows.iter().copied().collect();
        let before = self.seen.len();
        for row in &current {
            self.seen.entry(*row).or_default().push(index);
        }
        let new = self.seen.len() - before;
        let exhausted = matches!(batch.outcome, Ok(false));
        self.truncated |= matches!(batch.outcome, Ok(true));
        let observed = batch.outcome.is_ok() || !current.is_empty();
        self.observed_passes += usize::from(observed);
        self.passes.push(json!({
            "index": index, "scheduled_ms": OFFSETS_MS[index],
            "started_us": start.as_micros(), "finished_us": end.as_micros(),
            "state": batch.state(), "query_exhausted": exhausted,
            "failure": batch.outcome.as_ref().err().map(Failure::detail),
            "rows": observed.then_some(batch.rows.len()),
            "unique": observed.then_some(current.len()),
            "new": observed.then_some(new),
            "repeated": observed.then_some(current.len() - new),
            "missing_from_previous": (index != 0 && exhausted && !self.truncated)
                .then(|| self.previous.difference(&current).count()),
        }));
        self.previous = current;
        self.failure = batch.outcome.err();
    }

    fn coverage(self) -> Value {
        let state = match &self.failure {
            Some(failure) if self.observed_passes == 0 => failure.kind(),
            Some(_) => "partial",
            None if self.truncated => "truncated",
            None if self.seen.is_empty() => "no_matches",
            None => "ok",
        };
        let observed = self.observed_passes > 0;
        let additional = self.seen.values().filter(|indexes| indexes[0] > 0).count();
        let events: Vec<_> = self
            .seen
            .iter()
            .map(|(row, indexes)| {
                let mut event = row.value();
                event["seen_in"] = json!(indexes);
                event
            })
            .collect();
        json!({
            "state": state, "failure": self.failure.as_ref().map(Failure::detail),
            "all_queries_exhausted": self.passes.len() == OFFSETS_MS.len()
                && self.failure.is_none() && !self.truncated,
            "any_truncated": self.truncated, "source_completeness": "unknown",
            "qpc_alignment": "unverified", "process_attribution": "unknown",
            "unique": observed.then_some(events.len()),
            "additional_after_first": (self.observed_passes > 1).then_some(additional),
            "order": "event_id_record_id_filetime", "events": events, "passes": self.passes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_log::{ERROR_ACCESS_DENIED, ERROR_EVT_QUERY_RESULT_STALE};

    const ROW: Header = Header {
        id: 4688,
        record: u64::MAX,
        ticks: 116444736000000000,
    };

    impl Union {
        fn push(&mut self, rows: &[Header], outcome: Result<bool, Failure>) {
            let start = Duration::from_millis(OFFSETS_MS[self.passes.len()]);
            self.add(
                Batch {
                    rows: rows.to_vec(),
                    outcome,
                },
                start,
                start + Duration::from_millis(2),
            );
        }
    }

    #[test]
    fn equal_counts_can_hide_changes_and_reappearance() {
        let newer = Header {
            ticks: ROW.ticks + 1,
            ..ROW
        };
        let another = Header { id: 4689, ..ROW };
        let mut union = Union::default();
        union.push(&[ROW, ROW], Ok(false));
        union.push(&[newer], Ok(false));
        union.push(&[ROW], Ok(false));
        union.push(&[another, ROW], Ok(false));
        let result = union.coverage();
        assert_eq!(result["unique"], 3);
        assert_eq!(result["additional_after_first"], 2);
        assert_eq!(result["all_queries_exhausted"], true);
        assert_eq!(result["source_completeness"], "unknown");
        assert_eq!(result["events"][0]["seen_in"], json!([0, 2, 3]));
        assert_eq!(result["events"][0]["record_id"], u64::MAX.to_string());
        assert_eq!(result["events"][1]["seen_in"], json!([1]));
        assert_eq!(result["events"][2]["seen_in"], json!([3]));
        assert_eq!(result["passes"][0]["rows"], 2);
        assert_eq!(result["passes"][0]["unique"], 1);
        assert_eq!(result["passes"][1]["missing_from_previous"], 1);
        assert_eq!(result["passes"][2]["repeated"], 1);
        assert_eq!(result["passes"][3]["new"], 1);
    }

    #[test]
    fn failure_does_not_report_zero_or_erase_an_earlier_limit() {
        let mut denied = Union::default();
        denied.push(&[], Err(Failure("query", ERROR_ACCESS_DENIED)));
        let result = denied.coverage();
        assert_eq!(result["state"], "access_denied");
        assert!(result["unique"].is_null());
        assert!(result["passes"][0]["rows"].is_null());
        assert!(result["additional_after_first"].is_null());

        let mut partial = Union::default();
        partial.push(&[ROW], Ok(true));
        partial.push(&[], Ok(false));
        partial.push(&[ROW], Err(Failure("next", ERROR_EVT_QUERY_RESULT_STALE)));
        let result = partial.coverage();
        assert_eq!(result["state"], "partial");
        assert_eq!(result["failure"]["kind"], "stale");
        assert_eq!(result["any_truncated"], true);
        assert_eq!(result["all_queries_exhausted"], false);
        assert!(result["passes"][1]["missing_from_previous"].is_null());
        assert_eq!(result["events"][0]["seen_in"], json!([0, 2]));

        let mut timeout = Union::default();
        timeout.push(&[], Ok(false));
        timeout.push(&[], Err(Failure("budget", ERROR_TIMEOUT)));
        let result = timeout.coverage();
        assert_eq!(result["state"], "partial");
        assert_eq!(result["unique"], 0);
        assert_eq!(result["failure"]["kind"], "timed_out");
        assert!(result["additional_after_first"].is_null());
    }

    #[test]
    fn empty_window_and_largest_possible_union_are_bounded() {
        let mut empty = Union::default();
        let mut full = Union::default();
        for i in 0..OFFSETS_MS.len() {
            empty.push(&[], Ok(false));
            let rows = (1..=MAX_ROWS)
                .map(|n| Header {
                    record: (i * MAX_ROWS + n) as u64,
                    ..ROW
                })
                .collect::<Vec<_>>();
            full.push(&rows, Ok(i == 0));
        }
        let result = empty.coverage();
        assert_eq!(result["state"], "no_matches");
        assert_eq!(result["additional_after_first"], 0);
        let result = full.coverage();
        assert_eq!(result["state"], "truncated");
        assert_eq!(result["all_queries_exhausted"], false);
        assert_eq!(result["unique"], budgets()["maximum_unique_rows"]);
        assert_eq!(result["additional_after_first"], MAX_ROWS * 3);
    }
}
