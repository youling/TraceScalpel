//! Bounded, read-only lookbacks. These are neither live ETW events nor sealed evidence.
mod native;
mod recheck;
pub(super) use recheck::recheck;
#[cfg(test)]
mod tests;

use crate::startup;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_EVT_QUERY_RESULT_STALE,
    ERROR_INVALID_DATA, ERROR_PRIVILEGE_NOT_HELD, ERROR_TIMEOUT,
};

const MAX_ROWS: usize = 256;
const MAX_SECONDS: u64 = 86_400;
const BUDGET: Duration = Duration::from_secs(3);
const MAX_MS: u64 = 253_402_300_799_999; // Last millisecond of UTC year 9999.

#[derive(Clone, Copy, Deserialize, Serialize)]
pub(super) enum Source {
    #[serde(rename = "windows.eventlog.security")]
    Security,
    #[serde(rename = "windows.eventlog.defender")]
    Defender,
}

struct Module {
    channel: &'static str,
    provider: &'static str,
    ids: &'static [u16],
}

impl Source {
    fn module(self) -> Module {
        match self {
            Self::Security => Module {
                channel: "Security",
                provider: "Microsoft-Windows-Security-Auditing",
                ids: &[4624, 4625, 4663, 4688, 4689, 4719, 5156, 5157],
            },
            Self::Defender => Module {
                channel: "Microsoft-Windows-Windows Defender/Operational",
                provider: "Microsoft-Windows-Windows Defender",
                ids: &[1000, 1001, 1002, 1116, 1117, 5007],
            },
        }
    }

    fn description(self) -> Value {
        let module = self.module();
        json!({"source": self, "channel": module.channel, "provider": module.provider,
               "event_ids": module.ids})
    }
}

pub(super) fn catalog() -> Value {
    json!({
        "modules": [Source::Security.description(), Source::Defender.description()],
        "probe_method": "camera.probe_event_log", "query_method": "camera.query_event_log",
        "recheck_method": "camera.recheck_event_log",
        "recheck": recheck::budgets(),
        "maximum_rows": MAX_ROWS, "maximum_window_seconds": MAX_SECONDS,
        "cooperative_budget_ms": BUDGET.as_millis(),
        "window_options": ["last_seconds", "unix_ms"], "clock": "utc_filetime",
        "local_only": true, "read_only": true, "metadata_only": true,
        "access": "current_token_per_channel", "requires_etw_session": false, "sealed": false,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Probe {
    source: Source,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    source: Source,
    event_ids: Vec<u16>,
    window: Window,
    limit: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Window {
    LastSeconds(u64),
    UnixMs(WindowMs),
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WindowMs {
    start: u64,
    end: u64,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Invalid event log filter or budget",
    )
}

impl Window {
    fn resolve(self) -> io::Result<WindowMs> {
        let times = match self {
            Self::LastSeconds(seconds) if (1..=MAX_SECONDS).contains(&seconds) => {
                let end = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(io::Error::other)?
                    .as_millis() as u64;
                WindowMs {
                    start: end.checked_sub(seconds * 1000).ok_or_else(invalid)?,
                    end,
                }
            }
            Self::UnixMs(times) => times,
            _ => return Err(invalid()),
        };
        if times.start >= times.end
            || times.end > MAX_MS
            || times.end - times.start > MAX_SECONDS * 1000
        {
            return Err(invalid());
        }
        Ok(times)
    }
}

impl WindowMs {
    fn filetime(ms: u64) -> u64 {
        116_444_736_000_000_000 + ms * 10_000
    }

    fn filter(self, provider: &str, ids: &[u16]) -> Result<String, Failure> {
        let numbers = ids
            .iter()
            .map(|id| format!("EventID={id}"))
            .collect::<Vec<_>>()
            .join(" or ");
        let (start, end) = (native::stamp(self.start)?, native::stamp(self.end)?);
        Ok(format!(
            "*[System[Provider[@Name='{provider}'] and ({numbers}) and TimeCreated[@SystemTime >= '{start}' and @SystemTime < '{end}']]]"
        ))
    }
}

#[derive(Debug)]
struct Failure(&'static str, u32);

impl Failure {
    fn kind(&self) -> &'static str {
        match self.1 {
            ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD => "access_denied",
            ERROR_EVT_CHANNEL_NOT_FOUND => "channel_missing",
            ERROR_EVT_QUERY_RESULT_STALE => "stale",
            ERROR_TIMEOUT => "timed_out",
            _ => "unavailable",
        }
    }

    fn detail(&self) -> Value {
        json!({"kind": self.kind(), "stage": self.0, "win32": self.1})
    }
}

#[derive(Clone, Copy, PartialOrd, Ord, PartialEq, Eq)]
struct Header {
    id: u16,
    record: u64,
    ticks: u64,
}

fn receipt(source: Source, started: Instant) -> Value {
    let module = source.module();
    json!({
        "schema_version": "trace_scalpel.event_log.v1", "version": env!("CARGO_PKG_VERSION"),
        "source": source, "channel": module.channel, "provider": module.provider,
        "token_elevated": startup::token_elevated().ok(),
        "elapsed_ms": started.elapsed().as_millis(), "sealed": false,
    })
}

pub(super) fn probe(request: Probe) -> io::Result<Value> {
    let started = Instant::now();
    let failure = native::probe(request.source.module().channel, started + BUDGET).err();
    let mut result = receipt(request.source, started);
    result["state"] = json!(failure.as_ref().map_or("readable", Failure::kind));
    result["failure"] = json!(failure.as_ref().map(Failure::detail));
    Ok(result)
}

struct Resolved {
    source: Source,
    event_ids: Vec<u16>,
    window: WindowMs,
    limit: usize,
}

fn resolve(request: Query) -> io::Result<Resolved> {
    let Query {
        source,
        mut event_ids,
        window,
        limit,
    } = request;
    let module = source.module();
    if !(1..=MAX_ROWS).contains(&limit)
        || event_ids.is_empty()
        || event_ids.len() > module.ids.len()
        || event_ids.iter().any(|id| !module.ids.contains(id))
    {
        return Err(invalid());
    }
    event_ids.sort_unstable();
    if event_ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(invalid());
    }
    Ok(Resolved {
        source,
        event_ids,
        window: window.resolve()?,
        limit,
    })
}

impl Resolved {
    fn read(&self, deadline: Instant) -> Batch {
        let module = self.source.module();
        let mut rows = Vec::with_capacity(self.limit);
        let outcome = self
            .window
            .filter(module.provider, &self.event_ids)
            .and_then(|filter| {
                native::read(module.channel, &filter, deadline, self.limit, &mut rows)
            });
        Batch::checked(self.window, &self.event_ids, rows, outcome)
    }

    fn receipt(&self, started: Instant) -> Value {
        let mut result = receipt(self.source, started);
        result["window_unix_ms"] = json!(self.window);
        result["event_ids"] = json!(self.event_ids);
        result["limit"] = json!(self.limit);
        result
    }
}

pub(super) fn query(request: Query) -> io::Result<Value> {
    let spec = resolve(request)?;
    let started = Instant::now();
    let batch = spec.read(started + BUDGET);
    let mut result = spec.receipt(started);
    result["coverage"] = batch.coverage(&spec.event_ids);
    Ok(result)
}

impl Header {
    fn value(&self) -> Value {
        json!({"event_id": self.id, "record_id": self.record.to_string(),
               "filetime_100ns_utc": self.ticks.to_string()})
    }
}

struct Batch {
    rows: Vec<Header>,
    outcome: Result<bool, Failure>,
}

impl Batch {
    fn checked(
        window: WindowMs,
        ids: &[u16],
        mut rows: Vec<Header>,
        mut outcome: Result<bool, Failure>,
    ) -> Self {
        let range = WindowMs::filetime(window.start)..WindowMs::filetime(window.end);
        if let Some(bad) = rows.iter().position(|row| {
            !range.contains(&row.ticks) || !ids.contains(&row.id) || row.record == 0
        }) {
            outcome = Err(Failure("header_scope", ERROR_INVALID_DATA));
            rows.truncate(bad);
        }
        Self { rows, outcome }
    }

    fn state(&self) -> &'static str {
        match &self.outcome {
            Err(failure) if self.rows.is_empty() => failure.kind(),
            Err(_) => "partial",
            Ok(true) => "truncated",
            Ok(false) if self.rows.is_empty() => "no_matches",
            Ok(false) => "ok",
        }
    }

    fn coverage(&self, ids: &[u16]) -> Value {
        let mut counts: BTreeMap<_, usize> = ids.iter().map(|id| (*id, 0)).collect();
        for row in &self.rows {
            *counts.get_mut(&row.id).unwrap() += 1;
        }
        json!({
            "state": self.state(), "failure": self.outcome.as_ref().err().map(Failure::detail),
            "query_exhausted": matches!(self.outcome, Ok(false)),
            "source_completeness": "unknown", "qpc_alignment": "unverified",
            "process_attribution": "unknown", "order": "reverse_channel",
            "returned_counts": (self.outcome.is_ok() || !self.rows.is_empty()).then_some(counts),
            "events": self.rows.iter().map(Header::value).collect::<Vec<_>>(),
        })
    }
}
