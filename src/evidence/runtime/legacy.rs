//! Saved aggregate diagnostics only. Project a fixed set of scalar values.
//! No original strings, payloads, names, addresses or per-probe identifiers enter the seal.
use super::{
    adapter::{Decimal, Timing},
    input_error, io,
    observation::{Difference, Observation},
};
use serde::Deserialize;
use std::collections::BTreeMap;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Deserialize, Default)]
#[serde(default)]
struct Sample {
    hit_index: Option<u64>,
    epoch_ms: Option<u64>,
    t_ms: Option<u64>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Counter {
    count: Option<u64>,
    sample_count: Option<u64>,
    disabled: bool,
    error: Option<serde::de::IgnoredAny>,
    sample_error: Option<serde::de::IgnoredAny>,
    install_error: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Raw<'a> {
    kind: Option<String>,
    event: Option<String>,
    target_pid: Option<u32>,
    driver_pid: Option<u32>,
    target_creation_filetime: Option<Decimal>,
    epoch_ms: Option<u64>,
    t_ms: Option<u64>,
    #[serde(borrow)]
    sample: Option<&'a serde_json::value::RawValue>,
    pid: Option<u32>,
    at_local: Option<String>,
    elapsed_s: Option<f64>,
    start_same: Option<bool>,
    written_epoch_ms: Option<u64>,
    written_at_local: Option<String>,
    stats_seq: Option<u64>,
    counts: Option<BTreeMap<String, u64>>,
    hooks: Option<Vec<Counter>>,
    disabled: Option<BTreeMap<String, bool>>,
    errors: Option<BTreeMap<String, serde::de::IgnoredAny>>,
    ready_at_local: Option<String>,
    sample_limit: Option<u64>,
    startup_errors: Option<Vec<serde::de::IgnoredAny>>,
    sampled_at_local: Option<String>,
    alive: Option<bool>,
    responding: Option<bool>,
}

fn wall(s: &str, width: &mut u32) -> io::Result<u64> {
    let digits = s.split_once('.').map_or(0, |(_, fraction)| {
        fraction.bytes().take_while(u8::is_ascii_digit).count()
    });
    *width = match digits {
        0 => 1000,
        1 => 100,
        2 => 10,
        _ => 1,
    };
    let t = OffsetDateTime::parse(s, &Rfc3339)
        .map_err(|_| input_error("expected timestamp with offset"))?;
    u64::try_from(t.unix_timestamp_nanos().div_euclid(1_000_000))
        .map_err(|_| input_error("invalid epoch"))
}

fn sum(items: impl Iterator<Item = u64>) -> io::Result<u64> {
    items.into_iter().try_fold(0u64, |sum, n| {
        sum.checked_add(n)
            .ok_or_else(|| input_error("invalid count"))
    })
}

pub(super) fn decode(
    bytes: &[u8],
    line: usize,
    tolerance: u32,
) -> io::Result<(Timing, Option<Box<Observation>>)> {
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(input_error("expected diagnostic object"));
    }
    let mut r: Raw =
        serde_json::from_slice(bytes).map_err(|_| input_error("invalid diagnostic object"))?;
    let health_monitor = r.at_local.is_some() && r.elapsed_s.is_some() && r.start_same.is_some();
    if health_monitor {
        if r.target_pid.is_some()
            || r.pid.is_none()
            || r.elapsed_s.is_some_and(|n| !n.is_finite() || n < 0.0)
        {
            return Err(input_error("invalid monitor metadata"));
        }
        r.target_pid = r.pid;
    }
    if r.target_pid == Some(0)
        || r.driver_pid == Some(0)
        || r.target_creation_filetime
            .is_some_and(|v| v.0 == 0 || r.target_pid.is_none())
    {
        return Err(input_error("invalid process metadata"));
    }
    let mut o = Observation {
        driver_pid: r.driver_pid,
        bucket_ms: 1,
        ..Default::default()
    };
    let mut relative = None;
    if r.kind.as_deref() == Some("hook_event") {
        let sample = r
            .sample
            .as_ref()
            .map(|v| serde_json::from_str::<Sample>(v.get()))
            .transpose()
            .map_err(|_| input_error("invalid sample metadata"))?
            .unwrap_or_default();
        for (field, pair) in [
            ("epoch_ms", r.epoch_ms.zip(sample.epoch_ms)),
            ("t_ms", r.t_ms.zip(sample.t_ms)),
        ] {
            if let Some((outer, inner)) = pair.filter(|(a, b)| a != b) {
                let diff = Difference::new(line, field, outer, inner, tolerance)?;
                o.normalization.push(diff);
            }
        }
        o.category = match r.event.as_deref() {
            Some("first_hit") => "first_hit",
            Some("hook_disabled_rate_exceeded") => {
                o.rate_limited = true;
                "rate_disabled"
            }
            Some("hit_sample" | "sample" | "hook_hit_sample") => "sample",
            Some(_) if sample.hit_index.is_some() => "sample",
            _ => return Err(input_error("unknown diagnostic event")),
        }
        .to_owned();
        o.hit_index = sample.hit_index;
        o.epoch_ms = r.epoch_ms.or(sample.epoch_ms);
        relative = r.t_ms.or(sample.t_ms);
    } else if health_monitor {
        o.category = "monitor".to_owned();
        o.alive = r.alive;
        o.responding = r.responding;
        o.elapsed_s = r.elapsed_s;
        o.diagnostic_error = r.start_same == Some(false);
        o.epoch_ms = Some(wall(
            r.at_local.as_deref().unwrap_or_default(),
            &mut o.bucket_ms,
        )?);
    } else if let Some(t) = r.ready_at_local {
        o.category = "ready".to_owned();
        o.epoch_ms = Some(wall(&t, &mut o.bucket_ms)?);
        o.sample_limit = r.sample_limit;
        o.diagnostic_error = r.startup_errors.is_some_and(|e| !e.is_empty());
    } else if let Some(t) = r.sampled_at_local {
        o.category = "health".to_owned();
        o.epoch_ms = Some(wall(&t, &mut o.bucket_ms)?);
        o.alive = r.alive;
        o.responding = r.responding;
    } else if let Some(seq) = r.stats_seq {
        o.category = "snapshot".to_owned();
        o.stats_seq = Some(seq);
        // Local text may be rounded to seconds. Prefer the original epoch when present.
        o.epoch_ms = match r.written_epoch_ms {
            Some(ms) => Some(ms),
            None => r
                .written_at_local
                .as_deref()
                .map(|t| wall(t, &mut o.bucket_ms))
                .transpose()?,
        };
        o.rate_limited = r.disabled.is_some_and(|v| v.values().any(|&v| v));
        o.diagnostic_error = r.errors.is_some_and(|v| !v.is_empty());
        if let Some(counts) = r.counts {
            o.cumulative_hits = Some(sum(counts.into_values())?);
        }
        if let Some(hooks) = r.hooks.filter(|h| !h.is_empty()) {
            o.rate_limited |= hooks.iter().any(|h| h.disabled);
            o.diagnostic_error |= hooks.iter().any(|h| {
                h.error.is_some() || h.install_error.is_some() || h.sample_error.is_some()
            });
            if hooks
                .iter()
                .all(|h| h.count.is_some() && h.sample_count.is_some())
            {
                let counts = sum(hooks.iter().filter_map(|h| h.count))?;
                if o.cumulative_hits.is_none() {
                    o.cumulative_hits = Some(counts);
                }
                if o.cumulative_hits == Some(counts)
                    && hooks.iter().all(|h| h.sample_count <= h.count)
                {
                    o.inferred_unretained =
                        Some(counts - sum(hooks.iter().filter_map(|h| h.sample_count))?);
                }
            }
        }
    } else {
        return Err(input_error("not a saved diagnostic"));
    }
    if o.epoch_ms.is_some_and(|ms| ms > 253402300799999) {
        return Err(input_error("invalid epoch milliseconds"));
    }
    Ok((
        Timing {
            seq: Decimal(line as u64),
            qpc: None,
            relative_ms: relative.map(Decimal),
            pid: r.target_pid,
            creation_filetime: r.target_creation_filetime,
            event_id: None,
        },
        Some(Box::new(o)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_units_and_loss() {
        let decode = |bytes: &[u8], line| super::decode(bytes, line, 0);
        let (_,o)=decode(br#"{"stats_seq":7,"written_at_local":"2026-01-01T12:00:05+08:00","hooks":[{"count":34,"sample_count":30,"disabled":true}],"counts":{"demo":34}}"#,1).unwrap();
        let o = o.unwrap();
        assert_eq!(o.epoch_ms, Some(1767240005000));
        assert_eq!(o.bucket_ms, 1000);
        let mut width = 0;
        assert_eq!(
            wall("2026-01-01T04:00:05.12Z", &mut width).unwrap(),
            1767240005120
        );
        assert_eq!(width, 10);
        assert_eq!(o.inferred_unretained, Some(4));
        assert!(o.rate_limited);
        let (t, o) = decode(
            br#"{"kind":"hook_event","event":"first_hit","driver_pid":9,"t_ms":500}"#,
            2,
        )
        .unwrap();
        assert!(t.pid.is_none() && t.qpc.is_none());
        assert_eq!(t.relative_ms.unwrap().0, 500);
        assert!(o.unwrap().epoch_ms.is_none());
        assert!(decode(br#"{"sampled_at_local":"2026-01-01T00:00:00"}"#, 3).is_err());
    }
}
