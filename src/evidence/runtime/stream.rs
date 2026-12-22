//! One metadata-only event stream per input. Common identity is stored once.
use super::{
    ClockBinding, Deserialize, Serialize,
    adapter::{Decimal, Timing},
    input_error, io,
};
use serde::{Deserializer, Serializer, de};
use std::num::NonZeroU32;

pub(super) const SCHEMA: &str = "trace_scalpel.runtime_event.v1";
const MAX_COUNT: u64 = (1 << 53) - 1;

// A JSON number may already have been rounded by a producer. Require canonical
// decimal strings for all wide values, including those that happen to be small.
#[derive(Clone, Copy, Debug)]
pub(super) struct Number(pub u64);

impl Serialize for Number {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
impl<'de> Deserialize<'de> for Number {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Digits;
        impl de::Visitor<'_> for Digits {
            type Value = Number;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("canonical unsigned decimal string")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Number, E> {
                if !(1..=20).contains(&s.len())
                    || (s.len() > 1 && s.starts_with('0'))
                    || !s.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(E::custom("non-canonical integer"));
                }
                s.parse().map(Number).map_err(E::custom)
            }
        }
        d.deserialize_str(Digits)
    }
}

// Optional means omitted. An explicit null cannot stand for a ledger value.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Stream {
    schema: String,
    pub source: String,
    pub source_id: String,
    clock_domain: String,
    frequency_hz: Number,
    pub pid: NonZeroU32,
    pub target_creation_filetime: Number,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub events_dropped: Option<Number>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub samples_dropped: Option<Number>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub count: Option<Number>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub sample_count: Option<Number>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub rate_limited: Option<bool>,
}

impl Stream {
    pub fn parse(data: &[u8], binding: Option<&ClockBinding>) -> io::Result<Self> {
        let stream: Self =
            object(data).ok_or_else(|| input_error("invalid runtime stream header on line 1"))?;
        if stream.schema != SCHEMA {
            return Err(input_error("unsupported runtime event schema on line 1"));
        }
        let label = |s: &str| {
            (1..=64).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        };
        if !label(&stream.source)
            || !label(&stream.source_id)
            || stream.target_creation_filetime.0 == 0
        {
            return Err(input_error("invalid source or instance on line 1"));
        }
        if !(1..=110).contains(&stream.clock_domain.len())
            || !stream
                .clock_domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":-".contains(&b))
            || !(1..=10_000_000_000).contains(&stream.frequency_hz.0)
            || binding.is_some_and(|c| {
                c.domain != stream.clock_domain
                    || c.frequency_hz != stream.frequency_hz.0.to_string()
            })
        {
            return Err(input_error("invalid or conflicting stream clock on line 1"));
        }
        if [
            stream.events_dropped,
            stream.samples_dropped,
            stream.count,
            stream.sample_count,
        ]
        .into_iter()
        .flatten()
        .any(|n| n.0 > MAX_COUNT)
            || stream
                .sample_count
                .is_some_and(|sample| stream.count.is_none_or(|total| sample.0 > total.0))
        {
            return Err(input_error("invalid stream totals on line 1"));
        }
        Ok(stream)
    }
}

// serde's struct deserializer also accepts positional arrays. The wire contract
// only accepts named fields, including for nested messages.
pub(super) fn object<'a, T: Deserialize<'a>>(data: &'a [u8]) -> Option<T> {
    if data.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    serde_json::from_slice(data).ok()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Event {
    pub seq: Number,
    pub qpc: Number,
    pub tid: NonZeroU32,
    pub event_id: u32,
}
pub(super) fn event(data: &[u8]) -> Option<Event> {
    object::<Event>(data)?.validated()
}
impl Event {
    pub(super) fn validated(self) -> Option<Self> {
        (self.seq.0 != 0 && self.qpc.0 <= i64::MAX as u64).then_some(self)
    }

    pub(super) fn project(self) -> (Timing, NonZeroU32) {
        let e = self;
        // Never repeat the stream's PID and FILETIME in each stored entry.
        (
            Timing {
                seq: Decimal(e.seq.0),
                qpc: Some(Decimal(e.qpc.0)),
                relative_ms: None,
                pid: None,
                creation_filetime: None,
                event_id: Some(e.event_id),
            },
            e.tid,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn stream_contract_is_closed_and_counters_are_exact() {
        let header = json!({"schema":SCHEMA,"source":"fixture","source_id":"run-a",
            "clock_domain":"demo:qpc","frequency_hz":"10000000","pid":123,
            "target_creation_filetime":"133456789012345678"});
        let parse = |v: &serde_json::Value| Stream::parse(&serde_json::to_vec(v).unwrap(), None);
        let stream = parse(&header).unwrap();
        assert_eq!(serde_json::to_value(stream).unwrap(), header);
        for (name, bad) in [
            ("pid", json!(0)),
            ("target_creation_filetime", json!("0")),
            ("target_creation_filetime", json!("18446744073709551616")),
            ("events_dropped", json!("9007199254740992")),
            ("count", json!("-1")),
            ("samples_dropped", json!(null)),
            ("sample_count", json!("1")),
            ("rate_limited", json!("false")),
            ("clock_domain", json!("")),
            ("frequency_hz", json!("10000000001")),
            ("source", json!("not a label")),
            ("other", json!(7)),
            ("source_id", json!("x".repeat(65))),
        ] {
            let mut v = header.clone();
            v[name] = bad;
            assert!(parse(&v).is_err(), "{name}");
        }
        let mut inconsistent = header;
        inconsistent["sample_count"] = json!("4");
        inconsistent["count"] = json!("3");
        assert!(parse(&inconsistent).is_err());
    }

    #[test]
    fn named_rows_keep_wide_ticks_and_reject_ambiguous_encodings() {
        let row = event(
            br#"{"seq":"18446744073709551615","qpc":"9007199254740993","tid":7,"event_id":0}"#,
        )
        .unwrap();
        assert_eq!(row.seq.0, u64::MAX);
        assert_eq!(row.qpc.0, 9_007_199_254_740_993);
        assert_eq!(row.tid.get(), 7);
        for bad in [
            r#"["1","1",7,3]"#,
            r#"{"seq":1,"qpc":"3","tid":7,"event_id":9}"#,
            r#"{"seq":"0","qpc":"3","tid":7,"event_id":9}"#,
            r#"{"seq":"01","qpc":"3","tid":7,"event_id":9}"#,
            r#"{"seq":"1","qpc":"9223372036854775808","tid":7,"event_id":9}"#,
            r#"{"seq":"1","qpc":"3","tid":0,"event_id":9}"#,
            r#"{"seq":"1","qpc":"3","tid":7,"event_id":9,"pid":1}"#,
        ] {
            assert!(event(bad.as_bytes()).is_none());
        }
    }
}
