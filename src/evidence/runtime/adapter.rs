//! Compiled, data-only plugins. No executable paths, script evaluation or live sessions.
use super::{Deserialize, Serialize, Value, input_error, io, json};
use serde::de::{self, Deserializer, Visitor};
use std::fmt;

type Decode = fn(&[u8], usize) -> io::Result<(Timing, Option<super::legacy::Observation>)>;
pub(super) struct RuntimeProbeAdapter {
    pub id: &'static str,
    pub decode: Decode,
    pub wall_time: bool,
    description: &'static str,
}

pub(super) const REGISTRY: &[RuntimeProbeAdapter] = &[
    RuntimeProbeAdapter {
        id: "frida.timing.v1",
        decode: |line, _| frida_timing(line).map(|t| (t, None)),
        wall_time: false,
        description: "Offline JSONL timing projection or saved send envelopes with timing-only payloads",
    },
    RuntimeProbeAdapter {
        id: "frida.diagnostics.v1",
        decode: super::legacy::decode,
        wall_time: true,
        description: "Saved diagnostic events, cumulative snapshots, readiness and health. UTC estimates only.",
    },
];

impl RuntimeProbeAdapter {
    pub fn contract(&self) -> Value {
        json!({"id":self.id,"role":"observation","format":"jsonl","version":1,
            "description":self.description,"clock":if self.wall_time {"estimated_utc_ms"}else{"event_qpc"},"live":false,"requires_elevation":false})
    }
}

// Raw JSON and decimal strings are both common in diagnostic exports. Never round via f64.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(transparent)]
pub(super) struct Decimal(pub u64);

impl<'de> Deserialize<'de> for Decimal {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Digits;
        impl Visitor<'_> for Digits {
            type Value = Decimal;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("unsigned decimal integer")
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Decimal, E> {
                Ok(Decimal(value))
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Decimal, E> {
                if s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(E::custom("invalid integer"));
                }
                s.parse().map(Decimal).map_err(E::custom)
            }
        }
        d.deserialize_any(Digits)
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Timing {
    #[serde(alias = "sequence")]
    pub seq: Decimal,
    #[serde(alias = "qpc_ticks", skip_serializing_if = "Option::is_none")]
    pub qpc: Option<Decimal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relative_ms: Option<Decimal>,
    #[serde(alias = "process_id", skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(
        alias = "process_creation_filetime",
        skip_serializing_if = "Option::is_none"
    )]
    pub creation_filetime: Option<Decimal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendEnvelope<'a> {
    #[serde(rename = "type")]
    message_type: String,
    #[serde(borrow)]
    payload: &'a serde_json::value::RawValue,
}

fn frida_timing(line: &[u8]) -> io::Result<Timing> {
    let object = |bytes: &[u8]| bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{');
    if !object(line) {
        return Err(input_error("expected JSON object"));
    }
    let timing = if let Ok(envelope) = serde_json::from_slice::<SendEnvelope>(line) {
        if envelope.message_type != "send" {
            return Err(input_error("expected a timing send envelope"));
        }
        if !object(envelope.payload.get().as_bytes()) {
            return Err(input_error("expected timing object"));
        }
        serde_json::from_str::<Timing>(envelope.payload.get())
            .map_err(|_| input_error("expected timing metadata only"))?
    } else {
        serde_json::from_slice::<Timing>(line)
            .map_err(|_| input_error("expected timing metadata only"))?
    };
    if timing.qpc.is_some_and(|tick| tick.0 > i64::MAX as u64)
        || timing.pid == Some(0)
        || timing
            .creation_filetime
            .is_some_and(|v| v.0 == 0 || timing.pid.is_none())
    {
        return Err(input_error("invalid event clock or process instance"));
    }
    Ok(timing)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strictly_project_timing() {
        let row=frida_timing(br#"{"type":"send","payload":{"sequence":"18446744073709551615","qpc_ticks":9007199254740993}}"#).unwrap();
        assert_eq!(row.seq.0, u64::MAX);
        assert_eq!(row.qpc.unwrap().0, 9007199254740993);
        for bad in [
            r#"[1,null,null,null,null,null]"#,
            r#"{"type":"send","payload":[1,null,null,null,null,null]}"#,
            r#"{"seq":1,"seq":2}"#,
            r#"{"seq":1,"sequence":"2"}"#,
            r#"{"seq":1,"qpc":"-1"}"#,
            r#"{"seq":1,"qpc":1.2}"#,
            r#"{"seq":1,"qpc":"9223372036854775808"}"#,
            r#"{"seq":1,"creation_filetime":"1"}"#,
            r#"{"seq":1,"message":"not retained"}"#,
            r#"{"type":"error","payload":{"seq":1}}"#,
            r#"{"type":"send","payload":{"seq":1,"body":"not retained"}}"#,
            r#"{"type":"send","payload":[{"seq":1}]}"#,
        ] {
            assert!(frida_timing(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
