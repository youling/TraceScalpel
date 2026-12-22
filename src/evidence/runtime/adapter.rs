//! Compiled, data-only plugins. No executable paths, script evaluation or live sessions.
use super::{Deserialize, Serialize, Value, input_error, io, json};
use serde::de::{self, Deserializer, Visitor};
use std::fmt;

use super::stream;
use super::{
    DEFAULT_TOLERANCE, Diagnostics, Import, MAX_TOLERANCE, Manifest, clock,
    observation::Observation,
};
use std::num::NonZeroU32;

pub(super) type EventDecoder = fn(&[u8]) -> Option<stream::Event>;
#[derive(Clone, Copy)]
enum Decoder {
    Timing,
    Diagnostics,
    Events(&'static str, EventDecoder),
}
pub(super) struct Decoded {
    pub timing: Timing,
    pub diagnostic: Option<Box<Observation>>,
    pub tid: Option<NonZeroU32>,
}

pub(super) struct RuntimeProbeAdapter {
    pub id: &'static str,
    decode: Decoder,
    description: &'static str,
}

pub(super) const REGISTRY: &[RuntimeProbeAdapter] = &[
    RuntimeProbeAdapter {
        id: "frida.timing.v1",
        decode: Decoder::Timing,
        description: "Offline JSONL timing projection or saved send envelopes with timing-only payloads",
    },
    RuntimeProbeAdapter {
        id: "frida.diagnostics.v1",
        decode: Decoder::Diagnostics,
        description: "Saved diagnostic events, cumulative snapshots, readiness and health. UTC estimates only.",
    },
    RuntimeProbeAdapter {
        id: "runtime.events.v1",
        decode: Decoder::Events("event", stream::event),
        description: "Versioned stream header and strict event metadata",
    },
    RuntimeProbeAdapter {
        id: "frida.events.v1",
        decode: Decoder::Events("envelope", super::frida::event),
        description: "Versioned stream header and saved send envelopes containing event metadata",
    },
];

impl RuntimeProbeAdapter {
    pub fn event_decoder(&self) -> Option<EventDecoder> {
        match self.decode {
            Decoder::Events(_, parse) => Some(parse),
            _ => None,
        }
    }

    pub fn contract(&self) -> Value {
        let wall_time = matches!(self.decode, Decoder::Diagnostics);
        let mut info = json!({"id":self.id,"role":"observation","format":"jsonl","version":1,
            "description":self.description,"clock":if wall_time {"estimated_utc_ms"}else{"event_qpc"},"live":false,"requires_elevation":false});
        if wall_time {
            info["options"] = json!({"same_host_timestamp_tolerance_ms":super::DEFAULT_TOLERANCE,
                "unattested_timestamp_tolerance_ms":0,"anchor_tolerance_ms":super::DEFAULT_TOLERANCE,
                "max_tolerance_ms":super::MAX_TOLERANCE,"normalization":"outer-wins"});
        }
        if let Decoder::Events(framing, _) = self.decode {
            info["stream"] = json!({"schema":stream::SCHEMA,"row_definition":framing,"header_line":1,"first_event_line":2,
              "schema_file":"schemas/runtime-event.v1.schema.json","clock_binding":"request","totals":"header"});
        }
        info
    }
}

// Per-request state belongs to the selected decoder. Listing the registry
// cannot open a capture or initialize an unused clock model.
pub(super) struct Bound {
    decode: Decoder,
    tolerance: u32,
    pub clock_state: &'static str,
    pub calibration: Option<clock::Calibration>,
    pub diagnostics: Option<Diagnostics>,
}
pub(super) fn bind(request: &Import, base: &Manifest) -> io::Result<Bound> {
    let plugin = lookup(&request.adapter)?;
    let mut bound = Bound {
        decode: plugin.decode,
        tolerance: 0,
        clock_state: "missing_binding",
        calibration: None,
        diagnostics: None,
    };
    if matches!(plugin.decode, Decoder::Diagnostics) {
        let tolerance = request
            .timestamp_tolerance_ms
            .unwrap_or(if request.same_host {
                DEFAULT_TOLERANCE
            } else {
                0
            });
        let anchor = request.anchor_tolerance_ms.unwrap_or(DEFAULT_TOLERANCE);
        if request.clock.is_some() || tolerance > MAX_TOLERANCE || anchor > MAX_TOLERANCE {
            return Err(input_error("invalid diagnostic clock or tolerance"));
        }
        let calibration = clock::Calibration::new(base, request.same_host, anchor);
        bound.clock_state = calibration.state();
        bound.calibration = Some(calibration);
        bound.tolerance = tolerance;
        bound.diagnostics = Some(Diagnostics::new(tolerance));
    } else {
        if request.same_host
            || request.single_json
            || request.timestamp_tolerance_ms.is_some()
            || request.anchor_tolerance_ms.is_some()
        {
            return Err(input_error("diagnostic options require a UTC adapter"));
        }
        if bound.has_header() && request.reported_drops.is_some() {
            return Err(input_error("stream loss totals belong only in the header"));
        }
        bound.clock_state = clock::classify(request.clock.as_ref(), base)?;
    }
    Ok(bound)
}
pub(super) fn lookup(id: &str) -> io::Result<&'static RuntimeProbeAdapter> {
    REGISTRY
        .iter()
        .find(|p| p.id == id)
        .ok_or_else(|| input_error("unknown runtime adapter"))
}

pub(super) fn decode_event(
    parse: EventDecoder,
    data: &[u8],
    line: usize,
) -> io::Result<stream::Event> {
    parse(data).ok_or_else(|| invalid_metadata(line))
}

fn invalid_metadata(line: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("invalid timing metadata on line {line}"),
    )
}

impl Bound {
    pub fn has_header(&self) -> bool {
        matches!(self.decode, Decoder::Events(..))
    }
    pub fn decode(&self, data: &[u8], line: usize) -> io::Result<Decoded> {
        let invalid = || invalid_metadata(line);
        match self.decode {
            Decoder::Timing => Ok(Decoded {
                timing: frida_timing(data).map_err(|_| invalid())?,
                diagnostic: None,
                tid: None,
            }),
            Decoder::Diagnostics => {
                let (timing, diagnostic) = super::legacy::decode(data, line, self.tolerance)
                    .map_err(|err| {
                        if err
                            .get_ref()
                            .is_some_and(|e| e.is::<super::observation::Conflict>())
                        {
                            err
                        } else {
                            invalid()
                        }
                    })?;
                Ok(Decoded {
                    timing,
                    diagnostic,
                    tid: None,
                })
            }
            Decoder::Events(_, parse) => {
                let (timing, tid) = decode_event(parse, data, line)?.project();
                Ok(Decoded {
                    timing,
                    diagnostic: None,
                    tid: Some(tid),
                })
            }
        }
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
    let timing = if let Ok(timing) = serde_json::from_slice::<Timing>(line) {
        timing
    } else {
        let envelope = serde_json::from_slice::<SendEnvelope>(line)
            .map_err(|_| input_error("expected timing metadata only"))?;
        if envelope.message_type != "send" {
            return Err(input_error("expected a timing send envelope"));
        }
        if !object(envelope.payload.get().as_bytes()) {
            return Err(input_error("expected timing object"));
        }
        serde_json::from_str::<Timing>(envelope.payload.get())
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
