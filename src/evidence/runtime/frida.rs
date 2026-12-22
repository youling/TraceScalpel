//! Decode just the saved message framing. A borrowed tag and a map-only
//! payload let serde validate the shared event in a single pass.
use super::{
    adapter::Timing,
    stream::{self, Event},
};
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};
use std::{fmt, num::NonZeroU32};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    #[serde(rename = "type", borrow)]
    tag: std::borrow::Cow<'a, str>,
    #[serde(deserialize_with = "payload")]
    payload: Event,
}
fn payload<'de, D: Deserializer<'de>>(d: D) -> Result<Event, D::Error> {
    struct NamedFields;
    impl<'de> Visitor<'de> for NamedFields {
        type Value = Event;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("named event fields")
        }
        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Event, M::Error> {
            Event::deserialize(MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(NamedFields)
}

pub(super) fn event(data: &[u8]) -> Option<(Timing, NonZeroU32)> {
    let envelope: Envelope = stream::object(data)?;
    if envelope.tag != "send" {
        return None;
    }
    envelope.payload.project()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_typed_saved_metadata_is_accepted() {
        assert!(
            event(br#"{"type":"s\u0065nd","payload":{"seq":"1","qpc":"2","tid":3,"event_id":4}}"#)
                .is_some()
        );
        for invalid in [
            r#"{"type":"send","payload":["1","2",3,4]}"#,
            r#"["send",{"seq":"1","qpc":"2","tid":3,"event_id":4}]"#,
            r#"{"type":"send","payload":{"seq":"1","qpc":"2","tid":3,"event_id":4},"data":1}"#,
            r#"{"type":"error","payload":{"seq":"1","qpc":"2","tid":3,"event_id":4}}"#,
            r#"{"type":"send","payload":{"seq":"1","qpc":"2","tid":3,"tid":4,"event_id":4}}"#,
        ] {
            assert!(event(invalid.as_bytes()).is_none());
        }
    }
}
