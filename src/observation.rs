//! One bounded observation worker per stdio connection.

use crate::etw::live_survey::target;
use crate::evidence::{self, TargetRecordRequest};
use crate::{startup, timebase};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

mod worker;
pub(crate) use worker::Observations;
#[cfg(test)]
mod tests;

pub(crate) const MAX_SEGMENTS: usize = 8;
pub(crate) const MAX_MARKERS: usize = 64;
const MAX_MARKER_ID_BYTES: usize = 64;
const MAX_LABEL_BYTES: usize = 128;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SessionRequest {
    observation_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MarkRequest {
    observation_id: String,
    marker_id: String,
    label: Option<String>,
}

#[derive(Serialize)]
struct Marker {
    segment_index: usize,
    marker_id: String,
    label: Option<String>,
    qpc: String,
}

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Starting,
    Recording,
    Pausing,
    Paused,
    Draining,
    Sealing,
    Sealed,
    Closed,
    Failed,
}

impl Phase {
    fn terminal(self) -> bool {
        matches!(self, Self::Sealed | Self::Failed | Self::Closed)
    }
}

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Cut {
    Deadline,
    Pause,
    Stop,
    Closed,
}

#[derive(Serialize)]
struct Segment {
    capture_id: String,
    start_qpc: String,
    ready_qpc: String,
    stop_qpc: String,
    coverage_complete: bool,
    cut: Cut,
}

struct State {
    phase: Phase,
    window: Option<target::ActiveWindow>,
    ready_qpc: Option<i64>,
    stop_qpc: Option<i64>,
    cut: Cut,
    segmented: bool,
    segments: Vec<Segment>,
    segment_index: usize,
    session_id: Option<String>,
    markers: Vec<Marker>,
    failure: Option<Value>,
}

impl State {
    fn new() -> Self {
        Self {
            phase: Phase::Starting,
            window: None,
            ready_qpc: None,
            stop_qpc: None,
            cut: Cut::Deadline,
            segmented: false,
            segments: Vec::new(),
            segment_index: 0,
            session_id: None,
            markers: Vec::with_capacity(MAX_MARKERS),
            failure: None,
        }
    }

    fn refresh_deadline(&mut self, tick: i64) {
        if self.phase == Phase::Recording
            && let Some(window) = &self.window
            && tick >= window.end_qpc
        {
            self.stop_qpc = Some(window.end_qpc);
            self.phase = Phase::Draining;
        }
    }

    fn publish_ready(&mut self, window: target::ActiveWindow) -> io::Result<()> {
        if self.cut == Cut::Closed {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "observation client closed during startup",
            ));
        }
        let tick = timebase::qpc()?;
        if !(window.start_qpc..window.end_qpc).contains(&tick) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "observation window elapsed before ready",
            ));
        }
        self.ready_qpc = Some(tick);
        self.window = Some(window);
        self.phase = Phase::Recording;
        Ok(())
    }

    fn resume(&mut self) -> io::Result<()> {
        if self.phase != Phase::Paused || self.segments.len() >= MAX_SEGMENTS {
            return Err(input_error(
                "resume requires a paused observation with segment capacity",
            ));
        }
        self.phase = Phase::Starting;
        self.segment_index = self.segments.len();
        self.cut = Cut::Deadline;
        self.window = None;
        self.ready_qpc = None;
        self.stop_qpc = None;
        Ok(())
    }

    fn interrupt(&mut self, cut: Cut) -> io::Result<()> {
        if cut == Cut::Closed && !self.phase.terminal() {
            // An EOF can race startup. The ready callback checks this latch.
            self.cut = cut;
        }
        if self.phase == Phase::Recording {
            let tick = timebase::qpc()?;
            self.refresh_deadline(tick);
            if self.phase == Phase::Recording {
                let window = self
                    .window
                    .as_ref()
                    .ok_or_else(|| io::Error::other("recording window is unavailable"))?;
                self.stop_qpc = Some(window.stop_at(tick)?);
                self.cut = cut;
                self.phase = if cut == Cut::Pause {
                    self.segmented = true;
                    Phase::Pausing
                } else {
                    Phase::Draining
                };
                return Ok(());
            }
        }
        match cut {
            Cut::Pause if self.cut != Cut::Pause || self.phase.terminal() => {
                Err(input_error("pause requires an active recording"))
            }
            Cut::Stop if self.phase == Phase::Starting => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "observation is still starting",
            )),
            Cut::Stop if self.cut == Cut::Pause && !self.phase.terminal() => {
                self.cut = cut;
                if self.phase == Phase::Pausing {
                    self.phase = Phase::Draining;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn fail(&mut self, error: &io::Error, message: &str) {
        let failure = crate::live_capture_error_response(Value::Null, error, message);
        self.failure = Some(failure["error"].clone());
        self.phase = Phase::Failed;
    }

    fn publish(&mut self, root: &Path, id: &str) {
        if !self.segmented || self.segments.is_empty() {
            return;
        }
        let phase = match self.phase {
            Phase::Paused => "paused",
            Phase::Sealed => "sealed",
            Phase::Failed => "failed",
            Phase::Closed => "closed",
            _ => return,
        };
        let ids: Vec<_> = self.segments.iter().map(|s| s.capture_id.clone()).collect();
        match evidence::session::publish(root, id, &ids, phase) {
            Ok(snapshot) => self.session_id = Some(snapshot),
            Err(error) if let Some(failure) = &mut self.failure => {
                failure["publication_error"] = json!(error.to_string());
            }
            Err(error) => self.fail(&error, "Observation snapshot publication failed"),
        }
    }

    fn finish(&mut self, result: io::Result<Segment>) {
        match result {
            Ok(segment) => {
                self.segments.push(segment);
                self.phase = match self.cut {
                    Cut::Pause => Phase::Paused,
                    Cut::Closed => Phase::Closed,
                    Cut::Deadline | Cut::Stop => Phase::Sealed,
                };
            }
            Err(error) => {
                self.fail(&error, "Observation capture failed");
                if self.cut == Cut::Closed {
                    self.phase = Phase::Closed;
                }
            }
        }
    }

    // A restarted logger can retain rows before ready. Those rows remain
    // queryable by capture_id but cannot fill a gap in the ready-only session.
    fn gaps(&self) -> Vec<Value> {
        let mut gaps = Vec::new();
        for (index, segment) in self.segments.iter().enumerate() {
            let next = self
                .segments
                .get(index + 1)
                .map(|s| s.ready_qpc.clone())
                .or_else(|| {
                    self.ready_qpc
                        .filter(|_| self.segment_index == index + 1 && self.phase != Phase::Failed)
                        .map(|tick| tick.to_string())
                });
            let reason = match (next.is_some(), self.phase) {
                (true, _) => "pause_until_ready",
                (_, Phase::Sealed) => continue,
                (_, Phase::Failed) => "failed",
                (_, Phase::Closed) => "closed",
                _ => "paused",
            };
            gaps.push(json!({"start_qpc":segment.stop_qpc,"end_qpc":next,"reason":reason}));
        }
        gaps
    }

    fn status(&self, id: &str) -> Value {
        let current = self.segments.get(self.segment_index);
        json!({
            "observation_id": id,
            "session_id": self.session_id,
            "segment_index": self.segment_index,
            "segments": self.segments,
            "gaps": self.gaps(),
            "state": self.phase,
            "ready_qpc": self.ready_qpc.map(|tick| tick.to_string()),
            "window": self.window.as_ref().map(|window| json!({
                "start_qpc": window.start_qpc.to_string(),
                "deadline_qpc": window.end_qpc.to_string(),
                "frequency_hz": window.frequency_hz.to_string(),
                "effective_enable_flags": window.effective_enable_flags,
            })),
            "stop_qpc": self.stop_qpc.map(|tick| tick.to_string()),
            "marker_count": self.markers.len(),
            "capture_id": current.map(|s| &s.capture_id),
            "coverage_complete": current.map(|s| s.coverage_complete),
            "failure": self.failure,
        })
    }

    fn mark(&mut self, request: MarkRequest) -> io::Result<Value> {
        if request.marker_id.is_empty()
            || request.marker_id.len() > MAX_MARKER_ID_BYTES
            || !request
                .marker_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
            || request.label.as_ref().is_some_and(|label| {
                label.len() > MAX_LABEL_BYTES || label.chars().any(char::is_control)
            })
        {
            return Err(input_error("invalid observation marker ID or label"));
        }
        if let Some(marker) = self
            .markers
            .iter()
            .find(|marker| marker.marker_id == request.marker_id)
        {
            if marker.label != request.label {
                return Err(input_error(
                    "marker ID is already bound to a different label",
                ));
            }
            return Ok(self.marker_reply(&request.observation_id, marker));
        }
        let tick = timebase::qpc()?;
        self.refresh_deadline(tick);
        if self.phase != Phase::Recording {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "new observation markers require a ready recording window",
            ));
        }
        if self.markers.len() == MAX_MARKERS {
            return Err(io::Error::other("observation marker capacity reached"));
        }
        let marker = Marker {
            segment_index: self.segment_index,
            marker_id: request.marker_id,
            label: request.label,
            qpc: tick.to_string(),
        };
        let reply = self.marker_reply(&request.observation_id, &marker);
        self.markers.push(marker);
        Ok(reply)
    }

    fn marker_reply(&self, id: &str, marker: &Marker) -> Value {
        let persistence = if marker.segment_index < self.segments.len() {
            "sealed"
        } else if self.phase.terminal() {
            "unsealed"
        } else {
            "pending_seal"
        };
        json!({
            "observation_id": id,
            "marker": marker,
            "persistence": persistence,
        })
    }
}

fn input_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn lock(state: &Mutex<State>) -> io::Result<MutexGuard<'_, State>> {
    state
        .lock()
        .map_err(|_| io::Error::other("observation state unavailable"))
}
