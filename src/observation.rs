//! One bounded observation worker per stdio connection.

use crate::etw::live_survey::target;
use crate::evidence::{self, TargetRecordRequest};
use crate::storage::Backend;
use crate::{startup, timebase};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};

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
    marker_id: String,
    label: Option<String>,
    qpc: String,
}

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Starting,
    Recording,
    Draining,
    Sealing,
    Sealed,
    Failed,
}

impl Phase {
    fn terminal(self) -> bool {
        matches!(self, Self::Sealed | Self::Failed)
    }
}

struct State {
    phase: Phase,
    window: Option<target::ActiveWindow>,
    ready_qpc: Option<i64>,
    stop_qpc: Option<i64>,
    closed: bool,
    markers: Vec<Marker>,
    seal: Option<Value>,
    failure: Option<Value>,
}

impl State {
    fn new() -> Self {
        Self {
            phase: Phase::Starting,
            window: None,
            ready_qpc: None,
            stop_qpc: None,
            closed: false,
            markers: Vec::with_capacity(MAX_MARKERS),
            seal: None,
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
        if self.closed {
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

    fn stop(&mut self) -> io::Result<()> {
        let tick = timebase::qpc()?;
        self.refresh_deadline(tick);
        if self.phase == Phase::Starting {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "observation is still starting",
            ));
        }
        if self.phase == Phase::Recording {
            let window = self
                .window
                .as_ref()
                .ok_or_else(|| io::Error::other("recording window is unavailable"))?;
            self.stop_qpc = Some(window.stop_at(tick)?);
            self.phase = Phase::Draining;
        }
        Ok(())
    }

    fn status(&self, id: &str) -> Value {
        json!({
            "observation_id": id,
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
            "capture_id": self.seal.as_ref().and_then(|seal| seal.get("capture_id")),
            "coverage_complete": self.seal.as_ref().and_then(|seal| seal.get("coverage_complete")),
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
            marker_id: request.marker_id,
            label: request.label,
            qpc: tick.to_string(),
        };
        let reply = self.marker_reply(&request.observation_id, &marker);
        self.markers.push(marker);
        Ok(reply)
    }

    fn marker_reply(&self, id: &str, marker: &Marker) -> Value {
        let persistence = match self.phase {
            Phase::Sealed => "sealed",
            Phase::Failed => "unsealed",
            _ => "pending_seal",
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

fn run(
    root: PathBuf,
    backend: Backend,
    request: target::Request,
    id: &str,
    state: &Mutex<State>,
) -> io::Result<Value> {
    let mut captured =
        target::capture_controlled(request, |window| lock(state)?.publish_ready(window))?;
    {
        let mut current = lock(state)?;
        current.stop_qpc = Some(captured.coverage_qpc.1);
        current.phase = Phase::Sealing;
        captured.receipt["observation"] = json!({
            "schema_version": 1,
            "observation_id": id,
            "ready_qpc": current.ready_qpc.map(|tick| tick.to_string()),
            "stop_qpc": captured.coverage_qpc.1.to_string(),
            "marker_origin": "caller_rpc_qpc",
            "markers": current.markers,
        });
    }
    evidence::seal_target_capture(&root, backend, captured)
}

struct Worker {
    id: String,
    state: Arc<Mutex<State>>,
    thread: JoinHandle<()>,
}

#[derive(Default)]
pub(crate) struct Observations {
    current: Option<Worker>,
}

impl Observations {
    pub(crate) fn is_active(&self) -> bool {
        self.current
            .as_ref()
            .is_some_and(|worker| !worker.thread.is_finished())
    }

    pub(crate) fn start(&mut self, request: TargetRecordRequest) -> io::Result<Value> {
        request.capture.validate()?;
        if !startup::token_elevated()? {
            return Ok(json!({"state": "needs_elevation"}));
        }
        if self.is_active() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "another observation owns this connection",
            ));
        }
        startup::capture_preflight()?;
        let root = startup::evidence_directory()?;
        let id = format!("observation-{}-{}", std::process::id(), timebase::qpc()?);
        let state = Arc::new(Mutex::new(State::new()));
        let reply = lock(&state)?.status(&id);
        let worker_state = Arc::clone(&state);
        let worker_id = id.clone();
        let thread = thread::Builder::new()
            .name("tracescalpel-observation".into())
            .spawn(move || {
                let result = run(
                    root,
                    request.backend,
                    request.capture,
                    &worker_id,
                    &worker_state,
                );
                if let Ok(mut current) = lock(&worker_state) {
                    match result {
                        Ok(seal) => {
                            current.seal = Some(seal);
                            current.phase = Phase::Sealed;
                        }
                        Err(error) => {
                            let failure = crate::live_capture_error_response(
                                Value::Null,
                                &error,
                                "Observation capture failed",
                            );
                            current.failure = Some(failure["error"].clone());
                            current.phase = Phase::Failed;
                        }
                    }
                }
            })?;
        self.current = Some(Worker { id, state, thread });
        Ok(reply)
    }

    fn worker(&self, id: &str) -> io::Result<&Worker> {
        self.current
            .as_ref()
            .filter(|worker| worker.id == id)
            .ok_or_else(|| input_error("unknown observation ID for this connection"))
    }

    pub(crate) fn status(&self, request: SessionRequest) -> io::Result<Value> {
        let worker = self.worker(&request.observation_id)?;
        let mut state = lock(&worker.state)?;
        state.refresh_deadline(timebase::qpc()?);
        if worker.thread.is_finished() && !state.phase.terminal() {
            state.phase = Phase::Failed;
            state.failure = Some(json!({"message": "observation worker exited unexpectedly"}));
        }
        Ok(state.status(&worker.id))
    }

    pub(crate) fn mark(&self, request: MarkRequest) -> io::Result<Value> {
        lock(&self.worker(&request.observation_id)?.state)?.mark(request)
    }

    pub(crate) fn stop(&self, request: SessionRequest) -> io::Result<Value> {
        let worker = self.worker(&request.observation_id)?;
        let mut state = lock(&worker.state)?;
        state.stop()?;
        Ok(state.status(&worker.id))
    }
}

impl Drop for Observations {
    fn drop(&mut self) {
        if let Some(worker) = self.current.take() {
            if let Ok(mut state) = lock(&worker.state) {
                state.closed = true;
                let _ = state.stop();
            }
            let _ = worker.thread.join();
        }
    }
}
