//! Lifecycle of one connection. A paused observation owns no ETW logger or waiting worker.
use super::*;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

struct Session {
    root: PathBuf,
    id: String,
    request: TargetRecordRequest,
    state: Mutex<State>,
}

impl Session {
    fn run(&self) -> io::Result<Segment> {
        // Repeat preflight and Selection::pin (PID + creation FILETIME) on every restart.
        if lock(&self.state)?.segment_index > 0 {
            startup::capture_preflight()?;
        }
        let mut capture = target::capture_controlled(self.request.capture.clone(), |window| {
            lock(&self.state)?.publish_ready(window)
        })?;
        let (start, stop) = capture.coverage_qpc;
        let (ready, cut) = {
            let mut state = lock(&self.state)?;
            let ready = state
                .ready_qpc
                .ok_or_else(|| io::Error::other("missing ready tick"))?;
            state.stop_qpc = Some(stop);
            state.phase = Phase::Sealing;
            let markers: Vec<_> = state
                .markers
                .iter()
                .filter(|m| m.segment_index == state.segment_index)
                .collect();
            capture.receipt["observation"] = json!({
                "schema_version": 1,
                "observation_id": self.id,
                "segment_index": state.segment_index,
                "ready_qpc": ready.to_string(),
                "stop_qpc": stop.to_string(),
                "cut": state.cut,
                "marker_origin": "caller_rpc_qpc",
                "markers": markers,
            });
            (ready, state.cut)
        };
        let coverage_complete = capture.coverage_complete;
        let seal = evidence::seal_target_capture(&self.root, self.request.backend, capture)?;
        Ok(Segment {
            capture_id: seal["capture_id"]
                .as_str()
                .ok_or_else(|| io::Error::other("missing capture ID"))?
                .to_owned(),
            ready_qpc: ready.to_string(),
            start_qpc: start.to_string(),
            stop_qpc: stop.to_string(),
            cut,
            coverage_complete,
        })
    }

    fn spawn(self: &Arc<Self>) -> io::Result<JoinHandle<()>> {
        let session = Arc::clone(self);
        thread::Builder::new()
            .name("tracescalpel-observation".into())
            .spawn(move || {
                let result = session.run();
                if let Ok(mut state) = lock(&session.state) {
                    state.finish(result);
                    state.publish(&session.root, &session.id);
                }
            })
    }

    fn interrupt(&self, cut: Cut) -> io::Result<Value> {
        let mut state = lock(&self.state)?;
        state.interrupt(cut)?;
        if state.phase == Phase::Paused && cut != Cut::Pause {
            state.phase = if cut == Cut::Closed {
                Phase::Closed
            } else {
                Phase::Sealed
            };
            state.publish(&self.root, &self.id);
        }
        Ok(state.status(&self.id))
    }
}

struct Worker {
    session: Arc<Session>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    fn join(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[derive(Default)]
pub(crate) struct Observations {
    current: Option<Worker>,
}

impl Observations {
    pub(crate) fn is_active(&self) -> bool {
        self.current.as_ref().is_some_and(|w| {
            lock(&w.session.state).map_or_else(
                |_| w.thread.as_ref().is_some_and(|t| !t.is_finished()),
                |s| !s.phase.terminal(),
            )
        })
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
        if let Some(previous) = &mut self.current {
            previous.join();
        }
        startup::capture_preflight()?;
        let session = Arc::new(Session {
            root: startup::evidence_directory()?,
            id: format!("observation-{}-{}", std::process::id(), timebase::qpc()?),
            state: Mutex::new(State::new()),
            request,
        });
        let reply = lock(&session.state)?.status(&session.id);
        let thread = Some(session.spawn()?);
        self.current = Some(Worker { session, thread });
        Ok(reply)
    }

    fn worker(&self, id: &str) -> io::Result<&Worker> {
        self.current
            .as_ref()
            .filter(|w| w.session.id == id)
            .ok_or_else(|| input_error("unknown observation ID for this connection"))
    }

    pub(crate) fn status(&self, request: SessionRequest) -> io::Result<Value> {
        let worker = self.worker(&request.observation_id)?;
        let session = &worker.session;
        let mut state = lock(&session.state)?;
        state.refresh_deadline(timebase::qpc()?);
        if worker.thread.as_ref().is_some_and(JoinHandle::is_finished)
            && !state.phase.terminal()
            && state.phase != Phase::Paused
        {
            state.finish(Err(io::Error::other(
                "observation worker exited unexpectedly",
            )));
            state.publish(&session.root, &session.id);
        }
        Ok(state.status(&session.id))
    }

    pub(crate) fn mark(&self, request: MarkRequest) -> io::Result<Value> {
        lock(&self.worker(&request.observation_id)?.session.state)?.mark(request)
    }

    pub(crate) fn pause(&mut self, request: SessionRequest) -> io::Result<Value> {
        self.worker(&request.observation_id)?
            .session
            .interrupt(Cut::Pause)
    }

    pub(crate) fn resume(&mut self, request: SessionRequest) -> io::Result<Value> {
        let worker = self
            .current
            .as_mut()
            .filter(|w| w.session.id == request.observation_id)
            .ok_or_else(|| input_error("unknown observation ID for this connection"))?;
        let reply = {
            let mut state = lock(&worker.session.state)?;
            state.resume()?;
            state.status(&worker.session.id)
        };
        worker.join();
        match worker.session.spawn() {
            Ok(thread) => {
                worker.thread = Some(thread);
                Ok(reply)
            }
            Err(error) => {
                let session = &worker.session;
                let mut state = lock(&session.state)?;
                state.finish(Err(error));
                state.publish(&session.root, &session.id);
                Ok(state.status(&session.id))
            }
        }
    }

    pub(crate) fn stop(&self, request: SessionRequest) -> io::Result<Value> {
        self.worker(&request.observation_id)?
            .session
            .interrupt(Cut::Stop)
    }
}

impl Drop for Observations {
    fn drop(&mut self) {
        if let Some(mut worker) = self.current.take() {
            let _ = worker.session.interrupt(Cut::Closed);
            worker.join();
        }
    }
}
