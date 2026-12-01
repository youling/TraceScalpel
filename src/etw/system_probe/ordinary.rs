//! Opt-in diagnostic for manifest process-start delivery on an ordinary real-time logger.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::*;
use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_WMI_INSTANCE_NOT_FOUND};
use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING, EVENT_TRACE_REAL_TIME_MODE,
    PROCESS_TRACE_MODE_REAL_TIME,
};

const CAPTURE_LIMIT: Duration = Duration::from_secs(6);
const DELIVERY_LIMIT: Duration = Duration::from_secs(2);
const CLEANUP_LIMIT: Duration = Duration::from_secs(2);
const BUFFER_KIB: u32 = 64;
const BUFFER_COUNT: u32 = 8;

fn ordinary_properties(guid: GUID) -> TraceProperties {
    let mut p = TraceProperties::new(guid);
    p.properties.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING;
    p.properties.EnableFlags = 0;
    p.properties.MaximumFileSize = 0;
    p.properties.LogFileNameOffset = 0;
    p.properties.FlushTimer = 1;
    p.properties.BufferSize = BUFFER_KIB;
    p.properties.MinimumBuffers = BUFFER_COUNT;
    p.properties.MaximumBuffers = BUFFER_COUNT;
    p
}

struct Session {
    handle: CONTROLTRACE_HANDLE,
    guid: GUID,
    name: Vec<u16>,
    active: bool,
}

impl Session {
    fn start(guid: GUID, name: Vec<u16>) -> io::Result<Self> {
        let mut p = ordinary_properties(guid);
        let mut handle = CONTROLTRACE_HANDLE::default();
        // SAFETY: The terminated name and full properties allocation are valid for StartTraceW.
        win_status(unsafe { StartTraceW(&mut handle, name.as_ptr(), (&raw mut p).cast()) })?;
        Ok(Self {
            handle,
            guid,
            name,
            active: true,
        })
    }

    fn stop(&mut self) -> (u32, EVENT_TRACE_PROPERTIES) {
        let mut p = ordinary_properties(self.guid);
        // SAFETY: The handle and unique name belong to this successful StartTraceW.
        let code = unsafe {
            ControlTraceW(
                self.handle,
                self.name.as_ptr(),
                (&raw mut p).cast(),
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        // ERROR_MORE_DATA also confirms that ETW stopped this session.
        self.active = !matches!(
            code,
            ERROR_SUCCESS | ERROR_MORE_DATA | ERROR_WMI_INSTANCE_NOT_FOUND
        );
        (code, p.properties)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.active {
            let _ = self.stop();
        }
    }
}

struct Stop {
    watchdog: bool,
    qpc_before: Option<i64>,
    qpc_after: Option<i64>,
    code: u32,
    events_lost: u32,
    realtime_buffers_lost: u32,
    log_buffers_lost: u32,
    buffer_kib: u32,
    buffers: u32,
}

impl Stop {
    fn clean(&self) -> bool {
        !self.watchdog
            && self.code == ERROR_SUCCESS
            && self.qpc_before.is_some()
            && self.qpc_after.is_some()
            && self.events_lost == 0
            && self.realtime_buffers_lost == 0
            && self.log_buffers_lost == 0
            && (1..=BUFFER_KIB).contains(&self.buffer_kib)
            && (1..=BUFFER_COUNT).contains(&self.buffers)
    }

    fn report(&self) -> Value {
        let confirmed = self.code == ERROR_SUCCESS;
        json!({
            "watchdog_triggered": self.watchdog,
            "win32_status": self.code,
            "qpc_before": self.qpc_before.map(|tick| tick.to_string()),
            "qpc_after": self.qpc_after.map(|tick| tick.to_string()),
            "effective_buffer_kib": confirmed.then_some(self.buffer_kib),
            "effective_buffers": confirmed.then_some(self.buffers),
            "loss": confirmed.then(|| json!({
                "session_events": self.events_lost,
                "session_realtime_buffers": self.realtime_buffers_lost,
                "session_log_buffers": self.log_buffers_lost,
            })),
        })
    }
}

struct FixtureStart {
    pid: u32,
    span: Span,
    hits: Hits,
    first_callback_qpc: Option<i64>,
    live_ready_qpc: Option<i64>,
    decode_failed: bool,
}

impl FixtureStart {
    fn report(&self, stop_before: Option<i64>) -> Value {
        let delivery = match (self.first_callback_qpc, stop_before) {
            (Some(callback), Some(stop)) if callback < stop => Some("before_stop"),
            (Some(_), Some(_)) => Some("during_stop_or_drain"),
            _ => None,
        };
        json!({
            "matched_process_start": self.hits.report(self.span, 1, false),
            "first_callback_qpc": self.first_callback_qpc.map(|tick| tick.to_string()),
            "first_delivery": delivery,
            "live_ready_qpc": self.live_ready_qpc.map(|tick| tick.to_string()),
            "payload_decode_failed_in_bracket": self.decode_failed,
        })
    }
}

type Fixtures = [Option<FixtureStart>; 2];

struct Consumer {
    parent_pid: u32,
    fixtures: Arc<Mutex<Fixtures>>,
    notices: mpsc::SyncSender<()>,
}

unsafe extern "system" fn process_start(raw: *mut EVENT_RECORD) {
    // SAFETY: ETW owns the record for this callback. The reader worker owns Consumer for the
    // entire ProcessTrace call.
    let Some(event) = (unsafe { raw.as_ref() }) else {
        return;
    };
    let Some(consumer) = (unsafe { event.UserContext.cast::<Consumer>().as_ref() }) else {
        return;
    };
    let header = &event.EventHeader;
    if !equal_guid(&header.ProviderId, &PROCESS_PROVIDER)
        || header.EventDescriptor.Id != PROCESS_START
    {
        return;
    }
    let callback_qpc = qpc().ok();
    let target = {
        let Ok(fixtures) = consumer.fixtures.lock() else {
            return;
        };
        fixtures.iter().enumerate().find_map(|(index, fixture)| {
            let fixture = fixture.as_ref()?;
            fixture
                .span
                .contains(header.TimeStamp)
                .then_some((index, fixture.pid))
        })
    };
    let Some((index, expected_pid)) = target else {
        return;
    };
    let matched = property_u32(event, w!("ParentProcessID")).and_then(|parent| {
        if parent == consumer.parent_pid {
            property_u32(event, w!("ProcessID")).map(|pid| pid == expected_pid)
        } else {
            Some(false)
        }
    });
    let Ok(mut fixtures) = consumer.fixtures.lock() else {
        return;
    };
    let Some(fixture) = fixtures[index].as_mut() else {
        return;
    };
    match matched {
        Some(true) => {
            if fixture.hits.in_window == 0 {
                fixture.first_callback_qpc = callback_qpc;
            }
            fixture
                .hits
                .observe(header.EventDescriptor, header.TimeStamp, fixture.span);
            let _ = consumer.notices.try_send(());
        }
        Some(false) => {}
        None => fixture.decode_failed = true,
    }
}

struct Reader {
    handle: PROCESSTRACE_HANDLE,
    closing: AtomicBool,
}

impl Reader {
    fn close(&self) -> Option<u32> {
        if self.closing.swap(true, Ordering::AcqRel) {
            return None;
        }
        // SAFETY: Exactly one caller closes this owned real-time reader. Windows allows it
        // to close while ProcessTrace is active.
        Some(unsafe { CloseTrace(self.handle) })
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[derive(Clone, Copy)]
struct Drain {
    process_code: u32,
    close_code: Option<u32>,
    qpc_after_process: Option<i64>,
}

fn consume(
    mut name: Vec<u16>,
    mut context: Consumer,
    opened: mpsc::SyncSender<io::Result<(Arc<Reader>, i64)>>,
    drained: mpsc::SyncSender<Drain>,
) {
    let mut log = EVENT_TRACE_LOGFILEW {
        LoggerName: name.as_mut_ptr(),
        Anonymous1: EVENT_TRACE_LOGFILEW_0 {
            ProcessTraceMode: PROCESS_TRACE_MODE_EVENT_RECORD
                | PROCESS_TRACE_MODE_RAW_TIMESTAMP
                | PROCESS_TRACE_MODE_REAL_TIME,
        },
        Anonymous2: EVENT_TRACE_LOGFILEW_1 {
            EventRecordCallback: Some(process_start),
        },
        Context: (&raw mut context).cast(),
        ..Default::default()
    };
    // SAFETY: Only this worker opens and processes the named reader. The logfile input,
    // name and callback context all live in this worker until ProcessTrace returns.
    let handle = unsafe { OpenTraceW(&mut log) };
    if handle.Value == usize::MAX as u64 {
        let _ = opened.send(Err(io::Error::last_os_error()));
        return;
    }
    let reader = Arc::new(Reader {
        handle,
        closing: AtomicBool::new(false),
    });
    if opened
        .send(Ok((Arc::clone(&reader), log.LogfileHeader.PerfFreq)))
        .is_err()
    {
        return;
    }
    // SAFETY: ProcessTrace takes one valid real-time handle and its callbacks borrow context.
    let process_code = unsafe { ProcessTrace(&handle, 1, null::<FILETIME>(), null::<FILETIME>()) };
    let qpc_after_process = qpc().ok();
    let _ = drained.send(Drain {
        process_code,
        close_code: reader.close(),
        qpc_after_process,
    });
}

fn receive_until<T>(receiver: &mpsc::Receiver<T>, deadline: Instant) -> io::Result<T> {
    receiver
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|error| match error {
            mpsc::RecvTimeoutError::Timeout => io::Error::new(io::ErrorKind::TimedOut, error),
            mpsc::RecvTimeoutError::Disconnected => {
                io::Error::new(io::ErrorKind::BrokenPipe, error)
            }
        })
}

fn exercise_fixture(
    cmd: &Path,
    fixtures: &Mutex<Fixtures>,
    notices: &mpsc::Receiver<()>,
    index: usize,
    deadline: Instant,
) -> io::Result<()> {
    let deadline = deadline.min(Instant::now() + DELIVERY_LIMIT);
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "capture deadline elapsed",
        ));
    }
    let mut child = {
        // ProcessTrace can arrive during spawn. Keep the gate until its exact PID and bracket
        // are registered, then release it before waiting on the process or callback.
        let mut fixtures = fixtures
            .lock()
            .map_err(|_| io::Error::other("fixture state poisoned"))?;
        let (child, span) = bracket(|| start_child(cmd))?;
        fixtures[index] = Some(FixtureStart {
            pid: child.0.id(),
            span,
            hits: Hits::default(),
            first_callback_qpc: None,
            live_ready_qpc: None,
            decode_failed: false,
        });
        child
    };
    wait_child(&mut child, deadline)?;
    loop {
        {
            let mut fixtures = fixtures
                .lock()
                .map_err(|_| io::Error::other("fixture state poisoned"))?;
            let fixture = fixtures[index].as_mut().expect("registered fixture");
            if fixture.hits.in_window > 0 {
                fixture.live_ready_qpc = Some(qpc()?);
                return Ok(());
            }
        }
        match receive_until(notices, deadline) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::TimedOut => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

fn run() -> Result<Value, ProbeError> {
    let cmd = stage("system_cmd", system_cmd())?;
    let guid = stage("create_session_identity", new_guid())?;
    let name = session_name(&guid);
    let qpc_frequency = stage("sample_qpc_frequency", frequency())?;
    let qpc_before = stage("sample_start_qpc", qpc())?;
    let deadline = Instant::now() + CAPTURE_LIMIT;
    let (started, start_result) = mpsc::sync_channel(1);
    let (request_stop, requested) = mpsc::sync_channel(1);
    let (stopped, stop_result) = mpsc::sync_channel(1);
    let controller_name = name.clone();
    let controller = thread::Builder::new().spawn(move || {
        let mut session = match Session::start(guid, controller_name) {
            Ok(session) => session,
            Err(error) => {
                let _ = started.send(Err(error));
                return;
            }
        };
        let watchdog = started.send(Ok(session.handle)).is_err()
            || receive_until(&requested, deadline).is_err()
            || Instant::now() >= deadline;
        let qpc_before = qpc().ok();
        let (code, stats) = session.stop();
        let _ = stopped.send(Stop {
            watchdog,
            qpc_before,
            qpc_after: qpc().ok(),
            code,
            events_lost: stats.EventsLost,
            realtime_buffers_lost: stats.RealTimeBuffersLost,
            log_buffers_lost: stats.LogBuffersLost,
            buffer_kib: stats.BufferSize,
            buffers: stats.NumberOfBuffers,
        });
    });
    stage("spawn_session_controller", controller)?;
    let handle = stage(
        "start_ordinary_session",
        receive_until(&start_result, deadline).and_then(|result| result),
    )?;

    let fixtures = Arc::new(Mutex::new(Fixtures::default()));
    let (notice, notices) = mpsc::sync_channel(1);
    let (opened, open_result) = mpsc::sync_channel(1);
    let (drained, drain_result) = mpsc::sync_channel(1);
    let context = Consumer {
        parent_pid: std::process::id(),
        fixtures: Arc::clone(&fixtures),
        notices: notice,
    };
    let mut reader = None;
    let mut trace_frequency = None;
    let exercised = (|| {
        stage(
            "spawn_consumer",
            thread::Builder::new().spawn(move || {
                consume(name, context, opened, drained);
            }),
        )?;
        let (opened, freq) = stage(
            "open_realtime_consumer",
            receive_until(&open_result, deadline).and_then(|result| result),
        )?;
        reader = Some(opened);
        trace_frequency = (freq > 0).then_some(freq);
        stage(
            "enable_kernel_process",
            enable(handle, &PROCESS_PROVIDER, &[PROCESS_START], PROCESS_KEYWORD),
        )?;
        for index in 0..2 {
            stage(
                "exercise_owned_process",
                exercise_fixture(&cmd, &fixtures, &notices, index, deadline),
            )?;
        }
        Ok(())
    })();

    drop(open_result);
    let _ = request_stop.send(());
    let stop = stop_result.recv_timeout(CLEANUP_LIMIT).ok();
    let mut drain = drain_result.recv_timeout(CLEANUP_LIMIT).ok();
    let mut forced_close = None;
    if drain.is_none()
        && let Some(reader) = reader
    {
        let (close, closed) = mpsc::sync_channel(1);
        let spawned = thread::Builder::new().spawn(move || {
            let _ = close.send(reader.close());
        });
        let code = closed.recv_timeout(CLEANUP_LIMIT).ok().flatten();
        forced_close = Some(json!({
            "win32_status": code,
            "thread_started": spawned.is_ok(),
        }));
        drain = drain_result.recv_timeout(CLEANUP_LIMIT).ok();
    }

    let fixtures = stage(
        "read_fixture_results",
        fixtures
            .lock()
            .map_err(|_| io::Error::other("fixture state poisoned")),
    )?;
    let stop_before = stop.as_ref().and_then(|stop| stop.qpc_before);
    let matched = fixtures
        .iter()
        .flatten()
        .any(|fixture| fixture.hits.in_window > 0);
    let matched_live = fixtures.iter().flatten().any(|fixture| {
        matches!((fixture.first_callback_qpc, stop_before), (Some(callback), Some(stop)) if callback < stop)
    });
    let identity_decodable = fixtures
        .iter()
        .flatten()
        .all(|fixture| !fixture.decode_failed);
    let clean = exercised.is_ok()
        && stop.as_ref().is_some_and(Stop::clean)
        && forced_close.is_none() && drain.is_some_and(|d| {
        d.process_code == ERROR_SUCCESS
            && d.close_code == Some(ERROR_SUCCESS)
            && matches!((d.qpc_after_process, stop_before), (Some(end), Some(stop)) if end >= stop)
    }) && trace_frequency.is_none_or(|actual| actual == qpc_frequency)
        && fixtures
            .iter()
            .flatten()
            .all(|fixture| fixture.hits.in_window == 0 || fixture.first_callback_qpc.is_some());
    let status = match (clean, matched_live, matched, identity_decodable) {
        (true, true, _, _) => "owned_process_start_delivered_live",
        (true, false, true, _) => "owned_process_start_delivered_on_stop_or_drain",
        (true, false, false, true) => "no_owned_process_start_observed",
        _ => "incomplete",
    };
    Ok(json!({
        "status": status,
        "capture_mode": "named_ordinary_realtime",
        "classic_enable_flags": 0,
        "trace_file_configured": false,
        "provider": "Microsoft-Windows-Kernel-Process",
        "event_id": PROCESS_START,
        "match_any_keyword": PROCESS_KEYWORD,
        "qpc_frequency_hz": qpc_frequency.to_string(),
        "trace_header_frequency_hz": trace_frequency.map(|freq| freq.to_string()),
        "qpc_before_start": qpc_before.to_string(),
        "fixtures": fixtures.iter().flatten().map(|fixture| fixture.report(stop_before)).collect::<Vec<_>>(),
        "workload_failure": exercised.err().map(|failure: ProbeError| failure_report(&failure)),
        "stop": stop.as_ref().map(Stop::report),
        "drain": drain.map(|d| json!({
            "process_trace_win32_status": d.process_code,
            "close_trace_win32_status": d.close_code,
            "qpc_after_process_trace": d.qpc_after_process.map(|tick| tick.to_string()),
        })),
        "forced_consumer_close": forced_close,
        "limits": {
            "capture_deadline_ms": CAPTURE_LIMIT.as_millis(),
            "fixture_delivery_deadline_ms": DELIVERY_LIMIT.as_millis(),
            "cleanup_wait_ms_per_call": CLEANUP_LIMIT.as_millis(),
            "requested_buffer_kib": BUFFER_KIB,
            "requested_buffers": BUFFER_COUNT,
        },
    }))
}

fn failure_report(failure: &ProbeError) -> Value {
    json!({
        "stage": failure.stage,
        "win32_error": failure.error.raw_os_error(),
        "error_kind": format!("{:?}", failure.error.kind()),
    })
}

#[test]
#[ignore = "requires isolated elevated Windows CI and explicit opt-in"]
fn owned_ordinary_realtime_process_control() {
    assert_eq!(
        std::env::var("TRACESCALPEL_ORDINARY_ETW_CONTROL")
            .ok()
            .as_deref(),
        Some("1"),
        "explicit opt-in required for the ordinary live ETW control"
    );
    if !crate::startup::token_elevated().expect("read token elevation") {
        println!(
            "{}",
            json!({"status": "unavailable", "stage": "elevation_gate"})
        );
        panic!("ordinary live ETW control requires an already elevated token");
    }
    match run() {
        Ok(report) => {
            println!("{report}");
            assert_ne!(report["status"], "incomplete");
        }
        Err(failure) => {
            println!(
                "{}",
                json!({"status": "unavailable", "failure": failure_report(&failure)})
            );
            panic!("ordinary live ETW control failed in {}", failure.stage);
        }
    }
}
