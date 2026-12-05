//! Real-time system ETW delivery for a bounded passive window.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::session_capacity::{StartAttempt, StartFailure};
use super::*;
use windows_sys::Win32::Foundation::{
    ERROR_CTX_CLOSE_PENDING, ERROR_INVALID_HANDLE, ERROR_NO_SYSTEM_RESOURCES,
    ERROR_WMI_INSTANCE_NOT_FOUND,
};
use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_TRACE_CONTROL, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_UPDATE,
    EVENT_TRACE_FLAG_NO_SYSCONFIG, EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING,
    EVENT_TRACE_REAL_TIME_MODE, EVENT_TRACE_SYSTEM_LOGGER_MODE, PROCESS_TRACE_MODE_REAL_TIME,
};

const BUFFER_KIB: u32 = 16;
const MAX_POOL_KIB: u64 = 8 * 1024;
const SETUP_LIMIT: Duration = Duration::from_secs(5);
const ARMING_LEAD: Duration = Duration::from_millis(250);
const STOP_GRACE: Duration = Duration::from_secs(3);
const DRAIN_GRACE: Duration = Duration::from_secs(3);
const CLOSE_GRACE: Duration = Duration::from_millis(500);

static CAPTURE_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy)]
pub(super) struct BufferPool {
    minimum: u32,
    maximum: u32,
    reduce_reservation_on_rejection: bool,
}

impl BufferPool {
    pub(super) const STANDARD: Self = Self {
        minimum: 128,
        maximum: 128,
        reduce_reservation_on_rejection: false,
    };
    pub(super) const SCOPED_TARGET: Self = Self {
        reduce_reservation_on_rejection: true,
        ..Self::STANDARD
    };
    pub(super) const LOW_RESERVATION: Self = Self {
        minimum: 8,
        ..Self::STANDARD
    };
    #[cfg(test)]
    pub(super) const WIDER: Self = Self {
        minimum: 256,
        maximum: 256,
        ..Self::STANDARD
    };
}

#[derive(Clone, Copy)]
pub(super) struct ProviderFlags {
    pub(super) required: u32,
    pub(super) excluded: u32,
}

struct Flight {
    gate: &'static AtomicBool,
    unconfirmed: AtomicBool,
}

impl Flight {
    fn acquire(gate: &'static AtomicBool) -> io::Result<Arc<Self>> {
        gate.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "another ETW capture owns the session lifecycle or cleanup remains unconfirmed",
                )
            })?;
        Ok(Arc::new(Self {
            gate,
            unconfirmed: AtomicBool::new(false),
        }))
    }
}

impl Drop for Flight {
    fn drop(&mut self) {
        if !self.unconfirmed.load(Ordering::Acquire) {
            self.gate.store(false, Ordering::Release);
        }
    }
}

#[derive(Clone, Copy, Serialize)]
pub(super) struct Window {
    #[serde(serialize_with = "serialize_ticks")]
    pub(super) start: i64,
    #[serde(serialize_with = "serialize_ticks")]
    pub(super) end: i64,
    #[serde(serialize_with = "serialize_ticks")]
    pub(super) frequency: i64,
}

impl Window {
    fn contains(self, tick: i64) -> bool {
        (self.start..self.end).contains(&tick)
    }
}

/// A configured capture window; this does not assert source delivery readiness.
#[derive(Clone)]
pub(crate) struct ActiveWindow {
    pub(crate) start_qpc: i64,
    pub(crate) end_qpc: i64,
    pub(crate) frequency_hz: i64,
    pub(crate) effective_enable_flags: u32,
    cutoff: Arc<Cutoff>,
    stop: Sender<StopWhen>,
}

struct Cutoff {
    tick: AtomicI64,
    stop_state: Mutex<StopState>,
}

#[derive(Default)]
struct StopState {
    initiated: Option<Instant>,
    latched: bool,
}

impl Cutoff {
    fn new(tick: i64) -> Self {
        Self {
            tick: AtomicI64::new(tick),
            stop_state: Mutex::new(StopState::default()),
        }
    }
}

impl ActiveWindow {
    /// Latch the first valid exclusive cutoff and initiate stopping the owned session.
    pub(crate) fn stop_at(&self, tick: i64) -> io::Result<i64> {
        let mut state = self
            .cutoff
            .stop_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if state.latched {
            return Ok(self.cutoff.tick.load(Ordering::Acquire));
        }
        let now = qpc()?;
        if tick <= self.start_qpc || tick > now {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cutoff must be after start and no later than the current QPC",
            ));
        }
        self.stop.send(StopWhen::Now).map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "ETW controller already stopped")
        })?;
        let tick = tick.min(self.end_qpc);
        self.cutoff.tick.store(tick, Ordering::Release);
        state.initiated = Some(Instant::now());
        state.latched = true;
        Ok(tick)
    }
}

#[derive(Clone, Copy, Serialize)]
struct Pool {
    buffer_kib: u32,
    minimum_buffers: u32,
    maximum_buffers: u32,
    allocated_buffers: u32,
}

impl Pool {
    fn from_native(properties: &EVENT_TRACE_PROPERTIES) -> Self {
        Self {
            buffer_kib: properties.BufferSize,
            minimum_buffers: properties.MinimumBuffers,
            maximum_buffers: properties.MaximumBuffers,
            allocated_buffers: properties.NumberOfBuffers,
        }
    }

    fn within_limit(self) -> bool {
        self.buffer_kib > 0
            && self.maximum_buffers > 0
            && u64::from(self.buffer_kib)
                * u64::from(
                    self.maximum_buffers
                        .max(self.minimum_buffers)
                        .max(self.allocated_buffers),
                )
                <= MAX_POOL_KIB
    }
}

#[derive(Clone, Copy, Serialize)]
struct NativeStats {
    events_lost: u32,
    realtime_buffers_lost: u32,
    log_buffers_lost: u32,
    pool: Pool,
}

#[derive(Serialize)]
pub(super) struct SessionReport {
    pub(super) window: Window,
    pub(super) complete: bool,
    requested_duration_ns: String,
    logger_mode: &'static str,
    readiness: &'static str,
    effective_enable_flags: u32,
    start_attempts: Vec<StartAttempt>,
    pool_after_open: Pool,
    reader_open_qpc: String,
    process_trace_call_attempt_qpc: String,
    effective_flags_sampled_qpc: String,
    qpc_frequency_from_open_trace: Option<String>,
    first_callback_arrival_qpc: Option<String>,
    first_window_event_qpc: Option<String>,
    callbacks_in_window: u64,
    callbacks_outside_window: u64,
    callbacks_before_configuration: u64,
    callback_panicked: bool,
    stop_requested_qpc: Option<String>,
    stop_returned_qpc: Option<String>,
    stop_win32_status: Option<u32>,
    stop_stats: Option<NativeStats>,
    consumer_drain_win32_status: u32,
    consumer_close_win32_status: Option<u32>,
    forced_consumer_close: bool,
    cleanup: &'static str,
    trace_file_configured: bool,
}

fn session_properties(guid: GUID) -> TraceProperties {
    let mut p = TraceProperties::new(guid);
    p.properties.LogFileMode = EVENT_TRACE_SYSTEM_LOGGER_MODE
        | EVENT_TRACE_REAL_TIME_MODE
        | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING;
    p.properties.EnableFlags = EVENT_TRACE_FLAG_NO_SYSCONFIG;
    p.properties.LogFileNameOffset = 0;
    p.properties.MaximumFileSize = 0;
    p.properties.FlushTimer = 1;
    p.properties.BufferSize = BUFFER_KIB;
    p.properties.MinimumBuffers = BufferPool::STANDARD.minimum;
    p.properties.MaximumBuffers = BufferPool::STANDARD.maximum;
    p
}

#[derive(Clone, Copy)]
struct SessionId {
    handle: CONTROLTRACE_HANDLE,
    guid: GUID,
}

impl SessionId {
    fn control(self, p: &mut TraceProperties, code: EVENT_TRACE_CONTROL) -> u32 {
        // SAFETY: This ID identifies our owned StartTrace session. p is the complete writable
        // properties allocation described by its size and offsets.
        unsafe {
            ControlTraceW(
                self.handle,
                null(),
                (p as *mut TraceProperties).cast(),
                code,
            )
        }
    }
}

struct LiveSession {
    id: SessionId,
    name: Vec<u16>,
    active: bool,
    flight: Arc<Flight>,
}

fn start_with_buffer_reservation<T>(
    mut buffers: BufferPool,
    deadline: Instant,
    mut start: impl FnMut(BufferPool) -> Result<T, u32>,
) -> io::Result<(T, Vec<StartAttempt>)> {
    let mut attempts = Vec::with_capacity(2);
    loop {
        let outcome = start(buffers);
        let status = outcome.as_ref().err().copied().unwrap_or(ERROR_SUCCESS);
        attempts.push(StartAttempt {
            buffer_kib: BUFFER_KIB,
            minimum_buffers: buffers.minimum,
            maximum_buffers: buffers.maximum,
            win32_status: status,
        });
        match outcome {
            Ok(handle) => return Ok((handle, attempts)),
            Err(ERROR_NO_SYSTEM_RESOURCES)
                if buffers.reduce_reservation_on_rejection && Instant::now() < deadline =>
            {
                buffers = BufferPool::LOW_RESERVATION;
            }
            Err(status) => return Err(StartFailure::from_attempts(status, attempts)),
        }
    }
}

impl LiveSession {
    fn start(
        flight: Arc<Flight>,
        buffers: BufferPool,
        deadline: Instant,
    ) -> io::Result<(Self, Vec<StartAttempt>)> {
        let guid = new_guid()?;
        let name = session_name(&guid);
        let (handle, attempts) = start_with_buffer_reservation(buffers, deadline, |pool| {
            let mut properties = session_properties(guid);
            properties.properties.MinimumBuffers = pool.minimum;
            properties.properties.MaximumBuffers = pool.maximum;
            let mut handle = CONTROLTRACE_HANDLE::default();
            // SAFETY: The terminated session name and the full properties allocation live for
            // the call. Only a successful StartTraceW result transfers ownership of a handle.
            let status =
                unsafe { StartTraceW(&mut handle, name.as_ptr(), (&raw mut properties).cast()) };
            if status == ERROR_SUCCESS {
                Ok(handle)
            } else {
                Err(status)
            }
        })?;
        Ok((
            Self {
                id: SessionId { handle, guid },
                name,
                active: true,
                flight,
            },
            attempts,
        ))
    }

    fn stop(&mut self) -> StopResult {
        let mut p = session_properties(self.id.guid);
        let requested = qpc().ok();
        let code = self.id.control(&mut p, EVENT_TRACE_CONTROL_STOP);
        let returned = qpc().ok();
        if code == ERROR_SUCCESS || code == ERROR_WMI_INSTANCE_NOT_FOUND {
            self.active = false;
        }
        let stats = if code == ERROR_SUCCESS {
            Some(NativeStats {
                events_lost: p.properties.EventsLost,
                realtime_buffers_lost: p.properties.RealTimeBuffersLost,
                log_buffers_lost: p.properties.LogBuffersLost,
                pool: Pool::from_native(&p.properties),
            })
        } else {
            None
        };
        StopResult {
            requested,
            returned,
            code,
            stats,
        }
    }
}

impl Drop for LiveSession {
    fn drop(&mut self) {
        if self.active {
            let _ = self.stop();
        }
        if self.active {
            self.flight.unconfirmed.store(true, Ordering::Release);
        }
    }
}

struct StopResult {
    requested: Option<i64>,
    returned: Option<i64>,
    code: u32,
    stats: Option<NativeStats>,
}

enum StopWhen {
    Arm(ProviderFlags),
    Deadline(Instant),
    Now,
}

struct Run<O> {
    output: O,
    window: Window,
    cutoff: Arc<Cutoff>,
}

struct CallbackContext<O> {
    initialize: Receiver<Run<O>>,
    run: Option<Run<O>>,
    observe: fn(&mut O, &EVENT_RECORD),
    abort: Arc<AtomicBool>,
    panicked: bool,
    first_arrival: Option<i64>,
    first_in_window: Option<i64>,
    inside: u64,
    outside: u64,
    before_initialization: u64,
}

impl<O> CallbackContext<O> {
    fn record(&mut self, event: &EVENT_RECORD) {
        if self.abort.load(Ordering::Acquire) || self.panicked {
            return;
        }
        if self.first_arrival.is_none() {
            self.first_arrival = qpc().ok();
        }
        if self.run.is_none() {
            self.run = self.initialize.try_recv().ok();
        }
        let Some(run) = self.run.as_mut() else {
            self.before_initialization = self.before_initialization.saturating_add(1);
            return;
        };
        let tick = event.EventHeader.TimeStamp;
        let cutoff = run.cutoff.tick.load(Ordering::Acquire);
        if run.window.contains(tick) && tick < cutoff {
            self.first_in_window.get_or_insert(tick);
            self.inside = self.inside.saturating_add(1);
            self.panicked =
                catch_unwind(AssertUnwindSafe(|| (self.observe)(&mut run.output, event))).is_err();
        } else {
            self.outside = self.outside.saturating_add(1);
        }
    }
}

unsafe extern "system" fn record<O>(event: *mut EVENT_RECORD) {
    // SAFETY: ProcessTrace gives the caller a callback-scoped event and presents our context
    // serially on the consumer thread. The box remains live until ProcessTrace returns.
    if let Some(record) = unsafe { event.as_ref() }
        && let Some(context) = unsafe { record.UserContext.cast::<CallbackContext<O>>().as_mut() }
    {
        context.record(record);
    }
}

unsafe extern "system" fn buffer<O>(log: *mut EVENT_TRACE_LOGFILEW) -> u32 {
    // SAFETY: ProcessTrace owns the logfile argument for the callback and supplies our context.
    if let Some(log) = unsafe { log.as_ref() }
        && let Some(context) = unsafe { log.Context.cast::<CallbackContext<O>>().as_ref() }
    {
        return u32::from(!context.abort.load(Ordering::Acquire) && !context.panicked);
    }
    0
}

enum HandleState {
    Opening,
    Open(PROCESSTRACE_HANDLE),
    Closing,
    Closed,
}

struct ConsumerClose {
    handle: Mutex<HandleState>,
    closed: Condvar,
    abort: Arc<AtomicBool>,
    flight: Arc<Flight>,
    report: mpsc::SyncSender<u32>,
}

impl ConsumerClose {
    fn lock(&self) -> std::sync::MutexGuard<'_, HandleState> {
        self.handle
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn close_once(&self) {
        let handle = {
            let mut state = self.lock();
            let HandleState::Open(handle) = *state else {
                return;
            };
            *state = HandleState::Closing;
            handle
        };
        // SAFETY: Only the actor that replaced Open with Closing can close this OpenTrace
        // handle. Windows permits CloseTrace while the corresponding real-time reader drains.
        let code = unsafe { CloseTrace(handle) };
        if !matches!(
            code,
            ERROR_SUCCESS | ERROR_CTX_CLOSE_PENDING | ERROR_INVALID_HANDLE
        ) {
            self.flight.unconfirmed.store(true, Ordering::Release);
        }
        *self.lock() = HandleState::Closed;
        self.closed.notify_all();
        let _ = self.report.send(code);
    }

    fn cancel(self: &Arc<Self>) {
        self.abort.store(true, Ordering::Release);
        if !matches!(*self.lock(), HandleState::Open(_)) {
            return;
        }
        let close = Arc::clone(self);
        // If creating a closer fails, the consumer still holds its guard and owns closure.
        let _ = thread::Builder::new()
            .name("tracescalpel-etw-close".into())
            .spawn(move || close.close_once());
    }

    fn wait_closed(&self) {
        let _state = self
            .closed
            .wait_while(self.lock(), |state| matches!(state, HandleState::Closing))
            .unwrap_or_else(|error| error.into_inner());
    }
}

struct ReaderOpened {
    opened_qpc: i64,
    call_attempt_qpc: i64,
    header_frequency: Option<i64>,
}

struct Drained<O> {
    output: Option<O>,
    code: u32,
    panicked: bool,
    first_arrival: Option<i64>,
    first_in_window: Option<i64>,
    inside: u64,
    outside: u64,
    before_initialization: u64,
}

struct Consumer<O> {
    opened: Receiver<io::Result<ReaderOpened>>,
    drained: Receiver<Drained<O>>,
    closed: Receiver<u32>,
    close: Arc<ConsumerClose>,
}

impl<O: Send + 'static> Consumer<O> {
    fn start(
        flight: Arc<Flight>,
        mut name: Vec<u16>,
        initialize: Receiver<Run<O>>,
        observe: fn(&mut O, &EVENT_RECORD),
    ) -> io::Result<Self> {
        let (opening, opened) = mpsc::sync_channel(1);
        let (draining, drained) = mpsc::sync_channel(1);
        let (closing, closed) = mpsc::sync_channel(1);
        let close = Arc::new(ConsumerClose {
            handle: Mutex::new(HandleState::Opening),
            closed: Condvar::new(),
            abort: Arc::new(AtomicBool::new(false)),
            flight,
            report: closing,
        });
        let worker = Arc::clone(&close);
        thread::Builder::new()
            .name("tracescalpel-etw-read".into())
            .spawn(move || {
                let mut context = Box::new(CallbackContext {
                    initialize,
                    run: None,
                    observe,
                    abort: Arc::clone(&worker.abort),
                    panicked: false,
                    first_arrival: None,
                    first_in_window: None,
                    inside: 0,
                    outside: 0,
                    before_initialization: 0,
                });
                let mut log = EVENT_TRACE_LOGFILEW {
                    LoggerName: name.as_mut_ptr(),
                    Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                        ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME
                            | PROCESS_TRACE_MODE_EVENT_RECORD
                            | PROCESS_TRACE_MODE_RAW_TIMESTAMP,
                    },
                    Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                        EventRecordCallback: Some(record::<O>),
                    },
                    BufferCallback: Some(buffer::<O>),
                    Context: (&raw mut *context).cast(),
                    ..Default::default()
                };
                // SAFETY: The worker holds the logfile, logger name and boxed callback memory
                // until ProcessTrace returns and the one-shot close has completed.
                let handle = unsafe { OpenTraceW(&mut log) };
                if handle.Value == usize::MAX as u64 {
                    let _ = opening.send(Err(io::Error::last_os_error()));
                    return;
                }
                *worker.lock() = HandleState::Open(handle);
                let ready = (|| {
                    Ok(ReaderOpened {
                        opened_qpc: qpc()?,
                        call_attempt_qpc: qpc()?,
                        header_frequency: (log.LogfileHeader.PerfFreq > 0)
                            .then_some(log.LogfileHeader.PerfFreq),
                    })
                })();
                let valid = ready.is_ok();
                let delivered = opening.send(ready).is_ok();
                if valid && delivered && !worker.abort.load(Ordering::Acquire) {
                    // SAFETY: The one OpenTrace handle and all callback memory belong to this
                    // worker. Any concurrent native close is coordinated by ConsumerClose.
                    let code =
                        unsafe { ProcessTrace(&handle, 1, null::<FILETIME>(), null::<FILETIME>()) };
                    let output = context
                        .run
                        .take()
                        .or_else(|| context.initialize.try_recv().ok())
                        .map(|run| run.output);
                    let _ = draining.send(Drained {
                        output,
                        code,
                        panicked: context.panicked,
                        first_arrival: context.first_arrival,
                        first_in_window: context.first_in_window,
                        inside: context.inside,
                        outside: context.outside,
                        before_initialization: context.before_initialization,
                    });
                }
                worker.close_once();
                worker.wait_closed();
                std::hint::black_box((&log, &name, &context));
            })?;
        Ok(Self {
            opened,
            drained,
            closed,
            close,
        })
    }
}

impl<O> Drop for Consumer<O> {
    fn drop(&mut self) {
        self.close.cancel();
    }
}

fn receive_until<T>(source: &Receiver<T>, deadline: Instant, phase: &str) -> io::Result<T> {
    source
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|failure| {
            let kind = match failure {
                RecvTimeoutError::Timeout => io::ErrorKind::TimedOut,
                RecvTimeoutError::Disconnected => io::ErrorKind::BrokenPipe,
            };
            io::Error::new(kind, format!("ETW {phase} unavailable within deadline"))
        })
}

fn ticks(duration: Duration, frequency: i64) -> io::Result<i64> {
    let value = (duration.as_nanos() * frequency as u128).div_ceil(1_000_000_000);
    i64::try_from(value).map_err(|_| io::Error::other("QPC duration overflow"))
}

struct Armed {
    window: Window,
    end_wall: Instant,
    cutoff: Arc<Cutoff>,
}

struct NativeArmed {
    pool: Pool,
    flags: u32,
    flags_sampled: i64,
}

fn arm_native(session: SessionId, flags: ProviderFlags) -> io::Result<NativeArmed> {
    let mut p = session_properties(session.guid);
    win_status(session.control(&mut p, EVENT_TRACE_CONTROL_QUERY))?;
    let pool = Pool::from_native(&p.properties);
    if !pool.within_limit() {
        return Err(io::Error::other("effective ETW buffer pool exceeds budget"));
    }
    let mut p = session_properties(session.guid);
    // UPDATE ORs real-time delivery into the existing logger mode.
    p.properties.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    p.properties.EnableFlags = flags.required | EVENT_TRACE_FLAG_NO_SYSCONFIG;
    p.properties.FlushTimer = 0;
    p.properties.MaximumBuffers = 0;
    win_status(session.control(&mut p, EVENT_TRACE_CONTROL_UPDATE))?;
    let mut p = session_properties(session.guid);
    win_status(session.control(&mut p, EVENT_TRACE_CONTROL_QUERY))?;
    let flags_sampled = qpc()?;
    if p.properties.EnableFlags & flags.required != flags.required
        || p.properties.EnableFlags & flags.excluded != 0
        || !Pool::from_native(&p.properties).within_limit()
    {
        return Err(io::Error::other(
            "effective ETW settings differ from requested scope or budget",
        ));
    }
    Ok(NativeArmed {
        flags: p.properties.EnableFlags,
        pool: Pool::from_native(&p.properties),
        flags_sampled,
    })
}

struct Controller {
    command: Sender<StopWhen>,
    started: Receiver<io::Result<Started>>,
    armed: Receiver<io::Result<NativeArmed>>,
    stopped: Receiver<StopResult>,
}

struct Started {
    name: Vec<u16>,
    attempts: Vec<StartAttempt>,
}

impl Controller {
    fn start(
        flight: Arc<Flight>,
        startup_deadline: Instant,
        buffers: BufferPool,
    ) -> io::Result<Self> {
        let (command, commands) = mpsc::channel();
        let (starting, started) = mpsc::sync_channel(1);
        let (arming, armed) = mpsc::sync_channel(1);
        let (stopping, stopped) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("tracescalpel-etw-session".into())
            .spawn(move || {
                let (mut session, attempts) =
                    match LiveSession::start(flight, buffers, startup_deadline) {
                        Ok(session) => session,
                        Err(error) => {
                            let _ = starting.send(Err(error));
                            return;
                        }
                    };
                if starting
                    .send(Ok(Started {
                        name: session.name.clone(),
                        attempts,
                    }))
                    .is_ok()
                    && let Ok(StopWhen::Arm(flags)) =
                        receive_until(&commands, startup_deadline, "arming command")
                {
                    let status = arm_native(session.id, flags);
                    let native_armed = status.is_ok();
                    if arming.send(status).is_ok()
                        && native_armed
                        && let Ok(StopWhen::Deadline(end)) =
                            receive_until(&commands, startup_deadline, "window deadline")
                    {
                        let _ = receive_until(&commands, end, "stop command");
                    }
                }
                let _ = stopping.send(session.stop());
                // Drop retries only our own still-active session. The flight outlives that retry.
            })?;
        Ok(Self {
            command,
            started,
            armed,
            stopped,
        })
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        let _ = self.command.send(StopWhen::Now);
    }
}

fn arm<O>(
    duration: Duration,
    frequency: i64,
    initialize: impl FnOnce(Window) -> io::Result<O>,
    configure: mpsc::SyncSender<Run<O>>,
    stop: &Sender<StopWhen>,
    ready: impl FnOnce(ActiveWindow) -> io::Result<()>,
    flags: u32,
) -> io::Result<Armed> {
    let start_tick = qpc()?;
    let start_wall = Instant::now() + ARMING_LEAD;
    let start = start_tick
        .checked_add(ticks(ARMING_LEAD, frequency)?)
        .ok_or_else(|| io::Error::other("QPC start window overflow"))?;
    let end = start
        .checked_add(ticks(duration, frequency)?)
        .ok_or_else(|| io::Error::other("QPC end window overflow"))?;
    let window = Window {
        start,
        end,
        frequency,
    };
    let cutoff = Arc::new(Cutoff::new(end));
    let output = initialize(window)?;
    configure
        .send(Run {
            output,
            window,
            cutoff: Arc::clone(&cutoff),
        })
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "ETW consumer exited before arming",
            )
        })?;
    if qpc()? >= start {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "ETW accumulator missed its arming lead",
        ));
    }
    let end_wall = start_wall + duration;
    stop.send(StopWhen::Deadline(end_wall))
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ETW setup deadline elapsed"))?;
    thread::sleep(start_wall.saturating_duration_since(Instant::now()));
    ready(ActiveWindow {
        start_qpc: start,
        end_qpc: end,
        frequency_hz: frequency,
        effective_enable_flags: flags,
        cutoff: Arc::clone(&cutoff),
        stop: stop.clone(),
    })?;
    Ok(Armed {
        window,
        end_wall,
        cutoff,
    })
}

/// Own one bounded real-time session. The observer receives borrowed records in the requested
/// half-open QPC window. Initialization and the owned fixture workload run synchronously on the
/// caller. Native threads can outlive a failed capture and hold the in-flight guard until cleanup.
pub(super) fn collect<O: Send + 'static>(
    flags: ProviderFlags,
    duration: Duration,
    buffers: BufferPool,
    initialize: impl FnOnce(Window) -> io::Result<O>,
    observe: fn(&mut O, &EVENT_RECORD),
    workload: impl FnOnce() -> io::Result<()>,
) -> io::Result<(O, SessionReport)> {
    collect_controlled(
        flags,
        duration,
        buffers,
        initialize,
        observe,
        || Ok(()),
        |_| workload(),
    )
}

pub(super) fn collect_controlled<O: Send + 'static>(
    flags: ProviderFlags,
    duration: Duration,
    buffers: BufferPool,
    initialize: impl FnOnce(Window) -> io::Result<O>,
    observe: fn(&mut O, &EVENT_RECORD),
    verify_ready: impl FnOnce() -> io::Result<()>,
    workload: impl FnOnce(ActiveWindow) -> io::Result<()>,
) -> io::Result<(O, SessionReport)> {
    if !(Duration::from_secs(1)..=Duration::from_secs(120)).contains(&duration) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ETW duration must be 1 to 120 seconds",
        ));
    }
    let frequency = frequency()?;
    let flight = Flight::acquire(&CAPTURE_IN_FLIGHT)?;
    let startup_deadline = Instant::now() + SETUP_LIMIT;
    let controller = Controller::start(Arc::clone(&flight), startup_deadline, buffers)?;
    let started = receive_until(&controller.started, startup_deadline, "session start")??;
    let (configure, configured) = mpsc::sync_channel(1);
    let consumer = Consumer::start(flight, started.name, configured, observe)?;
    let opened = receive_until(&consumer.opened, startup_deadline, "consumer open")??;
    if opened
        .header_frequency
        .is_some_and(|actual| actual != frequency)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ETW and host QPC frequencies differ",
        ));
    }
    controller
        .command
        .send(StopWhen::Arm(flags))
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ETW setup deadline elapsed"))?;
    let native = receive_until(&controller.armed, startup_deadline, "provider activation")??;
    let mut armed = arm(
        duration,
        frequency,
        initialize,
        configure,
        &controller.command,
        |window| {
            verify_ready()?;
            if qpc()? >= window.end_qpc {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "ETW window expired during readiness check",
                ));
            }
            workload(window)
        },
        native.flags,
    )?;
    let cutoff = &armed.cutoff;
    let mut early_drain = None;
    let mut early_deadline = None;
    let mut premature_drain = false;
    // Poll both workers: a later stop_at on a clone tightens the deadline, and an
    // unexpectedly terminated consumer requests prompt shutdown of the session.
    let stop = loop {
        if early_drain.is_none() {
            early_drain = consumer.drained.try_recv().ok();
            if early_drain.is_some() {
                let now_tick = qpc().ok();
                let cutoff_tick = cutoff.tick.load(Ordering::Acquire);
                premature_drain = now_tick.is_none_or(|now| now < cutoff_tick);
                if premature_drain {
                    let _ = controller.command.send(StopWhen::Now);
                    early_deadline = Some(Instant::now() + STOP_GRACE);
                }
            }
        }
        let initiated = cutoff
            .stop_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .initiated;
        let deadline = early_deadline.unwrap_or_else(|| {
            initiated.map_or(armed.end_wall, |at| at.min(armed.end_wall)) + STOP_GRACE
        });
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break None;
        }
        match controller
            .stopped
            .recv_timeout(remaining.min(Duration::from_millis(20)))
        {
            Ok(result) => break Some(result),
            Err(RecvTimeoutError::Disconnected) => break None,
            Err(RecvTimeoutError::Timeout) => continue,
        }
    };
    {
        let mut state = cutoff.stop_state.lock().unwrap_or_else(|e| e.into_inner());
        state.latched = true;
        armed.window.end = cutoff.tick.load(Ordering::Acquire);
    }
    let mut forced_close = !stop.as_ref().is_some_and(|s| s.code == ERROR_SUCCESS);
    if forced_close {
        consumer.close.cancel();
    }
    let mut close_deadline = Instant::now() + DRAIN_GRACE;
    let drained = early_drain.map_or_else(
        || receive_until(&consumer.drained, close_deadline, "consumer drain"),
        Ok,
    );
    let drained = match drained {
        Ok(result) => result,
        Err(_) => {
            forced_close = true;
            consumer.close.cancel();
            close_deadline = Instant::now() + CLOSE_GRACE;
            receive_until(
                &consumer.drained,
                close_deadline,
                "consumer drain after closure request",
            )
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("{error}; native cleanup remains pending or unconfirmed"),
                )
            })?
        }
    };
    let close_code = receive_until(&consumer.closed, close_deadline, "consumer closure").ok();
    if close_code.is_none() {
        forced_close = true;
        consumer.close.cancel();
    }
    let output = drained
        .output
        .ok_or_else(|| io::Error::other("ETW consumer exited before installing the accumulator"))?;
    let complete = !forced_close
        && !premature_drain
        && !drained.panicked
        && drained.code == ERROR_SUCCESS
        && matches!(close_code, Some(ERROR_SUCCESS | ERROR_CTX_CLOSE_PENDING))
        && stop.as_ref().is_some_and(|stopped| {
            stopped.code == ERROR_SUCCESS
                && stopped
                    .requested
                    .is_some_and(|tick| tick >= armed.window.end)
                && stopped.stats.is_some_and(|stats| {
                    stats.events_lost == 0
                        && stats.realtime_buffers_lost == 0
                        && stats.log_buffers_lost == 0
                        && stats.pool.within_limit()
                })
        });
    let cleanup_confirmed = matches!(
        close_code,
        Some(ERROR_SUCCESS | ERROR_CTX_CLOSE_PENDING | ERROR_INVALID_HANDLE)
    ) && stop.as_ref().is_some_and(|stopped| {
        matches!(stopped.code, ERROR_SUCCESS | ERROR_WMI_INSTANCE_NOT_FOUND)
    });
    let report = SessionReport {
        window: armed.window,
        complete,
        requested_duration_ns: duration.as_nanos().to_string(),
        logger_mode: "named_system_logger_realtime",
        readiness: "reader_open; effective flags configured; source delivery not independently established",
        effective_enable_flags: native.flags,
        start_attempts: started.attempts,
        pool_after_open: native.pool,
        reader_open_qpc: opened.opened_qpc.to_string(),
        process_trace_call_attempt_qpc: opened.call_attempt_qpc.to_string(),
        effective_flags_sampled_qpc: native.flags_sampled.to_string(),
        qpc_frequency_from_open_trace: opened.header_frequency.map(|v| v.to_string()),
        first_callback_arrival_qpc: drained.first_arrival.map(|v| v.to_string()),
        first_window_event_qpc: drained.first_in_window.map(|v| v.to_string()),
        callbacks_in_window: drained.inside,
        callbacks_outside_window: drained.outside,
        callbacks_before_configuration: drained.before_initialization,
        callback_panicked: drained.panicked,
        stop_requested_qpc: stop
            .as_ref()
            .and_then(|s| s.requested)
            .map(|v| v.to_string()),
        stop_returned_qpc: stop
            .as_ref()
            .and_then(|s| s.returned)
            .map(|v| v.to_string()),
        stop_win32_status: stop.as_ref().map(|s| s.code),
        stop_stats: stop.and_then(|s| s.stats),
        consumer_drain_win32_status: drained.code,
        consumer_close_win32_status: close_code,
        forced_consumer_close: forced_close,
        cleanup: if cleanup_confirmed {
            "confirmed"
        } else {
            "pending_or_unconfirmed"
        },
        trace_file_configured: false,
    };
    Ok((output, report))
}
#[cfg(test)]
mod tests {
    #[test]
    fn scoped_start_uses_a_smaller_reservation_only_after_win32_1450() {
        use super::*;
        let mut requested = Vec::new();
        let (handle, attempts) = start_with_buffer_reservation(
            BufferPool::SCOPED_TARGET,
            Instant::now() + SETUP_LIMIT,
            |pool| {
                requested.push((pool.minimum, pool.maximum));
                if requested.len() == 1 {
                    Err(ERROR_NO_SYSTEM_RESOURCES)
                } else {
                    Ok(17)
                }
            },
        )
        .unwrap();
        assert_eq!(requested, [(128, 128), (8, 128)]);
        assert_eq!(handle, 17);
        assert_eq!(attempts[0].win32_status, ERROR_NO_SYSTEM_RESOURCES);
        assert_eq!(attempts[1].win32_status, ERROR_SUCCESS);
    }

    #[test]
    fn startup_failure_keeps_native_status_and_never_retries_past_policy() {
        use super::*;
        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
        let now = Instant::now();
        for (pool, deadline, native_status, count) in [
            (
                BufferPool::SCOPED_TARGET,
                now + SETUP_LIMIT,
                ERROR_NO_SYSTEM_RESOURCES,
                2,
            ),
            (
                BufferPool::SCOPED_TARGET,
                now + SETUP_LIMIT,
                ERROR_ACCESS_DENIED,
                1,
            ),
            (BufferPool::SCOPED_TARGET, now, ERROR_NO_SYSTEM_RESOURCES, 1),
            (
                BufferPool::STANDARD,
                now + SETUP_LIMIT,
                ERROR_NO_SYSTEM_RESOURCES,
                1,
            ),
        ] {
            let error = start_with_buffer_reservation::<()>(pool, deadline, |_| Err(native_status))
                .unwrap_err();
            let response =
                crate::live_capture_error_response(serde_json::Value::Null, &error, "control");
            let failure = &response["error"]["data"]["native_failure"];
            assert_eq!(failure["window_started"], false);
            assert_eq!(failure["win32_status"], native_status);
            assert_eq!(failure["attempts"].as_array().unwrap().len(), count);
        }
    }

    #[test]
    fn active_window_latches_first_stop_across_clones() {
        use super::*;
        let now = qpc().unwrap();
        let (send, receive) = mpsc::channel();
        let active = ActiveWindow {
            start_qpc: now - 1,
            end_qpc: now + frequency().unwrap(),
            frequency_hz: frequency().unwrap(),
            effective_enable_flags: 7,
            cutoff: Arc::new(Cutoff::new(now + frequency().unwrap())),
            stop: send,
        };
        let other = active.clone();
        assert_eq!(other.stop_at(now).unwrap(), now);
        assert!(matches!(receive.try_recv(), Ok(StopWhen::Now)));
        assert_eq!(active.stop_at(now - 1).unwrap(), now);
        assert!(receive.try_recv().is_err());
        assert!(active.cutoff.stop_state.lock().unwrap().initiated.is_some());
    }

    #[test]
    fn failed_stop_does_not_latch_cutoff() {
        use super::*;
        let now = qpc().unwrap();
        let (send, receive) = mpsc::channel();
        drop(receive);
        let cutoff = Arc::new(Cutoff::new(now + 1));
        let active = ActiveWindow {
            start_qpc: now - 1,
            end_qpc: now + 1,
            frequency_hz: 1,
            effective_enable_flags: 0,
            cutoff: Arc::clone(&cutoff),
            stop: send,
        };
        assert!(active.stop_at(now).is_err());
        assert!(!cutoff.stop_state.lock().unwrap().latched);
    }

    use super::*;

    #[test]
    fn callback_forwards_only_half_open_window() {
        let (send, receive) = mpsc::sync_channel(1);
        let window = Window {
            start: 100,
            end: 103,
            frequency: 10,
        };
        send.send(Run {
            output: Vec::new(),
            window,
            cutoff: Arc::new(Cutoff::new(103)),
        })
        .unwrap();
        let mut state = CallbackContext {
            initialize: receive,
            run: None,
            observe: |seen: &mut Vec<i64>, event| seen.push(event.EventHeader.TimeStamp),
            abort: Arc::new(AtomicBool::new(false)),
            panicked: false,
            first_arrival: None,
            first_in_window: None,
            inside: 0,
            outside: 0,
            before_initialization: 0,
        };
        let mut record = EVENT_RECORD::default();
        for tick in [99, 100, 102, 103] {
            record.EventHeader.TimeStamp = tick;
            state.record(&record);
        }
        assert_eq!(state.run.unwrap().output, vec![100, 102]);
        assert_eq!((state.inside, state.outside), (2, 2));
        assert_eq!(state.first_in_window, Some(100));
    }

    #[test]
    fn invalid_duration_never_starts_native_session() {
        let result = collect(
            ProviderFlags {
                required: 0,
                excluded: 0,
            },
            Duration::ZERO,
            BufferPool::STANDARD,
            |_| panic!("invalid duration must fail before initialization"),
            |_: &mut (), _| {},
            || panic!("invalid duration must fail before workload"),
        );
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn native_deadline_returns_before_blocked_worker_releases_flight() {
        static TEST_GATE: AtomicBool = AtomicBool::new(false);
        let flight = Flight::acquire(&TEST_GATE).unwrap();
        let worker_flight = Arc::clone(&flight);
        let (release, wait_release) = mpsc::sync_channel(0);
        let (finished, wait_finished) = mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            wait_release.recv().unwrap();
            drop(worker_flight);
            finished.send(()).unwrap();
        });
        drop(flight);
        let deadline = Instant::now() + Duration::from_millis(5);
        assert_eq!(
            receive_until(&wait_finished, deadline, "mocked blocked native stop")
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            Flight::acquire(&TEST_GATE).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        release.send(()).unwrap();
        worker.join().unwrap();
        assert!(Flight::acquire(&TEST_GATE).is_ok());
    }

    #[test]
    fn unconfirmed_cleanup_keeps_flight_closed() {
        static TEST_GATE: AtomicBool = AtomicBool::new(false);
        let flight = Flight::acquire(&TEST_GATE).unwrap();
        flight.unconfirmed.store(true, Ordering::Release);
        drop(flight);
        assert_eq!(
            Flight::acquire(&TEST_GATE).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}
