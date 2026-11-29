//! Real-time system ETW delivery for a bounded passive window.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use super::*;
use windows_sys::Win32::Foundation::ERROR_CTX_CLOSE_PENDING;
use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_TRACE_CONTROL, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_UPDATE,
    EVENT_TRACE_FLAG_NO_SYSCONFIG, EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING,
    EVENT_TRACE_REAL_TIME_MODE, EVENT_TRACE_SYSTEM_LOGGER_MODE, PROCESS_TRACE_MODE_REAL_TIME,
};

const BUFFER_KIB: u32 = 16;
const BUFFER_COUNT: u32 = 128;
const MAX_POOL_KIB: u64 = 8 * 1024;
const SETUP_LIMIT: Duration = Duration::from_secs(5);
const ARMING_LEAD: Duration = Duration::from_millis(250);
const STOP_GRACE: Duration = Duration::from_secs(3);
const DRAIN_GRACE: Duration = Duration::from_secs(3);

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
                * u64::from(self.maximum_buffers.max(self.allocated_buffers))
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
    pool_after_open: Pool,
    reader_open_qpc: String,
    process_trace_entered_qpc: String,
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
    stop_win32_status: u32,
    stop_stats: Option<NativeStats>,
    consumer_drain_win32_status: u32,
    consumer_close_win32_status: u32,
    forced_consumer_close: bool,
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
    p.properties.MinimumBuffers = BUFFER_COUNT;
    p.properties.MaximumBuffers = BUFFER_COUNT;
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
}

impl LiveSession {
    fn start() -> io::Result<Self> {
        let guid = new_guid()?;
        let name = session_name(&guid);
        let mut properties = session_properties(guid);
        let mut handle = CONTROLTRACE_HANDLE::default();
        // SAFETY: The unique terminated name and complete properties allocation live for the call.
        win_status(unsafe {
            StartTraceW(&mut handle, name.as_ptr(), (&raw mut properties).cast())
        })?;
        Ok(Self {
            id: SessionId { handle, guid },
            name,
            active: true,
        })
    }

    fn stop(&mut self) -> StopResult {
        let mut p = session_properties(self.id.guid);
        let requested = qpc().ok();
        let code = self.id.control(&mut p, EVENT_TRACE_CONTROL_STOP);
        let returned = qpc().ok();
        let stats = if code == ERROR_SUCCESS {
            self.active = false;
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
    }
}

struct StopResult {
    requested: Option<i64>,
    returned: Option<i64>,
    code: u32,
    stats: Option<NativeStats>,
}

enum StopWhen {
    Deadline(Instant),
    Now,
}

fn watch(mut session: LiveSession, commands: Receiver<StopWhen>) -> StopResult {
    if let Ok(StopWhen::Deadline(end)) = commands.recv_timeout(SETUP_LIMIT) {
        let _ = commands.recv_timeout(end.saturating_duration_since(Instant::now()));
    }
    session.stop()
}

struct Run<O> {
    output: O,
    window: Window,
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
        if run.window.contains(tick) {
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

struct ConsumerHandle(Option<PROCESSTRACE_HANDLE>);

impl ConsumerHandle {
    fn close(&mut self) -> u32 {
        self.0.take().map_or(ERROR_SUCCESS, |handle| {
            // SAFETY: This handle was acquired by OpenTrace and is only closed here. Real-time
            // handles may be closed while ProcessTrace is still draining.
            unsafe { CloseTrace(handle) }
        })
    }
}

impl Drop for ConsumerHandle {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

fn ticks(duration: Duration, frequency: i64) -> io::Result<i64> {
    let value = (duration.as_nanos() * frequency as u128).div_ceil(1_000_000_000);
    i64::try_from(value).map_err(|_| io::Error::other("QPC duration overflow"))
}

struct Armed {
    window: Window,
    end_wall: Instant,
    pool: Pool,
    flags: u32,
    flags_sampled: i64,
}

struct Profile {
    flags: u32,
    duration: Duration,
    frequency: i64,
}

fn arm<O>(
    session: SessionId,
    profile: Profile,
    initialize: impl FnOnce(Window) -> io::Result<O>,
    configure: mpsc::SyncSender<Run<O>>,
    stop: &mpsc::Sender<StopWhen>,
    workload: impl FnOnce() -> io::Result<()>,
) -> io::Result<Armed> {
    let Profile {
        flags,
        duration,
        frequency,
    } = profile;
    let mut p = session_properties(session.guid);
    win_status(session.control(&mut p, EVENT_TRACE_CONTROL_QUERY))?;
    let pool = Pool::from_native(&p.properties);
    if !pool.within_limit() {
        return Err(io::Error::other("effective ETW buffer pool exceeds budget"));
    }
    let mut p = session_properties(session.guid);
    // UPDATE ORs real-time delivery into the existing logger mode.
    p.properties.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    p.properties.EnableFlags = flags | EVENT_TRACE_FLAG_NO_SYSCONFIG;
    p.properties.FlushTimer = 0;
    p.properties.MaximumBuffers = 0;
    win_status(session.control(&mut p, EVENT_TRACE_CONTROL_UPDATE))?;
    let mut p = session_properties(session.guid);
    win_status(session.control(&mut p, EVENT_TRACE_CONTROL_QUERY))?;
    let flags_sampled = qpc()?;
    if p.properties.EnableFlags & flags != flags || !Pool::from_native(&p.properties).within_limit()
    {
        return Err(io::Error::other(
            "effective ETW settings differ from requested scope or budget",
        ));
    }
    let flags = p.properties.EnableFlags;
    let pool = Pool::from_native(&p.properties);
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
    let output = initialize(window)?;
    configure.send(Run { output, window }).map_err(|_| {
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
    workload()?;
    Ok(Armed {
        window,
        end_wall,
        pool,
        flags,
        flags_sampled,
    })
}

/// Own one bounded real-time session. The observer receives borrowed records in the requested
/// half-open QPC window. The workload must return promptly; the session watchdog is independent.
pub(super) fn collect<O: Send>(
    flags: u32,
    duration: Duration,
    initialize: impl FnOnce(Window) -> io::Result<O>,
    observe: fn(&mut O, &EVENT_RECORD),
    workload: impl FnOnce() -> io::Result<()>,
) -> io::Result<(O, SessionReport)> {
    if !(Duration::from_secs(1)..=Duration::from_secs(120)).contains(&duration) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ETW duration must be 1 to 120 seconds",
        ));
    }
    let frequency = frequency()?;
    let profile = Profile {
        flags,
        duration,
        frequency,
    };
    let session = LiveSession::start()?;
    let id = session.id;
    let mut name = session.name.clone();
    let (configure, configured) = mpsc::sync_channel(1);
    let abort = Arc::new(AtomicBool::new(false));
    let mut context = Box::new(CallbackContext {
        initialize: configured,
        run: None,
        observe,
        abort: Arc::clone(&abort),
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

    thread::scope(|scope| {
        let (command, commands) = mpsc::channel();
        let (stopped, stop_result) = mpsc::sync_channel(1);
        let watcher = scope.spawn(move || {
            let _ = stopped.send(watch(session, commands));
        });
        // SAFETY: The logfile, terminated name and boxed callback context live throughout processing.
        let native_handle = unsafe { OpenTraceW(&mut log) };
        if native_handle.Value == usize::MAX as u64 {
            let err = io::Error::last_os_error();
            let _ = command.send(StopWhen::Now);
            return Err(err);
        }
        let mut consumer = ConsumerHandle(Some(native_handle));
        let reader_open_qpc = qpc()?;
        let header_frequency =
            (log.LogfileHeader.PerfFreq > 0).then_some(log.LogfileHeader.PerfFreq);
        if header_frequency.is_some_and(|observed| observed != frequency) {
            let _ = command.send(StopWhen::Now);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ETW and host QPC frequencies differ",
            ));
        }
        let (entered, entered_at) = mpsc::sync_channel(1);
        let (done, done_status) = mpsc::sync_channel(1);
        let processor = scope.spawn(move || {
            let _ = entered.send(qpc());
            // SAFETY: This thread owns synchronous processing of the one real-time consumer.
            let status =
                unsafe { ProcessTrace(&native_handle, 1, null::<FILETIME>(), null::<FILETIME>()) };
            let _ = done.send(status);
            status
        });
        let processing = entered_at
            .recv_timeout(SETUP_LIMIT)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "ETW consumer did not enter ProcessTrace",
                )
            })
            .and_then(|result| result);
        let armed = processing
            .as_ref()
            .map_err(|error| io::Error::new(error.kind(), error.to_string()))
            .and_then(|_| arm(id, profile, initialize, configure, &command, workload));
        if armed.is_err() {
            let _ = command.send(StopWhen::Now);
        }
        let stop_wait = armed.as_ref().map_or(STOP_GRACE, |a| {
            a.end_wall.saturating_duration_since(Instant::now()) + STOP_GRACE
        });
        let stop = stop_result.recv_timeout(stop_wait);
        let mut forced_close = !matches!(&stop, Ok(s) if s.code == ERROR_SUCCESS);
        if !forced_close {
            forced_close = matches!(
                done_status.recv_timeout(DRAIN_GRACE),
                Err(RecvTimeoutError::Timeout)
            );
        }
        if forced_close {
            abort.store(true, Ordering::Release);
        }
        let mut close_code = ERROR_SUCCESS;
        if forced_close {
            close_code = consumer.close();
        }
        let drain_code = processor
            .join()
            .map_err(|_| io::Error::other("ETW consumer thread panicked"))?;
        if !forced_close {
            close_code = consumer.close();
        }
        watcher
            .join()
            .map_err(|_| io::Error::other("ETW watchdog panicked"))?;
        let armed = armed?;
        let stop = stop
            .or_else(|_| stop_result.try_recv())
            .map_err(|_| io::Error::other("ETW watchdog returned no native stop result"))?;
        let processed = context
            .run
            .take()
            .or_else(|| context.initialize.try_recv().ok())
            .ok_or_else(|| io::Error::other("ETW consumer returned no accumulator"))?;
        let complete = !forced_close
            && !context.panicked
            && stop.code == ERROR_SUCCESS
            && stop.requested.is_some_and(|tick| tick >= armed.window.end)
            && drain_code == ERROR_SUCCESS
            && (close_code == ERROR_SUCCESS || close_code == ERROR_CTX_CLOSE_PENDING)
            && header_frequency.is_none_or(|freq| freq == armed.window.frequency)
            && stop.stats.is_some_and(|stats| {
                stats.events_lost == 0
                    && stats.realtime_buffers_lost == 0
                    && stats.log_buffers_lost == 0
                    && stats.pool.within_limit()
            });
        let report = SessionReport {
            window: armed.window,
            complete,
            requested_duration_ns: duration.as_nanos().to_string(),
            logger_mode: "named_system_logger_realtime",
            readiness: "reader_open; provider readiness not independently established",
            effective_enable_flags: armed.flags,
            pool_after_open: armed.pool,
            reader_open_qpc: reader_open_qpc.to_string(),
            process_trace_entered_qpc: processing?.to_string(),
            effective_flags_sampled_qpc: armed.flags_sampled.to_string(),
            qpc_frequency_from_open_trace: header_frequency.map(|v| v.to_string()),
            first_callback_arrival_qpc: context.first_arrival.map(|v| v.to_string()),
            first_window_event_qpc: context.first_in_window.map(|v| v.to_string()),
            callbacks_in_window: context.inside,
            callbacks_outside_window: context.outside,
            callbacks_before_configuration: context.before_initialization,
            callback_panicked: context.panicked,
            stop_requested_qpc: stop.requested.map(|v| v.to_string()),
            stop_returned_qpc: stop.returned.map(|v| v.to_string()),
            stop_win32_status: stop.code,
            stop_stats: stop.stats,
            consumer_drain_win32_status: drain_code,
            consumer_close_win32_status: close_code,
            forced_consumer_close: forced_close,
            trace_file_configured: false,
        };
        Ok((processed.output, report))
    })
}

#[cfg(test)]
mod tests {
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
            0,
            Duration::ZERO,
            |_| panic!("invalid duration must fail before initialization"),
            |_: &mut (), _| {},
            || panic!("invalid duration must fail before workload"),
        );
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidInput);
    }
}
