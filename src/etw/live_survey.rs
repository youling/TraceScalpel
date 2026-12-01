//! Counts-only survey. Windows collection and schema interpretation live in the ETW adapters.

use std::collections::HashMap;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use windows_sys::Win32::Foundation::{
    ERROR_NO_MORE_FILES, FILETIME, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::Etw::{EVENT_RECORD, EVENT_TRACE_FLAG_FILE_IO};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessIdOfThread, GetProcessTimes, OpenProcess, OpenThread,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, THREAD_QUERY_LIMITED_INFORMATION,
    WaitForSingleObject,
};

use super::{live_collect, observe, schema};
use crate::survey::{Kind, Survey};

pub(crate) mod target;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    seconds: u16,
    whole_system: bool,
    #[serde(default)]
    groups: Vec<GroupRequest>,
    #[serde(default)]
    file_activity: FileActivity,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum FileActivity {
    #[default]
    Full,
    Initiation,
}

impl FileActivity {
    fn flags(self) -> u32 {
        match self {
            Self::Full => observe::FLAGS,
            Self::Initiation => observe::FLAGS & !EVENT_TRACE_FLAG_FILE_IO,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupRequest {
    name: String,
    processes: Vec<ProcessRequest>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProcessRequest {
    pid: u32,
    creation_filetime: String,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn new_survey(window: live_collect::Window) -> io::Result<Survey> {
    Survey::new(window.start, window.end, window.frequency)
}

impl Request {
    fn validate(&self) -> io::Result<()> {
        if !self.whole_system {
            return Err(invalid("survey requires explicit whole_system scope"));
        }
        if !(1..=120).contains(&self.seconds) || self.groups.len() > 2 {
            return Err(invalid(
                "survey requires 1 to 120 seconds and at most two groups",
            ));
        }
        let mut names = std::collections::HashSet::new();
        let mut pids = std::collections::HashSet::new();
        for group in &self.groups {
            let label = group.name.as_bytes();
            if label.is_empty()
                || label.len() > 24
                || !label.iter().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-')
                })
                || !names.insert(group.name.as_str())
                || group.processes.is_empty()
                || group.processes.len() > 64
            {
                return Err(invalid(
                    "survey requires unique safe group names and 1 to 64 process instances per group",
                ));
            }
            for process in &group.processes {
                if process.pid == 0
                    || !pids.insert(process.pid)
                    || process
                        .creation_filetime
                        .parse::<u64>()
                        .map_or(true, |time| time == 0)
                {
                    return Err(invalid(
                        "survey requires distinct positive PIDs and decimal creation FILETIME values",
                    ));
                }
            }
        }
        Ok(())
    }
}

fn filetime_value(time: FILETIME) -> u64 {
    u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime)
}

fn process_times(handle: HANDLE) -> io::Result<(u64, u64)> {
    let [mut creation, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: The handle and all four output values remain valid for the call.
    if unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        filetime_value(creation),
        filetime_value(kernel) + filetime_value(user),
    ))
}

struct ResourceSample {
    cpu_100ns: Option<u64>,
    working_set_bytes: Option<usize>,
    lifetime_peak_working_set_bytes: Option<usize>,
}

fn sample_resources() -> ResourceSample {
    // SAFETY: GetCurrentProcess returns the current process pseudo handle.
    let process = unsafe { GetCurrentProcess() };
    let cpu_100ns = process_times(process).ok().map(|(_, cpu)| cpu);
    let size = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    let mut memory = PROCESS_MEMORY_COUNTERS {
        cb: size,
        ..Default::default()
    };
    // SAFETY: The pseudo handle is valid in this process and memory is writable for size bytes.
    let measured = unsafe { K32GetProcessMemoryInfo(process, &mut memory, size) } != 0;
    ResourceSample {
        cpu_100ns,
        working_set_bytes: measured.then_some(memory.WorkingSetSize),
        lifetime_peak_working_set_bytes: measured.then_some(memory.PeakWorkingSetSize),
    }
}

fn alive(handle: &OwnedHandle) -> io::Result<bool> {
    // SAFETY: The borrowed handle has SYNCHRONIZE access and the wait never blocks.
    match unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } {
        WAIT_TIMEOUT => Ok(true),
        WAIT_OBJECT_0 => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

fn pin(process: &ProcessRequest) -> io::Result<OwnedHandle> {
    // SAFETY: No handle inheritance. Only query and zero-time wait rights are requested.
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            process.pid,
        )
    };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A non-null OpenProcess result is a new, owned handle.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    if process.creation_filetime.parse::<u64>().ok()
        != Some(process_times(handle.as_raw_handle())?.0)
        || !alive(&handle)?
    {
        return Err(invalid("survey process instance is no longer current"));
    }
    Ok(handle)
}

struct SelectedGroup {
    name: String,
    handles: Vec<OwnedHandle>,
    pinned_threads: usize,
    unpinned_threads: usize,
}

struct Selection {
    groups: Vec<SelectedGroup>,
    by_pid: HashMap<u32, usize>,
    threads: HashMap<u32, PinnedThread>,
}

const MAX_PINNED_THREADS: usize = 4096;

struct PinnedThread {
    group: usize,
    pid: u32,
    _handle: OwnedHandle,
}

impl Selection {
    fn pin(groups: Vec<GroupRequest>, pin_initial_threads: bool) -> io::Result<Self> {
        let mut resolved = Self {
            groups: Vec::new(),
            by_pid: HashMap::new(),
            threads: HashMap::new(),
        };
        for group in groups {
            let mut handles = Vec::with_capacity(group.processes.len());
            for process in group.processes {
                handles.push(pin(&process)?);
                resolved.by_pid.insert(process.pid, resolved.groups.len());
            }
            resolved.groups.push(SelectedGroup {
                name: group.name,
                handles,
                pinned_threads: 0,
                unpinned_threads: 0,
            });
        }
        if pin_initial_threads && !resolved.groups.is_empty() {
            resolved.pin_threads()?;
        }
        Ok(resolved)
    }

    fn pin_threads(&mut self) -> io::Result<()> {
        // SAFETY: This is a read-only snapshot, with no per-process module or heap flags.
        let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Successful CreateToolhelp32Snapshot returned a new handle.
        let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut entry = THREADENTRY32 {
            dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        // SAFETY: The owned snapshot and correctly sized entry remain live for the API.
        let mut valid = unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) };
        while valid != 0 {
            if entry.dwSize as usize >= std::mem::offset_of!(THREADENTRY32, tpBasePri)
                && let Some(&group) = self.by_pid.get(&entry.th32OwnerProcessID)
            {
                let counts = &mut self.groups[group];
                if self.threads.len() < MAX_PINNED_THREADS
                    && let Some(thread) = pin_thread(entry.th32ThreadID, entry.th32OwnerProcessID)
                {
                    self.threads.insert(
                        entry.th32ThreadID,
                        PinnedThread {
                            group,
                            pid: entry.th32OwnerProcessID,
                            _handle: thread,
                        },
                    );
                    counts.pinned_threads += 1;
                } else {
                    counts.unpinned_threads += 1;
                }
            }
            entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            // SAFETY: The snapshot remains live and the entry size is restored for the API.
            valid = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) };
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
            Ok(())
        } else {
            Err(error)
        }
    }

    fn verify_live(&self) -> io::Result<()> {
        for group in &self.groups {
            for handle in &group.handles {
                if !alive(handle)? {
                    return Err(invalid("survey process exited before the window"));
                }
            }
        }
        Ok(())
    }
}

fn pin_thread(tid: u32, expected_pid: u32) -> Option<OwnedHandle> {
    // SAFETY: Only the query right is requested and the handle cannot be inherited.
    let raw = unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, tid) };
    if raw.is_null() {
        return None;
    }
    // SAFETY: OpenThread returned a new handle, kept until all events drain.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    // SAFETY: The live handle has the query right required by GetProcessIdOfThread.
    (unsafe { GetProcessIdOfThread(handle.as_raw_handle()) } == expected_pid).then_some(handle)
}

#[derive(Clone, Copy, Default, Serialize)]
struct Count {
    events: u64,
    user_data_bytes: u64,
}

impl Count {
    fn add(&mut self, bytes: u16) {
        self.events += 1;
        self.user_data_bytes += u64::from(bytes);
    }
}

#[derive(Default, Serialize)]
struct BySource {
    counts: Count,
    owner_unresolved: Count,
    matched_initial_thread: Count,
}

struct Scope {
    survey: Survey,
    sources: Vec<BySource>,
}

impl Scope {
    fn new(window: live_collect::Window) -> io::Result<Self> {
        Ok(Self {
            survey: new_survey(window)?,
            sources: observe::SOURCES
                .iter()
                .map(|_| BySource::default())
                .collect(),
        })
    }

    fn report(&self, system: bool) -> Value {
        let sources = observe::SOURCES.iter().zip(&self.sources).map(|(name, source)| {
            json!({"source": name, "counts": source.counts,
                "owner_unresolved": system.then_some(source.owner_unresolved),
                "matched_initial_thread": source.matched_initial_thread,
                "activity_status": if source.counts.events == 0 { "unobserved" } else { "observed" }})
        }).collect::<Vec<_>>();
        json!({"distribution": self.survey.report(), "sources": sources})
    }
}

struct Observer {
    selection: Selection,
    system: Scope,
    groups: Vec<Scope>,
    received: Count,
    unclassified: Count,
    unselected: Count,
}

impl Observer {
    fn new(window: live_collect::Window, selection: Selection) -> io::Result<Self> {
        selection.verify_live()?;
        let groups = selection
            .groups
            .iter()
            .map(|_| Scope::new(window))
            .collect::<io::Result<_>>()?;
        Ok(Self {
            selection,
            system: Scope::new(window)?,
            groups,
            received: Count::default(),
            unclassified: Count::default(),
            unselected: Count::default(),
        })
    }

    fn process(&mut self, event: &EVENT_RECORD) {
        let bytes = event.UserDataLength;
        self.received.add(bytes);
        let Some(activity) = observe::classify(event) else {
            self.unclassified.add(bytes);
            return;
        };
        let Some(index) = observe::SOURCES
            .iter()
            .position(|source| *source == activity.source)
        else {
            self.unclassified.add(bytes);
            return;
        };
        let descriptor = event.EventHeader.EventDescriptor;
        let kind = Kind {
            source: activity.source,
            event_id: descriptor.Id,
            opcode: descriptor.Opcode,
            version: descriptor.Version,
        };
        let stamp = event.EventHeader.TimeStamp;
        let source = &mut self.system.sources[index];
        source.counts.add(bytes);
        if self.system.survey.observe(kind, stamp, bytes) == Some(true)
            && let Ok(fields) = schema::fields(event)
        {
            self.system.survey.set_fields(kind, fields);
        }
        let group = if let Some(pid) = activity.owner_pid {
            let Some(&group) = self.selection.by_pid.get(&pid) else {
                self.unselected.add(bytes);
                return;
            };
            group
        } else if let Some(thread) = activity
            .issuing_tid
            .and_then(|tid| self.selection.threads.get(&tid))
        {
            source.matched_initial_thread.add(bytes);
            self.groups[thread.group].sources[index]
                .matched_initial_thread
                .add(bytes);
            thread.group
        } else {
            source.owner_unresolved.add(bytes);
            return;
        };
        self.groups[group].sources[index].counts.add(bytes);
        self.groups[group].survey.observe(kind, stamp, bytes);
    }

    fn report(&self, session: live_collect::SessionReport) -> Value {
        let groups = self.selection.groups.iter().zip(&self.groups).map(|(selection, scope)| {
            let running = selection.handles.iter().filter(|handle| matches!(alive(handle), Ok(true))).count();
            json!({"name": selection.name, "requested_instances": selection.handles.len(),
                "running_at_readback": running, "window_status": if running == selection.handles.len() { "instances_stable" } else { "instance_ended_or_unavailable" },
                "initial_threads_pinned": selection.pinned_threads,
                "initial_threads_unpinned": selection.unpinned_threads,
                "aggregate": scope.report(false)})
        }).collect::<Vec<_>>();
        json!({
            "schema_version": "trace_scalpel.system_etw_survey.v1",
            "session": session,
            "received_in_window": self.received,
            "unclassified": self.unclassified,
            "attributed_to_unselected_pid": self.unselected,
            "whole_system": self.system.report(true),
            "groups": groups,
            "schema_inventory_scope": "whole_system",
        })
    }
}

pub(crate) fn run(request: Request) -> io::Result<Value> {
    exercise(request, live_collect::BufferPool::STANDARD, || Ok(()))
}

fn exercise(
    request: Request,
    buffers: live_collect::BufferPool,
    workload: impl FnOnce() -> io::Result<()>,
) -> io::Result<Value> {
    request.validate()?;
    crate::startup::require_elevation()?;
    let before = sample_resources();
    let clock_before = crate::timebase::sample().ok();
    let selection = Selection::pin(request.groups, true)?;
    let required = request.file_activity.flags();
    let (observer, session) = live_collect::collect(
        live_collect::ProviderFlags {
            required,
            excluded: observe::FLAGS & !required,
        },
        Duration::from_secs(u64::from(request.seconds)),
        buffers,
        |window| Observer::new(window, selection),
        Observer::process,
        workload,
    )?;
    let after = sample_resources();
    let clock_after = crate::timebase::sample().ok();
    let mut report = observer.report(session);
    report["file_activity"] = json!(request.file_activity);
    report["clock_anchors"] = json!({"before_selection": clock_before, "after_drain": clock_after});
    report["collector_process_resources"] = json!({
        "scope": "process_totals_from_before_selection_through_drain",
        "cpu_100ns_delta": before.cpu_100ns.zip(after.cpu_100ns).and_then(|(start, end)| end.checked_sub(start)),
        "working_set_bytes_before": before.working_set_bytes,
        "working_set_bytes_after": after.working_set_bytes,
        "lifetime_peak_working_set_bytes": after.lifetime_peak_working_set_bytes,
    });
    Ok(report)
}

#[cfg(test)]
mod file_profile_control;

#[cfg(test)]
mod target_control;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_activity_is_additive_and_removes_only_the_completion_flag() {
        let request: Request =
            serde_json::from_value(json!({"seconds": 1, "whole_system": true})).unwrap();
        assert_eq!(request.file_activity, FileActivity::Full);
        let initiation: Request = serde_json::from_value(
            json!({"seconds": 1, "whole_system": true, "file_activity": "initiation"}),
        )
        .unwrap();
        assert_eq!(
            request.file_activity.flags() ^ initiation.file_activity.flags(),
            EVENT_TRACE_FLAG_FILE_IO
        );
    }

    #[test]
    fn rejects_duplicate_pids_and_implicit_system_scope() {
        let request = |whole_system, second_pid| {
            serde_json::from_value::<Request>(json!({"seconds": 1, "whole_system": whole_system,
            "groups": [
                {"name": "first", "processes": [{"pid": 123, "creation_filetime": "1"}]},
                {"name": "second", "processes": [{"pid": second_pid, "creation_filetime": "2"}]}
            ]}))
            .unwrap()
        };
        assert!(request(true, 123).validate().is_err());
        assert!(request(false, 456).validate().is_err());
        assert!(request(true, 456).validate().is_ok());
    }

    #[test]
    #[ignore = "explicit opt-in for isolated elevated Windows CI"]
    fn owned_idle_system_survey() {
        assert_eq!(
            std::env::var("TRACESCALPEL_SYSTEM_ETW_CONTROL").as_deref(),
            Ok("1")
        );
        let pid = std::process::id();
        // SAFETY: This obtains a query-only handle to the current process.
        let own = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        assert!(!own.is_null());
        // SAFETY: Successful OpenProcess returned a new handle.
        let own = unsafe { OwnedHandle::from_raw_handle(own) };
        let process = ProcessRequest {
            pid,
            creation_filetime: process_times(own.as_raw_handle()).unwrap().0.to_string(),
        };
        let request = Request {
            seconds: 5,
            whole_system: true,
            file_activity: FileActivity::Full,
            groups: vec![GroupRequest {
                name: "fixture".into(),
                processes: vec![process],
            }],
        };
        let report = exercise(request, live_collect::BufferPool::STANDARD, || {
            crate::fixture::run()
                .map(|_| ())
                .map_err(|failure| failure.cause)?;
            let receiver = std::net::UdpSocket::bind("127.0.0.1:0")?;
            receiver.set_read_timeout(Some(Duration::from_secs(1)))?;
            let sender = std::net::UdpSocket::bind("127.0.0.1:0")?;
            sender.send_to(&[1], receiver.local_addr()?)?;
            let mut byte = [0];
            receiver.recv_from(&mut byte)?;
            assert_eq!(byte, [1]);
            let system_root = std::env::var_os("SystemRoot").expect("Windows system root");
            let cmd = std::path::PathBuf::from(system_root)
                .join("System32")
                .join("cmd.exe");
            assert!(
                std::process::Command::new(cmd)
                    .args(["/d", "/q", "/c", "exit", "0"])
                    .status()?
                    .success()
            );
            std::thread::spawn(|| {})
                .join()
                .expect("fixture thread exits normally");
            Ok(())
        })
        .expect("run owned live survey");
        println!("{report}");
        let number = |value: &Value| value.as_u64().expect("count in report");
        let group = &report["groups"][0];
        assert_eq!(report["session"]["complete"], true);
        assert_eq!(report["session"]["trace_file_configured"], false);
        assert!(report["collector_process_resources"]["cpu_100ns_delta"].is_u64());
        assert!(report["collector_process_resources"]["working_set_bytes_after"].is_u64());
        assert_eq!(group["window_status"], "instances_stable");
        assert!(number(&group["initial_threads_pinned"]) > 0);
        assert_eq!(
            number(&report["received_in_window"]["events"]),
            number(&report["whole_system"]["distribution"]["total"]["events"])
                + number(&report["unclassified"]["events"])
        );
        let source_count = |scope: &Value, name| {
            let rows = scope["sources"].as_array().unwrap();
            let row = rows.iter().find(|row| row["source"] == name).unwrap();
            number(&row["counts"]["events"])
        };
        let aggregate = &group["aggregate"];
        assert!(
            source_count(aggregate, "file") > 0,
            "owned file operations attributed"
        );
        assert!(
            source_count(aggregate, "tcp") > 0,
            "owned loopback attributed"
        );
        assert!(
            source_count(aggregate, "udp") > 0,
            "owned datagrams attributed"
        );
        assert!(
            source_count(&report["whole_system"], "process") > 0,
            "owned child launch visible in system scope"
        );
        assert!(
            source_count(aggregate, "thread") > 0,
            "owned thread attributed"
        );
        assert!(
            number(&report["whole_system"]["distribution"]["total"]["events"])
                >= number(&aggregate["distribution"]["total"]["events"])
        );
        let repeated = run(Request {
            seconds: 1,
            whole_system: true,
            file_activity: FileActivity::Full,
            groups: Vec::new(),
        })
        .expect("a completed capture releases the same process to survey again");
        assert_eq!(repeated["session"]["cleanup"], "confirmed");
    }
}
