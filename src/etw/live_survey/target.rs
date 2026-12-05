//! Bounded metadata retention for explicitly selected process instances.

use std::collections::HashSet;
use std::io;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_HEADER_FLAG_CLASSIC_HEADER, EVENT_RECORD, EVENT_TRACE_FLAG_DISK_FILE_IO,
    EVENT_TRACE_FLAG_FILE_IO_INIT, EVENT_TRACE_FLAG_IMAGE_LOAD, EVENT_TRACE_FLAG_NETWORK_TCPIP,
    FileIoGuid, ImageLoadGuid, TcpIpGuid, UdpIpGuid,
};

use super::{GroupRequest, MAX_PINNED_THREADS, ProcessRequest, Selection, alive, invalid};
use crate::etw::{equal_guid, live_collect, observe};
use crate::storage::Row;
use crate::timebase::{self, Clock};

const MAX_PROCESSES: usize = 64;
const MAX_PREFIXES: usize = 8;
const MAX_PREFIX_BYTES: usize = 512;
const MAX_ROWS: usize = 8192;
const MAX_ROW_METADATA_BYTES: usize = 4095;
const MAX_METADATA_BYTES: usize = 2 * 1024 * 1024;

pub(crate) const ROW_SCOPE: &str = "selected_target_process_instances";
pub(crate) const LOSS_SCOPE: &str = "etw_session";

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum EventKind {
    FileOpen,
    ModuleLoad,
    Tcp,
    Udp,
}

impl EventKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::FileOpen => "file_open",
            Self::ModuleLoad => "module_load",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    fn accepts_version(self, version: u8) -> bool {
        matches!(
            (self, version),
            (Self::FileOpen, 3) | (Self::ModuleLoad, 2 | 3) | (Self::Tcp | Self::Udp, 2)
        )
    }

    fn flags(self) -> u32 {
        match self {
            // DISK_FILE_IO activates the classic FileIo provider. FILE_IO_INIT
            // selects its initiation events; the completion flag stays excluded.
            Self::FileOpen => EVENT_TRACE_FLAG_DISK_FILE_IO | EVENT_TRACE_FLAG_FILE_IO_INIT,
            Self::ModuleLoad => EVENT_TRACE_FLAG_IMAGE_LOAD,
            Self::Tcp | Self::Udp => EVENT_TRACE_FLAG_NETWORK_TCPIP,
        }
    }

    fn for_event(event: &EVENT_RECORD) -> Option<Self> {
        let header = &event.EventHeader;
        if u32::from(header.Flags) & EVENT_HEADER_FLAG_CLASSIC_HEADER == 0 {
            return None;
        }
        let provider = &header.ProviderId;
        let opcode = header.EventDescriptor.Opcode;
        if opcode == 64 && equal_guid(provider, &FileIoGuid) {
            Some(Self::FileOpen)
        } else if opcode == 10 && equal_guid(provider, &ImageLoadGuid) {
            Some(Self::ModuleLoad)
        } else if matches!(opcode, 10..=16 | 18 | 26..=32 | 34) && equal_guid(provider, &TcpIpGuid)
        {
            Some(Self::Tcp)
        } else if matches!(opcode, 10 | 11 | 26 | 27) && equal_guid(provider, &UdpIpGuid) {
            Some(Self::Udp)
        } else {
            None
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    seconds: u16,
    processes: Vec<ProcessRequest>,
    event_kinds: Vec<EventKind>,
    max_rows: usize,
    #[serde(default)]
    file_path_prefixes: Vec<String>,
    #[serde(default)]
    module_path_prefixes: Vec<String>,
    #[serde(default)]
    measure_visibility: bool,
}

fn plain_components(path: &str) -> bool {
    path.split('\\').all(|component| {
        !component.is_empty()
            && !component.ends_with(['.', ' '])
            && !component.chars().any(|ch| {
                ch.is_control() || matches!(ch, '/' | '*' | '?' | ':' | '"' | '<' | '>' | '|')
            })
    })
}

fn valid_file_prefix(prefix: &str) -> bool {
    if prefix.len() > MAX_PREFIX_BYTES {
        return false;
    }
    let prefix = prefix.strip_suffix('\\').unwrap_or(prefix);
    if let Some(path) = prefix.strip_prefix(r"\Device\HarddiskVolume") {
        let Some((volume, directory)) = path.split_once('\\') else {
            return false;
        };
        return !volume.is_empty()
            && volume.bytes().all(|byte| byte.is_ascii_digit())
            && plain_components(directory);
    }
    let Some(path) = prefix.strip_prefix(r"\??\") else {
        return false;
    };
    let Some((drive, directory)) = path.split_once('\\') else {
        return false;
    };
    matches!(drive.as_bytes(), [letter, b':'] if letter.is_ascii_alphabetic())
        && plain_components(directory)
}

fn matches_path(path: &str, prefix: &str) -> bool {
    let prefix = prefix.strip_suffix('\\').unwrap_or(prefix);
    path.strip_prefix(prefix).is_some_and(|suffix| {
        suffix.is_empty()
            || suffix == "\\"
            || suffix.strip_prefix('\\').is_some_and(plain_components)
    })
}

impl Request {
    pub(crate) fn contains_pid(&self, pid: u32) -> bool {
        self.processes.iter().any(|process| process.pid == pid)
    }

    pub(crate) fn validate(&self) -> io::Result<()> {
        if !(1..=60).contains(&self.seconds) || !(1..=MAX_ROWS).contains(&self.max_rows) {
            return Err(invalid(
                "target ETW requires 1 to 60 seconds and 1 to 8192 rows",
            ));
        }
        if !(1..=MAX_PROCESSES).contains(&self.processes.len()) {
            return Err(invalid("target ETW requires 1 to 64 process instances"));
        }
        let mut pids = HashSet::new();
        for process in &self.processes {
            let time = &process.creation_filetime;
            if process.pid == 0
                || process.pid == u32::MAX
                || !pids.insert(process.pid)
                || time.len() > 20
                || !time.bytes().all(|byte| byte.is_ascii_digit())
                || time.parse::<u64>().map_or(true, |time| time == 0)
            {
                return Err(invalid(
                    "target ETW requires distinct positive PIDs and positive decimal creation FILETIME values",
                ));
            }
        }
        if !(1..=4).contains(&self.event_kinds.len())
            || self
                .event_kinds
                .iter()
                .enumerate()
                .any(|(index, kind)| self.event_kinds[..index].contains(kind))
        {
            return Err(invalid("target ETW requires distinct event kinds"));
        }
        if self.event_kinds.contains(&EventKind::FileOpen) {
            if !(1..=MAX_PREFIXES).contains(&self.file_path_prefixes.len())
                || self
                    .file_path_prefixes
                    .iter()
                    .any(|prefix| !valid_file_prefix(prefix))
            {
                return Err(invalid(
                    r"file_open requires 1 to 8 explicit NT directory prefixes under \Device\HarddiskVolumeN\ or \??\X:\, at most 512 bytes each",
                ));
            }
        } else if !self.file_path_prefixes.is_empty() {
            return Err(invalid(
                "target ETW file_path_prefixes requires the file_open event kind",
            ));
        }
        if self.event_kinds.contains(&EventKind::ModuleLoad) {
            if !(1..=MAX_PREFIXES).contains(&self.module_path_prefixes.len())
                || self
                    .module_path_prefixes
                    .iter()
                    .any(|prefix| !valid_file_prefix(prefix))
            {
                return Err(invalid(
                    "module_load requires 1 to 8 explicit NT directory prefixes, at most 512 bytes each",
                ));
            }
        } else if !self.module_path_prefixes.is_empty() {
            return Err(invalid("module_path_prefixes requires module_load"));
        }
        Ok(())
    }

    fn flags(&self) -> live_collect::ProviderFlags {
        let required = self
            .event_kinds
            .iter()
            .fold(0, |flags, kind| flags | kind.flags());
        live_collect::ProviderFlags {
            required,
            excluded: observe::FLAGS & !required,
        }
    }
}

pub(crate) struct Capture {
    pub(crate) rows: Vec<Row>,
    pub(crate) frequency_hz: String,
    pub(crate) utc_anchors: Vec<Clock>,
    pub(crate) coverage_qpc: (i64, i64),
    pub(crate) coverage_complete: bool,
    pub(crate) receipt: Value,
}

#[derive(Serialize)]
struct Details<'a, T> {
    event_id: u16,
    opcode: u8,
    version: u8,
    process_creation_filetime: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    recorder_visible_qpc: Option<String>,
    #[serde(flatten)]
    metadata: T,
}

#[derive(Serialize)]
struct FileOpen {
    open_path: String,
    issuing_thread_id: u32,
}

#[derive(Serialize)]
struct ModuleLoad {
    module_path: String,
}

#[derive(Default, Serialize)]
struct Counts {
    received: u64,
    outside_selectors: u64,
    file_path_filtered: u64,
    module_path_filtered: u64,
    module_decoder_gap: u64,
    visibility_clock_failure: u64,
    unselected: u64,
    unmatched_initial_thread: u64,
    unknown_owner: u64,
    decoder_gap: u64,
    row_budget_dropped: u64,
    byte_budget_dropped: u64,
    retained: usize,
    retained_metadata_bytes: usize,
}

struct Retained {
    rows: Vec<Row>,
    max_rows: usize,
    measure_visibility: bool,
    counts: Counts,
}

impl Retained {
    fn new(max_rows: usize) -> Self {
        Self {
            rows: Vec::with_capacity(max_rows),
            max_rows,
            measure_visibility: false,
            counts: Counts::default(),
        }
    }

    fn add(
        &mut self,
        event: &EVENT_RECORD,
        kind: EventKind,
        process: &ProcessRequest,
        metadata: impl Serialize,
    ) {
        if self.rows.len() == self.max_rows {
            self.counts.row_budget_dropped += 1;
            return;
        }
        let header = &event.EventHeader;
        let descriptor = header.EventDescriptor;
        let recorder_visible_qpc = if self.measure_visibility {
            match timebase::qpc() {
                Ok(ticks) => Some(ticks.to_string()),
                Err(_) => {
                    self.counts.visibility_clock_failure += 1;
                    None
                }
            }
        } else {
            None
        };
        let details = Details {
            event_id: descriptor.Id,
            opcode: descriptor.Opcode,
            version: descriptor.Version,
            process_creation_filetime: &process.creation_filetime,
            recorder_visible_qpc,
            metadata,
        };
        let Ok(data) = serde_json::to_vec(&details) else {
            self.counts.decoder_gap += 1;
            return;
        };
        if data.len() > MAX_ROW_METADATA_BYTES
            || data.len() > MAX_METADATA_BYTES - self.counts.retained_metadata_bytes
        {
            self.counts.byte_budget_dropped += 1;
            return;
        }
        // The exact-sized allocation keeps retained capacity tied to the byte budget.
        let data = data.into_boxed_slice().into_vec();
        self.counts.retained_metadata_bytes += data.len();
        self.rows.push(Row {
            sequence: self.rows.len() as i64 + 1,
            qpc: header.TimeStamp,
            process_id: process.pid,
            kind: kind.as_str().to_owned(),
            data,
        });
        self.counts.retained = self.rows.len();
    }
}

struct Observer {
    request: Request,
    selection: std::sync::Arc<Selection>,
    retained: Retained,
}

impl Observer {
    fn process(&mut self, event: &EVENT_RECORD) {
        self.retained.counts.received += 1;
        let Some(kind) =
            EventKind::for_event(event).filter(|kind| self.request.event_kinds.contains(kind))
        else {
            self.retained.counts.outside_selectors += 1;
            return;
        };
        if !kind.accepts_version(event.EventHeader.EventDescriptor.Version) {
            self.retained.counts.decoder_gap += 1;
            if kind == EventKind::ModuleLoad {
                self.retained.counts.module_decoder_gap += 1;
            }
            return;
        }
        match kind {
            EventKind::FileOpen => self.file_open(event),
            EventKind::ModuleLoad => self.module_load(event),
            EventKind::Tcp | EventKind::Udp => self.network(event, kind),
        }
    }

    fn file_open(&mut self, event: &EVENT_RECORD) {
        let Some(tid) = observe::file_open_tid(event) else {
            self.retained.counts.unknown_owner += 1;
            return;
        };
        let Some(thread) = self.selection.threads.get(&tid) else {
            self.retained.counts.unmatched_initial_thread += 1;
            return;
        };
        let Some(open_path) = observe::file_open_path(event) else {
            self.retained.counts.decoder_gap += 1;
            return;
        };
        if !self
            .request
            .file_path_prefixes
            .iter()
            .any(|prefix| matches_path(&open_path, prefix))
        {
            self.retained.counts.file_path_filtered += 1;
            return;
        }
        self.retained.add(
            event,
            EventKind::FileOpen,
            &self.request.processes[self.selection.by_pid[&thread.pid]],
            FileOpen {
                open_path,
                issuing_thread_id: tid,
            },
        );
    }

    fn module_load(&mut self, event: &EVENT_RECORD) {
        let Some(pid) = observe::image_load_pid(event) else {
            self.retained.counts.unknown_owner += 1;
            self.retained.counts.module_decoder_gap += 1;
            return;
        };
        let Some(&index) = self.selection.by_pid.get(&pid) else {
            self.retained.counts.unselected += 1;
            return;
        };
        let Some(module_path) = observe::image_load_path(event) else {
            self.retained.counts.decoder_gap += 1;
            self.retained.counts.module_decoder_gap += 1;
            return;
        };
        if !self
            .request
            .module_path_prefixes
            .iter()
            .any(|prefix| matches_path(&module_path, prefix))
        {
            self.retained.counts.module_path_filtered += 1;
            return;
        }
        self.retained.add(
            event,
            EventKind::ModuleLoad,
            &self.request.processes[index],
            ModuleLoad { module_path },
        );
    }

    fn network(&mut self, event: &EVENT_RECORD, kind: EventKind) {
        let Some(pid) = observe::network_pid(event) else {
            self.retained.counts.unknown_owner += 1;
            return;
        };
        let Some(&index) = self.selection.by_pid.get(&pid) else {
            self.retained.counts.unselected += 1;
            return;
        };
        let Some(metadata) = observe::network_metadata(event) else {
            self.retained.counts.decoder_gap += 1;
            return;
        };
        self.retained
            .add(event, kind, &self.request.processes[index], metadata);
    }

    fn finish(mut self, session: live_collect::SessionReport, utc_anchors: Vec<Clock>) -> Capture {
        // An early cutoff can precede callbacks already delivered to the observer.
        let before_cutoff = self.retained.rows.len();
        self.retained
            .rows
            .retain(|row| row.qpc < session.window.end);
        let discarded_after_cutoff = before_cutoff - self.retained.rows.len();
        self.retained.counts.retained = self.retained.rows.len();
        self.retained.counts.retained_metadata_bytes =
            self.retained.rows.iter().map(|row| row.data.len()).sum();
        let counts = self.retained.counts;
        let file_selected = self.request.event_kinds.contains(&EventKind::FileOpen);
        let network_selected = self.request.flags().required & EVENT_TRACE_FLAG_NETWORK_TCPIP != 0;
        let unobserved_event_kinds: Vec<_> = self
            .request
            .event_kinds
            .iter()
            .copied()
            .filter(|kind| {
                !self
                    .retained
                    .rows
                    .iter()
                    .any(|row| row.kind == kind.as_str())
            })
            .collect();
        let mut partial_reasons = Vec::new();
        if !session.complete {
            partial_reasons.push("etw_session_incomplete");
        }
        if !unobserved_event_kinds.is_empty() {
            partial_reasons.push("unobserved_event_kinds");
        }
        if utc_anchors.len() != 2 {
            partial_reasons.push("utc_anchor_unavailable");
        }
        if counts.unknown_owner != 0 {
            partial_reasons.push("unknown_owner");
        }
        if counts.decoder_gap != 0 {
            partial_reasons.push("decoder_gap");
        }
        if counts.visibility_clock_failure != 0 {
            partial_reasons.push("visibility_clock_failure");
        }
        if counts.row_budget_dropped != 0 {
            partial_reasons.push("row_budget");
        }
        if counts.byte_budget_dropped != 0 {
            partial_reasons.push("metadata_byte_budget");
        }
        let mut process_status = Vec::with_capacity(self.request.processes.len());
        let mut all_running = true;
        let mut all_initial_threads_pinned = true;
        for (process, group) in self.request.processes.iter().zip(&self.selection.groups) {
            let running = matches!(alive(&group.handles[0]), Ok(true));
            process_status.push(json!({
                "pid": process.pid,
                "creation_filetime": process.creation_filetime,
                "running_at_readback": running,
                "initial_threads_pinned": group.pinned_threads,
                "initial_threads_unpinned": group.unpinned_threads,
            }));
            all_running &= running;
            all_initial_threads_pinned &= group.unpinned_threads == 0 && group.pinned_threads != 0;
        }
        if !all_running {
            partial_reasons.push("process_ended_or_unavailable_at_readback");
        }
        if file_selected && !all_initial_threads_pinned {
            partial_reasons.push("initial_threads_incomplete");
        }
        let coverage_complete = partial_reasons.is_empty();
        let coverage_qpc = (session.window.start, session.window.end);
        let frequency_hz = session.window.frequency.to_string();
        let receipt = json!({
            "schema_version": "trace_scalpel.target_etw_metadata.v1",
            "session": session,
            "selectors": self.request,
            "process_status": process_status,
            "coverage_complete": coverage_complete,
            "partial_reasons": partial_reasons,
            "unobserved_event_kinds": unobserved_event_kinds,
            "utc_anchors": utc_anchors,
            "counts": counts,
            "rows_discarded_after_cutoff": discarded_after_cutoff,
            "limits": {
                "max_initial_thread_handles": MAX_PINNED_THREADS,
                "max_open_path_utf16_units": observe::MAX_OPEN_PATH_UTF16_UNITS,
                "max_row_metadata_bytes": MAX_ROW_METADATA_BYTES,
                "max_total_metadata_bytes": MAX_METADATA_BYTES,
            },
            "row_scope": ROW_SCOPE,
            "loss_scope": LOSS_SCOPE,
            "file_scope": file_selected.then_some("classic FileIo Create v3 initiation, attributed to pinned initial threads and filtered by literal NT OpenPath directory prefix"),
            "module_scope": self.request.event_kinds.contains(&EventKind::ModuleLoad).then_some("classic Image_Load v2/v3 opcode 10 only, payload PID and literal NT FileName directory prefix; excludes unload and rundown"),
            "visibility_scope": self.request.measure_visibility.then_some("QueryPerformanceCounter sampled in callback after scope matching and before serialization; event-to-callback delay includes buffering and decoding, not action-to-event latency"),
            "network_scope": network_selected.then_some("selected classic TCP/IP and UDP/IP v2 events attributed by payload PID"),
            "sequence_order": "retained_callback_order",
        });
        Capture {
            rows: self.retained.rows,
            frequency_hz,
            utc_anchors,
            coverage_qpc,
            coverage_complete,
            receipt,
        }
    }
}

pub(crate) use live_collect::ActiveWindow;

pub(crate) fn capture_controlled(
    request: Request,
    on_ready: impl FnOnce(ActiveWindow) -> io::Result<()>,
) -> io::Result<Capture> {
    capture_inner(request, live_collect::BufferPool::SCOPED_TARGET, on_ready)
}

pub(crate) fn capture(request: Request) -> io::Result<Capture> {
    capture_controlled(request, |_| Ok(()))
}

#[cfg(test)]
pub(super) fn capture_with_low_reservation(
    request: Request,
    workload: impl FnOnce() -> io::Result<()>,
) -> io::Result<Capture> {
    capture_inner(request, live_collect::BufferPool::LOW_RESERVATION, |_| {
        workload()
    })
}

fn capture_inner(
    request: Request,
    buffers: live_collect::BufferPool,
    workload: impl FnOnce(ActiveWindow) -> io::Result<()>,
) -> io::Result<Capture> {
    request.validate()?;
    crate::startup::require_elevation()?;
    let clock_before = timebase::sample().ok();
    // Use one selection group per process so the existing group index is also
    // the index into the explicit process selectors.
    let groups = request
        .processes
        .iter()
        .cloned()
        .map(|process| GroupRequest {
            name: String::new(),
            processes: vec![process],
        })
        .collect();
    let flags = request.flags();
    let selection = Selection::pin(groups, flags.required & EVENT_TRACE_FLAG_FILE_IO_INIT != 0)?;
    let duration = Duration::from_secs(u64::from(request.seconds));
    let selection = std::sync::Arc::new(selection);
    let ready_selection = std::sync::Arc::clone(&selection);
    let mut retained = Retained::new(request.max_rows);
    retained.measure_visibility = request.measure_visibility;
    let observer = Observer {
        retained,
        request,
        selection,
    };
    let (observer, session) = live_collect::collect_controlled(
        flags,
        duration,
        buffers,
        |_| {
            observer.selection.verify_live()?;
            Ok(observer)
        },
        Observer::process,
        || ready_selection.verify_live(),
        workload,
    )?;
    let utc_anchors = [clock_before, timebase::sample().ok()]
        .into_iter()
        .flatten()
        .collect();
    Ok(observer.finish(session, utc_anchors))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use windows_sys::Win32::System::Diagnostics::Etw::{
        EVENT_HEADER_FLAG_64_BIT_HEADER, EVENT_TRACE_FLAG_FILE_IO,
    };

    const PREFIX: &str = r"\Device\HarddiskVolume12\fixture";

    fn network_request() -> Value {
        json!({
            "seconds": 1,
            "processes": [{"pid": 14, "creation_filetime": "1234"}],
            "event_kinds": ["tcp"],
            "max_rows": 1,
        })
    }

    #[test]
    fn module_selection_is_explicit_and_load_only() {
        let mut input = network_request();
        input["event_kinds"] = json!(["module_load"]);
        let request: Request = serde_json::from_value(input.clone()).unwrap();
        assert!(request.validate().is_err());
        input["module_path_prefixes"] = json!([PREFIX, r"\??\D:\scratch"]);
        input["measure_visibility"] = json!(true);
        let request: Request = serde_json::from_value(input).unwrap();
        request.validate().unwrap();
        assert_eq!(request.flags().required, EVENT_TRACE_FLAG_IMAGE_LOAD);
        assert!(request.measure_visibility);
        let mut event = EVENT_RECORD::default();
        event.EventHeader.Flags = EVENT_HEADER_FLAG_CLASSIC_HEADER as u16;
        event.EventHeader.ProviderId = ImageLoadGuid;
        for opcode in [2, 3, 4] {
            event.EventHeader.EventDescriptor.Opcode = opcode;
            assert!(EventKind::for_event(&event).is_none());
        }
        event.EventHeader.EventDescriptor.Opcode = 10;
        assert!(EventKind::for_event(&event) == Some(EventKind::ModuleLoad));
        assert!(EventKind::ModuleLoad.accepts_version(2));
        assert!(EventKind::ModuleLoad.accepts_version(3));
        assert!(!EventKind::ModuleLoad.accepts_version(4));
        assert!(matches_path(
            r"\??\D:\scratch\fixture.dll",
            r"\??\D:\scratch"
        ));
        assert!(matches_path(&format!("{PREFIX}\\fixture.dll"), PREFIX));
    }

    #[test]
    fn module_row_has_optional_visibility_sample() {
        let event = EVENT_RECORD::default();
        let process = ProcessRequest {
            pid: 14,
            creation_filetime: "1234".into(),
        };
        let mut retained = Retained::new(2);
        retained.add(
            &event,
            EventKind::ModuleLoad,
            &process,
            ModuleLoad {
                module_path: format!("{PREFIX}\\fixture.dll"),
            },
        );
        retained.measure_visibility = true;
        retained.add(
            &event,
            EventKind::ModuleLoad,
            &process,
            ModuleLoad {
                module_path: format!("{PREFIX}\\fixture.dll"),
            },
        );
        let first: Value = serde_json::from_slice(&retained.rows[0].data).unwrap();
        let second: Value = serde_json::from_slice(&retained.rows[1].data).unwrap();
        assert_eq!(first["process_creation_filetime"], "1234");
        assert_eq!(first["module_path"], format!("{PREFIX}\\fixture.dll"));
        assert!(first.get("recorder_visible_qpc").is_none());
        assert!(
            second["recorder_visible_qpc"]
                .as_str()
                .unwrap()
                .parse::<i64>()
                .is_ok()
        );
    }

    #[test]
    fn rejects_implicit_and_out_of_bounds_selectors() {
        let valid = |value| {
            serde_json::from_value::<Request>(value).is_ok_and(|request| request.validate().is_ok())
        };
        assert!(valid(network_request()));
        let mut no_limit = network_request();
        no_limit.as_object_mut().unwrap().remove("max_rows");
        assert!(!valid(no_limit));
        for (key, value) in [
            ("seconds", json!(61)),
            ("max_rows", json!(0)),
            ("max_rows", json!(MAX_ROWS + 1)),
            ("processes", json!([])),
            ("processes", json!([{"pid": 1, "creation_filetime": "0"}])),
            ("processes", json!([{"pid": 1, "creation_filetime": "+1"}])),
            (
                "processes",
                json!([{"pid": 1, "creation_filetime": "1", "name": "a"}]),
            ),
            (
                "processes",
                json!(vec![
                    json!({"pid": 1, "creation_filetime": "1"});
                    MAX_PROCESSES + 1
                ]),
            ),
            (
                "processes",
                json!([{"pid": 1, "creation_filetime": "1"}, {"pid": 1, "creation_filetime": "2"}]),
            ),
            ("event_kinds", json!([])),
            ("event_kinds", json!(["tcp", "tcp"])),
            ("event_kinds", json!(["file_open"])),
            ("event_kinds", json!(["ipc"])),
            ("file_path_prefixes", json!([PREFIX])),
            ("whole_system", json!(true)),
        ] {
            let mut value_to_test = network_request();
            value_to_test[key] = value;
            assert!(!valid(value_to_test), "{key}");
        }
    }

    #[test]
    fn file_prefixes_are_literal_directories_and_flags_exclude_completion() {
        let mut input = network_request();
        input["event_kinds"] = json!(["file_open"]);
        input["file_path_prefixes"] = json!([PREFIX, r"\??\D:\scratch\"]);
        let request: Request = serde_json::from_value(input).unwrap();
        request.validate().unwrap();
        assert_eq!(
            request.flags().required,
            EVENT_TRACE_FLAG_DISK_FILE_IO | EVENT_TRACE_FLAG_FILE_IO_INIT
        );
        assert_ne!(request.flags().excluded & EVENT_TRACE_FLAG_FILE_IO, 0);
        for prefix in [
            r"D:\scratch",
            r"\Device\HarddiskVolume12\",
            r"\Device\NamedPipe\fixture",
            r"\Device\HarddiskVolume12\fixture\..\private",
            r"\Device\HarddiskVolume12\fixture\*",
            r"\Device\HarddiskVolume12\fixture\\",
        ] {
            assert!(!valid_file_prefix(prefix), "{prefix}");
        }
        assert!(!valid_file_prefix(&format!(
            "{PREFIX}\\{}",
            "x".repeat(MAX_PREFIX_BYTES)
        )));
        assert!(matches_path(PREFIX, PREFIX));
        assert!(matches_path(&format!("{PREFIX}\\file.txt"), PREFIX));
        assert!(!matches_path(
            &format!("{PREFIX}-sibling\\file.txt"),
            PREFIX
        ));
        assert!(!matches_path(&format!("{PREFIX}\\..\\private.txt"), PREFIX));
        assert!(!matches_path(r"\fixture\file.txt", PREFIX));
        assert!(!matches_path(&PREFIX.to_ascii_uppercase(), PREFIX));
    }

    #[test]
    fn network_rows_require_selected_payload_identity_and_known_schema() {
        let request = serde_json::from_value(network_request()).unwrap();
        let mut observer = Observer {
            request,
            selection: std::sync::Arc::new(Selection {
                groups: Vec::new(),
                by_pid: HashMap::from([(14, 0)]),
                threads: HashMap::new(),
            }),
            retained: Retained::new(1),
        };
        let mut event = EVENT_RECORD::default();
        event.EventHeader.Flags =
            (EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_64_BIT_HEADER) as u16;
        event.EventHeader.ProviderId = TcpIpGuid;
        event.EventHeader.ProcessId = 14;
        event.EventHeader.TimeStamp = 23;
        event.EventHeader.EventDescriptor.Opcode = 10;
        event.EventHeader.EventDescriptor.Version = 2;
        let mut data = [
            22, 0, 0, 0, 19, 0, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2, 0x01, 0xbb, 0x9c, 0x40,
        ];
        event.UserData = data.as_mut_ptr().cast();
        event.UserDataLength = 20;
        observer.process(&event);
        assert_eq!(observer.retained.counts.unselected, 1);
        data[..4].copy_from_slice(&14u32.to_le_bytes());
        event.EventHeader.ProcessId = 22;
        event.EventHeader.ProviderId = UdpIpGuid;
        observer.process(&event);
        assert_eq!(observer.retained.counts.outside_selectors, 1);
        event.EventHeader.ProviderId = TcpIpGuid;
        event.EventHeader.EventDescriptor.Version = 1;
        observer.process(&event);
        event.EventHeader.EventDescriptor.Version = 2;
        event.UserDataLength = 4;
        observer.process(&event);
        assert_eq!(observer.retained.counts.decoder_gap, 2);
        event.UserDataLength = 0;
        observer.process(&event);
        assert_eq!(observer.retained.counts.unknown_owner, 1);
        event.UserDataLength = 20;
        observer.process(&event);
        observer.process(&event);
        assert_eq!(observer.retained.counts.received, 7);
        assert_eq!(observer.retained.counts.row_budget_dropped, 1);
        let row = &observer.retained.rows[0];
        assert_eq!(
            (row.sequence, row.qpc, row.process_id, row.kind.as_str()),
            (1, 23, 14, "tcp")
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&row.data).unwrap(),
            json!({
                "event_id": 0,
                "opcode": 10,
                "version": 2,
                "process_creation_filetime": "1234",
                "reported_size_bytes": 19,
                "source_address": "127.0.0.2",
                "destination_address": "127.0.0.1",
                "source_port": 40000,
                "destination_port": 443,
            })
        );
    }

    #[test]
    fn metadata_budget_bounds_retained_bytes_and_each_individual_row() {
        let mut retained = Retained::new(MAX_ROWS);
        let event = EVENT_RECORD::default();
        let process = ProcessRequest {
            pid: 14,
            creation_filetime: "1".into(),
        };
        let add_path = |retained: &mut Retained, path: &str| {
            retained.add(
                &event,
                EventKind::FileOpen,
                &process,
                FileOpen {
                    open_path: path.into(),
                    issuing_thread_id: 12,
                },
            );
        };
        add_path(&mut retained, &"x".repeat(MAX_ROW_METADATA_BYTES));
        assert_eq!(retained.counts.byte_budget_dropped, 1);
        let path = "界".repeat(observe::MAX_OPEN_PATH_UTF16_UNITS);
        for _ in 0..(MAX_METADATA_BYTES / path.len()) + 1 {
            add_path(&mut retained, &path);
        }
        assert!(retained.counts.byte_budget_dropped > 1);
        assert_eq!(retained.counts.row_budget_dropped, 0);
        let bytes = retained
            .rows
            .iter()
            .map(|row| row.data.len())
            .sum::<usize>();
        assert_eq!(bytes, retained.counts.retained_metadata_bytes);
        assert!(bytes <= MAX_METADATA_BYTES);
        assert!(bytes + retained.rows[0].data.len() > MAX_METADATA_BYTES);
    }
}
