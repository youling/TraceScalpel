//! Bounded metadata retention for explicitly selected process instances.

use std::collections::{HashMap, HashSet};
use std::io;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use windows_sys::Win32::System::Diagnostics::Etw::{EVENT_RECORD, EVENT_TRACE_FLAG_NETWORK_TCPIP};

use super::{GroupRequest, MAX_PINNED_THREADS, ProcessRequest, Selection, alive, invalid};
use crate::etw::{live_collect, observe};
use crate::storage::Row;
use crate::timebase::{self, Clock};

#[path = "target_modules/buffering.rs"]
mod buffering;
#[path = "target_modules/mod.rs"]
mod modules;
pub(crate) use buffering::Batches;
use buffering::{Buffering, Spool};
use modules::{EventKind, Module, REGISTRY};

const MAX_PROCESSES: usize = 64;
const MAX_PREFIXES: usize = 8;
const MAX_PREFIX_BYTES: usize = 512;
const MAX_ROWS: usize = 8192;
const MAX_ROW_METADATA_BYTES: usize = 4095;
const MAX_METADATA_BYTES: usize = 2 * 1024 * 1024;

pub(crate) const ROW_SCOPE: &str = "selected_target_process_instances";
pub(crate) const LOSS_SCOPE: &str = "etw_session";

#[derive(Clone, Deserialize, Serialize)]
#[serde(try_from = "WireRequest")]
pub(crate) struct Request {
    seconds: u16,
    processes: Vec<ProcessRequest>,
    event_kinds: Vec<EventKind>,
    #[serde(skip)]
    selected: Vec<&'static Module>,
    buffering: Buffering,
    max_rows: usize,
    file_path_prefixes: Vec<String>,
    module_path_prefixes: Vec<String>,
    measure_visibility: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequest {
    seconds: u16,
    processes: Vec<ProcessRequest>,
    max_rows: usize,
    #[serde(default)]
    buffering: Buffering,
    #[serde(default, deserialize_with = "present")]
    event_kinds: Option<Vec<EventKind>>,
    #[serde(default, deserialize_with = "present")]
    modules: Option<Vec<ModuleRequest>>,
    #[serde(default, deserialize_with = "present")]
    file_path_prefixes: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    module_path_prefixes: Option<Vec<String>>,
    #[serde(default)]
    measure_visibility: bool,
}

fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleRequest {
    id: String,
    #[serde(default, deserialize_with = "present")]
    options: Option<Box<RawValue>>,
}

impl TryFrom<WireRequest> for Request {
    type Error = &'static str;

    fn try_from(wire: WireRequest) -> Result<Self, Self::Error> {
        let has_legacy_paths =
            wire.file_path_prefixes.is_some() || wire.module_path_prefixes.is_some();
        let mut request = Self {
            seconds: wire.seconds,
            processes: wire.processes,
            event_kinds: Vec::new(),
            selected: Vec::new(),
            buffering: wire.buffering,
            max_rows: wire.max_rows,
            file_path_prefixes: wire.file_path_prefixes.unwrap_or_default(),
            module_path_prefixes: wire.module_path_prefixes.unwrap_or_default(),
            measure_visibility: wire.measure_visibility,
        };
        match (wire.event_kinds, wire.modules) {
            (Some(kinds), None) => request.event_kinds = kinds,
            (None, Some(modules)) if !has_legacy_paths => {
                for selected in modules {
                    let module = REGISTRY
                        .iter()
                        .find(|module| module.id == selected.id)
                        .ok_or("unknown capture module")?;
                    if request.event_kinds.contains(&module.kind) {
                        return Err("duplicate capture module");
                    }
                    module.configure(&mut request, selected.options.as_deref())?;
                    request.event_kinds.push(module.kind);
                }
            }
            _ => return Err("select capture modules or use legacy event_kinds and path fields"),
        }
        // Compile only supported and requested providers, in registry order.
        request.selected = REGISTRY
            .iter()
            .filter(|m| request.event_kinds.contains(&m.kind))
            .collect();
        Ok(request)
    }
}

pub(crate) fn buffering_catalog() -> Value {
    json!({"default":Buffering::Memory,"modes":[Buffering::Memory.plan(), Buffering::Segmented.plan()]})
}

pub(crate) fn module_catalog() -> Vec<Value> {
    REGISTRY.iter().map(Module::contract).collect()
}

pub(crate) fn event_kind_names() -> Vec<&'static str> {
    REGISTRY.iter().map(|module| module.event_name).collect()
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
    pub(crate) fn contains_instance(&self, pid: u32, creation: u64) -> bool {
        self.processes.iter().any(|process| {
            process.pid == pid && process.creation_filetime.parse::<u64>().ok() == Some(creation)
        })
    }

    pub(crate) fn contains_pid(&self, pid: u32) -> bool {
        self.processes.iter().any(|process| process.pid == pid)
    }

    pub(crate) fn validate(&self) -> io::Result<()> {
        if !(1..=60).contains(&self.seconds)
            || !(1..=self.buffering.rows()).contains(&self.max_rows)
        {
            return Err(invalid(
                "target ETW requires 1 to 60 seconds and a positive row count within the selected buffering limit",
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
        if !(1..=REGISTRY.len()).contains(&self.event_kinds.len())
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
            .fold(0, |flags, kind| flags | kind.module().flags);
        live_collect::ProviderFlags {
            required,
            excluded: REGISTRY
                .iter()
                .fold(observe::FLAGS, |flags, module| flags | module.flags)
                & !required,
        }
    }

    fn pin_initial_threads(&self) -> bool {
        self.event_kinds
            .iter()
            .any(|kind| kind.module().pin_initial_threads)
    }

    pub(crate) fn plan(&self) -> io::Result<Value> {
        self.validate()?;
        let permission = match crate::startup::token_elevated() {
            Ok(true) => "elevated",
            Ok(false) => "needs_elevation",
            Err(_) => "unknown",
        };
        Ok(json!({
            "schema_version": "tracescalpel.capture_plan.v1",
            "state": "planned",
            "capture_permission": permission,
            "adapter": modules::ADAPTER,
            "modules": self.event_kinds.iter().map(|kind| kind.module().configured(self)).collect::<Vec<_>>(),
            "processes": self.processes,
            "seconds": self.seconds,
            "max_rows": self.max_rows,
            "max_retained_metadata_bytes": self.buffering.bytes(),
            "buffering": self.buffering.plan(),
            "measure_visibility": self.measure_visibility,
            "requested_provider_flags": self.flags().required,
        }))
    }
}

pub(crate) struct Capture {
    pub(crate) rows: Batches,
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
    queue_dropped: u64,
    retained: usize,
    retained_metadata_bytes: usize,
}

struct Retained {
    rows: Vec<Row>,
    spool: Option<Spool>,
    scratch: Vec<u8>,
    max_rows: usize,
    measure_visibility: bool,
    counts: Counts,
}

impl Retained {
    fn new(max_rows: usize) -> Self {
        Self {
            rows: Vec::with_capacity(max_rows),
            spool: None,
            scratch: Vec::with_capacity(512),
            max_rows,
            measure_visibility: false,
            counts: Counts::default(),
        }
    }

    fn segmented(max_rows: usize, file: &std::path::Path) -> io::Result<Self> {
        let mut retained = Self::new(buffering::BATCH_ROWS);
        retained.max_rows = max_rows;
        retained.spool = Some(Spool::start(file)?);
        Ok(retained)
    }

    fn add(
        &mut self,
        event: &EVENT_RECORD,
        kind: EventKind,
        process: &ProcessRequest,
        metadata: impl Serialize,
    ) {
        if self.counts.retained == self.max_rows {
            self.counts.row_budget_dropped += 1;
            return;
        }
        let byte_limit = match &mut self.spool {
            Some(spool) => {
                if !spool.ready(&mut self.rows) {
                    self.counts.queue_dropped += 1;
                    return;
                }
                Buffering::Segmented.bytes()
            }
            None => MAX_METADATA_BYTES,
        };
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
        self.scratch.clear();
        if serde_json::to_writer(&mut self.scratch, &details).is_err() {
            self.counts.decoder_gap += 1;
            return;
        }
        let size = self.scratch.len();
        if size > MAX_ROW_METADATA_BYTES || size > byte_limit - self.counts.retained_metadata_bytes
        {
            self.counts.byte_budget_dropped += 1;
            return;
        }
        if let Some(spool) = &mut self.spool {
            spool.account(size);
        }
        self.counts.retained_metadata_bytes += size;
        self.counts.retained += 1;
        self.rows.push(Row {
            sequence: self.counts.retained as i64,
            qpc: header.TimeStamp,
            process_id: process.pid,
            kind: kind.as_str().to_owned(),
            data: self.scratch.clone(),
        });
    }
}

struct Observer {
    request: Request,
    selection: std::sync::Arc<Selection>,
    retained: Retained,
}

impl Observer {
    // Selection::pin has already verified and retained every requested instance.
    // Its group order is the selector order. A single target needs no hash lookup.
    fn target_index(&self, pid: u32) -> Option<usize> {
        match self.request.processes.as_slice() {
            [only] => (only.pid == pid).then_some(0),
            _ => self.selection.by_pid.get(&pid).copied(),
        }
    }

    fn process(&mut self, event: &EVENT_RECORD) {
        self.retained.counts.received += 1;
        let Some(module) = Module::for_event(&self.request.selected, event) else {
            self.retained.counts.outside_selectors += 1;
            return;
        };
        if !module
            .versions
            .contains(&event.EventHeader.EventDescriptor.Version)
        {
            self.retained.counts.decoder_gap += 1;
            if module.kind == EventKind::ModuleLoad {
                self.retained.counts.module_decoder_gap += 1;
            }
            return;
        }
        (module.observe)(self, event, module.kind);
    }

    fn finish(
        self,
        session: live_collect::SessionReport,
        utc_anchors: Vec<Clock>,
    ) -> io::Result<Capture> {
        let mut counts = self.retained.counts;
        let before_cutoff = counts.retained;
        let mut rows =
            Batches::finish(self.retained.spool, self.retained.rows, session.window.end)?;
        let file_selected = self.request.event_kinds.contains(&EventKind::FileOpen);
        let network_selected = self.request.flags().required & EVENT_TRACE_FLAG_NETWORK_TCPIP != 0;
        let mut retained_per_kind = HashMap::<String, usize>::new();
        counts.retained = 0;
        counts.retained_metadata_bytes = 0;
        rows.visit(|batch| {
            counts.retained += batch.len();
            for row in batch {
                counts.retained_metadata_bytes += row.data.len();
                if let Some(count) = retained_per_kind.get_mut(&row.kind) {
                    *count += 1;
                } else {
                    retained_per_kind.insert(row.kind.clone(), 1);
                }
            }
            Ok(())
        })?;
        let discarded_after_cutoff = before_cutoff - counts.retained;
        let unobserved_event_kinds: Vec<_> = self
            .request
            .event_kinds
            .iter()
            .copied()
            .filter(|kind| !retained_per_kind.contains_key(kind.as_str()))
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
        if counts.queue_dropped != 0 {
            partial_reasons.push("writer_queue_full");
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
        if self.request.pin_initial_threads() && !all_initial_threads_pinned {
            partial_reasons.push("initial_threads_incomplete");
        }
        let coverage_complete = partial_reasons.is_empty();
        let coverage_qpc = (session.window.start, session.window.end);
        let frequency_hz = session.window.frequency.to_string();
        let capture_modules: Vec<_> = self
            .request
            .event_kinds
            .iter()
            .map(|kind| {
                let mut report = kind.module().configured(&self.request);
                report["retained_rows"] =
                    json!(retained_per_kind.get(kind.as_str()).copied().unwrap_or(0));
                report
            })
            .collect();
        let receipt = json!({
            "schema_version": "trace_scalpel.target_etw_metadata.v1",
            "session": session,
            "selectors": self.request,
            "capture_modules": capture_modules,
            "process_status": process_status,
            "coverage_complete": coverage_complete,
            "partial_reasons": partial_reasons,
            "unobserved_event_kinds": unobserved_event_kinds,
            "utc_anchors": utc_anchors,
            "counts": counts,
            "buffering": rows.report(self.request.buffering, before_cutoff),
            "rows_discarded_after_cutoff": discarded_after_cutoff,
            "limits": {
                "max_initial_thread_handles": MAX_PINNED_THREADS,
                "max_open_path_utf16_units": observe::MAX_OPEN_PATH_UTF16_UNITS,
                "max_row_metadata_bytes": MAX_ROW_METADATA_BYTES,
                "max_total_metadata_bytes": self.request.buffering.bytes(),
            },
            "row_scope": ROW_SCOPE,
            "loss_scope": LOSS_SCOPE,
            "file_scope": file_selected.then_some(EventKind::FileOpen.module().scope),
            "module_scope": self.request.event_kinds.contains(&EventKind::ModuleLoad).then_some(EventKind::ModuleLoad.module().scope),
            "visibility_scope": self.request.measure_visibility.then_some("QueryPerformanceCounter sampled in callback after scope matching and before serialization; event-to-callback delay includes buffering and decoding, not action-to-event latency"),
            "network_scope": network_selected.then_some("selected classic TCP/IP and UDP/IP v2 events attributed by payload PID"),
            "sequence_order": "retained_callback_order",
        });
        Ok(Capture {
            rows,
            frequency_hz,
            utc_anchors,
            coverage_qpc,
            coverage_complete,
            receipt,
        })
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
    let selection = Selection::pin(groups, request.pin_initial_threads())?;
    let duration = Duration::from_secs(u64::from(request.seconds));
    let selection = std::sync::Arc::new(selection);
    let ready_selection = std::sync::Arc::clone(&selection);
    let mut retained = match request.buffering {
        Buffering::Memory => Retained::new(request.max_rows),
        Buffering::Segmented => {
            let file = crate::startup::evidence_directory()?
                .join(format!("{}.pending", crate::fixture::new_etw_capture_id()?));
            Retained::segmented(request.max_rows, &file)?
        }
    };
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
    observer.finish(session, utc_anchors)
}

#[cfg(test)]
#[path = "target_modules/filter_bench.rs"]
mod filter_bench;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use windows_sys::Win32::System::Diagnostics::Etw::{
        EVENT_HEADER_FLAG_64_BIT_HEADER, EVENT_HEADER_FLAG_CLASSIC_HEADER,
        EVENT_TRACE_FLAG_DISK_FILE_IO, EVENT_TRACE_FLAG_FILE_IO, EVENT_TRACE_FLAG_FILE_IO_INIT,
        EVENT_TRACE_FLAG_IMAGE_LOAD, ImageLoadGuid, TcpIpGuid, UdpIpGuid,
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
            assert!(Module::for_event(&request.selected, &event).is_none());
        }
        event.EventHeader.EventDescriptor.Opcode = 10;
        let module = Module::for_event(&request.selected, &event).unwrap();
        assert!(module.kind == EventKind::ModuleLoad);
        assert!(module.versions.contains(&2));
        assert!(module.versions.contains(&3));
        assert!(!module.versions.contains(&4));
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
            json!({"module_path": format!("{PREFIX}\\fixture.dll")}),
        );
        retained.measure_visibility = true;
        retained.add(
            &event,
            EventKind::ModuleLoad,
            &process,
            json!({"module_path": format!("{PREFIX}\\fixture.dll")}),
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
    fn segmented_limits_require_opt_in_and_multiple_targets_keep_their_index() {
        let mut input = network_request();
        input["max_rows"] = json!(24576);
        input["processes"] =
            json!([{"pid":14,"creation_filetime":"10"},{"pid":21,"creation_filetime":"11"}]);
        assert!(
            serde_json::from_value::<Request>(input.clone())
                .unwrap()
                .validate()
                .is_err()
        );
        for invalid in [json!(null), json!("unlimited")] {
            input["buffering"] = invalid;
            assert!(serde_json::from_value::<Request>(input.clone()).is_err());
        }
        input["buffering"] = json!("segmented");
        let request = serde_json::from_value::<Request>(input.clone()).unwrap();
        assert_eq!(
            request.plan().unwrap()["max_retained_metadata_bytes"],
            6 * 1024 * 1024
        );
        let observer = Observer {
            request,
            selection: std::sync::Arc::new(Selection {
                groups: Vec::new(),
                by_pid: HashMap::from([(14, 0), (21, 1)]),
                threads: HashMap::new(),
            }),
            retained: Retained::new(1),
        };
        assert_eq!(observer.target_index(21), Some(1));
        assert_eq!(observer.target_index(14), Some(0));
        assert_eq!(observer.target_index(12), None);
        input["max_rows"] = json!(24577);
        assert!(
            serde_json::from_value::<Request>(input)
                .unwrap()
                .validate()
                .is_err()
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
                json!({"open_path": path, "issuing_thread_id": 12}),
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

#[cfg(test)]
#[path = "target_modules/burst_bench.rs"]
mod burst_bench;
