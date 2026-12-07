use serde::Serialize;
use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_RECORD, EVENT_TRACE_FLAG_DISK_FILE_IO, EVENT_TRACE_FLAG_FILE_IO_INIT, FileIoGuid,
};

use super::{EventKind, Module, Observer, PathSelector};
use crate::etw::live_survey::target::{matches_path, observe};

pub(super) const OPEN: Module = Module {
    id: "windows.etw.file_open",
    kind: EventKind::FileOpen,
    event_name: "file_open",
    // DISK_FILE_IO activates the provider. FILE_IO_INIT selects initiation.
    flags: EVENT_TRACE_FLAG_DISK_FILE_IO | EVENT_TRACE_FLAG_FILE_IO_INIT,
    provider: FileIoGuid,
    opcode: |opcode| opcode == 64,
    versions: &[3],
    path_selector: Some(PathSelector::File),
    pin_initial_threads: true,
    scope: "classic FileIo Create v3 initiation, attributed to pinned initial threads and filtered by literal NT OpenPath directory prefix",
    observe: record,
};

#[derive(Serialize)]
struct FileOpen {
    open_path: String,
    issuing_thread_id: u32,
}

fn record(observer: &mut Observer, event: &EVENT_RECORD, kind: EventKind) {
    let Some(tid) = observe::file_open_tid(event) else {
        observer.retained.counts.unknown_owner += 1;
        return;
    };
    let Some(thread) = observer.selection.threads.get(&tid) else {
        observer.retained.counts.unmatched_initial_thread += 1;
        return;
    };
    let Some(open_path) = observe::file_open_path(event) else {
        observer.retained.counts.decoder_gap += 1;
        return;
    };
    if !observer
        .request
        .file_path_prefixes
        .iter()
        .any(|prefix| matches_path(&open_path, prefix))
    {
        observer.retained.counts.file_path_filtered += 1;
        return;
    }
    observer.retained.add(
        event,
        kind,
        &observer.request.processes[observer.selection.by_pid[&thread.pid]],
        FileOpen {
            open_path,
            issuing_thread_id: tid,
        },
    );
}
