use serde::Serialize;
use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_RECORD, EVENT_TRACE_FLAG_IMAGE_LOAD, ImageLoadGuid,
};

use super::{EventKind, Module, Observer, PathSelector};
use crate::etw::live_survey::target::{matches_path, observe};

pub(super) const LOAD: Module = Module {
    id: "windows.etw.module_load",
    kind: EventKind::ModuleLoad,
    event_name: "module_load",
    flags: EVENT_TRACE_FLAG_IMAGE_LOAD,
    provider: ImageLoadGuid,
    opcode: |opcode| opcode == 10,
    versions: &[2, 3],
    path_selector: Some(PathSelector::Module),
    pin_initial_threads: false,
    scope: "classic Image_Load v2/v3 opcode 10 only, payload PID and literal NT FileName directory prefix; excludes unload and rundown",
    observe: record,
};

#[derive(Serialize)]
struct ModuleLoad {
    module_path: String,
}

fn record(observer: &mut Observer, event: &EVENT_RECORD, kind: EventKind) {
    let Some(pid) = observe::image_load_pid(event) else {
        observer.retained.counts.unknown_owner += 1;
        observer.retained.counts.module_decoder_gap += 1;
        return;
    };
    let Some(&index) = observer.selection.by_pid.get(&pid) else {
        observer.retained.counts.unselected += 1;
        return;
    };
    let Some(module_path) = observe::image_load_path(event) else {
        observer.retained.counts.decoder_gap += 1;
        observer.retained.counts.module_decoder_gap += 1;
        return;
    };
    if !observer
        .request
        .module_path_prefixes
        .iter()
        .any(|prefix| matches_path(&module_path, prefix))
    {
        observer.retained.counts.module_path_filtered += 1;
        return;
    }
    observer.retained.add(
        event,
        kind,
        &observer.request.processes[index],
        ModuleLoad { module_path },
    );
}
