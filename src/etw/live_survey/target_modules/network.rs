use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_RECORD, EVENT_TRACE_FLAG_NETWORK_TCPIP, TcpIpGuid, UdpIpGuid,
};

use super::{EventKind, Module, Observer};
use crate::etw::observe;

pub(super) const TCP: Module = Module {
    id: "windows.etw.tcp",
    kind: EventKind::Tcp,
    event_name: "tcp",
    flags: EVENT_TRACE_FLAG_NETWORK_TCPIP,
    provider: TcpIpGuid,
    opcode: |opcode| matches!(opcode, 10..=16 | 18 | 26..=32 | 34),
    versions: &[2],
    path_selector: None,
    pin_initial_threads: false,
    scope: "classic TCP/IP v2 records attributed by payload PID; UDP is discarded when unselected",
    observe: record,
};

pub(super) const UDP: Module = Module {
    id: "windows.etw.udp",
    kind: EventKind::Udp,
    event_name: "udp",
    provider: UdpIpGuid,
    opcode: |opcode| matches!(opcode, 10 | 11 | 26 | 27),
    scope: "classic UDP/IP v2 records attributed by payload PID; TCP is discarded when unselected",
    ..TCP
};

fn record(observer: &mut Observer, event: &EVENT_RECORD, kind: EventKind) {
    let Some(pid) = observe::network_pid(event) else {
        observer.retained.counts.unknown_owner += 1;
        return;
    };
    let Some(&index) = observer.selection.by_pid.get(&pid) else {
        observer.retained.counts.unselected += 1;
        return;
    };
    let Some(metadata) = observe::network_metadata(event) else {
        observer.retained.counts.decoder_gap += 1;
        return;
    };
    observer
        .retained
        .add(event, kind, &observer.request.processes[index], metadata);
}
