//! Classify documented classic SystemTraceProvider records for aggregate counters.
//!
//! Read numeric process or thread identity and, for supported FileIo opens, a
//! local named-pipe namespace prefix. All payload access is callback-scoped.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null;

use serde::Serialize;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Diagnostics::Etw::{
    ALPCGuid, DiskIoGuid, EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_HEADER_FLAG_64_BIT_HEADER,
    EVENT_HEADER_FLAG_CLASSIC_HEADER, EVENT_RECORD, EVENT_TRACE_FLAG_ALPC,
    EVENT_TRACE_FLAG_DISK_FILE_IO, EVENT_TRACE_FLAG_DISK_IO, EVENT_TRACE_FLAG_FILE_IO,
    EVENT_TRACE_FLAG_FILE_IO_INIT, EVENT_TRACE_FLAG_IMAGE_LOAD, EVENT_TRACE_FLAG_NETWORK_TCPIP,
    EVENT_TRACE_FLAG_PROCESS, EVENT_TRACE_FLAG_THREAD, FileIoGuid, ImageLoadGuid,
    PROPERTY_DATA_DESCRIPTOR, ProcessGuid, TcpIpGuid, TdhGetProperty, TdhGetPropertySize,
    ThreadGuid, UdpIpGuid,
};
use windows_sys::core::{PCWSTR, w};

use super::equal_guid;

pub(super) const FLAGS: u32 = EVENT_TRACE_FLAG_PROCESS
    | EVENT_TRACE_FLAG_THREAD
    | EVENT_TRACE_FLAG_IMAGE_LOAD
    | EVENT_TRACE_FLAG_FILE_IO
    | EVENT_TRACE_FLAG_FILE_IO_INIT
    | EVENT_TRACE_FLAG_DISK_IO
    | EVENT_TRACE_FLAG_DISK_FILE_IO
    | EVENT_TRACE_FLAG_NETWORK_TCPIP
    | EVENT_TRACE_FLAG_ALPC;

pub(super) const SOURCES: &[&str] = &[
    "process",
    "thread",
    "image",
    "file",
    "disk",
    "tcp",
    "udp",
    "alpc",
    "pipe_open",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Activity {
    pub(super) source: &'static str,
    pub(super) owner_pid: Option<u32>,
    pub(super) issuing_tid: Option<u32>,
}

fn valid_id(id: u32) -> Option<u32> {
    (id != 0 && id != u32::MAX).then_some(id)
}

fn property(event: &EVENT_RECORD, name: PCWSTR, buffer: &mut [u8]) -> Option<usize> {
    if event.UserData.is_null() || event.UserDataLength == 0 {
        return None;
    }
    let descriptor = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let mut size = 0;
    // SAFETY: The ETW event, its data and its header belong to the active callback.
    // The requested name is a static, NUL-terminated schema property.
    let status = unsafe { TdhGetPropertySize(event, 0, null(), 1, &descriptor, &mut size) };
    if status != ERROR_SUCCESS
        || size == 0
        || size > u32::from(event.UserDataLength)
        || size as usize > buffer.len()
    {
        return None;
    }
    // SAFETY: ETW still owns the callback record and the output can hold the requested bytes.
    let status =
        unsafe { TdhGetProperty(event, 0, null(), 1, &descriptor, size, buffer.as_mut_ptr()) };
    (status == ERROR_SUCCESS).then_some(size as usize)
}

// The process, thread, and image payload schemas carry the subject PID. In
// particular, a start record's header can refer to its creator.
// https://learn.microsoft.com/en-us/windows/win32/etw/process-typegroup1
// https://learn.microsoft.com/en-us/windows/win32/etw/thread-typegroup1
// https://learn.microsoft.com/en-us/windows/win32/etw/image-load
fn named_id(event: &EVENT_RECORD, name: PCWSTR, pointer_sized: bool) -> Option<u32> {
    let mut bytes = [0; 8];
    let available = if pointer_sized { 8 } else { 4 };
    let value = match property(event, name, &mut bytes[..available])? {
        4 => u32::from_le_bytes(bytes[..4].try_into().ok()?),
        8 if bitness(event) == EVENT_HEADER_FLAG_64_BIT_HEADER => {
            u32::try_from(u64::from_le_bytes(bytes)).ok()?
        }
        _ => return None,
    };
    valid_id(value)
}

fn bitness(event: &EVENT_RECORD) -> u32 {
    u32::from(event.EventHeader.Flags)
        & (EVENT_HEADER_FLAG_32_BIT_HEADER | EVENT_HEADER_FLAG_64_BIT_HEADER)
}

fn has_pipe_prefix(bytes: &[u8]) -> bool {
    let (units, tail) = bytes.as_chunks::<2>();
    if !tail.is_empty() || units.last() != Some(&[0, 0]) {
        return false;
    }
    let prefixes: &[&[u8]] = &[br"\Device\NamedPipe\", br"\??\pipe\", br"\\.\pipe\"];
    prefixes.iter().any(|prefix| {
        units.len() > prefix.len() + 1
            && units[prefix.len()] != [0, 0]
            && units
                .iter()
                .zip(prefix.iter())
                .all(|(&[low, high], byte)| high == 0 && low.eq_ignore_ascii_case(byte))
    })
}

fn named_pipe_open(event: &EVENT_RECORD) -> bool {
    let mut path = [0; 4096];
    property(event, w!("OpenPath"), &mut path).is_some_and(|count| has_pipe_prefix(&path[..count]))
}

pub(super) const MAX_OPEN_PATH_UTF16_UNITS: usize = 512;

/// Read only the owner field of a classic FileIo_Create v3 event.
pub(super) fn file_open_tid(event: &EVENT_RECORD) -> Option<u32> {
    named_id(event, w!("TTID"), true)
}

fn decode_open_path(bytes: &[u8]) -> Option<String> {
    let (units, tail) = bytes.as_chunks::<2>();
    let (last, path) = units.split_last()?;
    if !tail.is_empty() || path.is_empty() || *last != [0, 0] || path.contains(&[0, 0]) {
        return None;
    }
    char::decode_utf16(path.iter().copied().map(u16::from_le_bytes))
        .collect::<Result<_, _>>()
        .ok()
}

/// Read only OpenPath from an already attributed classic FileIo_Create v3 event.
pub(super) fn file_open_path(event: &EVENT_RECORD) -> Option<String> {
    let mut path = [0; (MAX_OPEN_PATH_UTF16_UNITS + 1) * 2];
    let length = property(event, w!("OpenPath"), &mut path)?;
    decode_open_path(&path[..length])
}

// Named TDH fields shared by documented Image_Load and observed v3 on Windows.
// v3 adds signature fields, so keep the decoder independent of fixed offsets.
// https://learn.microsoft.com/en-us/windows/win32/etw/image-load
pub(super) fn image_load_pid(event: &EVENT_RECORD) -> Option<u32> {
    named_id(event, w!("ProcessId"), false)
}

pub(super) fn image_load_path(event: &EVENT_RECORD) -> Option<String> {
    let mut path = [0; (MAX_OPEN_PATH_UTF16_UNITS + 1) * 2];
    let length = property(event, w!("FileName"), &mut path)?;
    decode_open_path(&path[..length])
}

// All documented v2 TCP/UDP send/receive/connection classes put fixed-width
// UInt32 PID first, in both IPv4 and IPv6. Opcode 17 (Fail) has no PID.
// https://learn.microsoft.com/en-us/windows/win32/etw/tcpip-typegroup3
// https://learn.microsoft.com/en-us/windows/win32/etw/udpip-typegroup2
pub(super) fn network_pid(event: &EVENT_RECORD) -> Option<u32> {
    let header = &event.EventHeader;
    let descriptor = header.EventDescriptor;
    if descriptor.Version != 2
        || descriptor.Opcode == 17
        || !matches!(
            bitness(event),
            EVENT_HEADER_FLAG_32_BIT_HEADER | EVENT_HEADER_FLAG_64_BIT_HEADER
        )
        || event.UserDataLength < 4
        || event.UserData.is_null()
    {
        return None;
    }
    // SAFETY: The active ETW callback owns at least four readable bytes here.
    // This fixed UInt32 has no pointer-width dependency and can be unaligned.
    let pid = u32::from_le(unsafe { event.UserData.cast::<u32>().read_unaligned() });
    valid_id(pid)
}

#[derive(Serialize)]
pub(super) struct NetworkMetadata {
    reported_size_bytes: u32,
    source_address: IpAddr,
    source_port: u16,
    destination_address: IpAddr,
    destination_port: u16,
}

// Read only the v2 fields shared by the supported TCP/UDP opcodes after PID attribution.
// See the Microsoft MOF classes above and the KernelTraceEventParser implementations:
// https://github.com/microsoft/perfview/blob/main/src/TraceEvent/Parsers/KernelTraceEventParser.cs
pub(super) fn network_metadata(event: &EVENT_RECORD) -> Option<NetworkMetadata> {
    let ipv6 = event.EventHeader.EventDescriptor.Opcode >= 26;
    let length = if ipv6 { 44 } else { 20 };
    if usize::from(event.UserDataLength) < length || event.UserData.is_null() {
        return None;
    }
    // SAFETY: The ETW callback owns the readable payload for UserDataLength bytes.
    // Only the documented fixed-width prefix is read; all optional tail fields are ignored.
    let bytes = unsafe { std::slice::from_raw_parts(event.UserData.cast::<u8>(), length) };
    let (destination_address, source_address, ports) = if ipv6 {
        let destination: [u8; 16] = bytes[8..24].try_into().ok()?;
        let source: [u8; 16] = bytes[24..40].try_into().ok()?;
        (
            Ipv6Addr::from(destination).into(),
            Ipv6Addr::from(source).into(),
            &bytes[40..],
        )
    } else {
        let destination: [u8; 4] = bytes[8..12].try_into().ok()?;
        let source: [u8; 4] = bytes[12..16].try_into().ok()?;
        (
            Ipv4Addr::from(destination).into(),
            Ipv4Addr::from(source).into(),
            &bytes[16..],
        )
    };
    Some(NetworkMetadata {
        reported_size_bytes: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
        source_address,
        source_port: u16::from_be_bytes(ports[2..4].try_into().ok()?),
        destination_address,
        destination_port: u16::from_be_bytes(ports[..2].try_into().ok()?),
    })
}

/// Classify only documented classic records supplied while the ETW callback is active.
/// A recognized source with unproven origin keeps `owner_pid: None`.
pub(super) fn classify(event: &EVENT_RECORD) -> Option<Activity> {
    let header = &event.EventHeader;
    if u32::from(header.Flags) & EVENT_HEADER_FLAG_CLASSIC_HEADER == 0 {
        return None;
    }
    let provider = &header.ProviderId;
    let opcode = header.EventDescriptor.Opcode;
    let (source, owner_pid, issuing_tid) = if equal_guid(provider, &ProcessGuid)
        && matches!(opcode, 1..=4 | 39)
    {
        ("process", named_id(event, w!("ProcessId"), false), None)
    } else if equal_guid(provider, &ThreadGuid) && matches!(opcode, 1..=4) {
        ("thread", named_id(event, w!("ProcessId"), false), None)
    } else if equal_guid(provider, &ImageLoadGuid) && matches!(opcode, 2..=4 | 10) {
        ("image", named_id(event, w!("ProcessId"), false), None)
    } else if equal_guid(provider, &FileIoGuid) && matches!(opcode, 0 | 32 | 35 | 36 | 64..=77) {
        // FileName and OpEnd records do not carry TTID. Other FileIo classes
        // expose the issuing thread; the caller owns the process-lifetime join.
        // https://learn.microsoft.com/en-us/windows/win32/etw/fileio
        let tid = matches!(opcode, 64..=75 | 77)
            .then(|| named_id(event, w!("TTID"), true))
            .flatten();
        // Only the FileIo_Create v3 schema confirmed by the native fixture is
        // used for this lower-bound pipe classification. Paths without a known
        // local prefix, including relative opens, stay in FileIo.
        // https://learn.microsoft.com/en-us/windows/win32/etw/fileio-create
        // https://learn.microsoft.com/en-us/windows/win32/ipc/pipe-names
        // https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltcreatenamedpipefile
        let source =
            if opcode == 64 && header.EventDescriptor.Version == 3 && named_pipe_open(event) {
                "pipe_open"
            } else {
                "file"
            };
        (source, None, tid)
    } else if equal_guid(provider, &DiskIoGuid) && matches!(opcode, 10..=16) {
        // Completion events do not identify the originating process by header PID.
        // https://learn.microsoft.com/en-us/windows/win32/etw/diskio
        // https://learn.microsoft.com/en-us/windows/win32/etw/diskio-typegroup1
        let tid = matches!(opcode, 10 | 11)
            .then(|| named_id(event, w!("IssuingThreadId"), false))
            .flatten();
        ("disk", None, tid)
    } else if equal_guid(provider, &TcpIpGuid) && matches!(opcode, 10..=18 | 26..=32 | 34) {
        ("tcp", network_pid(event), None)
    } else if equal_guid(provider, &UdpIpGuid) && matches!(opcode, 10 | 11 | 17 | 26 | 27) {
        ("udp", network_pid(event), None)
    } else if equal_guid(provider, &ALPCGuid) && matches!(opcode, 33..=37) {
        // The MOF records do not carry a stable owning-process field.
        // https://learn.microsoft.com/en-us/windows/win32/etw/alpc
        ("alpc", None, None)
    } else {
        return None;
    };
    Some(Activity {
        source,
        owner_pid,
        issuing_tid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::core::GUID;

    fn record(provider: GUID, opcode: u8, version: u8, pid_bytes: &mut [u8]) -> EVENT_RECORD {
        let mut event = EVENT_RECORD::default();
        event.EventHeader.Flags =
            (EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_64_BIT_HEADER) as u16;
        event.EventHeader.ProviderId = provider;
        event.EventHeader.EventDescriptor.Opcode = opcode;
        event.EventHeader.EventDescriptor.Version = version;
        event.EventHeader.ProcessId = 999;
        event.UserData = pid_bytes.as_mut_ptr().cast();
        event.UserDataLength = u16::try_from(pid_bytes.len()).unwrap();
        event
    }

    #[test]
    fn survey_activation_and_source_list_cover_the_requested_event_types() {
        assert_eq!(FLAGS.count_ones(), 9);
        assert_eq!(SOURCES.len(), 9);
    }

    #[test]
    fn network_uses_the_versioned_numeric_payload_and_never_header_context() {
        let mut data = 24u32.to_le_bytes();
        for (provider, opcode, source) in [(TcpIpGuid, 10, "tcp"), (UdpIpGuid, 27, "udp")] {
            let mut event = record(provider, opcode, 2, &mut data);
            let known = Some(Activity {
                source,
                owner_pid: Some(24),
                issuing_tid: None,
            });
            let unknown = Some(Activity {
                source,
                owner_pid: None,
                issuing_tid: None,
            });
            assert_eq!(classify(&event), known);

            event.EventHeader.EventDescriptor.Version = 3;
            assert_eq!(classify(&event), unknown);
            event.EventHeader.EventDescriptor.Version = 2;
            event.EventHeader.EventDescriptor.Opcode = 17;
            assert_eq!(classify(&event), unknown);
            event.EventHeader.EventDescriptor.Opcode = opcode;
            event.EventHeader.Flags |= EVENT_HEADER_FLAG_32_BIT_HEADER as u16;
            assert_eq!(classify(&event), unknown);
            event.EventHeader.Flags =
                (EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_32_BIT_HEADER) as u16;
            assert_eq!(classify(&event), known);
            event.UserDataLength = 3;
            assert_eq!(classify(&event), unknown);
        }
    }

    #[test]
    fn unsupported_records_and_context_only_ownership_stay_unknown() {
        let mut data = [];
        for (provider, opcode, source) in [
            (FileIoGuid, 64, "file"),
            (DiskIoGuid, 11, "disk"),
            (ALPCGuid, 33, "alpc"),
            (ProcessGuid, 1, "process"),
            (ThreadGuid, 2, "thread"),
            (ImageLoadGuid, 10, "image"),
        ] {
            let mut event = record(provider, opcode, 3, &mut data);
            assert_eq!(
                classify(&event),
                Some(Activity {
                    source,
                    owner_pid: None,
                    issuing_tid: None
                })
            );
            event.EventHeader.Flags &= !(EVENT_HEADER_FLAG_CLASSIC_HEADER as u16);
            assert_eq!(classify(&event), None);
        }
        assert_eq!(classify(&record(TcpIpGuid, 255, 2, &mut data)), None);
        assert_eq!(classify(&record(GUID::default(), 10, 2, &mut data)), None);
    }

    #[test]
    fn only_known_local_named_pipe_prefixes_are_classified() {
        let utf16 = |path: &str| {
            path.encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        };
        assert!(has_pipe_prefix(&utf16(r"\DEVICE\namedpipe\fixture")));
        assert!(has_pipe_prefix(&utf16(r"\??\pipe\fixture")));
        assert!(has_pipe_prefix(&utf16(r"\\.\pipe\fixture")));
        assert!(!has_pipe_prefix(&utf16(r"\Device\NamedPipe\")));
        assert!(!has_pipe_prefix(&utf16(r"\Device\NamedPipes\fixture")));
        assert!(!has_pipe_prefix(&utf16(
            r"\Device\HarddiskVolume1\pipe\fixture"
        )));
        assert!(!has_pipe_prefix(&utf16(r"\fixture")));
    }

    #[test]
    fn open_path_requires_strict_null_terminated_utf16() {
        let path = r"\Device\HarddiskVolume1\例";
        let mut bytes: Vec<_> = path
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(decode_open_path(&bytes).as_deref(), Some(path));
        bytes.pop();
        assert!(decode_open_path(&bytes).is_none());
        assert!(decode_open_path(&[b'x', 0, 0, 0, b'y', 0, 0, 0]).is_none());
        assert!(decode_open_path(&[0, 0xd8, 0, 0]).is_none());
    }

    #[test]
    fn ipv6_metadata_reads_only_the_fixed_known_fields() {
        let mut bytes = [0; 48];
        bytes[..4].copy_from_slice(&14u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&11u32.to_le_bytes());
        bytes[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        bytes[24..40].copy_from_slice(&"2001:db8::5".parse::<Ipv6Addr>().unwrap().octets());
        bytes[40..42].copy_from_slice(&53u16.to_be_bytes());
        bytes[42..44].copy_from_slice(&5000u16.to_be_bytes());
        bytes[44..].copy_from_slice(b"tail");
        let mut event = record(UdpIpGuid, 26, 2, &mut bytes);
        let metadata = network_metadata(&event).unwrap();
        assert_eq!(
            metadata.source_address,
            "2001:db8::5".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            metadata.destination_address,
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
        assert_eq!(
            (metadata.source_port, metadata.destination_port),
            (5000, 53)
        );
        assert_eq!(metadata.reported_size_bytes, 11);
        event.UserDataLength = 43;
        assert!(network_metadata(&event).is_none());
    }
}
