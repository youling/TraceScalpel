//! Opt-in native Windows checks with only self-owned file and loopback traffic.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Value, json};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_NAME_OPENED, GetFinalPathNameByHandleW, VOLUME_NAME_NT,
};

use super::{GetCurrentProcess, process_times, target};
use crate::etw::{guid_string, new_guid};
use crate::timebase;

struct ControlFiles {
    root: PathBuf,
}

impl ControlFiles {
    fn new() -> io::Result<Self> {
        let root =
            std::env::temp_dir().join(format!("tracescalpel-target-{}", guid_string(&new_guid()?)));
        fs::create_dir(&root)?;
        let files = Self { root };
        for relative in ["selected", "selected-sibling"] {
            fs::create_dir(files.root.join(relative))?;
            File::create_new(files.root.join(relative).join("probe"))?;
        }
        Ok(files)
    }
}

impl Drop for ControlFiles {
    fn drop(&mut self) {
        for relative in ["selected", "selected-sibling"] {
            let dir = self.root.join(relative);
            let _ = fs::remove_file(dir.join("probe"));
            let _ = fs::remove_dir(dir);
        }
        let _ = fs::remove_dir(&self.root);
    }
}

fn nt_path(file: &File) -> io::Result<String> {
    let mut path = [0u16; 1024];
    // SAFETY: The handle stays open and the output points to path.len() writable WCHARs.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            path.as_mut_ptr(),
            path.len() as u32,
            VOLUME_NAME_NT | FILE_NAME_OPENED,
        )
    } as usize;
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    if length >= path.len() {
        return Err(io::Error::other("control path exceeds the test buffer"));
    }
    String::from_utf16(&path[..length]).map_err(io::Error::other)
}

#[test]
#[ignore = "starts bounded native ETW with synthetic traffic on an isolated elevated Windows runner"]
fn owned_target_recording() {
    assert_eq!(
        std::env::var("TRACESCALPEL_TARGET_RECORD_CONTROL").as_deref(),
        Ok("1"),
        "requires opt-in on an isolated elevated test host"
    );
    let files = ControlFiles::new().unwrap();
    let selected = files.root.join("selected").join("probe");
    let sibling = files.root.join("selected-sibling").join("probe");
    let selected_nt = nt_path(&File::open(&selected).unwrap()).unwrap();
    let prefix = selected_nt.rsplit_once('\\').unwrap().0;
    let endpoint = (Ipv4Addr::LOCALHOST, 0);
    let listener = TcpListener::bind(endpoint).unwrap();
    let tcp_address = listener.local_addr().unwrap();
    let udp_receiver = UdpSocket::bind(endpoint).unwrap();
    udp_receiver
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let udp_sender = UdpSocket::bind(endpoint).unwrap();
    let udp_address = udp_receiver.local_addr().unwrap();
    let pid = std::process::id();
    let creation = process_times(unsafe { GetCurrentProcess() })
        .unwrap()
        .0
        .to_string();
    let request = serde_json::from_value(json!({
        "seconds": 5,
        "processes": [{"pid": pid, "creation_filetime": creation}],
        "event_kinds": ["file_open", "tcp", "udp"],
        "file_path_prefixes": [prefix],
        "max_rows": 256
    }))
    .unwrap();

    let mut stimulus = None;
    let mut captured = target::capture_with_low_reservation(request, || {
        let start = timebase::qpc()?;
        let mut tcp = TcpStream::connect_timeout(&tcp_address, Duration::from_secs(1))?;
        let (mut peer, _) = listener.accept()?;
        tcp.set_write_timeout(Some(Duration::from_secs(1)))?;
        peer.set_read_timeout(Some(Duration::from_secs(1)))?;
        for _ in 0..8 {
            drop(File::open(&selected)?);
            drop(File::open(&sibling)?);
            tcp.write_all(&[1; 32])?;
            peer.read_exact(&mut [0; 32])?;
            udp_sender.send_to(&[2; 32], udp_address)?;
            udp_receiver.recv_from(&mut [0; 32])?;
        }
        stimulus = Some((start, timebase::qpc()?));
        Ok(())
    })
    .unwrap();

    let (start, end) = stimulus.unwrap();
    assert!(captured.coverage_qpc.0 <= start && end < captured.coverage_qpc.1);
    let session = &captured.receipt["session"];
    assert_eq!(session["complete"], true);
    assert_eq!(session["cleanup"], "confirmed");
    assert_eq!(
        session["start_attempts"],
        json!([{"buffer_kib":16, "minimum_buffers":8, "maximum_buffers":128, "win32_status":0}]),
    );
    for counter in ["events_lost", "realtime_buffers_lost", "log_buffers_lost"] {
        assert_eq!(session["stop_stats"][counter], 0, "{counter}");
    }
    let excluded = captured.receipt["counts"]["file_path_filtered"]
        .as_u64()
        .unwrap();
    assert!(excluded >= 8, "sibling prefix exclusion was not exercised");
    let (mut file, mut tcp, mut udp) = (0, 0, 0);
    captured
        .rows
        .visit(|batch| {
            for row in batch {
                assert_eq!(row.process_id, pid);
                let details: Value = serde_json::from_slice(&row.data).unwrap();
                assert_eq!(details["process_creation_filetime"], creation);
                if row.kind == "file_open" {
                    assert_eq!(details["open_path"], selected_nt);
                }
                if (start..end).contains(&row.qpc) {
                    match row.kind.as_str() {
                        "file_open" => file += 1,
                        "tcp" => tcp += 1,
                        "udp" => udp += 1,
                        _ => panic!("unexpected retained event kind"),
                    }
                }
            }
            Ok(())
        })
        .unwrap();
    println!(
        "Target recording controls: file_open={file}, tcp={tcp}, udp={udp}, file_path_filtered={excluded}, native loss=0"
    );
    assert!(file >= 8 && tcp > 0 && udp > 0, "missing native positive");
}
