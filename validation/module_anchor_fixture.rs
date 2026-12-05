//! Owns all stimulus for the Windows module-load validation.

use std::env;
use std::ffi::{OsStr, c_void};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::{Ipv4Addr, UdpSocket};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

const SAMPLES: u16 = 30;
const SOCKET_TIMEOUT: Duration = Duration::from_secs(1);
const CONTROL_GAP: Duration = Duration::from_millis(3);
const BACKGROUND_INTERVAL: Duration = Duration::from_millis(25);
const BACKGROUND_MAX_EXCHANGES: usize = 1_200;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn QueryPerformanceCounter(counter: *mut i64) -> i32;
    fn QueryPerformanceFrequency(frequency: *mut i64) -> i32;
    fn GetCurrentThreadId() -> u32;
    fn LoadLibraryExW(path: *const u16, reserved: *mut c_void, flags: u32) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *const c_void;
    fn FreeLibrary(module: *mut c_void) -> i32;
    fn GetFinalPathNameByHandleW(
        file: *mut c_void,
        path: *mut u16,
        capacity: u32,
        flags: u32,
    ) -> u32;
}

fn qpc() -> io::Result<i64> {
    let mut ticks = 0;
    // SAFETY: The local value provides writable storage.
    if unsafe { QueryPerformanceCounter(&mut ticks) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ticks)
}

fn frequency() -> io::Result<i64> {
    let mut hz = 0;
    // SAFETY: The local value provides writable storage.
    if unsafe { QueryPerformanceFrequency(&mut hz) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(hz)
}

fn emit(message: std::fmt::Arguments<'_>) -> io::Result<()> {
    let mut output = io::stdout().lock();
    output.write_fmt(message)?;
    output.write_all(b"\n")?;
    output.flush()
}

fn nt_prefix(directory: &Path) -> io::Result<()> {
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const VOLUME_NAME_NT: u32 = 2;
    const FILE_NAME_OPENED: u32 = 8;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(directory)?;
    let mut path = [0u16; 1_024];
    // SAFETY: The directory handle is live, and the buffer has space for capacity code units.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            directory.as_raw_handle(),
            path.as_mut_ptr(),
            path.len() as u32,
            VOLUME_NAME_NT | FILE_NAME_OPENED,
        )
    } as usize;
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    if length >= path.len() {
        return Err(io::Error::other(
            "fixture directory path exceeds the NT path buffer",
        ));
    }
    let path = String::from_utf16(&path[..length]).map_err(io::Error::other)?;
    emit(format_args!("{path}"))
}

fn module_leaf(index: u16) -> String {
    format!("anchor-{index:02}.dll")
}

fn probe_leaf(index: u16, side: u16) -> String {
    // An odd multiplier gives distinct names for both controls in all repetitions.
    let token = (2 * index + side).wrapping_mul(37_957);
    format!("probe-{token:04x}.bin")
}

fn prepare(root: &Path, probe_dll: &Path) -> io::Result<()> {
    let modules = root.join("modules");
    let files = root.join("files");
    fs::create_dir(&modules)?;
    fs::create_dir(&files)?;
    for index in 1..=SAMPLES {
        fs::copy(probe_dll, modules.join(module_leaf(index)))?;
        File::create_new(files.join(probe_leaf(index, 0)))?;
        File::create_new(files.join(probe_leaf(index, 1)))?;
    }
    File::create_new(files.join("noise.bin"))?;
    Ok(())
}

struct Module(*mut c_void);

impl Drop for Module {
    fn drop(&mut self) {
        // SAFETY: This object owns one reference to the loaded fixture module.
        unsafe { FreeLibrary(self.0) };
    }
}

impl Module {
    fn load_at(path: &Path) -> io::Result<(Self, i64, i64)> {
        const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x100;
        const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x800;
        let path: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        let started = qpc()?;
        // SAFETY: The owned absolute DLL path is NUL-terminated. Dependency search is restricted
        // to the fixture DLL directory and System32.
        let handle = unsafe {
            LoadLibraryExW(
                path.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let module = Self(handle);
        let returned = qpc()?;
        Ok((module, started, returned))
    }

    fn attach_qpc(&self) -> io::Result<i64> {
        // SAFETY: This fixture owns the module and its exported function's ABI.
        let function = unsafe { GetProcAddress(self.0, c"fixture_attach_qpc".as_ptr().cast()) };
        if function.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: The pointer names the fixture DLL export of this exact signature.
        let attach: unsafe extern "system" fn() -> i64 = unsafe { std::mem::transmute(function) };
        // SAFETY: The module is loaded and the export requires no arguments.
        Ok(unsafe { attach() })
    }
}

struct Loopback {
    sender: UdpSocket,
    receiver: UdpSocket,
}

impl Loopback {
    fn new() -> io::Result<Self> {
        let local = (Ipv4Addr::LOCALHOST, 0);
        let sender = UdpSocket::bind(local)?;
        let receiver = UdpSocket::bind(local)?;
        sender.set_write_timeout(Some(SOCKET_TIMEOUT))?;
        receiver.set_read_timeout(Some(SOCKET_TIMEOUT))?;
        sender.connect(receiver.local_addr()?)?;
        receiver.connect(sender.local_addr()?)?;
        Ok(Self { sender, receiver })
    }

    fn exchange(&self, bytes: usize) -> io::Result<(i64, i64, i64)> {
        let payload = [0x47; 192];
        let mut read = [0; 192];
        let sent_at = qpc()?;
        let sent = self.sender.send(&payload[..bytes])?;
        let sent_return = qpc()?;
        let received = self.receiver.recv(&mut read)?;
        let receive_return = qpc()?;
        if sent != bytes || received != bytes || read[..bytes] != payload[..bytes] {
            return Err(io::Error::other("fixture did not receive its own datagram"));
        }
        Ok((sent_at, sent_return, receive_return))
    }
}

struct Control {
    file_leaf: String,
    file_enter: i64,
    file_return: i64,
    bytes: usize,
    send_enter: i64,
    send_return: i64,
    receive_return: i64,
}

fn control(root: &Path, udp: &Loopback, index: u16, side: u16) -> io::Result<Control> {
    let file_leaf = probe_leaf(index, side);
    let path = root.join("files").join(&file_leaf);
    let file_enter = qpc()?;
    let file = File::open(path)?;
    let file_return = qpc()?;
    drop(file);
    let bytes = usize::from(64 + index * 2 + side);
    let (send_enter, send_return, receive_return) = udp.exchange(bytes)?;
    Ok(Control {
        file_leaf,
        file_enter,
        file_return,
        bytes,
        send_enter,
        send_return,
        receive_return,
    })
}

fn target(root: &Path) -> io::Result<()> {
    let udp = Loopback::new()?;
    let pid = std::process::id();
    // SAFETY: No arguments and no external storage.
    let tid = unsafe { GetCurrentThreadId() };
    let hz = frequency()?;
    let mut minimum = i64::MAX;
    let mut equal = 0;
    let mut previous = qpc()?;
    for _ in 0..1_024 {
        let next = qpc()?;
        match next - previous {
            0 => equal += 1,
            delta if delta > 0 => minimum = minimum.min(delta),
            _ => return Err(io::Error::other("observed a decreasing QPC")),
        }
        previous = next;
    }
    if minimum == i64::MAX || hz <= 0 {
        return Err(io::Error::other(
            "no positive QPC reading step or frequency",
        ));
    }
    let source = udp.sender.local_addr()?.port();
    let destination = udp.receiver.local_addr()?.port();
    emit(format_args!(
        r#"{{"kind":"ready","process_id":{pid},"thread_id":{tid},"frequency_hz":"{hz}","minimum_positive_step_ticks":"{minimum}","equal_consecutive_reads":{equal},"consecutive_intervals":1024,"source_port":{source},"destination_port":{destination}}}"#
    ))?;
    let mut modules = Vec::with_capacity(usize::from(SAMPLES));
    for index in 1..=SAMPLES {
        let mut line = String::new();
        if io::stdin().read_line(&mut line)? == 0 || line.trim() == "quit" {
            return Ok(());
        }
        if line.trim() != "sample" {
            return Err(io::Error::other("expected a fixture sample command"));
        }
        let before = control(root, &udp, index, 0)?;
        thread::sleep(CONTROL_GAP);
        let module_name = module_leaf(index);
        let (module, action_before, load_return) =
            Module::load_at(&root.join("modules").join(&module_name))?;
        let handler_enter = module.attach_qpc()?;
        if !(action_before..=load_return).contains(&handler_enter) {
            return Err(io::Error::other(
                "fixture attach QPC is outside the load call",
            ));
        }
        // Keep each uniquely named image loaded until sealing so no subsequent call reuses it.
        modules.push(module);
        thread::sleep(CONTROL_GAP);
        let after = control(root, &udp, index, 1)?;
        emit(format_args!(
            concat!(
                r#"{{"kind":"sample","iteration":{index},"process_id":{pid},"thread_id":{tid},"module_name":"{module_name}","#,
                r#""action_before_qpc":"{action_before}","handler_enter_qpc":"{handler_enter}","load_return_qpc":"{load_return}","#,
                r#""source_port":{source},"destination_port":{destination},"before_file_leaf":"{}","after_file_leaf":"{}","#,
                r#""before_file_enter_qpc":"{}","before_file_return_qpc":"{}","after_file_enter_qpc":"{}","after_file_return_qpc":"{}","#,
                r#""before_udp_bytes":{},"after_udp_bytes":{},"before_udp_send_enter_qpc":"{}","before_udp_send_return_qpc":"{}","#,
                r#""before_udp_receive_return_qpc":"{}","after_udp_send_enter_qpc":"{}","after_udp_send_return_qpc":"{}","after_udp_receive_return_qpc":"{}"}}"#,
            ),
            before.file_leaf,
            after.file_leaf,
            before.file_enter,
            before.file_return,
            after.file_enter,
            after.file_return,
            before.bytes,
            after.bytes,
            before.send_enter,
            before.send_return,
            before.receive_return,
            after.send_enter,
            after.send_return,
            after.receive_return,
            index = index,
            pid = pid,
            tid = tid,
            module_name = module_name,
            action_before = action_before,
            handler_enter = handler_enter,
            load_return = load_return,
            source = source,
            destination = destination,
        ))?;
    }
    let mut line = String::new();
    if io::stdin().read_line(&mut line)? != 0 && line.trim() != "quit" {
        return Err(io::Error::other(
            "expected fixture shutdown after final sample",
        ));
    }
    Ok(())
}

fn background(root: &Path) -> io::Result<()> {
    let udp = Loopback::new()?;
    let pid = std::process::id();
    // SAFETY: No arguments and no external storage.
    let tid = unsafe { GetCurrentThreadId() };
    let source = udp.sender.local_addr()?.port();
    let destination = udp.receiver.local_addr()?.port();
    emit(format_args!(
        r#"{{"kind":"ready","process_id":{pid},"thread_id":{tid},"source_port":{source},"destination_port":{destination}}}"#
    ))?;
    let mut line = String::new();
    if io::stdin().read_line(&mut line)? == 0 {
        return Ok(());
    }
    if line.trim() != "start" {
        return Err(io::Error::other("expected the background start command"));
    }
    let path = root.join("files").join("noise.bin");
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            let _ = io::stdin().read_line(&mut String::new());
            stop.store(true, Ordering::Release);
        });
        for exchange in 0..BACKGROUND_MAX_EXCHANGES {
            if stop.load(Ordering::Acquire) {
                break;
            }
            drop(File::open(&path)?);
            let (started, _, _) = udp.exchange(192)?;
            if exchange == 0 {
                emit(format_args!(r#"{{"kind":"active","qpc":"{started}"}}"#))?;
            }
            thread::sleep(BACKGROUND_INTERVAL);
        }
        Ok(())
    })
}

fn main() -> io::Result<()> {
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    let path = |argument: &OsStr| -> io::Result<PathBuf> { std::path::absolute(argument) };
    match arguments.as_slice() {
        [command, root, library] if command == "prepare" => prepare(&path(root)?, &path(library)?),
        [command, root] if command == "nt-prefix" => nt_prefix(&path(root)?),
        [command, root] if command == "target" => target(&path(root)?),
        [command, root] if command == "background" => background(&path(root)?),
        _ => Err(io::Error::other(
            "expected prepare, nt-prefix, target or background",
        )),
    }
}
