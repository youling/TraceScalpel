//! Demand-start only. Neither the command line nor SCM start arguments are a request channel.
#[path = "service/job.rs"]
mod job;

use std::io;
use std::path::PathBuf;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::ERROR_SERVICE_SPECIFIC_ERROR;
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerW, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};

const NAME: *const u16 = windows_sys::w!("TraceScalpelOneShot");
static ROOT: OnceLock<PathBuf> = OnceLock::new();

// No accepted controls. SCM already has the current status for interrogate requests.
unsafe extern "system" fn control(_: u32) {}

fn report(handle: SERVICE_STATUS_HANDLE, state: u32, failure: u32) -> bool {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwWin32ExitCode: if failure == 0 {
            0
        } else {
            ERROR_SERVICE_SPECIFIC_ERROR
        },
        dwServiceSpecificExitCode: failure,
        ..Default::default()
    };
    // SAFETY: ServiceMain owns the registered handle until it reports STOPPED.
    unsafe { SetServiceStatus(handle, &status) != 0 }
}

unsafe extern "system" fn service_main(argc: u32, _: *mut *mut u16) {
    // SAFETY: The fixed name and control function are valid throughout dispatch.
    let handle = unsafe { RegisterServiceCtrlHandlerW(NAME, Some(control)) };
    if handle.is_null() {
        return;
    }
    let code = std::panic::catch_unwind(|| {
        if !report(handle, SERVICE_RUNNING, 0) {
            return 1;
        }
        // SCM always supplies argv[0]. Never decode, log or forward any extra values.
        let root = ROOT.get().expect("initialized before dispatch");
        match job::run(root, argc, tracescalpel::service_record) {
            Ok(()) => 0,
            Err(error) => error as u32,
        }
    })
    .unwrap_or(2);
    report(handle, SERVICE_STOPPED, code);
}

fn main() -> io::Result<()> {
    if std::env::args_os().len() != 1 {
        return Err(io::Error::other("command-line arguments are unsupported"));
    }
    // SAFETY: This limits subsequent dynamic loads in this process to System32.
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut root = std::env::current_exe()?;
    if !root.pop() {
        return Err(io::Error::other("missing installation directory"));
    }
    // SAFETY: Before starting the dispatcher or any worker threads. The output
    // path comes only from the administrator-installed image directory.
    unsafe {
        std::env::set_var(
            "TRACESCALPEL_EVIDENCE_DIR",
            root.join("Result").join("Evidence"),
        )
    };
    ROOT.set(root).expect("single dispatcher");
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: NAME.cast_mut(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: Terminated table, static callbacks and name live throughout dispatch.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
