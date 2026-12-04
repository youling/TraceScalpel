//! Fixture DLL for the owned module-load test. It records one QPC reading at process attach.

use std::ffi::c_void;
use std::sync::atomic::{AtomicI64, Ordering};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn QueryPerformanceCounter(counter: *mut i64) -> i32;
}

static ATTACH_QPC: AtomicI64 = AtomicI64::new(0);
const DLL_PROCESS_ATTACH: u32 = 1;

#[unsafe(no_mangle)]
pub extern "system" fn DllMain(_module: *mut c_void, reason: u32, _reserved: *mut c_void) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        let mut ticks = 0;
        // SAFETY: The local value is writable, and QPC needs no loader initialization.
        if unsafe { QueryPerformanceCounter(&mut ticks) } == 0 {
            return 0;
        }
        ATTACH_QPC.store(ticks, Ordering::Relaxed);
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn fixture_attach_qpc() -> i64 {
    ATTACH_QPC.load(Ordering::Relaxed)
}
