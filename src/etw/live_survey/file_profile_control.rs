//! Opt-in Windows CI comparison of classic FileIo initiation and completion delivery.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Instant;

use windows_sys::Win32::System::Diagnostics::Etw::EVENT_TRACE_FLAG_FILE_IO;

use super::{FileActivity, GroupRequest, ProcessRequest, Request, exercise, live_collect, observe};
use super::{GetCurrentProcess, Value, io, json, process_times};
use crate::etw::{guid_string, new_guid};

const WINDOW_SECONDS: u16 = 5;
const FILES: u64 = 256;
const FILE_BYTES: usize = 4096;

struct Scratch {
    dir: PathBuf,
    remaining: u64,
    removed: bool,
}

impl Scratch {
    fn new() -> io::Result<Self> {
        let name = guid_string(&new_guid()?);
        let dir = std::env::temp_dir().join(format!("tracescalpel-file-profile-{name}"));
        fs::create_dir(&dir)?;
        Ok(Self {
            dir,
            remaining: 0,
            removed: false,
        })
    }

    fn path(&self, index: u64) -> PathBuf {
        self.dir.join(format!("file-{index:03}"))
    }

    fn remove(&mut self) -> io::Result<()> {
        while self.remaining > 0 {
            fs::remove_file(self.path(self.remaining - 1))?;
            self.remaining -= 1;
        }
        fs::remove_dir(&self.dir)?;
        self.removed = true;
        Ok(())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.removed {
            let _ = self.remove();
        }
    }
}

#[derive(Default, serde::Serialize)]
struct Workload {
    created: u64,
    written: u64,
    reopened: u64,
    read_verified: u64,
    elapsed_ms: Option<u128>,
}

impl Workload {
    fn run(&mut self, scratch: &mut Scratch) -> io::Result<()> {
        let written = [0x5a; FILE_BYTES];
        let mut read = [0; FILE_BYTES];
        for index in 0..FILES {
            let path = scratch.path(index);
            let mut file = File::create_new(&path)?;
            scratch.remaining += 1;
            self.created += 1;
            file.write_all(&written)?;
            self.written += 1;
            drop(file);

            let mut file = File::open(&path)?;
            self.reopened += 1;
            file.read_exact(&mut read)?;
            if read != written {
                return Err(io::Error::other("owned file readback mismatch"));
            }
            self.read_verified += 1;
        }
        Ok(())
    }

    fn verified_in_window(&self) -> bool {
        self.read_verified == FILES
            && self
                .elapsed_ms
                .is_some_and(|ms| ms < u128::from(WINDOW_SECONDS - 1) * 1_000)
    }
}

fn count_file_opcode(distribution: &Value, opcode: u8, version: Option<u8>) -> u64 {
    distribution["event_types"]
        .as_array()
        .expect("event types in survey distribution")
        .iter()
        .filter(|row| {
            row["source"] == "file"
                && row["opcode"] == opcode
                && version.is_none_or(|value| row["version"] == value)
        })
        .map(|row| row["events"].as_u64().expect("events in survey row"))
        .sum()
}

fn error_status(error: &io::Error) -> Value {
    json!({"kind": format!("{:?}", error.kind()), "os_code": error.raw_os_error()})
}

fn run_arm(
    arm: &str,
    file_activity: FileActivity,
    buffers: live_collect::BufferPool,
    requested_buffer_count: u32,
    creation_filetime: u64,
) -> Value {
    // FILE_IO controls OpEnd, which has no issuing thread field. Its all-versions
    // count comes from the whole-system distribution. Create/Read/Write use the
    // selected process's pinned initial-thread attribution and version 3.
    // https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_properties
    // https://learn.microsoft.com/en-us/windows/win32/etw/fileio-opend
    let expect_op_end = matches!(file_activity, FileActivity::Full);
    let requested_enable_flags = if expect_op_end {
        observe::FLAGS
    } else {
        observe::FLAGS & !EVENT_TRACE_FLAG_FILE_IO
    };
    let mut receipt = json!({
        "arm": arm,
        "requested_enable_flags": requested_enable_flags,
        "requested_pool": {"buffer_kib": 16, "buffers": requested_buffer_count},
        "passed": false,
    });
    let mut scratch = match Scratch::new() {
        Ok(scratch) => scratch,
        Err(error) => {
            receipt["scratch_create_error"] = error_status(&error);
            return receipt;
        }
    };
    let request = Request {
        seconds: WINDOW_SECONDS,
        whole_system: true,
        groups: vec![GroupRequest {
            name: "fixture".into(),
            processes: vec![ProcessRequest {
                pid: std::process::id(),
                creation_filetime: creation_filetime.to_string(),
            }],
        }],
        file_activity,
    };
    let mut workload = Workload::default();
    let result = exercise(request, buffers, || {
        let started = Instant::now();
        let work = workload.run(&mut scratch);
        workload.elapsed_ms = Some(started.elapsed().as_millis());
        work
    });
    receipt["application_work"] = json!(workload);
    let cleanup = scratch.remove();
    if let Err(error) = &cleanup {
        receipt["scratch_cleanup_error"] = error_status(error);
    }
    let report = match result {
        Ok(report) => report,
        Err(error) => {
            receipt["capture_error"] = error_status(&error);
            return receipt;
        }
    };

    let session = &report["session"];
    let stop = &session["stop_stats"];
    let group = &report["groups"][0];
    let selected = &group["aggregate"]["distribution"];
    let system = &report["whole_system"]["distribution"];
    let issued_create = count_file_opcode(selected, 64, Some(3));
    let issued_read = count_file_opcode(selected, 67, Some(3));
    let issued_write = count_file_opcode(selected, 68, Some(3));
    let op_end = count_file_opcode(system, 76, None);
    let file = report["whole_system"]["sources"]
        .as_array()
        .expect("whole-system source counts")
        .iter()
        .find(|row| row["source"] == "file")
        .expect("file source in survey");
    let resources = &report["collector_process_resources"];
    receipt["observed"] = json!({
        "effective_enable_flags": session["effective_enable_flags"],
        "pool_after_open": session["pool_after_open"],
        "pool_at_stop": stop["pool"],
        "loss": {
            "events": stop["events_lost"],
            "realtime_buffers": stop["realtime_buffers_lost"],
            "log_buffers": stop["log_buffers_lost"],
        },
        "complete": session["complete"],
        "cleanup": session["cleanup"],
        "trace_file_configured": session["trace_file_configured"],
        "selected_initial_threads_pinned": group["initial_threads_pinned"],
        "selected_file_io_v3": {"create": issued_create, "read": issued_read, "write": issued_write},
        "whole_system_file_op_end": op_end,
        "whole_system_file": file["counts"],
        "whole_system_received": report["received_in_window"],
        "whole_system_ungrouped_events": system["ungrouped"]["events"],
        "whole_system_peak_events_per_bucket": system["peak_events_per_bucket"],
        "whole_system_peak_user_data_bytes_per_bucket": system["peak_user_data_bytes_per_bucket"],
        "collector_process_cpu_100ns": resources["cpu_100ns_delta"],
        "collector_process_lifetime_peak_working_set_bytes": resources["lifetime_peak_working_set_bytes"],
    });
    let scope_matches = session["effective_enable_flags"]
        .as_u64()
        .is_some_and(|flags| {
            flags & u64::from(observe::FLAGS) == u64::from(requested_enable_flags)
        });
    let pool_matches = [&session["pool_after_open"], &stop["pool"]]
        .iter()
        .all(|pool| {
            pool["buffer_kib"] == 16
                && pool["minimum_buffers"] == requested_buffer_count
                && pool["maximum_buffers"] == requested_buffer_count
        });
    // This is a lower bound because the selected process can issue additional
    // file operations. The verified Workload counts are the independent oracle.
    let checks = [
        ("application_work", workload.verified_in_window()),
        ("scratch_cleanup", cleanup.is_ok()),
        ("complete_without_loss", session["complete"] == true),
        ("session_cleanup", session["cleanup"] == "confirmed"),
        ("realtime_only", session["trace_file_configured"] == false),
        ("enable_flags_match", scope_matches),
        ("native_pool_matches", pool_matches),
        (
            "selected_instance_stable",
            group["window_status"] == "instances_stable",
        ),
        (
            "selected_file_io_v3_lower_bound",
            issued_create >= FILES * 2 && issued_read >= FILES && issued_write >= FILES,
        ),
        (
            "whole_system_op_end_matches",
            if expect_op_end {
                op_end > 0
            } else {
                op_end == 0 && system["ungrouped"]["events"] == 0
            },
        ),
        (
            "resources_measured",
            resources["cpu_100ns_delta"].is_u64()
                && resources["lifetime_peak_working_set_bytes"].is_u64(),
        ),
    ];
    receipt["passed"] = json!(checks.iter().all(|(_, passed)| *passed));
    receipt["failed_checks"] = json!(
        checks
            .iter()
            .filter(|(_, passed)| !passed)
            .map(|(name, _)| name)
            .collect::<Vec<_>>()
    );
    receipt
}

#[test]
#[ignore = "explicit opt-in for isolated elevated Windows CI"]
fn owned_file_profile_comparison() {
    assert_eq!(
        std::env::var("TRACESCALPEL_FILE_PROFILE_CONTROL").as_deref(),
        Ok("1")
    );
    // SAFETY: GetCurrentProcess returns the current process pseudo handle.
    let own = unsafe { GetCurrentProcess() };
    let (creation_filetime, _) = process_times(own).expect("read owned process creation time");
    let arms = [
        (
            "full_standard",
            FileActivity::Full,
            live_collect::BufferPool::STANDARD,
            128,
        ),
        (
            "initiation_standard",
            FileActivity::Initiation,
            live_collect::BufferPool::STANDARD,
            128,
        ),
        (
            "initiation_wider",
            FileActivity::Initiation,
            live_collect::BufferPool::WIDER,
            256,
        ),
    ]
    .map(|(arm, activity, pool, count)| run_arm(arm, activity, pool, count, creation_filetime));
    let receipt = json!({
        "schema_version": "trace_scalpel.owned_file_profile_comparison.v1",
        "window_seconds": WINDOW_SECONDS,
        "work_per_arm": {"files": FILES, "bytes_each": FILE_BYTES},
        "minimum_selected_file_io_v3": {"create": FILES * 2, "read": FILES, "write": FILES},
        "arms": arms,
    });
    println!("{receipt}");
    assert!(
        arms.iter().all(|arm| arm["passed"] == true),
        "file profile comparison failed"
    );
}
