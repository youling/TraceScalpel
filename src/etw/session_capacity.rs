//! A read-only capacity snapshot taken only when Windows rejects session creation.

use std::fmt;
use std::io;
use std::mem::{offset_of, size_of};
use std::ptr::null;

use serde::Serialize;
use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_SYSTEM_RESOURCES, ERROR_SUCCESS};
use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_TRACE_PROPERTIES, EVENT_TRACE_SYSTEM_LOGGER_MODE, EnumerateTraceGuidsEx, QueryAllTracesW,
    SystemTraceControlGuid, TraceMaxLoggersQuery,
};

use super::equal_guid;

#[repr(C)]
struct PropertyBuffer {
    properties: EVENT_TRACE_PROPERTIES,
    name: [u16; 1025],
    path: [u16; 1025],
}

impl PropertyBuffer {
    fn for_query() -> Self {
        let mut properties = EVENT_TRACE_PROPERTIES::default();
        properties.Wnode.BufferSize = size_of::<Self>() as u32;
        properties.LoggerNameOffset = offset_of!(Self, name) as u32;
        properties.LogFileNameOffset = offset_of!(Self, path) as u32;
        Self {
            properties,
            name: [0; 1025],
            path: [0; 1025],
        }
    }
}

#[derive(Debug, Serialize)]
struct CapacitySnapshot {
    limit_query_win32_status: u32,
    configured_total_limit: Option<u32>,
    sessions_query_win32_status: u32,
    visible_sessions_reported: Option<u32>,
    visible_sessions_examined: usize,
    visible_sessions_with_system_markers: Option<usize>,
    visibility: &'static str,
}

impl CapacitySnapshot {
    fn query() -> Self {
        let mut native_limit = 0_u32;
        let mut written = 0;
        // SAFETY: This query takes no input and a writable four-byte output.
        let limit_status = unsafe {
            EnumerateTraceGuidsEx(
                TraceMaxLoggersQuery,
                null(),
                0,
                (&raw mut native_limit).cast(),
                size_of::<u32>() as u32,
                &mut written,
            )
        };
        let limit = (limit_status == ERROR_SUCCESS
            && written == size_of::<u32>() as u32
            && (32..=256).contains(&native_limit))
        .then_some(native_limit);

        let mut buffers: Vec<_> = (0..limit.unwrap_or(64))
            .map(|_| PropertyBuffer::for_query())
            .collect();
        let mut pointers: Vec<_> = buffers
            .iter_mut()
            .map(|buffer| &raw mut buffer.properties)
            .collect();
        let mut count = 0;
        // SAFETY: Each pointer refers to a distinct aligned and correctly sized writable buffer.
        let sessions_status =
            unsafe { QueryAllTracesW(pointers.as_mut_ptr(), pointers.len() as u32, &mut count) };
        let usable = matches!(sessions_status, ERROR_SUCCESS | ERROR_MORE_DATA);
        let examined = if usable {
            buffers.len().min(count as usize)
        } else {
            0
        };
        let system_markers = usable.then(|| {
            buffers[..examined]
                .iter()
                .filter(|buffer| {
                    let properties = &buffer.properties;
                    properties.LogFileMode & EVENT_TRACE_SYSTEM_LOGGER_MODE != 0
                        || properties.EnableFlags != 0
                        || equal_guid(&properties.Wnode.Guid, &SystemTraceControlGuid)
                })
                .count()
        });
        Self {
            limit_query_win32_status: limit_status,
            configured_total_limit: limit,
            sessions_query_win32_status: sessions_status,
            visible_sessions_reported: usable.then_some(count),
            visible_sessions_examined: examined,
            visible_sessions_with_system_markers: system_markers,
            visibility: "caller_visible_nonprivate_sessions",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(super) struct StartAttempt {
    pub(super) buffer_kib: u32,
    pub(super) minimum_buffers: u32,
    pub(super) maximum_buffers: u32,
    pub(super) win32_status: u32,
}

#[derive(Debug, Serialize)]
pub(crate) struct StartFailure {
    phase: &'static str,
    reason: &'static str,
    window_started: bool,
    pub(crate) win32_status: u32,
    capacity: Option<CapacitySnapshot>,
    attempts: Vec<StartAttempt>,
}

impl StartFailure {
    pub(super) fn from_attempts(status: u32, attempts: Vec<StartAttempt>) -> io::Error {
        let capacity = attempts
            .iter()
            .any(|attempt| attempt.win32_status == ERROR_NO_SYSTEM_RESOURCES)
            .then(CapacitySnapshot::query);
        Self::with_capacity(status, capacity, attempts)
    }

    fn with_capacity(
        status: u32,
        capacity: Option<CapacitySnapshot>,
        attempts: Vec<StartAttempt>,
    ) -> io::Error {
        let resources = status == ERROR_NO_SYSTEM_RESOURCES;
        let detail = Self {
            phase: "start_trace",
            reason: if resources {
                "session_resources_unavailable"
            } else {
                "session_start_rejected"
            },
            window_started: false,
            win32_status: status,
            capacity,
            attempts,
        };
        io::Error::new(io::Error::from_raw_os_error(status as i32).kind(), detail)
    }
}

impl fmt::Display for StartFailure {
    fn fmt(&self, to: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            to,
            "StartTraceW rejected the session ({})",
            self.win32_status
        )
    }
}

impl std::error::Error for StartFailure {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER};

    #[test]
    fn startup_resources_error_keeps_partial_capacity_and_raw_status() {
        let failure = StartFailure::with_capacity(
            ERROR_NO_SYSTEM_RESOURCES,
            Some(CapacitySnapshot {
                limit_query_win32_status: ERROR_ACCESS_DENIED,
                configured_total_limit: None,
                sessions_query_win32_status: ERROR_MORE_DATA,
                visible_sessions_reported: Some(80),
                visible_sessions_examined: 64,
                visible_sessions_with_system_markers: Some(7),
                visibility: "caller_visible_nonprivate_sessions",
            }),
            vec![
                StartAttempt {
                    buffer_kib: 16,
                    minimum_buffers: 128,
                    maximum_buffers: 128,
                    win32_status: ERROR_NO_SYSTEM_RESOURCES,
                },
                StartAttempt {
                    buffer_kib: 16,
                    minimum_buffers: 8,
                    maximum_buffers: 128,
                    win32_status: ERROR_NO_SYSTEM_RESOURCES,
                },
            ],
        );
        let response = crate::survey_error_response(json!("survey"), &failure);
        let data = &response["error"]["data"];
        let native = &data["native_failure"];
        assert_eq!(response["id"], "survey");
        assert_eq!(response["error"]["code"], -32011);
        assert_eq!(data["os_error"], ERROR_NO_SYSTEM_RESOURCES);
        assert_eq!(native["phase"], "start_trace");
        assert_eq!(native["reason"], "session_resources_unavailable");
        assert_eq!(native["window_started"], false);
        assert_eq!(
            native["capacity"]["configured_total_limit"],
            serde_json::Value::Null
        );
        assert_eq!(
            native["capacity"]["sessions_query_win32_status"],
            ERROR_MORE_DATA
        );
        assert_eq!(native["capacity"]["visible_sessions_examined"], 64);
        assert_eq!(native["attempts"][0]["minimum_buffers"], 128);
        assert_eq!(native["attempts"][1]["minimum_buffers"], 8);
        assert_eq!(
            native["attempts"][1]["win32_status"],
            ERROR_NO_SYSTEM_RESOURCES
        );
    }

    #[test]
    fn native_rejection_stays_distinct_from_request_validation() {
        let failure = StartFailure::from_attempts(
            ERROR_INVALID_PARAMETER,
            vec![StartAttempt {
                buffer_kib: 16,
                minimum_buffers: 128,
                maximum_buffers: 128,
                win32_status: ERROR_INVALID_PARAMETER,
            }],
        );
        let response = crate::survey_error_response(json!(1), &failure);
        assert_eq!(response["error"]["code"], -32011);
        assert_eq!(
            response["error"]["data"]["os_error"],
            ERROR_INVALID_PARAMETER
        );
        assert!(response["error"]["data"]["native_failure"]["capacity"].is_null());
    }

    #[test]
    fn native_capacity_query_reports_only_caller_visible_counts() {
        let report = CapacitySnapshot::query();
        println!("{}", serde_json::to_string(&report).unwrap());
        assert_eq!(report.visibility, "caller_visible_nonprivate_sessions");
        if let Some(reported) = report.visible_sessions_reported {
            assert!(report.visible_sessions_examined <= reported as usize);
            assert!(
                report.visible_sessions_with_system_markers.unwrap()
                    <= report.visible_sessions_examined
            );
        }
        assert!(report.visible_sessions_examined <= 256);
    }
}
