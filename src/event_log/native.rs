//! The caller never supplies an XPath or a channel. Only scalar System values leave wevtapi.
use super::{Failure, Header, WindowMs};
use std::{marker::PhantomData, rc::Rc, time::Instant};
use windows_sys::Win32::{
    Foundation::{
        ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, FILETIME, GetLastError, SYSTEMTIME,
    },
    System::{EventLog::*, Time::FileTimeToSystemTime},
};
use windows_sys::core::w;

// EvtQuery results must be used and closed on the thread that created them.
struct Handle(EVT_HANDLE, PhantomData<Rc<()>>);

impl Handle {
    fn checked(raw: EVT_HANDLE, stage: &'static str) -> Result<Self, Failure> {
        if raw == 0 {
            Err(last(stage))
        } else {
            Ok(Self(raw, PhantomData))
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: Non-null owned handle, never cloned or transferred.
        unsafe { EvtClose(self.0) };
    }
}

fn last(stage: &'static str) -> Failure {
    // SAFETY: Called immediately after the failing Win32 call on this thread.
    Failure(stage, unsafe { GetLastError() })
}

fn open(channel: &str, filter: &str) -> Result<Handle, Failure> {
    let wide = |value: &str| value.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (path, query) = (wide(channel), wide(filter));
    // SAFETY: Both strings are terminated and live for the whole call. Session 0 is local.
    Handle::checked(
        unsafe {
            EvtQuery(
                0,
                path.as_ptr(),
                query.as_ptr(),
                EvtQueryChannelPath | EvtQueryReverseDirection,
            )
        },
        "query",
    )
}

// Cooperative budget. Only EvtNext accepts a timeout, so never promise preemption of wevtapi.
fn remaining(deadline: Instant) -> Result<u32, Failure> {
    let remaining_ms = deadline
        .saturating_duration_since(Instant::now())
        .as_millis();
    if remaining_ms == 0 {
        return Err(Failure("budget", ERROR_TIMEOUT));
    }
    Ok(remaining_ms as u32)
}

fn next(query: &Handle, deadline: Instant) -> Result<Option<Handle>, Failure> {
    let timeout = remaining(deadline)?;
    let (mut event, mut count) = (0, 0);
    // SAFETY: Exactly one output slot, non-null count, live thread-local query.
    if unsafe { EvtNext(query.0, 1, &mut event, timeout, 0, &mut count) } == 0 {
        return match last("next") {
            Failure(_, ERROR_NO_MORE_ITEMS) => remaining(deadline).map(|_| None),
            error => Err(error),
        };
    }
    let handle = Handle::checked(event, "next")?;
    remaining(deadline)?;
    if count != 1 {
        return Err(Failure("next_count", ERROR_INVALID_DATA));
    }
    Ok(Some(handle))
}

pub(super) fn probe(channel: &str, deadline: Instant) -> Result<(), Failure> {
    // Consume at most one handle. No rendering or disclosure of whether a row exists.
    let query = open(channel, "*")?;
    next(&query, deadline).map(drop)
}

pub(super) fn stamp(ms: u64) -> Result<String, Failure> {
    let ticks = WindowMs::filetime(ms);
    let time = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    // SAFETY: Valid input and output, no aliases.
    if unsafe { FileTimeToSystemTime(&time, &mut utc) } == 0 {
        return Err(last("window"));
    }
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        utc.wYear, utc.wMonth, utc.wDay, utc.wHour, utc.wMinute, utc.wSecond, utc.wMilliseconds
    ))
}

fn context() -> Result<Handle, Failure> {
    let paths = [
        w!("Event/System/EventID"),
        w!("Event/System/EventRecordID"),
        w!("Event/System/TimeCreated/@SystemTime"),
    ];
    // SAFETY: The array has three pointers to static terminated XPath strings.
    Handle::checked(
        unsafe {
            EvtCreateRenderContext(paths.len() as u32, paths.as_ptr(), EvtRenderContextValues)
        },
        "context",
    )
}

fn render(context: &Handle, event: &Handle) -> Result<Header, Failure> {
    let mut values = [EVT_VARIANT::default(); 3];
    let bytes = size_of_val(&values) as u32;
    let (mut used, mut count) = (0, 0);
    // SAFETY: The aligned and initialized buffer has exactly 'bytes' writable bytes.
    if unsafe {
        EvtRender(
            context.0,
            event.0,
            EvtRenderEventValues,
            bytes,
            values.as_mut_ptr().cast(),
            &mut used,
            &mut count,
        )
    } == 0
    {
        return Err(last("render"));
    }
    if count != 3
        || used != bytes
        || values.map(|v| v.Type)
            != [
                EvtVarTypeUInt16 as u32,
                EvtVarTypeUInt64 as u32,
                EvtVarTypeFileTime as u32,
            ]
    {
        return Err(Failure("header_type", ERROR_INVALID_DATA));
    }
    // SAFETY: Count, size and exact scalar (non-array) tags were checked above.
    Ok(unsafe {
        Header {
            id: values[0].Anonymous.UInt16Val,
            record: values[1].Anonymous.UInt64Val,
            ticks: values[2].Anonymous.FileTimeVal,
        }
    })
}

pub(super) fn read(
    channel: &str,
    filter: &str,
    deadline: Instant,
    limit: usize,
    rows: &mut Vec<Header>,
) -> Result<bool, Failure> {
    let query = open(channel, filter)?;
    remaining(deadline)?;
    let context = context()?;
    while let Some(event) = next(&query, deadline)? {
        if rows.len() == limit {
            return Ok(true); // One extra handle proves truncation, without rendering its contents.
        }
        rows.push(render(&context, &event)?);
    }
    Ok(false)
}
