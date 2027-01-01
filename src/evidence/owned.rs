use crate::timebase;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    io::{self, BufRead, BufReader, Read, Write},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::FILETIME,
    System::Threading::{GetCurrentProcess, GetCurrentThreadId, GetProcessTimes},
};

const ID: &str = "owned.counter.v1";
const MAX_ROWS: usize = 256;
const TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    sources: Vec<Source>,
}
#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct Source {
    id: String,
    required: bool,
    rows: usize,
    scenario: String,
    #[serde(default)]
    name: Option<String>,
}

fn invalid(s: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s)
}
fn validate(mut q: Request) -> io::Result<Request> {
    if !(1..=4).contains(&q.sources.len()) {
        return Err(invalid("expected 1 to 4 sources"));
    }
    let mut names = HashSet::new();
    for (i, s) in q.sources.iter_mut().enumerate() {
        if (s.scenario == "interrupt" && s.rows == 0)
            || s.id != ID
            || s.rows > MAX_ROWS
            || ![
                "normal",
                "missing",
                "late",
                "version",
                "exit",
                "interrupt",
                "overflow",
            ]
            .contains(&s.scenario.as_str())
        {
            return Err(invalid("invalid owned source configuration"));
        }
        let name = s.name.get_or_insert_with(|| format!("source-{}", i + 1));
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            || !names.insert(name.clone())
        {
            return Err(invalid("invalid or duplicate source name"));
        }
    }
    Ok(q)
}
pub(crate) fn catalog() -> Value {
    json!({"id":ID,"version":1,"max_sources":4,"max_rows_per_source":MAX_ROWS,"scenarios":["normal","missing","late","version","exit","interrupt","overflow"],"clock":"host_qpc","requires_elevation":false})
}
pub(crate) fn plan(q: Request) -> io::Result<Value> {
    let q = validate(q)?;
    let sources: Vec<_> = q.sources.iter().map(|s| json!({"name":s.name,"id":s.id,"required":s.required,"rows":s.rows,"scenario":s.scenario,"clock":"host_qpc","protocol_version":1,"state":if s.scenario == "missing" {"missing"} else {"planned"}})).collect();
    Ok(json!({"ready":false,"qpc_start":null,"qpc_end":null,"sources":sources}))
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Message {
    #[serde(rename = "ready")]
    Ready {
        version: u32,
        pid: u32,
        creation_filetime: String,
        frequency_hz: String,
    },
    #[serde(rename = "event")]
    Event {
        seq: String,
        qpc: String,
        tid: u32,
        event_id: u32,
    },
    #[serde(rename = "done")]
    Done,
}
struct Live {
    spec: Source,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    reader: Option<thread::JoinHandle<()>>,
    state: &'static str,
    ready: Option<(u32, String, String)>,
    rows: Vec<Value>,
    receive: Vec<String>,
    seal: Option<Value>,
}
impl Drop for Live {
    fn drop(&mut self) {
        self.stdin.take();
        self.reap();
    }
}
impl Live {
    fn reap(&mut self) {
        if let Some(mut c) = self.child.take() {
            let deadline = Instant::now() + Duration::from_millis(250);
            loop {
                match c.try_wait() {
                    Ok(Some(status)) => {
                        if self.state == "complete" && !status.success() {
                            self.state = "exited";
                        }
                        break;
                    }
                    _ if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
                    _ => {
                        let _ = c.kill();
                        let _ = c.wait();
                        if self.state == "complete" {
                            self.state = "exit_timeout";
                        }
                        break;
                    }
                }
            }
        }

        if let Some(t) = self.reader.take() {
            let _ = t.join();
        }
    }
}
fn stop(lives: &mut [Live]) {
    for l in lives.iter_mut() {
        l.stdin.take();
    }
    for l in lives {
        l.reap();
    }
}
fn response(lives: &[Live], ready: bool, start: Option<i64>, end: Option<i64>) -> Value {
    json!({"ready":ready,"qpc_start":start.map(|v|v.to_string()),"qpc_end":end.map(|v|v.to_string()),"sources":lives.iter().map(|l| json!({
        "name":l.spec.name,"id":l.spec.id,"required":l.spec.required,"state":l.state,
        "source_seal_id":l.seal.as_ref().and_then(|v|v.get("source_seal_id")),"rows_planned":l.spec.rows,"scenario":l.spec.scenario,
        "rows_received":l.rows.len(),"receive_qpc":l.receive,"coverage_complete":l.state=="complete",
        "producer":l.ready.as_ref().map(|(pid,created,freq)|json!({"pid":pid,"creation_filetime":created,"frequency_hz":freq}))
    })).collect::<Vec<_>>()})
}
pub(crate) fn record(q: Request) -> io::Result<Value> {
    let q = validate(q)?;
    let (tx, rx) = mpsc::sync_channel::<(usize, Option<String>, i64)>(2048);
    let mut lives: Vec<Live> = Vec::new();
    for (i, spec) in q.sources.into_iter().enumerate() {
        let mut live = Live {
            spec,
            child: None,
            stdin: None,
            reader: None,
            state: "starting",
            ready: None,
            rows: Vec::new(),
            receive: Vec::new(),
            seal: None,
        };
        if live.spec.scenario == "missing" {
            live.state = "missing";
            lives.push(live);
            continue;
        }
        let spawn = Command::new(std::env::current_exe()?)
            .arg("--owned-v1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let mut c = match spawn {
            Ok(c) => c,
            Err(_) => {
                live.state = "spawn_failed";
                lives.push(live);
                continue;
            }
        };
        let mut stdin = c.stdin.take().expect("piped stdin");
        let stdout = c.stdout.take().expect("piped stdout");
        let tx1 = tx.clone();
        live.reader = Some(thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut bytes = Vec::new();
                match reader.by_ref().take(4097).read_until(b'\n', &mut bytes) {
                    Ok(0) | Err(_) => {
                        let _ = tx1.try_send((i, None, timebase::qpc().unwrap_or(0)));
                        break;
                    }
                    Ok(_) if bytes.len() <= 4096 && bytes.last() == Some(&b'\n') => {
                        let line = String::from_utf8(bytes).ok();
                        if tx1
                            .try_send((i, line, timebase::qpc().unwrap_or(0)))
                            .is_err()
                        {
                            break;
                        }
                    }
                    _ => {
                        let _ = tx1.try_send((i, None, timebase::qpc().unwrap_or(0)));
                        break;
                    }
                }
            }
        }));
        let write: io::Result<()> = (|| {
            serde_json::to_writer(&mut stdin, &live.spec)?;
            stdin.write_all(b"\n")?;
            stdin.flush()
        })();
        if write.is_err() {
            live.state = "input_failed";
        }
        live.stdin = Some(stdin);
        live.child = Some(c);
        lives.push(live);
    }
    drop(tx);
    let deadline = Instant::now() + TIMEOUT;
    while lives.iter().any(|l| l.state == "starting") && Instant::now() < deadline {
        let Ok((i, line, _)) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        else {
            break;
        };
        let l = &mut lives[i];
        if l.state != "starting" {
            continue;
        }
        match line.and_then(|s| serde_json::from_str::<Message>(&s).ok()) {
            Some(Message::Ready {
                version: 1,
                pid,
                creation_filetime,
                frequency_hz,
            }) if l.child.as_ref().is_some_and(|c| c.id() == pid)
                && creation_filetime.parse::<u64>().is_ok_and(|n| n > 0)
                && frequency_hz == timebase::frequency()?.to_string() =>
            {
                l.ready = Some((pid, creation_filetime, frequency_hz));
                l.state = "ready";
            }
            Some(Message::Ready { .. }) => l.state = "version_or_clock_mismatch",
            _ => l.state = "failed_before_ready",
        }
    }
    for l in &mut lives {
        if l.state == "starting" {
            l.state = "ready_timeout";
        }
    }
    if !lives.iter().any(|l| l.state == "ready")
        || lives.iter().any(|l| l.spec.required && l.state != "ready")
    {
        stop(&mut lives);
        for l in &mut lives {
            if l.state == "ready" {
                l.state = "aborted_before_start";
            }
        }
        return Ok(response(&lives, false, None, None));
    }
    let start = timebase::qpc()?;
    for l in &mut lives {
        if l.state == "ready" {
            if l.stdin
                .as_mut()
                .is_some_and(|s| s.write_all(b"start\n").and_then(|_| s.flush()).is_ok())
            {
                l.state = "recording";
            } else {
                l.state = "start_failed";
            }
        }
    }
    if !lives.iter().any(|l| l.state == "recording")
        || lives
            .iter()
            .any(|l| l.spec.required && l.state == "start_failed")
    {
        stop(&mut lives);
        for l in &mut lives {
            if l.state == "recording" {
                l.state = "aborted_before_start";
            }
        }
        return Ok(response(&lives, false, None, None));
    }
    let deadline = Instant::now() + TIMEOUT;
    while lives.iter().any(|l| l.state == "recording") && Instant::now() < deadline {
        let Ok((i, line, received)) =
            rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        else {
            break;
        };
        let l = &mut lives[i];
        if l.state != "recording" {
            continue;
        }
        match line.and_then(|s| serde_json::from_str::<Message>(&s).ok()) {
            Some(Message::Event {
                seq,
                qpc,
                tid,
                event_id,
            }) if l.rows.len() < l.spec.rows
                && seq == (l.rows.len() + 1).to_string()
                && qpc
                    .parse::<i64>()
                    .is_ok_and(|n| n >= start && n <= received)
                && tid != 0 =>
            {
                l.rows
                    .push(json!({"seq":seq,"qpc":qpc,"tid":tid,"event_id":event_id}));
                l.receive.push(received.to_string());
            }
            Some(Message::Event { .. }) => l.state = "invalid_or_over_limit",
            Some(Message::Done) if l.rows.len() == l.spec.rows => l.state = "complete",
            Some(Message::Done) => l.state = "interrupted",
            _ => l.state = "exited",
        }
    }
    for l in &mut lives {
        if l.state == "recording" {
            l.state = "record_timeout";
        }
    }
    let end = timebase::qpc()?
        .checked_add(1)
        .ok_or_else(|| invalid("QPC overflow"))?;
    stop(&mut lives);
    for l in &mut lives {
        if let Some((pid, created, freq)) = l.ready.as_ref()
            && l.state != "start_failed"
        {
            let mut bytes = serde_json::to_vec(
                &json!({"schema":"trace_scalpel.runtime_event.v1","source":"owned.counter.v1","source_id":l.spec.name,"clock_domain":"host:qpc","frequency_hz":freq,"pid":pid,"target_creation_filetime":created}),
            )?;
            bytes.push(b'\n');
            for row in &l.rows {
                serde_json::to_writer(&mut bytes, row)?;
                bytes.push(b'\n');
            }
            match super::runtime::source::seal_owned(&bytes) {
                Ok(v) => l.seal = Some(v),
                Err(_) => l.state = "seal_failed",
            }
        }
    }
    Ok(response(&lives, true, Some(start), Some(end)))
}

pub(crate) fn child() -> io::Result<()> {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut bytes = Vec::new();
    input.by_ref().take(4097).read_until(b'\n', &mut bytes)?;
    if bytes.len() > 4096 || bytes.last() != Some(&b'\n') {
        return Err(invalid("invalid child input"));
    }
    let spec: Source = serde_json::from_slice(&bytes)?;
    let mut validated = validate(Request {
        sources: vec![spec],
    })?;
    let spec = validated.sources.remove(0);
    let mut line = String::new();
    if spec.scenario == "late" {
        thread::sleep(TIMEOUT + Duration::from_secs(1));
    }
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: all four outputs are valid, distinct FILETIMEs for the current process.
    if unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let created = (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let ready = Message::Ready {
        version: if spec.scenario == "version" { 2 } else { 1 },
        pid: std::process::id(),
        creation_filetime: created.to_string(),
        frequency_hz: timebase::frequency()?.to_string(),
    };
    serde_json::to_writer(&mut out, &ready)?;
    out.write_all(b"\n")?;
    out.flush()?;
    input.by_ref().take(7).read_line(&mut line)?;
    if line != "start\n" {
        return Err(invalid("missing start"));
    }
    let count = if spec.scenario == "overflow" {
        spec.rows + 1
    } else if spec.scenario == "exit" || spec.scenario == "interrupt" {
        spec.rows / 2
    } else {
        spec.rows
    };
    for i in 1..=count {
        let m = Message::Event {
            seq: i.to_string(),
            qpc: timebase::qpc()?.to_string(),
            // SAFETY: GetCurrentThreadId has no preconditions.
            tid: unsafe { GetCurrentThreadId() },
            event_id: i as u32,
        };
        serde_json::to_writer(&mut out, &m)?;
        out.write_all(b"\n")?;
        out.flush()?;
    }
    if spec.scenario == "exit" {
        return Err(io::Error::other("controlled exit"));
    }
    serde_json::to_writer(&mut out, &Message::Done)?;
    out.write_all(b"\n")?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn request_is_bounded_and_closed() {
        let request = |v: Value| {
            serde_json::from_value::<Request>(v)
                .and_then(|q| validate(q).map_err(serde::de::Error::custom))
        };
        assert!(
            request(json!({"sources":[{"id":ID,"required":true,"rows":0,"scenario":"normal"}]}))
                .is_ok()
        );
        assert!(
            request(json!({"sources":[{"id":ID,"required":true,"rows":257,"scenario":"normal"}]}))
                .is_err()
        );
        assert!(request(json!({"sources":[{"id":ID,"required":true,"rows":1,"scenario":"normal","extra":1}]})).is_err());
        assert!(request(json!({"sources":[{"id":ID,"required":true,"rows":1,"scenario":"normal","name":"a"},{"id":ID,"required":false,"rows":1,"scenario":"normal","name":"a"}]})).is_err());
        assert!(request(json!({"sources":[]})).is_err());
    }
}
