//! One private claim per administrator-provisioned directory. Never truncate or reset it.
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(super) enum Failure {
    Claim = 10,
    Arguments = 11,
    Policy = 12,
    Output = 13,
    Recording = 14,
    Audit = 15,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    pid: u32,
    creation_filetime: String,
}

fn request(bytes: &[u8]) -> Result<String, Failure> {
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Failure::Policy);
    }
    let policy: Policy = serde_json::from_slice(bytes).map_err(|_| Failure::Policy)?;
    if !(5..=i32::MAX as u32).contains(&policy.pid)
        || policy.creation_filetime.parse::<u64>().map_or(true, |n| {
            n == 0 || n.to_string() != policy.creation_filetime
        })
    {
        return Err(Failure::Policy);
    }
    Ok(json!({
        "backend": "segments",
        "capture": {
            "seconds": 3, "max_rows": 256,
            "processes": [{"pid": policy.pid, "creation_filetime": policy.creation_filetime}],
            "event_kinds": ["tcp", "udp"]
        }
    })
    .to_string())
}

fn plain(path: &Path, directory: bool) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && if directory { m.is_dir() } else { m.is_file() }
    })
}

fn read_request(root: &Path) -> Result<String, Failure> {
    let path = root.join("policy.json");
    if !plain(&path, false) {
        return Err(Failure::Policy);
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(513).read_to_end(&mut bytes))
        .map_err(|_| Failure::Policy)?;
    if bytes.len() > 512 {
        return Err(Failure::Policy);
    }
    request(&bytes)
}

fn timestamp() -> Option<String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|t| t.as_millis().to_string())
}

fn write_once(path: &Path, value: Value) -> io::Result<()> {
    let mut file = File::create_new(path)?;
    serde_json::to_writer(&mut file, &value)?;
    file.sync_all()
}

pub(super) fn run(
    root: &Path,
    argc: u32,
    record: impl FnOnce(&str) -> io::Result<Value>,
) -> Result<(), Failure> {
    if !plain(root, true) {
        return Err(Failure::Claim);
    }
    write_once(
        &root.join("claim.json"),
        json!({"claimed_unix_ms": timestamp()}),
    )
    .map_err(|_| Failure::Claim)?;

    let outcome = (|| {
        if argc != 1 {
            return Err(Failure::Arguments);
        }
        let request = read_request(root)?;
        let result = root.join("Result");
        if !plain(&result, true) {
            return Err(Failure::Output);
        }
        fs::create_dir(result.join("Evidence")).map_err(|_| Failure::Output)?;
        record(&request).map_err(|_| Failure::Recording)
    })();
    // SCM reports refused restarts. Keep the on-disk audit bounded and private
    // even if the caller repeatedly attempts to start an already spent service.
    let audit = match &outcome {
        Ok(manifest) => {
            json!({"status":"sealed", "manifest":manifest, "finished_unix_ms":timestamp()})
        }
        Err(failure) => {
            json!({"status":"failed", "code":*failure as u32, "finished_unix_ms":timestamp()})
        }
    };
    write_once(&root.join("outcome.json"), audit).map_err(|_| Failure::Audit)?;
    outcome.map(|_| ())
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
