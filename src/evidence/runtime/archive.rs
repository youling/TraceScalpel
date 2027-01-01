//! Immutable, content-addressed archives for timelines and independent sources.
use super::{
    Entry, Header, MAX_ARTIFACT_BYTES, MAX_LINES, MAX_MANIFEST_BYTES, Path, VERSION,
    evidence_directory, invalid_data, io, plain_file,
};
use crate::fixture;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::windows::fs::MetadataExt,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

pub(super) const TIMELINE: Seal = Seal {
    kind: "timeline",
    filename: "timeline.jsonl",
    max_bytes: MAX_ARTIFACT_BYTES,
};
pub(super) const SOURCE: Seal = Seal {
    kind: "source",
    filename: "source.jsonl",
    max_bytes: super::MAX_INPUT + MAX_MANIFEST_BYTES + 1,
};

pub(in crate::evidence) const ACTION: Seal = Seal {
    kind: "action",
    filename: "action.json",
    max_bytes: 64 * 1024,
};
pub(in crate::evidence) const SESSION: Seal = Seal {
    kind: "session",
    filename: "session.json",
    max_bytes: MAX_MANIFEST_BYTES,
};

pub(in crate::evidence) struct Seal {
    kind: &'static str,
    filename: &'static str,
    max_bytes: u64,
}

// Plan and publish hash identical bytes. Plan retains just one reusable line.
pub(super) fn encode(
    header: &Header,
    entries: &[Entry],
    persist: bool,
) -> io::Result<(String, Vec<u8>)> {
    let mut bytes = Vec::new();
    let mut line = serde_json::to_vec(header)?;
    if line.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(invalid_data("timeline header exceeds budget"));
    }
    let mut remaining = MAX_ARTIFACT_BYTES;
    let mut hash = Sha256::new();
    let mut emit = |line: &mut Vec<u8>| -> io::Result<()> {
        line.push(b'\n');
        remaining = remaining
            .checked_sub(line.len() as u64)
            .ok_or_else(|| invalid_data("timeline exceeds budget"))?;
        hash.update(&*line);
        if persist {
            bytes.extend_from_slice(line);
        }
        line.clear();
        Ok(())
    };
    emit(&mut line)?;
    for row in entries {
        serde_json::to_writer(&mut line, row)?;
        emit(&mut line)?;
    }
    Ok((TIMELINE.id(hash.finalize()), bytes))
}

impl Seal {
    pub fn id(&self, digest: impl std::fmt::LowerHex) -> String {
        format!("{}-{digest:x}", self.kind)
    }

    fn read(&self, dir: &Path, expected: &str) -> io::Result<Vec<u8>> {
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid {} directory", self.kind),
            ));
        }
        let mut bytes = Vec::new();
        plain_file(&dir.join(self.filename), self.max_bytes)?
            .take(self.max_bytes + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > self.max_bytes || self.id(Sha256::digest(&bytes)) != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} digest mismatch", self.kind),
            ));
        }
        Ok(bytes)
    }

    pub fn publish(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let root = evidence_directory()?;
        let dest = root.join(name);
        if dest.try_exists()? {
            return self.read(&dest, name).map(drop);
        }
        let temp = root.join(format!("pending-{}", fixture::new_etw_capture_id()?));
        fs::create_dir(&temp)?;
        let file = temp.join(self.filename);
        let result = (|| {
            let mut w = File::create_new(&file)?;
            w.write_all(bytes)?;
            w.sync_all()?;
            drop(w);
            match fs::rename(&temp, &dest) {
                Ok(()) => Ok(()),
                Err(_) if dest.try_exists()? => self.read(&dest, name).map(drop),
                Err(e) => Err(e),
            }
        })();
        if temp.try_exists().unwrap_or(false) {
            let _ = fs::remove_file(file);
            let _ = fs::remove_dir(temp);
        }
        result
    }

    pub fn open(&self, name: &str) -> io::Result<Vec<u8>> {
        let valid = name
            .strip_prefix(self.kind)
            .and_then(|rest| rest.strip_prefix('-'))
            .is_some_and(|s| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            });
        if !valid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid {} ID", self.kind),
            ));
        }
        self.read(&evidence_directory()?.join(name), name)
    }
}

pub(super) struct Archive<'a> {
    pub header: Header,
    lines: Vec<&'a [u8]>,
}

impl<'a> Archive<'a> {
    pub fn parse(bytes: &'a [u8]) -> io::Result<Self> {
        let mut lines = bytes
            .strip_suffix(b"\n")
            .ok_or_else(|| invalid_data("incomplete timeline"))?
            .split(|&b| b == b'\n');
        let first = lines
            .next()
            .filter(|l| l.len() as u64 <= MAX_MANIFEST_BYTES)
            .ok_or_else(|| invalid_data("missing timeline header"))?;
        let header: Header = serde_json::from_slice(first)?;
        let lines: Vec<_> = lines.take(MAX_LINES + 1).collect();
        if header.schema != VERSION
            || lines.len() > MAX_LINES
            || header.coverage.rows != lines.len()
            || header.coverage.placed > lines.len()
            || !super::REGISTRY.iter().any(|a| a.id == header.adapter)
        {
            return Err(invalid_data("invalid timeline header"));
        }
        Ok(Self { header, lines })
    }

    pub fn entry(&self, index: usize) -> io::Result<Entry> {
        let bytes = self
            .lines
            .get(index)
            .ok_or_else(|| invalid_data("invalid timeline position"))?;
        Ok(serde_json::from_slice(bytes)?)
    }

    // All placed rows are sorted on import. Seek without decoding preceding pages.
    pub fn lower_bound(&self, key: (u64, usize)) -> io::Result<usize> {
        let (mut lo, mut hi) = (0, self.header.coverage.placed);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let e = self.entry(mid)?;
            let qpc = e
                .sort_tick()
                .ok_or_else(|| invalid_data("missing QPC in timeline"))?;
            if (qpc, e.line) < key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }
}
