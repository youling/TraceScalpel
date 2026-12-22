//! Per-capture staging. Only owned metadata can cross the callback boundary.
use super::{MAX_METADATA_BYTES, MAX_ROWS};
use crate::storage::{Row, ScratchSegments};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io,
    path::Path,
    sync::mpsc::{SyncSender, TrySendError, sync_channel},
    thread,
};

pub(super) const BATCH_ROWS: usize = 128;
const BATCH_BYTES: usize = 32 * 1024;
const QUEUED_BATCHES: usize = 64;

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Buffering {
    #[default]
    Memory,
    Segmented,
}

impl Buffering {
    pub(super) fn rows(self) -> usize {
        match self {
            Self::Memory => MAX_ROWS,
            Self::Segmented => 3 * MAX_ROWS,
        }
    }

    pub(super) fn bytes(self) -> usize {
        match self {
            Self::Memory => MAX_METADATA_BYTES,
            Self::Segmented => 3 * MAX_METADATA_BYTES,
        }
    }

    pub(super) fn plan(self) -> Value {
        let mut plan =
            json!({"mode":self,"max_rows":self.rows(),"max_metadata_bytes":self.bytes()});
        if matches!(self, Self::Segmented) {
            plan["staging"] = json!({"batch_rows":BATCH_ROWS,"batch_byte_threshold":BATCH_BYTES,
                "queue_batches":QUEUED_BATCHES,"overflow":"drop_new","durability":"temporary_until_sealed"});
        }
        plan
    }
}

struct Written {
    file: ScratchSegments,
    batches: usize,
    rows: usize,
    bytes: usize,
}

pub(super) struct Spool {
    tx: Option<SyncSender<Vec<Row>>>,
    worker: Option<thread::JoinHandle<io::Result<Written>>>,
    pending_bytes: usize,
}

impl Spool {
    pub(super) fn start(path: &Path) -> io::Result<Self> {
        let mut file = ScratchSegments::create(path)?;
        let (tx, rx) = sync_channel::<Vec<Row>>(QUEUED_BATCHES);
        // Pay thread startup before READY. The producer never waits for disk space.
        let (started, ready) = sync_channel(0);
        let worker = thread::Builder::new()
            .name("target-stage".into())
            .spawn(move || {
                let (mut batches, mut rows, mut bytes) = (0, 0, 0);
                started
                    .send(())
                    .map_err(|_| io::Error::other("staging setup abandoned"))?;
                for batch in rx {
                    file.append(&batch)?;
                    batches += 1;
                    rows += batch.len();
                    bytes += batch.iter().map(|row| row.data.len()).sum::<usize>();
                }
                Ok(Written {
                    file,
                    batches,
                    rows,
                    bytes,
                })
            })?;
        ready
            .recv()
            .map_err(|_| io::Error::other("staging setup failed"))?;
        Ok(Self {
            tx: Some(tx),
            worker: Some(worker),
            pending_bytes: 0,
        })
    }

    // The callback keeps a full batch if no channel slot is available. Only the
    // incoming row is rejected. The worker's I/O error wins at the drain barrier.
    pub(super) fn ready(&mut self, batch: &mut Vec<Row>) -> bool {
        if batch.len() < BATCH_ROWS && self.pending_bytes < BATCH_BYTES {
            return true;
        }
        match self.tx.as_ref().unwrap().try_send(std::mem::take(batch)) {
            Ok(()) => {
                self.pending_bytes = 0;
                *batch = Vec::with_capacity(BATCH_ROWS);
                true
            }
            Err(TrySendError::Full(rows) | TrySendError::Disconnected(rows)) => {
                *batch = rows;
                false
            }
        }
    }

    pub(super) fn account(&mut self, bytes: usize) {
        self.pending_bytes += bytes;
    }

    fn drain(mut self, tail: Vec<Row>) -> io::Result<Written> {
        let tx = self.tx.take().unwrap();
        // Only the post-ETW drain may wait for capacity.
        let sent = tail.is_empty() || tx.send(tail).is_ok();
        drop(tx);
        let result = self
            .worker
            .take()
            .unwrap()
            .join()
            .map_err(|_| io::Error::other("staging worker panicked"))??;
        if !sent {
            return Err(io::Error::other("staging writer unavailable"));
        }
        Ok(result)
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        // Includes setup failure and cancelled capture. Close before joining.
        drop(self.tx.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(crate) struct Batches {
    memory: Vec<Row>,
    staged: Option<Written>,
    end: i64,
}

impl From<Vec<Row>> for Batches {
    fn from(memory: Vec<Row>) -> Self {
        Self {
            memory,
            staged: None,
            end: i64::MAX,
        }
    }
}

impl Batches {
    #[cfg(test)]
    pub(crate) fn staged_fixture(path: &Path, rows: Vec<Row>, end: i64) -> io::Result<Self> {
        let mut spool = Spool::start(path)?;
        let mut tail = Vec::new();
        for row in rows {
            // Pace the fixture only. The nonblocking overflow path has a separate test.
            while !spool.ready(&mut tail) {
                if spool.worker.as_ref().unwrap().is_finished() {
                    return Err(io::Error::other("fixture writer stopped"));
                }
                std::thread::yield_now();
            }
            spool.account(row.data.len());
            tail.push(row);
        }
        Self::finish(Some(spool), tail, end)
    }

    pub(super) fn finish(spool: Option<Spool>, mut tail: Vec<Row>, end: i64) -> io::Result<Self> {
        if let Some(spool) = spool {
            return Ok(Self {
                memory: Vec::new(),
                staged: Some(spool.drain(tail)?),
                end,
            });
        }
        tail.retain(|r| r.qpc < end);
        Ok(tail.into())
    }

    pub(super) fn report(&self, mode: Buffering, input_rows: usize) -> Value {
        let mut report = mode.plan();
        report["accepted_before_cutoff"] = json!(input_rows);
        if let Some(written) = &self.staged {
            report["staged_batches"] = json!(written.batches);
            report["staged_rows"] = json!(written.rows);
            report["staged_metadata_bytes"] = json!(written.bytes);
        }
        report
    }

    pub(crate) fn visit(
        &mut self,
        mut visit: impl FnMut(&[Row]) -> io::Result<()>,
    ) -> io::Result<()> {
        let Some(written) = &mut self.staged else {
            for batch in self.memory.chunks(BATCH_ROWS) {
                visit(batch)?;
            }
            return Ok(());
        };
        // STOP may move the cutoff behind previously observed records. Preserve
        // callback sequence gaps and handle out-of-order QPC inside any frame.
        written.file.replay(|batch| {
            let mut start = 0;
            for (i, row) in batch.iter().enumerate() {
                if row.qpc >= self.end {
                    if start < i {
                        visit(&batch[start..i])?;
                    }
                    start = i + 1;
                }
            }
            if start < batch.len() {
                visit(&batch[start..])?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{EventKind, ProcessRequest, Retained};
    use super::*;
    use windows_sys::Win32::System::Diagnostics::Etw::EVENT_RECORD;

    fn row(sequence: i64) -> Row {
        Row {
            sequence,
            qpc: sequence % 4,
            process_id: 42,
            kind: "tcp".to_owned(),
            data: b"{}".to_vec(),
        }
    }

    #[test]
    fn slow_writer_drops_only_the_new_hit_and_never_blocks() {
        // Zero capacity with a live receiver that is deliberately not waiting.
        let (tx, rx) = sync_channel(0);
        let mut retained = Retained::new(1024);
        retained.spool = Some(Spool {
            tx: Some(tx),
            worker: None,
            pending_bytes: 0,
        });
        let instance = ProcessRequest {
            pid: 42,
            creation_filetime: "111".into(),
        };
        for _ in 0..BATCH_ROWS + 5 {
            retained.add(
                &EVENT_RECORD::default(),
                EventKind::Tcp,
                &instance,
                json!({"reported_size_bytes":1}),
            );
        }
        assert_eq!(retained.counts.queue_dropped, 5);
        assert_eq!(retained.counts.row_budget_dropped, 0);
        assert_eq!(retained.counts.retained, BATCH_ROWS);
        assert_eq!(retained.rows.last().unwrap().sequence, BATCH_ROWS as i64);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn writer_failure_cannot_return_a_partial_seal() {
        let (tx, rx) = sync_channel(1);
        let worker = thread::spawn(move || {
            let _ = rx.recv();
            Err(io::Error::other("fixture write failed"))
        });
        let spool = Spool {
            tx: Some(tx),
            worker: Some(worker),
            pending_bytes: 0,
        };
        let failure = spool.drain(vec![row(1)]).err().unwrap();
        assert_eq!(failure.to_string(), "fixture write failed");
    }

    #[test]
    fn staged_replay_handles_early_stop_out_of_order_and_byte_threshold() {
        let path = std::env::temp_dir().join(crate::fixture::new_etw_capture_id().unwrap());
        let mut spool = Spool::start(&path).unwrap();
        let mut tail = vec![row(1)];
        spool.account(BATCH_BYTES);
        assert!(spool.ready(&mut tail));
        assert!(tail.is_empty());
        for n in 2..=300 {
            assert!(spool.ready(&mut tail));
            tail.push(row(n));
            spool.account(2);
        }
        let mut batches = Batches::finish(Some(spool), tail, 2).unwrap();
        assert_eq!(
            batches.report(Buffering::Segmented, 300)["staged_batches"],
            4
        );
        for _ in 0..2 {
            let mut seq = Vec::new();
            batches
                .visit(|rows| {
                    seq.extend(rows.iter().map(|r| r.sequence));
                    Ok(())
                })
                .unwrap();
            assert_eq!(seq, (1..=300).filter(|n| n % 4 < 2).collect::<Vec<_>>());
        }
        drop(batches);
        assert!(!path.exists());
    }
}
