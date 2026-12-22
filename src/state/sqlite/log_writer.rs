//! The network log as a proxy writes it: in batches, on one thread.

use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::Connection;

use super::retention::{Pruner, ReadLimits};
use super::{SqliteStateStore, netlog, probe_sources};
use crate::model::Timestamp;
use crate::model::net::{DeniedDestination, NetEvent};
use crate::model::sandbox::SandboxName;
use crate::state::{NetLogStore, Result, StateError};

/// A proxy's network log. The proxy logs each connection as it opens and as
/// it closes, from that connection's thread; one thread writes all the rows
/// waiting in one transaction, then leaves `state.db` free for as long as
/// that transaction held it, so that other writers get their turn. A write
/// still returns once its row is in the database.
///
/// A transaction per row, from each connection's thread, would keep the
/// write lock taken through an install's bursts of connections on a slow
/// disk, and other writes would wait past their 10 seconds.
pub struct NetLogWriter {
    store: Arc<SqliteStateStore>,
    writes: mpsc::Sender<Job>,
}

/// A row to write: a connection as it opens, with the tag a host diagnostic
/// run gave it, or as it closes.
pub(super) enum Write {
    Record(NetEvent, Option<String>),
    Finish(i64, NetEvent),
}

struct Job {
    write: Write,
    done: mpsc::Sender<std::result::Result<i64, Arc<StateError>>>,
}

impl NetLogWriter {
    /// Starts the writing thread, which ends with the writer.
    pub fn start(store: SqliteStateStore) -> NetLogWriter {
        NetLogWriter::started(store, None)
    }

    /// [`NetLogWriter::start`], for the proxy of `sandbox`: the thread also
    /// removes the sandbox's records past the `limits` (ADR 0027), between
    /// its writes.
    pub fn start_keeping(
        store: SqliteStateStore,
        sandbox: SandboxName,
        limits: ReadLimits,
    ) -> NetLogWriter {
        NetLogWriter::started(store, Some(Pruner::new(sandbox, limits)))
    }

    fn started(store: SqliteStateStore, pruner: Option<Pruner>) -> NetLogWriter {
        let store = Arc::new(store);
        let (writes, jobs) = mpsc::channel();
        let writer = Arc::clone(&store);
        thread::spawn(move || write_batches(&writer, &jobs, pruner));
        NetLogWriter { store, writes }
    }

    fn write(&self, write: Write) -> Result<i64> {
        let (done, result) = mpsc::channel();
        let stopped = || StateError::Io {
            path: self.store.db.clone(),
            source: std::io::Error::other("the network log's writing thread stopped"),
        };
        self.writes
            .send(Job { write, done })
            .map_err(|_| stopped())?;
        result
            .recv()
            .map_err(|_| stopped())?
            .map_err(StateError::Shared)
    }
}

fn write_batches(store: &SqliteStateStore, jobs: &mpsc::Receiver<Job>, mut pruner: Option<Pruner>) {
    loop {
        // A log always written to is still kept within its limits: one
        // batch of records removed for each batch written, once due.
        if let Some(pruner) = pruner.as_mut().filter(|p| p.due_in().is_zero()) {
            thread::sleep(pruner.step(store));
        }
        let first = match &pruner {
            None => jobs.recv().ok(),
            Some(pruner) => match jobs.recv_timeout(pruner.due_in()) {
                Ok(job) => Some(job),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => None,
            },
        };
        let Some(first) = first else {
            return;
        };
        let batch: Vec<Job> = std::iter::once(first).chain(jobs.try_iter()).collect();
        let writes: Vec<&Write> = batch.iter().map(|job| &job.write).collect();
        let (rows, held) = match store.write_log(&writes) {
            Ok((rows, held)) => (rows.into_iter().map(Ok).collect(), held),
            Err(e) => {
                let e = Arc::new(e);
                (vec![Err(e); batch.len()], Duration::ZERO)
            }
        };
        for (job, row) in batch.into_iter().zip(rows) {
            // Gone when its connection's thread is.
            let _ = job.done.send(row);
        }
        thread::sleep(held);
    }
}

impl SqliteStateStore {
    /// Makes `writes` in one transaction; returns each one's row and how long
    /// the transaction held the write lock. A connection tagged by a run the
    /// host registered gets its provenance in the same transaction. When the
    /// side database takes part and the transaction fails, the batch is
    /// written again without it: provenance never costs a log row, the
    /// batch's or another connection's (ADR 0059).
    pub(super) fn write_log(&self, writes: &[&Write]) -> Result<(Vec<i64>, Duration)> {
        let mut conn = self.open()?;
        let tagged: Vec<_> = writes
            .iter()
            .map(|write| match write {
                Write::Record(event, Some(tag)) => Some((event, tag.as_str())),
                _ => None,
            })
            .collect();
        let ordinary = vec![false; writes.len()];
        let Some(probes) = self.registered_probes(&conn, &tagged) else {
            return write_batch(&mut conn, writes, &ordinary).map_err(self.sqlite_err());
        };
        match write_batch(&mut conn, writes, &probes) {
            Ok(written) => Ok(written),
            Err(e) => {
                eprintln!(
                    "enclos: logging a diagnostic run's connections as ordinary: {}",
                    self.sqlite_err()(e)
                );
                // A connection without the side database attached.
                write_batch(&mut self.open()?, writes, &ordinary).map_err(self.sqlite_err())
            }
        }
    }
}

/// Makes `writes` in one transaction, with the provenance of each record
/// `probes` marks; returns each one's row and how long the transaction held
/// the write lock.
fn write_batch(
    conn: &mut Connection,
    writes: &[&Write],
    probes: &[bool],
) -> rusqlite::Result<(Vec<i64>, Duration)> {
    let tx = conn.transaction()?;
    let held = Instant::now();
    let rows = writes
        .iter()
        .zip(probes)
        .map(|(write, &probe)| match write {
            Write::Record(event, tag) => {
                probe_sources::record(&tx, event, tag.as_deref().filter(|_| probe))
            }
            Write::Finish(row, event) => netlog::finish(&tx, *row, event).map(|()| *row),
        })
        .collect::<rusqlite::Result<Vec<i64>>>()?;
    tx.commit()?;
    Ok((rows, held.elapsed()))
}

impl NetLogStore for NetLogWriter {
    fn record_probe(&self, event: &NetEvent, tag: Option<&str>) -> Result<i64> {
        self.write(Write::Record(event.clone(), tag.map(str::to_owned)))
    }

    fn begin_probe(&self, sandbox: &SandboxName, tag: &str) -> Result<()> {
        self.store.begin_probe(sandbox, tag)
    }

    fn end_probe(&self, tag: &str) -> Result<()> {
        self.store.end_probe(tag)
    }

    fn denied_for_approval(&self, sandbox: &SandboxName) -> Result<Vec<DeniedDestination>> {
        self.store.denied_for_approval(sandbox)
    }

    fn record(&self, event: &NetEvent) -> Result<i64> {
        self.write(Write::Record(event.clone(), None))
    }

    fn finish(&self, row: i64, event: &NetEvent) -> Result<()> {
        self.write(Write::Finish(row, event.clone())).map(|_| ())
    }

    fn events(&self, sandbox: &SandboxName, since: Option<Timestamp>) -> Result<Vec<NetEvent>> {
        self.store.events(sandbox, since)
    }

    fn denied(&self, sandbox: &SandboxName) -> Result<Vec<DeniedDestination>> {
        self.store.denied(sandbox)
    }

    fn last_event(&self, sandbox: &SandboxName) -> Result<Option<Timestamp>> {
        self.store.last_event(sandbox)
    }
}

#[cfg(test)]
mod tests;
