//! The audit log as a JSON Lines file (`audit.jsonl`), one hash-chained line
//! when a command starts and one when it ends. See `record.rs` for the format.

mod record;
#[cfg(test)]
mod tests;
mod verify;

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rustix::fs::{Mode, OFlags};

use record::{Body, GENESIS, Record, SCHEMA_VERSION, decode, encode, sha256_hex};
use verify::{Entries, split_lines};

use super::{AuditError, AuditLog, AuditTicket, Result};
use crate::model::audit::{AuditEntry, AuditFilter, Intent, Outcome, VerifyReport};
use crate::model::now;
use crate::state::StateLock;

/// How many bytes to read at a time when looking for the last line.
const TAIL_CHUNK: u64 = 4096;

/// The last line's place in the chain, cached so an append does not re-read
/// the whole log: the record's seq and hash, with the file's identity, size
/// and modification time as they were just after that record was written, so
/// the next append can tell the file is still the one this log wrote.
struct Tip {
    seq: u64,
    hash: String,
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
}

pub struct JsonlAuditLog {
    path: PathBuf,
    tip: Mutex<Option<Tip>>,
}

impl JsonlAuditLog {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        JsonlAuditLog {
            path: path.into(),
            tip: Mutex::new(None),
        }
    }

    fn io_err(&self, source: std::io::Error) -> AuditError {
        match source.kind() {
            ErrorKind::NotFound => AuditError::NotFound {
                path: self.path.clone(),
            },
            _ => AuditError::Io {
                path: self.path.clone(),
                source,
            },
        }
    }

    fn damaged(&self, reason: impl Into<String>) -> AuditError {
        AuditError::Damaged {
            path: self.path.clone(),
            reason: reason.into(),
        }
    }

    /// The complete lines of the file, and the size of an incomplete last
    /// line if a crash left one. That line is split off before decoding,
    /// since a crash can also cut a character in half.
    fn read_all(&self) -> Result<(String, Option<u64>)> {
        let mut bytes = std::fs::read(&self.path).map_err(|e| self.io_err(e))?;
        let complete = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        let torn = (complete < bytes.len()).then(|| (bytes.len() - complete) as u64);
        bytes.truncate(complete);
        let text =
            String::from_utf8(bytes).map_err(|_| self.damaged("the file is not valid UTF-8"))?;
        Ok((text, torn))
    }

    /// The sequence number and hash of the last line, read from the end of
    /// the file. A missing or empty file starts a new chain.
    fn tail(&self) -> Result<(u64, String)> {
        let mut file = match File::open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok((0, GENESIS.to_owned())),
            Err(e) => return Err(self.io_err(e)),
        };
        let end = file.metadata().map_err(|e| self.io_err(e))?.len();
        self.tail_before(&mut file, end)
    }

    /// The sequence number and hash of the last line ending at or before
    /// byte `end`.
    fn tail_before(&self, file: &mut File, end: u64) -> Result<(u64, String)> {
        let Some(last) = last_line(file, end).map_err(|e| self.io_err(e))? else {
            return Ok((0, GENESIS.to_owned()));
        };
        let text = last
            .strip_suffix(b"\n")
            .ok_or_else(|| self.damaged("its last line is incomplete"))?;
        let text = std::str::from_utf8(text)
            .map_err(|_| self.damaged("its last line is not valid UTF-8"))?;
        let decoded =
            decode(text).map_err(|problem| self.damaged(format!("its last line {problem}")))?;
        Ok((decoded.record.seq, decoded.hash))
    }

    /// If a crash left an incomplete last line, moves it to
    /// `audit.jsonl.torn-<line>` and records that in the log. Only that damage
    /// is recovered, and this checks only the line just before it, so call it
    /// only after [`Self::check_chain`] has refused any other damage. Called
    /// under the state lock, so the incomplete line cannot be a write still
    /// in progress. A crash before the line is cut off leaves it in place, so
    /// the next write runs the recovery again; see [`Self::save_torn`].
    fn recover_torn_tail(&self) -> Result<()> {
        let mut file = match OpenOptions::new().read(true).write(true).open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(self.io_err(e)),
        };
        let end = file.metadata().map_err(|e| self.io_err(e))?.len();
        let Some(last) = last_line(&mut file, end).map_err(|e| self.io_err(e))? else {
            return Ok(());
        };
        if last.ends_with(b"\n") {
            return Ok(());
        }
        let keep = end - last.len() as u64;
        let (seq, _) = self.tail_before(&mut file, keep)?;
        let saved_to = self.save_torn(seq + 1, &last)?;
        file.set_len(keep)
            .and_then(|()| file.sync_all())
            .map_err(|e| self.io_err(e))?;
        self.write_record(
            Body::Recovered {
                removed_bytes: last.len() as u64,
                removed_sha256: sha256_hex(&last),
                saved_to,
            },
            // The truncation changed the file; the tail is read again.
            None,
        )?;
        Ok(())
    }

    /// Saves the incomplete line `torn`, which would have been line `line`,
    /// next to the log, and returns the file's name: the first of
    /// `audit.jsonl.torn-<line>`, `audit.jsonl.torn-<line>.1`, … that is free
    /// or already holds exactly `torn`. A crash during an earlier recovery
    /// can leave such a file behind. A file there holding anything else,
    /// such as part of `torn` cut short by the crash, or one that cannot be
    /// read, is left as it is, with a note on stderr.
    fn save_torn(&self, line: u64, torn: &[u8]) -> Result<String> {
        let first = format!("{}.torn-{line}", self.file_name());
        let mut kept = Vec::new();
        for n in 0u64.. {
            let name = match n {
                0 => first.clone(),
                _ => format!("{first}.{n}"),
            };
            let path = self.path.with_file_name(&name);
            let other = match create_holding(&path, torn) {
                Err(source) => return Err(AuditError::SaveTorn { path, source }),
                Ok(true) => None,
                Ok(false) => match holds_exactly(&path, torn) {
                    Ok(true) => None,
                    Ok(false) => Some("is not a regular file holding exactly that line".to_owned()),
                    Err(e) => Some(format!("cannot be read ({e})")),
                },
            };
            if let Some(why) = other {
                kept.push((name, why));
                continue;
            }
            for (file, why) in kept {
                crate::notes::say(&format!(
                    "saved the incomplete last line of the audit log to {name}, and \
                     kept {file} as it is: it {why}"
                ));
            }
            return Ok(name);
        }
        unreachable!("a RangeFrom<u64> never ends")
    }

    fn file_name(&self) -> String {
        self.path.file_name().map_or_else(
            || "audit.jsonl".into(),
            |n| n.to_string_lossy().into_owned(),
        )
    }

    /// Appends one record. The whole chain is checked, and a torn last line
    /// recovered, when the cached tip cannot be trusted — the first write,
    /// or a file changed since the last one; otherwise the cached last
    /// line's seq and hash chain the new record, so a write is O(1) in the
    /// log's size. Called under the state lock, so appends never race and
    /// the file cannot be a write still in progress. A file rewritten in
    /// place at the same size with its modification time restored is not
    /// noticed here; the whole-chain checks at command starts ([`Self::check`])
    /// and `audit verify` still are.
    fn append(&self, body: Body) -> Result<u64> {
        let mut cached = self.tip.lock().unwrap_or_else(|e| e.into_inner());
        if !self.tip_holds(&cached) {
            self.check_chain()?;
            self.recover_torn_tail()?;
            // The recovery may have rewritten the file; re-read its tail.
            *cached = None;
        }
        // Taken before the write: a write that fails partway leaves no tip
        // to trust, so the next append checks the whole chain again.
        let tip = cached.take();
        let (seq, hash, meta) = self.write_record(body, tip.as_ref())?;
        *cached = Some(Tip {
            seq,
            hash,
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
        });
        Ok(seq)
    }

    /// Whether the cached tip still describes the file: the same file, at
    /// the same size and modification time. Anything else — a replaced,
    /// truncated, extended or rewritten file — sends the append through the
    /// whole-chain check again.
    fn tip_holds(&self, cached: &Option<Tip>) -> bool {
        let Some(tip) = cached else {
            return false;
        };
        let Ok(meta) = std::fs::metadata(&self.path) else {
            return false;
        };
        (
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
        ) == (tip.dev, tip.ino, tip.len, tip.mtime, tip.mtime_nsec)
    }

    /// Verifies every line, as `enclos audit verify` does, and fails on the
    /// first break. An incomplete last line and unfinished entries are not
    /// breaks. A missing file starts a new chain. This reads the whole file,
    /// so it runs when an append cannot trust its cached tip, at command
    /// starts ([`Self::check`]), and on `audit verify` — not on every write.
    fn check_chain(&self) -> Result<()> {
        let report = match self.verify() {
            Ok(report) => report,
            Err(AuditError::NotFound { .. }) => return Ok(()),
            Err(e) => return Err(e),
        };
        match report.broken {
            Some(broken) => Err(self.damaged(broken.to_string())),
            None => Ok(()),
        }
    }

    /// Writes one record after the current last line, and flushes it to disk.
    /// The last line's seq and hash come from `tip` when the caller holds a
    /// cached one it has checked, and are read from the file's end otherwise.
    /// Returns the record's seq and hash, the next record's `prev`.
    /// Writes one record and returns its seq, hash and the file's metadata
    /// read from the open handle (fstat), so the caller caches the tip of
    /// the file it actually wrote, not a path that could have been replaced
    /// since.
    fn write_record(
        &self,
        body: Body,
        tip: Option<&Tip>,
    ) -> Result<(u64, String, std::fs::Metadata)> {
        let (last_seq, prev) = match tip {
            Some(tip) => (tip.seq, tip.hash.clone()),
            None => self.tail()?,
        };
        let record = Record {
            schema_version: SCHEMA_VERSION,
            seq: last_seq + 1,
            prev,
            at: now(),
            body,
        };
        let (mut line, hash) =
            encode(&record).map_err(|e| self.io_err(std::io::Error::other(e)))?;
        line.push('\n');
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&self.path)
            .map_err(|e| self.io_err(e))?;
        file.write_all(line.as_bytes())
            .and_then(|()| file.sync_data())
            .map_err(|e| self.io_err(e))?;
        let meta = file.metadata().map_err(|e| self.io_err(e))?;
        Ok((record.seq, hash, meta))
    }
}

/// Creates `path` holding `bytes`, flushed to disk, or returns false if
/// something is already there. A failed write removes the new file.
fn create_holding(path: &Path, bytes: &[u8]) -> std::io::Result<bool> {
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return Ok(false),
        Err(e) => return Err(e),
    };
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        // `create_new` made this file, so it holds only part of `bytes`. If
        // it cannot be removed, the next recovery keeps it and says so.
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(true)
}

/// Whether `path` is a regular file holding exactly `bytes`, flushed to disk
/// before saying so, since a crash may have come before the flush. Anything
/// but a regular file, such as a symlink, a folder or a FIFO, never matches
/// and is never read: the file is opened without following a symlink and
/// must be the one checked before opening it.
fn holds_exactly(path: &Path, bytes: &[u8]) -> std::io::Result<bool> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() != bytes.len() as u64 {
        return Ok(false);
    }
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let mut file = File::from(rustix::fs::open(path, flags, Mode::empty())?);
    let opened = file.metadata()?;
    if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) || opened.len() != meta.len() {
        return Ok(false);
    }
    let mut content = Vec::with_capacity(bytes.len());
    file.read_to_end(&mut content)?;
    if content != bytes {
        return Ok(false);
    }
    file.sync_all()?;
    Ok(true)
}

/// Reads the last line of `file` that ends at or before byte `end`, with its
/// newline if it has one.
fn last_line(file: &mut File, mut end: u64) -> std::io::Result<Option<Vec<u8>>> {
    let mut tail: Vec<u8> = Vec::new();
    while end > 0 {
        let start = end.saturating_sub(TAIL_CHUNK);
        let mut chunk = vec![0; (end - start) as usize];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut chunk)?;
        chunk.extend_from_slice(&tail);
        tail = chunk;
        // A newline before the final byte ends the line before the last one.
        if let Some(pos) = tail[..tail.len() - 1].iter().rposition(|&b| b == b'\n') {
            tail.drain(..=pos);
            break;
        }
        end = start;
    }
    Ok((!tail.is_empty()).then_some(tail))
}

impl AuditLog for JsonlAuditLog {
    fn begin<'l>(&self, lock: &'l StateLock, intent: Intent) -> Result<AuditTicket<'l>> {
        let seq = self.append(Body::Begin {
            user: intent.by.user,
            host: intent.by.host,
            command: intent.command,
            target: intent.target,
        })?;
        Ok(AuditTicket::new(lock, seq))
    }

    fn finish(&self, ticket: AuditTicket<'_>, outcome: Outcome) -> Result<()> {
        self.append(Body::Finish {
            entry: ticket.entry(),
            result: outcome.result.into(),
            message: outcome.message,
        })?;
        Ok(())
    }

    fn finish_entry(&self, _lock: &StateLock, entry: u64, outcome: Outcome) -> Result<()> {
        self.append(Body::Finish {
            entry,
            result: outcome.result.into(),
            message: outcome.message,
        })?;
        Ok(())
    }

    fn entries(&self, filter: &AuditFilter) -> Result<Vec<AuditEntry>> {
        let (content, _torn) = self.read_all()?;
        let mut entries = Entries::default();
        for line in split_lines(&content) {
            let unreadable = |problem| self.damaged(format!("line {} {problem}", line.number));
            let record = decode(line.text).map_err(unreadable)?.record;
            entries.add(record).map_err(unreadable)?;
        }
        let since = filter.since;
        Ok(entries
            .all()
            .into_iter()
            .filter(|e| since.is_none_or(|since| e.at >= since))
            .collect())
    }

    fn verify(&self) -> Result<VerifyReport> {
        let (content, torn) = self.read_all()?;
        Ok(verify::verify(&split_lines(&content), torn))
    }

    fn check(&self) -> Result<()> {
        self.check_chain()
    }
}
