//! How long the network log is kept (ADR 0027). The proxy removes its
//! sandbox's records past the limits, a few at a time between its own
//! writes, so that no connection waits long for its record. The space they
//! took is used again by later ones; `state.db` does not get smaller.

use std::time::{Duration, Instant};

use rusqlite::{Connection, ErrorCode, params};

use super::{SqliteStateStore, netlog};
use crate::config::NetLogLimits;
use crate::model::now;
use crate::model::sandbox::SandboxName;
use crate::state::{Result, StateError};

/// The most records one transaction removes.
const BATCH: usize = 200;
/// How long the log is left to the proxy's and others' writes between two
/// batches.
const PAUSE: Duration = Duration::from_millis(100);
/// How often the whole log is looked at again.
const EVERY: Duration = Duration::from_secs(60 * 60);
/// How soon after the proxy starts, which has connections waiting.
const FIRST: Duration = Duration::from_secs(5);
/// How long a batch waits for another's write: less than a proxy's own
/// write, which waits behind it.
const WAIT: Duration = Duration::from_millis(500);

/// Reads the limits, at the start of each look.
pub type ReadLimits = Box<dyn Fn() -> std::result::Result<NetLogLimits, String> + Send>;

/// Removes what one sandbox's log holds past its limits.
pub(super) struct Pruner {
    sandbox: SandboxName,
    limits: ReadLimits,
    next: Instant,
    /// What is left of the look under way.
    left: Vec<Kind>,
}

/// The records of one verdict, and how far they are looked at.
struct Kind {
    verdict: &'static str,
    /// Those from before this are too old.
    before: String,
    /// How many of the oldest are too many.
    excess: u64,
    /// The newest removed so far: none before it is left.
    from: String,
}

impl Pruner {
    pub(super) fn new(sandbox: SandboxName, limits: ReadLimits) -> Pruner {
        Pruner {
            sandbox,
            limits,
            next: Instant::now() + FIRST,
            left: Vec::new(),
        }
    }

    /// How long until it has something to do.
    pub(super) fn due_in(&self) -> Duration {
        self.next.saturating_duration_since(Instant::now())
    }

    /// Removes one batch, or begins a look; returns how long it held the
    /// database's write lock.
    pub(super) fn step(&mut self, store: &SqliteStateStore) -> Duration {
        let (held, wait) = match self.try_step(store) {
            Ok(held) if self.left.is_empty() => (held, EVERY),
            Ok(held) => (held, PAUSE),
            // Another writes: its turn first.
            Err(e) if is_busy(&e) => (Duration::ZERO, WAIT),
            Err(e) => {
                eprintln!("enclos proxy: could not remove old records from the network log: {e}");
                self.left.clear();
                (Duration::ZERO, EVERY)
            }
        };
        self.next = Instant::now() + wait;
        held
    }

    fn try_step(&mut self, store: &SqliteStateStore) -> Result<Duration> {
        if self.left.is_empty() {
            // Not guessed: what a person meant to keep is not removed
            // because the file does not read.
            let limits = match (self.limits)() {
                Ok(limits) => limits,
                Err(why) => {
                    eprintln!("enclos proxy: no old record of the network log is removed: {why}");
                    return Ok(Duration::ZERO);
                }
            };
            let conn = store.open()?;
            self.left = kinds(&conn, &self.sandbox, &limits).map_err(store.sqlite_err())?;
            return Ok(Duration::ZERO);
        }
        let mut conn = store.open()?;
        conn.busy_timeout(WAIT).map_err(store.sqlite_err())?;
        let kind = self.left.last_mut().expect("some are left");
        let (held, done) =
            remove_batch(&mut conn, &self.sandbox, kind).map_err(store.sqlite_err())?;
        if done {
            self.left.pop();
        }
        Ok(held)
    }
}

fn is_busy(e: &StateError) -> bool {
    matches!(e, StateError::Sqlite { source, .. }
        if source.sqlite_error_code() == Some(ErrorCode::DatabaseBusy))
}

/// What a look at the log finds of each verdict, the refusals last. Counts
/// read an index alone.
fn kinds(
    conn: &Connection,
    sandbox: &SandboxName,
    limits: &NetLogLimits,
) -> rusqlite::Result<Vec<Kind>> {
    let count = |sql: &str| conn.query_row(sql, [sandbox.as_str()], |row| row.get::<_, i64>(0));
    let all = count(
        "SELECT COUNT(*) FROM net_events INDEXED BY net_events_by_sandbox WHERE sandbox = ?1",
    )?;
    let denied = count(
        "SELECT COUNT(*) FROM net_events INDEXED BY net_events_denied WHERE sandbox = ?1 AND verdict = 'denied'",
    )?;
    let kind = |verdict, count: i64, days: u32, most: u64| Kind {
        verdict,
        before: now()
            .checked_sub(jiff::SignedDuration::from_hours(24 * i64::from(days)))
            .map_or_else(|_| String::new(), netlog::fixed),
        excess: (count.max(0) as u64).saturating_sub(most),
        from: String::new(),
    };
    Ok(vec![
        kind("denied", denied, limits.refusal_days, limits.refusal_rows),
        kind("allowed", all - denied, limits.days, limits.rows),
    ])
}

/// Removes up to [`BATCH`] of the oldest records of `kind` past its limits;
/// returns how long that held the write lock, and whether none is left. The
/// sandbox's newest record always stays: when it last used the network, for
/// `enclos status`, and an id no later record is given again.
fn remove_batch(
    conn: &mut Connection,
    sandbox: &SandboxName,
    kind: &mut Kind,
) -> rusqlite::Result<(Duration, bool)> {
    // Read before the write lock is taken, in the order of the index, and
    // no further than what is too old once none is too many: the rest of
    // the log need not be read to find that few of its records are refusals.
    let until = match kind.excess {
        0 => kind.before.as_str(),
        _ => "~",
    };
    let oldest: Vec<(i64, String)> = conn
        .prepare(
            "SELECT id, at FROM net_events INDEXED BY net_events_by_sandbox
             WHERE sandbox = ?1 AND at >= ?2 AND at < ?5 AND verdict = ?3
               AND id <> (SELECT id FROM net_events INDEXED BY net_events_by_sandbox
                          WHERE sandbox = ?1 ORDER BY at DESC, id DESC LIMIT 1)
             ORDER BY at LIMIT ?4",
        )?
        .query_map(
            params![
                sandbox.as_str(),
                kind.from,
                kind.verdict,
                BATCH as i64,
                until
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?
        .collect::<rusqlite::Result<_>>()?;
    let past = oldest
        .iter()
        .enumerate()
        .take_while(|(i, (_, at))| (*i as u64) < kind.excess || *at < kind.before)
        .count();
    let Some((_, last)) = past.checked_sub(1).map(|i| &oldest[i]) else {
        return Ok((Duration::ZERO, true));
    };
    let tx = conn.transaction()?;
    let held = Instant::now();
    {
        let mut remove = tx.prepare("DELETE FROM net_events WHERE id = ?1")?;
        for (id, _) in &oldest[..past] {
            remove.execute([id])?;
        }
    }
    tx.commit()?;
    kind.excess = kind.excess.saturating_sub(past as u64);
    kind.from = last.clone();
    Ok((held.elapsed(), past < BATCH))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Timestamp;
    use crate::model::net::{NetEvent, Reason, Verdict};
    use crate::state::sqlite::tests::{record, store};
    use crate::state::{NetLogStore, StateStore};

    fn days_ago(days: i64) -> Timestamp {
        now()
            .checked_sub(jiff::SignedDuration::from_hours(24 * days))
            .unwrap()
    }

    fn event(sandbox: &str, host: &str, days: i64, verdict: Verdict) -> NetEvent {
        NetEvent {
            at: days_ago(days),
            sandbox: sandbox.parse().unwrap(),
            host: host.into(),
            port: 443,
            method: "CONNECT".into(),
            address: None,
            verdict,
            reason: (verdict == Verdict::Denied).then_some(Reason::NotAllowed),
            bytes_up: 0,
            bytes_down: 0,
            duration_ms: 0,
            name_seen: None,
        }
    }

    fn with_sandboxes(names: &[&str]) -> (tempfile::TempDir, SqliteStateStore) {
        let (dir, store) = store();
        let lock = store.lock().unwrap();
        store.migrate(&lock).unwrap();
        for name in names {
            store.put(&lock, &record(name)).unwrap();
        }
        (dir, store)
    }

    fn limits(days: u32, rows: u64, refusal_days: u32, refusal_rows: u64) -> NetLogLimits {
        NetLogLimits {
            days,
            rows,
            refusal_days,
            refusal_rows,
        }
    }

    /// One whole look at the log of `home`: how many batches it took.
    fn look(store: &SqliteStateStore, limits: NetLogLimits) -> usize {
        let mut pruner = Pruner::new("home".parse().unwrap(), Box::new(move || Ok(limits)));
        pruner.step(store);
        let mut batches = 0;
        while !pruner.left.is_empty() {
            pruner.step(store);
            batches += 1;
            assert!(batches < 1000, "it does not end");
        }
        assert!(pruner.due_in() > Duration::from_secs(60));
        batches
    }

    fn hosts(store: &SqliteStateStore, sandbox: &str) -> Vec<String> {
        let events = store.events(&sandbox.parse().unwrap(), None).unwrap();
        events.into_iter().map(|e| e.host).collect()
    }

    #[test]
    fn old_records_go_and_refusals_stay_longer() {
        use Verdict::{Allowed, Denied};
        let (_dir, store) = with_sandboxes(&["home", "other"]);
        for (host, days, verdict) in [
            ("refused-100", 100, Denied),
            ("served-100", 100, Allowed),
            ("refused-40", 40, Denied),
            ("served-40", 40, Allowed),
            ("served-20", 20, Allowed),
            ("refused-1", 1, Denied),
        ] {
            store.record(&event("home", host, days, verdict)).unwrap();
        }
        store
            .record(&event("other", "served-100", 100, Allowed))
            .unwrap();
        look(&store, limits(30, 1000, 90, 1000));
        assert_eq!(
            hosts(&store, "home"),
            ["refused-40", "served-20", "refused-1"]
        );
        assert_eq!(hosts(&store, "other"), ["served-100"], "another's log");
        let denied = store.denied(&"home".parse().unwrap()).unwrap();
        assert_eq!(denied.len(), 2);
    }

    #[test]
    fn too_many_records_go_oldest_first_a_batch_at_a_time() {
        let (_dir, store) = with_sandboxes(&["home"]);
        let mut conn = Connection::open(&store.db).unwrap();
        let tx = conn.transaction().unwrap();
        // The refusals between them do not count, nor hide those after.
        for i in 0..1000 {
            let verdict = match i % 4 {
                0 => Verdict::Denied,
                _ => Verdict::Allowed,
            };
            let mut e = event("home", &format!("{i:04}"), 1, verdict);
            e.at =
                e.at.checked_add(jiff::SignedDuration::from_secs(i))
                    .unwrap();
            netlog::record(&tx, &e).unwrap();
        }
        tx.commit().unwrap();
        let batches = look(&store, limits(30, 100, 90, 240));
        assert!(batches >= 4, "{batches}");
        let left = store.events(&"home".parse().unwrap(), None).unwrap();
        let of = |verdict| left.iter().filter(move |e| e.verdict == verdict);
        assert_eq!(of(Verdict::Allowed).count(), 100);
        assert_eq!(of(Verdict::Denied).count(), 240);
        assert_eq!(of(Verdict::Denied).next().unwrap().host, "0040");
        assert_eq!(left.last().unwrap().host, "0999");
    }

    #[test]
    fn the_newest_record_stays_and_a_removed_ones_end_touches_no_other() {
        let (_dir, store) = with_sandboxes(&["home"]);
        let home = "home".parse().unwrap();
        let open = event("home", "long-tunnel", 200, Verdict::Allowed);
        let row = store.record(&open).unwrap();
        store
            .record(&event("home", "last", 100, Verdict::Allowed))
            .unwrap();
        look(&store, limits(1, 1, 1, 1));
        assert_eq!(hosts(&store, "home"), ["last"]);
        assert!(store.last_event(&home).unwrap().is_some());
        // Its row given again to another connection, as SQLite may.
        Connection::open(&store.db)
            .unwrap()
            .execute("UPDATE net_events SET id = ?1", [row])
            .unwrap();
        let mut closed = open;
        closed.bytes_down = 7;
        store.finish(row, &closed).unwrap();
        assert_eq!(store.events(&home, None).unwrap()[0].bytes_down, 0);
    }

    #[test]
    fn nothing_is_removed_when_the_limits_cannot_be_read() {
        let (_dir, store) = with_sandboxes(&["home"]);
        for host in ["old", "last"] {
            store
                .record(&event("home", host, 500, Verdict::Allowed))
                .unwrap();
        }
        let mut pruner = Pruner::new("home".parse().unwrap(), Box::new(|| Err("no".into())));
        pruner.step(&store);
        assert!(pruner.left.is_empty());
        assert_eq!(hosts(&store, "home").len(), 2);
    }

    /// Another's write is not waited out: the proxy's own come first.
    #[test]
    fn a_busy_database_puts_a_batch_off() {
        let (_dir, store) = with_sandboxes(&["home"]);
        for host in ["old", "last"] {
            store
                .record(&event("home", host, 500, Verdict::Allowed))
                .unwrap();
        }
        let mut pruner = Pruner::new(
            "home".parse().unwrap(),
            Box::new(|| Ok(limits(30, 10, 90, 10))),
        );
        pruner.step(&store);
        let other = Connection::open(&store.db).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let begun = Instant::now();
        pruner.step(&store);
        assert!(begun.elapsed() < Duration::from_secs(5));
        assert!(!pruner.left.is_empty() && pruner.due_in() <= WAIT);
        other.execute_batch("ROLLBACK").unwrap();
        while !pruner.left.is_empty() {
            pruner.step(&store);
        }
        assert_eq!(hosts(&store, "home"), ["last"]);
    }
}
