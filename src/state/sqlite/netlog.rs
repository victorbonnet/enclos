//! The network log in `state.db` (design §6, ADR 0010).

use rusqlite::{Connection, Row, params};

use super::policy::ReadError;
use crate::model::Timestamp;
use crate::model::net::{DeniedDestination, NameSeen, NetEvent, Reason, Verdict};
use crate::model::sandbox::SandboxName;

/// Times in one fixed width, so that comparing them as text, as SQLite does,
/// orders them in time.
pub(super) fn fixed(t: Timestamp) -> String {
    t.strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

pub fn record(conn: &Connection, e: &NetEvent) -> rusqlite::Result<i64> {
    conn.execute(
        "INSERT INTO net_events (at, sandbox, host, port, method, address, verdict,
             reason, bytes_up, bytes_down, duration_ms, name_seen, server_name)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            fixed(e.at),
            e.sandbox.as_str(),
            e.host,
            e.port,
            e.method,
            e.address,
            verdict_text(e.verdict),
            e.reason.map(|r| r.as_str()),
            e.bytes_up as i64,
            e.bytes_down as i64,
            e.duration_ms as i64,
            e.name_seen.as_ref().map(NameSeen::as_str),
            e.name_seen.as_ref().and_then(NameSeen::name),
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Fills in what a connection's record learns as it closes: its bytes,
/// duration and reason, what its first bytes said about the server, and
/// its verdict, which the server name check may turn to denied. Nothing
/// when the record was removed meanwhile (`retention`), even if another
/// connection's has its row now.
pub fn finish(conn: &Connection, row: i64, e: &NetEvent) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE net_events SET bytes_up = ?2, bytes_down = ?3, duration_ms = ?4, reason = ?5,
             verdict = ?6, name_seen = ?7, server_name = ?8
         WHERE id = ?1 AND sandbox = ?9 AND at = ?10",
        params![
            row,
            e.bytes_up as i64,
            e.bytes_down as i64,
            e.duration_ms as i64,
            e.reason.map(|r| r.as_str()),
            verdict_text(e.verdict),
            e.name_seen.as_ref().map(NameSeen::as_str),
            e.name_seen.as_ref().and_then(NameSeen::name),
            e.sandbox.as_str(),
            fixed(e.at),
        ],
    )?;
    Ok(())
}

fn verdict_text(v: Verdict) -> &'static str {
    match v {
        Verdict::Allowed => "allowed",
        Verdict::Denied => "denied",
    }
}

fn corrupt(detail: String) -> ReadError {
    ReadError::Corrupt(detail)
}

fn time(text: String) -> Result<Timestamp, ReadError> {
    text.parse()
        .map_err(|e| corrupt(format!("network log time `{text}`: {e}")))
}

fn reason(text: Option<String>) -> Result<Option<Reason>, ReadError> {
    text.map(|t| t.parse().map_err(corrupt)).transpose()
}

fn event(row: &Row<'_>) -> Result<NetEvent, ReadError> {
    let verdict: String = row.get(6)?;
    let sandbox: String = row.get(1)?;
    Ok(NetEvent {
        at: time(row.get(0)?)?,
        sandbox: sandbox.parse().map_err(|e| corrupt(format!("{e}")))?,
        host: row.get(2)?,
        port: row.get(3)?,
        method: row.get(4)?,
        address: row.get(5)?,
        verdict: match verdict.as_str() {
            "allowed" => Verdict::Allowed,
            "denied" => Verdict::Denied,
            other => return Err(corrupt(format!("unknown verdict `{other}`"))),
        },
        reason: reason(row.get(7)?)?,
        bytes_up: row.get::<_, i64>(8)? as u64,
        bytes_down: row.get::<_, i64>(9)? as u64,
        duration_ms: row.get::<_, i64>(10)? as u64,
        name_seen: row
            .get::<_, Option<String>>(11)?
            .map(|kind| NameSeen::from_columns(&kind, row.get(12)?).map_err(corrupt))
            .transpose()?,
    })
}

pub fn events(
    conn: &Connection,
    sandbox: &SandboxName,
    since: Option<Timestamp>,
) -> Result<Vec<NetEvent>, ReadError> {
    let mut stmt = conn.prepare(
        "SELECT at, sandbox, host, port, method, address, verdict, reason,
                bytes_up, bytes_down, duration_ms, name_seen, server_name
         FROM net_events
         WHERE sandbox = ?1 AND (?2 IS NULL OR at >= ?2)
         ORDER BY at, id",
    )?;
    let since = since.map(fixed);
    let mut rows = stmt.query(params![sandbox.as_str(), since])?;
    let mut events = Vec::new();
    while let Some(row) = rows.next()? {
        events.push(event(row)?);
    }
    Ok(events)
}

/// When the sandbox last tried a connection, allowed or refused.
pub fn last(conn: &Connection, sandbox: &SandboxName) -> Result<Option<Timestamp>, ReadError> {
    let at: Option<String> = conn.query_row(
        "SELECT max(at) FROM net_events WHERE sandbox = ?1",
        params![sandbox.as_str()],
        |row| row.get(0),
    )?;
    at.map(time).transpose()
}

pub fn denied(
    conn: &Connection,
    sandbox: &SandboxName,
) -> Result<Vec<DeniedDestination>, ReadError> {
    denied_from(conn, sandbox, false)
}

/// The refused destinations of sandbox `?1`, grouped. Its `verdict='denied'`
/// term is what lets SQLite read the `net_events_denied` index alone.
pub(super) fn denied_sql(exclude_probes: bool) -> String {
    let filter = if exclude_probes {
        " AND NOT EXISTS (SELECT 1 FROM probe_sources.events p WHERE p.event=net_events.id AND p.sandbox=net_events.sandbox AND p.at=net_events.at)"
    } else {
        ""
    };
    format!(
        "SELECT host, port, reason, COUNT(*), MIN(at), MAX(at) FROM net_events WHERE sandbox=?1 AND verdict='denied'{filter} GROUP BY host,port,reason ORDER BY MAX(at) DESC"
    )
}

pub(super) fn denied_from(
    conn: &Connection,
    sandbox: &SandboxName,
    exclude_probes: bool,
) -> Result<Vec<DeniedDestination>, ReadError> {
    let mut stmt = conn.prepare(&denied_sql(exclude_probes))?;
    let mut rows = stmt.query(params![sandbox.as_str()])?;
    let mut denied = Vec::new();
    while let Some(row) = rows.next()? {
        denied.push(DeniedDestination {
            host: row.get(0)?,
            port: row.get(1)?,
            reason: reason(row.get(2)?)?.unwrap_or(Reason::NotAllowed),
            count: row.get::<_, i64>(3)? as u64,
            first: time(row.get(4)?)?,
            last: time(row.get(5)?)?,
        });
    }
    Ok(denied)
}
