//! Per-sandbox artefacts folder (ADR 0078; `docs/protocol.md`,
//! Artefacts): the bridge reads `<sandbox home>/.enclos-app/artefacts/`
//! component by component without following a link, and lists eligible
//! files newest-first within its count and total-size bounds. It serves no
//! artefact's bytes: every `artefact.get` is refused `unsupported` once the
//! person asking is authorized, before the bridge resolves the id or opens,
//! reads or hashes anything in the folder.
//!
//! Audience rule: list goes to any person the bridge shows at least one
//! agent of that sandbox to (`Hub::sees_agent`, the one rule `agents.list`
//! uses; the host's person sees every served agent and anyone else none,
//! until sharing, ADR 0043 proposed, says which), and a fetch is checked against the same rule
//! before it is refused. The `artefacts` capability is advertised to every
//! person and names the list alone; a request is refused `not_allowed` when
//! the bridge shows no agent of that sandbox to the person asking.

use std::collections::HashSet;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use enclos_protocol::device::Artefact;
use rustix::fs::{Dir, FileType, Mode, OFlags, Stat};
use sha2::{Digest, Sha256};

use super::*;
use crate::runtime::NotRead;
use crate::runtime::home::{is_dot, wide};

/// The largest artefact the bridge lists: 25 MiB, as attachments.
pub(super) const MAX_ARTEFACT_BYTES: u64 = MAX_ATTACHMENT_BYTES;

/// The most artefacts listed for one sandbox; older ones are left out.
pub(super) const MAX_ARTEFACTS: usize = 256;

/// The largest live total of eligible artefacts listed for one sandbox:
/// 1 GiB; the first file that would carry the sum past it and everything
/// after it are left out.
pub(super) const MAX_ARTEFACT_TOTAL: u64 = 1024 * 1024 * 1024;

/// The most directory entries read in one walk of an artefacts folder.
pub(super) const MAX_ARTEFACT_ENTRIES: usize = 4096;

/// The most distinct `(sandbox, file, reason)` refusal keys remembered per
/// bridge run before the deduplication set is cleared.
pub(super) const MAX_REFUSALS_REMEMBERED: usize = 8192;

/// Exact length of an artefact id (base64url-encoded SHA-256 prefix).
const ARTEFACT_ID_LEN: usize = 22;

/// The most characters of an artefacts request's `sandbox` text.
const MAX_SANDBOX_CHARS: usize = 128;

/// Refusal message for a sandbox the person asking is shown no agent of.
const NO_SUCH_ARTEFACT: &str = "no such artefact";

/// Refusal message for every authorized `artefact.get`: the same whatever
/// the id, the offset or what the folder holds.
pub(super) const FETCH_UNAVAILABLE: &str = "This bridge does not send artefacts' bytes.";

/// One remembered refusal: the sandbox, the entry's name exactly as the
/// folder holds it (its bytes, which need not be UTF-8; empty for the folder
/// itself, which no entry's name can be) and the reason. Never the name as a
/// log line shows it, so two names that read alike stay two refusals.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct RefusalKey {
    sandbox: String,
    file: Vec<u8>,
    reason: String,
}

/// The refusals already written during this bridge run, at most
/// `MAX_REFUSALS_REMEMBERED` of them.
pub(super) type Refusals = Mutex<HashSet<RefusalKey>>;

/// An eligible file found during a folder walk, before count/total limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Candidate {
    pub(super) name: String,
    pub(super) size: u64,
    pub(super) arrived: u64,
}

/// Why an eligible file was left out of the listing by a sandbox limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ExcludedReason {
    CountLimit {
        limit: usize,
    },
    /// The file's `size` added to the `used` bytes already listed would
    /// pass `limit`.
    TotalLimit {
        used: u64,
        size: u64,
        limit: u64,
    },
    /// A file before it in list order (newer, or as new and earlier by
    /// name) already did not fit within `limit` (with `used` bytes listed),
    /// and every file after that one is left out too.
    AfterTotal {
        used: u64,
        limit: u64,
    },
}

/// An eligible file excluded from the listing by a sandbox limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Excluded {
    pub(super) name: String,
    pub(super) reason: ExcludedReason,
}

/// Stable bridge id for an artefact name within `sandbox`:
/// `base64url(sha256(sandbox || 0x00 || name))` truncated to 22 characters,
/// with no padding. Identifies a name in its sandbox, never content or a
/// path.
pub(super) fn artefact_id(sandbox: &str, name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(sandbox.as_bytes());
    hasher.update([0]);
    hasher.update(name.as_bytes());
    let mut encoded = encode(&hasher.finalize());
    encoded.truncate(ARTEFACT_ID_LEN);
    encoded
}

/// Whether `id` has the exact shape of an artefact id: 22 unpadded
/// base64url characters (`A-Za-z0-9-_`).
pub(super) fn valid_artefact_id(id: &str) -> bool {
    id.len() == ARTEFACT_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Whether an artefacts request's `sandbox` text is well formed on the
/// wire: 1 to 128 characters, nothing more. This is looser than the
/// sandbox naming rule (`crate::model::sandbox::is_short_name`) on purpose,
/// as `artefacts` has always accepted it: a nonempty text of at most 128
/// characters that is no valid sandbox name (`../lab`, `Lab`) is not
/// malformed here, matches no sandbox the person is shown and is refused
/// `not_allowed`. It is only compared with the bridge's agent names, never
/// joined onto a path.
fn valid_sandbox(sandbox: &str) -> bool {
    !sandbox.is_empty() && sandbox.chars().count() <= MAX_SANDBOX_CHARS
}

/// Whether `name` is an eligible file name of the artefacts folder.
fn eligible_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.starts_with('.')
        && !enclos_protocol::visible::has_hidden(name, false)
        && name.chars().count() <= MAX_ATTACHMENT_NAME_CHARS
}

/// Derives a plain lower-case `type/subtype` media type from `name`'s
/// extension alone (last `.` not at index 0, case-insensitive): checks
/// `enclos_protocol::incoming::FILE_TYPES`, plus `.html`/`.htm` and `.apk`,
/// falling back to `application/octet-stream`.
pub(super) fn artefact_mime(name: &str) -> String {
    let Some(dot) = name.rfind('.').filter(|&at| at > 0) else {
        return "application/octet-stream".to_owned();
    };
    let ext = &name[dot..];
    if let Some((_, mime, _)) = enclos_protocol::incoming::FILE_TYPES
        .iter()
        .find(|(known, _, _)| known.eq_ignore_ascii_case(ext))
    {
        return attachment_mime(mime);
    }
    if ext.eq_ignore_ascii_case(".html") || ext.eq_ignore_ascii_case(".htm") {
        return attachment_mime("text/html");
    }
    if ext.eq_ignore_ascii_case(".apk") {
        return attachment_mime("application/vnd.android.package-archive");
    }
    "application/octet-stream".to_owned()
}

/// Orders eligible files newest-first (ties by `name` ascending) and
/// applies the 256-file count limit and 1 GiB total-size limit in order.
/// The first file that would carry the total past 1 GiB and every file
/// after it are left out. Pure so limits are unit-testable with synthetic
/// sizes.
pub(super) fn apply_limits(mut candidates: Vec<Candidate>) -> (Vec<Candidate>, Vec<Excluded>) {
    candidates.sort_by(|a, b| b.arrived.cmp(&a.arrived).then_with(|| a.name.cmp(&b.name)));
    let mut kept = Vec::new();
    let mut excluded = Vec::new();
    let mut total: u64 = 0;
    let mut over_total = false;
    for candidate in candidates {
        if kept.len() >= MAX_ARTEFACTS {
            excluded.push(Excluded {
                name: candidate.name,
                reason: ExcludedReason::CountLimit {
                    limit: MAX_ARTEFACTS,
                },
            });
            continue;
        }
        if over_total {
            excluded.push(Excluded {
                name: candidate.name,
                reason: ExcludedReason::AfterTotal {
                    used: total,
                    limit: MAX_ARTEFACT_TOTAL,
                },
            });
            continue;
        }
        if total.saturating_add(candidate.size) > MAX_ARTEFACT_TOTAL {
            over_total = true;
            excluded.push(Excluded {
                name: candidate.name,
                reason: ExcludedReason::TotalLimit {
                    used: total,
                    size: candidate.size,
                    limit: MAX_ARTEFACT_TOTAL,
                },
            });
            continue;
        }
        total += candidate.size;
        kept.push(candidate);
    }
    (kept, excluded)
}

/// A file name's bytes as shown in a log line: on one line, and naming
/// exactly one name. Valid UTF-8 shows as itself, with each hidden character
/// and each line break written `⟨U+XXXX⟩` and a tab `⟨tab⟩` (as
/// `visible::revealed` does), and a literal `⟨` written `⟨U+27E8⟩`; each byte
/// that is not part of valid UTF-8 is written `⟨0xHH⟩`. Every `⟨` shown thus
/// opens one of these marks, so the name's bytes can be read back and two
/// names never show alike.
pub(super) fn log_name(name: &[u8]) -> String {
    let mut out = String::with_capacity(name.len());
    for chunk in name.utf8_chunks() {
        let valid = chunk.valid();
        if !valid.is_empty() {
            // `⟨` and `⟩` are both visible non-ASCII characters, so a joiner
            // beside a `⟨` keeps the same reading after this replacement.
            let marked = valid.replace('⟨', "⟨U+27E8⟩");
            out.push_str(&enclos_protocol::visible::revealed(&marked).replace('\n', "⟨U+000A⟩"));
        }
        for byte in chunk.invalid() {
            out.push_str(&format!("⟨0x{byte:02X}⟩"));
        }
    }
    out
}

/// Formats one limit-exclusion log line.
pub(super) fn exclusion_line(sandbox: &str, excluded: &Excluded) -> String {
    let shown = log_name(excluded.name.as_bytes());
    let path = format!("~/{}/{shown}", ARTEFACTS.join("/"));
    match excluded.reason {
        ExcludedReason::CountLimit { limit } => {
            format!("enclos app: {sandbox}: {path} is left out: more than {limit} artefacts")
        }
        ExcludedReason::TotalLimit { used, size, .. } => format!(
            "enclos app: {sandbox}: {path} is left out: its {size} bytes would take the \
             artefacts listed from {used} bytes past 1 GiB"
        ),
        ExcludedReason::AfterTotal { used, .. } => format!(
            "enclos app: {sandbox}: {path} is left out: it comes after an artefact that \
             did not fit within 1 GiB, in list order (newest first, ties by name; {used} \
             bytes listed)"
        ),
    }
}

/// Splits `files` into one or more `artefacts.list` frames that each fit
/// one device-leg message, keeping newest entries first and repeating `of`,
/// `sandbox` and `count` on every frame.
///
/// Assumes a single `Artefact` entry (~1 KB: `name` ≤ 120 characters, media
/// type ≤ 255 bytes, `id` 22 bytes) always fits within the 65,519-byte device
/// message budget; the splitting loop relies on that and does not check it,
/// so widening the name or media type bound must revisit this function.
pub(super) fn list_frames(of: &MessageId, sandbox: &str, files: Vec<Artefact>) -> Vec<ToDevice> {
    let count = u32::try_from(files.len()).unwrap_or(u32::MAX);
    if files.is_empty() {
        return vec![ToDevice::ArtefactsList {
            of: of.clone(),
            sandbox: sandbox.to_owned(),
            count: 0,
            files: Vec::new(),
        }];
    }
    let whole = ToDevice::ArtefactsList {
        of: of.clone(),
        sandbox: sandbox.to_owned(),
        count,
        files,
    };
    if fits_device(&whole) {
        return vec![whole];
    }
    let ToDevice::ArtefactsList { files, .. } = whole else {
        unreachable!();
    };
    let mut frames = Vec::new();
    let mut current: Vec<Artefact> = Vec::new();
    for file in files {
        current.push(file);
        let candidate = ToDevice::ArtefactsList {
            of: of.clone(),
            sandbox: sandbox.to_owned(),
            count,
            files: current.clone(),
        };
        if !fits_device(&candidate) {
            let last = current.pop().expect("just pushed");
            if !current.is_empty() {
                frames.push(ToDevice::ArtefactsList {
                    of: of.clone(),
                    sandbox: sandbox.to_owned(),
                    count,
                    files: std::mem::take(&mut current),
                });
            }
            current.push(last);
        }
    }
    if !current.is_empty() {
        frames.push(ToDevice::ArtefactsList {
            of: of.clone(),
            sandbox: sandbox.to_owned(),
            count,
            files: current,
        });
    }
    frames
}

/// Resolves `sandbox`'s home from enclos's own socket path of an agent of
/// that sandbox shown to `person` (`Hub::sees_agent`), never by joining the
/// device's text onto a path. Reads the bridge's agent list and computes a
/// path; it makes no filesystem call.
fn served_sandbox_home(
    hub: &Hub,
    store: &Store,
    person: &str,
    sandbox: &str,
) -> rusqlite::Result<Option<PathBuf>> {
    let host = store.host_person()?;
    let agents = hub.agents();
    let Some(endpoint) = agents
        .iter()
        .filter(|a| hub.sees_agent_with_host(host.as_deref(), person, &a.name))
        .find(|a| a.name.split_once('/').is_some_and(|(sb, _)| sb == sandbox))
    else {
        return Ok(None);
    };
    let home = sandbox_home(&endpoint.socket);
    Ok((!home.as_os_str().is_empty()).then_some(home))
}

/// Opens `<home>/.enclos-app/artefacts` one component at a time without
/// following a link. `Ok(None)` when the home or either folder is missing.
fn open_artefacts(home: &Path) -> Result<Option<OwnedFd>, String> {
    let mut dir = match open_home(home) {
        Ok(fd) => fd,
        Err(e) if e.why == NotRead::Missing => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let mut shown = "~".to_owned();
    for name in ARTEFACTS {
        shown = format!("{shown}/{name}");
        match open_folder(&dir, name, &shown) {
            Ok(Some(next)) => dir = next,
            Ok(None) => return Ok(None),
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(Some(dir))
}

/// Records a refusal once per `(sandbox, file, reason)` per bridge run and
/// writes it to stderr. `file` is the entry's name as the folder holds it
/// (empty for the folder itself), never as `line` shows it. Returns the
/// logged line when it is new.
pub(super) fn log_once(
    seen: &Refusals,
    sandbox: &str,
    file: &[u8],
    reason: &str,
    line: String,
) -> Option<String> {
    let key = RefusalKey {
        sandbox: sandbox.to_owned(),
        file: file.to_owned(),
        reason: reason.to_owned(),
    };
    let mut set = seen.lock().unwrap_or_else(crate::bridge::poisoned);
    if set.contains(&key) {
        return None;
    }
    if set.len() >= MAX_REFUSALS_REMEMBERED {
        set.clear();
    }
    set.insert(key);
    eprintln!("{line}");
    Some(line)
}

fn arrived_from_stat(stat: &Stat) -> u64 {
    let secs = wide(stat.st_mtime);
    u64::try_from(secs.max(0)).unwrap_or(0)
}

/// Opens one entry of `dir` without following a link or blocking, and
/// checks that it is a regular file with `st_nlink == 1` and size within
/// `MAX_ARTEFACT_BYTES`. Returns its `fstat`, or the reason string on
/// refusal; the file is closed again without being read.
fn eligible_file(dir: &OwnedFd, name: &str) -> Result<Stat, &'static str> {
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| "is not a file")?;
    let stat = rustix::fs::fstat(&fd).map_err(|_| "is not a file")?;
    if !FileType::from_raw_mode(stat.st_mode).is_file() {
        return Err("is not a file");
    }
    // A second link may be one to a host file the sandbox could not read.
    if stat.st_nlink != 1 {
        return Err("has other links to it");
    }
    if stat.st_size < 0 || stat.st_size as u64 > MAX_ARTEFACT_BYTES {
        return Err("is larger than 25 MiB");
    }
    Ok(stat)
}

/// Walks `<home>/.enclos-app/artefacts/` for `sandbox`, applying name,
/// file-kind, link-count, size, entry-count, count and total-size rules.
/// Returns the artefacts the limits keep, newest first, and any new refusal
/// lines written to stderr during this walk. Only `list` walks the folder.
pub(super) fn walk_sandbox(
    sandbox: &str,
    home: &Path,
    seen: &Refusals,
) -> (Vec<Artefact>, Vec<String>) {
    let mut logged = Vec::new();
    let dir = match open_artefacts(home) {
        Ok(Some(dir)) => dir,
        Ok(None) => return (Vec::new(), logged),
        Err(why) => {
            let line = format!("enclos app: {sandbox}: ~/{}: {why}", ARTEFACTS.join("/"));
            if let Some(l) = log_once(seen, sandbox, b"", &why, line) {
                logged.push(l);
            }
            return (Vec::new(), logged);
        }
    };
    let entries = match Dir::read_from(&dir) {
        Ok(entries) => entries,
        Err(e) => {
            let why = e.to_string();
            let line = format!("enclos app: {sandbox}: ~/{}: {why}", ARTEFACTS.join("/"));
            if let Some(l) = log_once(seen, sandbox, b"", &why, line) {
                logged.push(l);
            }
            return (Vec::new(), logged);
        }
    };

    let prefix = ARTEFACTS.join("/");
    let mut candidates = Vec::new();
    let mut read_count = 0usize;
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                let why = e.to_string();
                let line = format!("enclos app: {sandbox}: ~/{prefix}: {why}");
                if let Some(l) = log_once(seen, sandbox, b"", &why, line) {
                    logged.push(l);
                }
                break;
            }
        };
        let raw_name = entry.file_name();
        if is_dot(raw_name) {
            continue;
        }
        read_count += 1;
        if read_count > MAX_ARTEFACT_ENTRIES {
            let reason = format!("has more than {MAX_ARTEFACT_ENTRIES} entries");
            let line = format!("enclos app: {sandbox}: ~/{prefix} {reason}; stopping");
            if let Some(l) = log_once(seen, sandbox, b"", &reason, line) {
                logged.push(l);
            }
            break;
        }
        let raw = raw_name.to_bytes();
        let Some(name) = raw_name.to_str().ok().filter(|name| eligible_name(name)) else {
            let shown = log_name(raw);
            let reason = "is not a name of the folder";
            let line = format!("enclos app: {sandbox}: ~/{prefix}/{shown} {reason}");
            if let Some(l) = log_once(seen, sandbox, raw, reason, line) {
                logged.push(l);
            }
            continue;
        };
        match eligible_file(&dir, name) {
            Ok(stat) => {
                candidates.push(Candidate {
                    name: name.to_owned(),
                    size: stat.st_size as u64,
                    arrived: arrived_from_stat(&stat),
                });
            }
            Err(reason) => {
                let shown = log_name(raw);
                let line = format!("enclos app: {sandbox}: ~/{prefix}/{shown} {reason}");
                if let Some(l) = log_once(seen, sandbox, raw, reason, line) {
                    logged.push(l);
                }
            }
        }
    }

    let (kept, excluded) = apply_limits(candidates);
    for ex in &excluded {
        let reason_key = match ex.reason {
            ExcludedReason::CountLimit { .. } => "count_limit",
            ExcludedReason::TotalLimit { .. } | ExcludedReason::AfterTotal { .. } => "total_limit",
        };
        let line = exclusion_line(sandbox, ex);
        if let Some(l) = log_once(seen, sandbox, ex.name.as_bytes(), reason_key, line) {
            logged.push(l);
        }
    }

    let artefacts = kept
        .into_iter()
        .map(|c| Artefact {
            id: artefact_id(sandbox, &c.name),
            mime: artefact_mime(&c.name),
            name: c.name,
            size: c.size,
            arrived: c.arrived,
        })
        .collect();
    (artefacts, logged)
}

fn send_error(
    link: &mut Link,
    asked: MessageId,
    code: ErrorCode,
    message: impl Into<String>,
) -> Result<(), String> {
    link.send(ToDevice::Error(ErrorBody {
        of: Some(asked),
        code,
        message: message.into(),
    }))
}

/// Handles `FromDevice::Artefacts`: lists eligible files in `sandbox`'s
/// artefacts folder in one or more frames within the device byte budget.
pub(super) fn list(
    hub: &Arc<Hub>,
    store: &Store,
    link: &mut Link,
    person: &str,
    sandbox: &str,
    asked: MessageId,
) -> Result<(), String> {
    if !valid_sandbox(sandbox) {
        return send_error(
            link,
            asked,
            ErrorCode::BadMessage,
            "A sandbox name is 1 to 128 characters.",
        );
    }
    let home = match served_sandbox_home(hub, store, person, sandbox) {
        Ok(Some(home)) => home,
        Ok(None) => return send_error(link, asked, ErrorCode::NotAllowed, NO_SUCH_ARTEFACT),
        Err(e) => {
            eprintln!("enclos app: artefact list authorization failed: {e}");
            return send_error(
                link,
                asked,
                ErrorCode::Internal,
                "Could not verify access right now. Try again later.",
            );
        }
    };
    let (files, _) = walk_sandbox(sandbox, &home, &hub.artefact_refusals);
    for frame in list_frames(&asked, sandbox, files) {
        link.send(frame)?;
    }
    Ok(())
}

/// The refusal the bridge answers an `artefact.get` with: `bad_message`
/// for a `sandbox` text that is empty or over 128 characters
/// ([`valid_sandbox`]) or a malformed id, `not_allowed` when the bridge shows
/// `person` no agent of `sandbox` (the rule `list` applies, read afresh on
/// every request), and otherwise `unsupported` with [`FETCH_UNAVAILABLE`],
/// whatever the id, the offset or the folder.
///
/// It decides from the request's text and the bridge's agent list alone:
/// it does not resolve the id, and opens, stats, reads or hashes nothing in
/// the sandbox, so its answer cannot depend on whether or what a file is
/// there. No bridge sends an artefact's bytes (`docs/protocol.md`,
/// Artefacts).
pub(super) fn fetch_refusal(
    hub: &Hub,
    store: &Store,
    person: &str,
    sandbox: &str,
    artefact: &str,
) -> (ErrorCode, &'static str) {
    if !valid_sandbox(sandbox) || !valid_artefact_id(artefact) {
        return (ErrorCode::BadMessage, "Invalid sandbox or artefact id.");
    }
    match served_sandbox_home(hub, store, person, sandbox) {
        Ok(Some(_)) => (ErrorCode::Unsupported, FETCH_UNAVAILABLE),
        Ok(None) => (ErrorCode::NotAllowed, NO_SUCH_ARTEFACT),
        Err(e) => {
            eprintln!("enclos app: artefact fetch authorization failed: {e}");
            (
                ErrorCode::Internal,
                "Could not verify access right now. Try again later.",
            )
        }
    }
}

/// Handles `FromDevice::ArtefactGet`: answers the request's refusal
/// ([`fetch_refusal`]). It never sends `artefact.data`.
pub(super) fn get(
    hub: &Arc<Hub>,
    store: &Store,
    link: &mut Link,
    person: &str,
    sandbox: &str,
    artefact: &str,
    asked: MessageId,
) -> Result<(), String> {
    let (code, message) = fetch_refusal(hub, store, person, sandbox, artefact);
    send_error(link, asked, code, message)
}
