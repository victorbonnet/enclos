use super::*;
use enclos_protocol::held_task::{HeldTaskFile, HeldTaskInfo, MAX_HELD_ATTACHMENTS};
use enclos_protocol::plugin::ErrorCode;

pub(super) const ID_PREFIX: &str = "held-";
// At most 800 MiB of held copies, including one in-flight submission.
const MAX_FILES: usize = 32;

pub(super) fn directory(hub: &Hub) -> PathBuf {
    hub.media().join(".held")
}

pub(super) fn legacy_card(card: &mut HeldTaskInfo) {
    if let Some(ask) = &mut card.ask {
        ask.hide_attachments();
    }
}

pub(super) fn legacy_frame(frame: &mut ToDevice) {
    match frame {
        ToDevice::HeldTask { held_task }
        | ToDevice::HeldTasksSyncItem { held_task, .. }
        | ToDevice::HeldTaskResult { held_task, .. } => {
            legacy_card(held_task);
        }
        _ => {}
    }
}

pub(super) fn notification(card: &HeldTaskInfo, preview: &str) -> String {
    if needs_warning(card) {
        format!(
            "{}\n{preview}",
            enclos_protocol::held_task::FILES_UNAVAILABLE
        )
    } else {
        preview.to_owned()
    }
}

pub(super) fn needs_warning(card: &HeldTaskInfo) -> bool {
    card.ask.as_ref().is_some_and(|ask| {
        !ask.attachments.is_empty()
            || ask
                .blocked
                .lines()
                .any(|line| line == enclos_protocol::held_task::FILES_UNAVAILABLE)
    })
}

/// Reclaim superseded files before accepting more. Only this intake path
/// adds held IDs and its callers serialize staging through publication.
pub(super) fn reclaim(store: &Store, dir: &Path) -> Result<usize, (ErrorCode, String)> {
    let internal = |why: &str| (ErrorCode::Internal, why.to_owned());
    let live = store
        .live_held_attachment_ids()
        .map_err(|_| internal("Could not check held file storage."))?;
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(_) => return Err(internal("Could not open held file storage.")),
    };
    let mut kept = 0;
    for entry in entries {
        let entry = entry.map_err(|_| internal("Could not read held file storage."))?;
        let name = entry.file_name();
        if live.contains(name.to_string_lossy().as_ref()) {
            kept += 1;
        } else if name.to_string_lossy().starts_with(ID_PREFIX) {
            std::fs::remove_file(entry.path())
                .map_err(|_| internal("Could not remove a retired held file."))?;
        }
    }
    Ok(kept)
}

pub(super) fn discard(copies: &[Taken], error: &mut (ErrorCode, String)) {
    for copy in copies {
        if std::fs::remove_file(&copy.copy).is_err() {
            error.1.push_str(" A bridge copy could not be removed.");
        }
    }
}

pub(super) fn stage(
    store: &Store,
    home: &Path,
    dir: &Path,
    files: &[HeldTaskFile],
) -> Result<Vec<Taken>, (ErrorCode, String)> {
    if files.len() > MAX_HELD_ATTACHMENTS {
        return Err((
            ErrorCode::BadMessage,
            format!("At most {MAX_HELD_ATTACHMENTS} files may accompany a held ask."),
        ));
    }
    if let Some(index) = files
        .iter()
        .position(|file| matches!(file, HeldTaskFile::Unavailable))
    {
        return Err((
            ErrorCode::BadMessage,
            format!("File {}: producer could not stage it.", index + 1),
        ));
    }
    if files.is_empty() {
        return Ok(vec![]);
    }
    if reclaim(store, dir)? + files.len() > MAX_FILES {
        return Err((ErrorCode::Internal, "Held file storage is full.".into()));
    }
    let mut copies = Vec::new();
    for (index, file) in files.iter().enumerate() {
        let HeldTaskFile::Ready(file) = file else {
            unreachable!("checked above")
        };
        match take_attachment_into(home, dir, "", file, true) {
            Ok(copy) => copies.push(copy),
            Err(error) => {
                let (code, why) = match error {
                    NotTaken::Refused(why) => (ErrorCode::BadMessage, why),
                    NotTaken::Failed(why) => (ErrorCode::Internal, why),
                };
                let mut error = (code, format!("File {}: {why}", index + 1));
                discard(&copies, &mut error);
                return Err(error);
            }
        }
    }
    Ok(copies)
}
