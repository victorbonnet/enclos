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

fn shared_storage_error(count: usize, why: &str) -> (ErrorCode, String) {
    let affected = if count == 1 {
        "File 1".to_owned()
    } else {
        format!("Files 1-{count}")
    };
    (
        ErrorCode::Internal,
        format!("{affected}: shared held file storage failed: {why}"),
    )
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
    let kept = reclaim(store, dir).map_err(|(_, why)| shared_storage_error(files.len(), &why))?;
    if kept + files.len() > MAX_FILES {
        return Err(shared_storage_error(
            files.len(),
            "Held file storage is full.",
        ));
    }
    let mut copies = Vec::new();
    for (index, file) in files.iter().enumerate() {
        let HeldTaskFile::Ready(file) = file else {
            unreachable!("checked above")
        };
        match take_attachment_into(home, dir, "", file, true) {
            Ok(copy) => {
                copies.push(copy);
                #[cfg(test)]
                test_after_copy(dir, copies.len());
            }
            Err(NotTaken::Refused(why)) => {
                let mut error = (ErrorCode::BadMessage, format!("File {}: {why}", index + 1));
                discard(&copies, &mut error);
                return Err(error);
            }
            Err(NotTaken::Failed(why)) => {
                let mut error = shared_storage_error(files.len(), &why);
                discard(&copies, &mut error);
                return Err(error);
            }
        }
    }
    Ok(copies)
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(super) enum CopyFault {
    Create,
    ReadAfterPartial,
    WriteAfterPartial,
}

#[cfg(test)]
pub(super) enum TestHook {
    FailDirCreate,
    FailCreate {
        target_index: usize,
        seen: usize,
    },
    FailRead {
        target_index: usize,
        seen: usize,
    },
    FailWrite {
        target_index: usize,
        seen: usize,
    },
    PauseAfterCopy {
        after_copies: usize,
        entered: Arc<std::sync::Barrier>,
        release: Arc<std::sync::Barrier>,
    },
}

#[cfg(test)]
static TEST_HOOKS: std::sync::LazyLock<Mutex<HashMap<PathBuf, TestHook>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(test)]
pub(super) struct TestHookGuard(PathBuf);

#[cfg(test)]
impl Drop for TestHookGuard {
    fn drop(&mut self) {
        TEST_HOOKS
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .remove(&self.0);
    }
}

#[cfg(test)]
pub(super) fn install_test_hook(dir: &Path, hook: TestHook) -> TestHookGuard {
    let path = dir.to_path_buf();
    TEST_HOOKS
        .lock()
        .unwrap_or_else(crate::bridge::poisoned)
        .insert(path.clone(), hook);
    TestHookGuard(path)
}

#[cfg(test)]
pub(super) fn test_fail_dir_create(dir: &Path) -> bool {
    let hooks = TEST_HOOKS.lock().unwrap_or_else(crate::bridge::poisoned);
    matches!(hooks.get(dir), Some(TestHook::FailDirCreate))
}

#[cfg(test)]
pub(super) fn test_copy_fault(to: &Path) -> Option<CopyFault> {
    let dir = to.parent()?;
    let mut hooks = TEST_HOOKS.lock().unwrap_or_else(crate::bridge::poisoned);
    match hooks.get_mut(dir)? {
        TestHook::FailCreate { target_index, seen } => {
            let current = *seen;
            *seen += 1;
            (current == *target_index).then_some(CopyFault::Create)
        }
        TestHook::FailRead { target_index, seen } => {
            let current = *seen;
            *seen += 1;
            (current == *target_index).then_some(CopyFault::ReadAfterPartial)
        }
        TestHook::FailWrite { target_index, seen } => {
            let current = *seen;
            *seen += 1;
            (current == *target_index).then_some(CopyFault::WriteAfterPartial)
        }
        TestHook::FailDirCreate | TestHook::PauseAfterCopy { .. } => None,
    }
}

#[cfg(test)]
fn test_after_copy(dir: &Path, copied: usize) {
    let barriers = {
        let hooks = TEST_HOOKS.lock().unwrap_or_else(crate::bridge::poisoned);
        match hooks.get(dir) {
            Some(TestHook::PauseAfterCopy {
                after_copies,
                entered,
                release,
            }) if copied == *after_copies => Some((Arc::clone(entered), Arc::clone(release))),
            _ => None,
        }
    };
    if let Some((entered, release)) = barriers {
        entered.wait();
        release.wait();
    }
}
