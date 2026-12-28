//! A file lock (`flock`) let go by unlocking, not only by closing.
//!
//! `flock` holds the lock while any copy of the open file is open. A child
//! that another thread of this process forks while the lock is held keeps a
//! copy of the descriptor until it runs its own program (std opens files
//! close-on-exec): closing this process's copy alone would leave the lock
//! taken for that gap, and a command that comes right after would find it
//! held by nobody that still wants it.

use std::fs::File;
use std::ops::Deref;

/// A file this process locks, or tries to: unlocked when dropped, before
/// its descriptor closes. Unlocking a file this process does not hold a
/// lock on does nothing, so a file wrapped before a `try_lock` that failed
/// is let go the same way.
#[derive(Debug)]
pub struct LockedFile(File);

impl LockedFile {
    pub fn new(file: File) -> Self {
        LockedFile(file)
    }
}

impl Deref for LockedFile {
    type Target = File;

    fn deref(&self) -> &File {
        &self.0
    }
}

impl Drop for LockedFile {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{OpenOptions, TryLockError};

    /// A copy of the descriptor, as a child forked while the lock is held
    /// has, does not keep the lock once the guard is dropped.
    #[test]
    fn a_copy_of_the_descriptor_does_not_outlive_the_guard() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("turn.lock");
        let open = || {
            OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&path)
                .unwrap()
        };
        let file = open();
        file.try_lock().unwrap();
        let copy = file.try_clone().unwrap();
        let guard = LockedFile::new(file);
        let other = open();
        assert!(matches!(other.try_lock(), Err(TryLockError::WouldBlock)));
        drop(guard);
        assert!(other.try_lock().is_ok());
        drop(copy);
    }
}
