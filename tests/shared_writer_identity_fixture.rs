//! A test model, not a production fence: how two installs could agree that
//! they update the same installed binary, for the shared-writer mark of the
//! proposed ADR 0093. No production code is exercised, and none may reuse
//! this: enclos has no shared-target identity at this revision.
//!
//! The modelled identity is the installed *directory entry*: the parent
//! folder's `(device, inode)`, read from an open handle, and the exact bytes
//! of the target's name in it. Neither the install's home nor the binary's
//! own inode is part of it: two homes can name one binary, and an update
//! replaces the binary by rename, which changes its inode.
//!
//! Shown here, on Linux, with real temporary folders and metadata: which
//! targets compare equal, and that an identity which cannot be proved is
//! refused.
//!
//! Not shown:
//!
//! - any exclusion between writers: nothing is locked, marked or recovered;
//! - that a folder can be trusted: owners, modes and ACLs are not checked;
//! - aliases in general: a link is refused only where it is the parent's or
//!   the target's own name. Links earlier in the path are followed, and so
//!   is a linked parent spelled with an extra `/` or `/.` after it; bind
//!   mounts and other mount namespaces are neither detected nor tested;
//! - an identity that lasts: `(device, inode)` is compared within one run,
//!   not across a remount or a restart of the host.
#![cfg(target_os = "linux")]

use std::ffi::{OsStr, OsString};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use tempfile::TempDir;

/// The test model's identity of an installed binary.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TargetIdentity {
    parent: (u64, u64),
    name: OsString,
}

/// Why the model gives no identity.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// What the path names would depend on the current folder.
    RelativePath,
    /// The path does not end in a plain name.
    TargetName,
    /// The parent is missing, not a folder, a link, or cannot be read.
    ParentUnproven,
    /// The parent's path no longer reaches the folder that was opened.
    ParentChanged,
    /// The target is missing or cannot be read.
    TargetUnproven,
    /// The target is a link, a folder or another special file.
    TargetNotPlainFile,
    /// The target has another name somewhere, which would be another
    /// identity for the same file.
    TargetHasOtherNames,
}

/// A parent folder held open, with the identity read from that handle.
struct ProvenParent {
    path: PathBuf,
    dir: OwnedFd,
    id: (u64, u64),
}

impl ProvenParent {
    fn open(path: &Path) -> Result<Self, Refusal> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let dir =
            rustix::fs::open(path, flags, Mode::empty()).map_err(|_| Refusal::ParentUnproven)?;
        let stat = rustix::fs::fstat(&dir).map_err(|_| Refusal::ParentUnproven)?;
        Ok(Self {
            path: path.to_owned(),
            dir,
            id: (stat.st_dev, stat.st_ino),
        })
    }

    /// The identity of `name` in this folder, looked up through the handle.
    fn identify(&self, name: &OsStr) -> Result<TargetIdentity, Refusal> {
        let target = rustix::fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| Refusal::TargetUnproven)?;
        if !FileType::from_raw_mode(target.st_mode).is_file() {
            return Err(Refusal::TargetNotPlainFile);
        }
        if target.st_nlink != 1 {
            return Err(Refusal::TargetHasOtherNames);
        }
        let now = rustix::fs::lstat(&self.path).map_err(|_| Refusal::ParentChanged)?;
        if (now.st_dev, now.st_ino) != self.id {
            return Err(Refusal::ParentChanged);
        }
        Ok(TargetIdentity {
            parent: self.id,
            name: name.to_owned(),
        })
    }
}

/// Splits on the last `/` byte. `Path::file_name` would drop a trailing `/`
/// or `/.`, and so accept a name the path does not end in.
fn split(target: &Path) -> Result<(&Path, &OsStr), Refusal> {
    if !target.is_absolute() {
        return Err(Refusal::RelativePath);
    }
    let bytes = target.as_os_str().as_bytes();
    let slash = bytes
        .iter()
        .rposition(|b| *b == b'/')
        .ok_or(Refusal::RelativePath)?;
    let name = &bytes[slash + 1..];
    if matches!(name, b"" | b"." | b"..") {
        return Err(Refusal::TargetName);
    }
    // The parent keeps its `/` only when it is the root folder.
    let parent = &bytes[..slash.max(1)];
    Ok((
        Path::new(OsStr::from_bytes(parent)),
        OsStr::from_bytes(name),
    ))
}

fn identify(target: &Path) -> Result<TargetIdentity, Refusal> {
    let (parent, name) = split(target)?;
    ProvenParent::open(parent)?.identify(name)
}

/// An install as far as the model goes: its home, and the binary it updates.
struct Installer {
    home: PathBuf,
    target: PathBuf,
}

impl Installer {
    fn new(root: &Path, home: &str, target: PathBuf) -> Self {
        let home = root.join(home);
        std::fs::create_dir(&home).unwrap();
        Self { home, target }
    }

    fn identity(&self) -> Result<TargetIdentity, Refusal> {
        identify(&self.target)
    }
}

/// A temporary folder with an empty `bin` in it.
fn root_with_bin() -> (TempDir, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let bin = root.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    (root, bin)
}

fn put(path: &Path) {
    std::fs::write(path, b"binary").unwrap();
}

fn inode(path: &Path) -> u64 {
    std::fs::symlink_metadata(path).unwrap().ino()
}

#[test]
fn installers_with_different_homes_and_one_target_have_equal_identities() {
    let (root, bin) = root_with_bin();
    put(&bin.join("enclos"));
    let a = Installer::new(root.path(), "home-a", bin.join("enclos"));
    // The same entry, spelled from the second home.
    let b = Installer::new(
        root.path(),
        "home-b",
        root.path().join("home-b/../bin/enclos"),
    );

    assert_ne!(inode(&a.home), inode(&b.home));
    assert_ne!(a.target, b.target);
    let identity = a.identity().unwrap();
    assert_eq!(identity, b.identity().unwrap());

    let parent = std::fs::metadata(&bin).unwrap();
    assert_eq!(identity.parent, (parent.dev(), parent.ino()));
    assert_eq!(identity.name, "enclos");
}

#[test]
fn different_target_names_in_one_folder_have_unequal_identities() {
    let (root, bin) = root_with_bin();
    // The last two differ only in a byte that is not UTF-8, so a lossy
    // conversion would make them equal.
    let names = [
        OsString::from("enclos"),
        OsString::from("enclos-dev"),
        OsString::from_vec(b"enclos-\xfe".to_vec()),
        OsString::from_vec(b"enclos-\xff".to_vec()),
    ];
    let identities: Vec<TargetIdentity> = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            put(&bin.join(name));
            Installer::new(root.path(), &format!("home-{i}"), bin.join(name))
                .identity()
                .unwrap()
        })
        .collect();

    for (i, a) in identities.iter().enumerate() {
        assert_eq!(a.name, names[i]);
        for b in &identities[i + 1..] {
            assert_eq!(a.parent, b.parent);
            assert_ne!(a, b);
        }
    }
}

#[test]
fn one_target_name_in_different_folders_has_unequal_identities() {
    let (root, bin) = root_with_bin();
    let other = root.path().join("other-bin");
    std::fs::create_dir(&other).unwrap();
    put(&bin.join("enclos"));
    put(&other.join("enclos"));

    let a = identify(&bin.join("enclos")).unwrap();
    let b = identify(&other.join("enclos")).unwrap();
    assert_eq!(a.name, b.name);
    assert_ne!(a, b);
}

#[test]
fn replacing_the_target_by_rename_keeps_its_identity() {
    let (_root, bin) = root_with_bin();
    let target = bin.join("enclos");
    put(&target);
    let (identity, old) = (identify(&target).unwrap(), inode(&target));

    // Written while the old binary is still there, so the inodes differ.
    let staged = bin.join("staged");
    put(&staged);
    std::fs::rename(&staged, &target).unwrap();

    assert_ne!(inode(&target), old);
    assert_eq!(identify(&target).unwrap(), identity);
}

#[test]
fn an_unproven_parent_is_refused() {
    let (root, bin) = root_with_bin();
    put(&bin.join("enclos"));
    let file = root.path().join("file");
    put(&file);
    let link = root.path().join("link");
    symlink(&bin, &link).unwrap();

    for parent in [root.path().join("missing"), file, link] {
        assert_eq!(
            identify(&parent.join("enclos")),
            Err(Refusal::ParentUnproven),
            "{}",
            parent.display()
        );
    }
}

#[test]
fn a_parent_replaced_after_it_was_opened_is_refused() {
    let (root, bin) = root_with_bin();
    put(&bin.join("enclos"));
    let parent = ProvenParent::open(&bin).unwrap();
    let name = OsStr::new("enclos");
    parent.identify(name).unwrap();

    std::fs::rename(&bin, root.path().join("moved")).unwrap();
    assert_eq!(parent.identify(name), Err(Refusal::ParentChanged));

    // Another folder at the same path, with a target of the same name.
    std::fs::create_dir(&bin).unwrap();
    put(&bin.join("enclos"));
    assert_eq!(parent.identify(name), Err(Refusal::ParentChanged));
}

#[test]
fn an_unproven_target_is_refused() {
    let (_root, bin) = root_with_bin();
    assert_eq!(identify(&bin.join("missing")), Err(Refusal::TargetUnproven));

    put(&bin.join("enclos"));
    std::fs::create_dir(bin.join("folder")).unwrap();
    symlink("enclos", bin.join("link")).unwrap();
    for name in ["folder", "link"] {
        assert_eq!(
            identify(&bin.join(name)),
            Err(Refusal::TargetNotPlainFile),
            "{name}"
        );
    }

    std::fs::hard_link(bin.join("enclos"), bin.join("second-name")).unwrap();
    for name in ["enclos", "second-name"] {
        assert_eq!(
            identify(&bin.join(name)),
            Err(Refusal::TargetHasOtherNames),
            "{name}"
        );
    }
}

#[test]
fn a_path_that_does_not_name_a_target_is_refused() {
    let (_root, bin) = root_with_bin();
    put(&bin.join("enclos"));

    assert_eq!(
        identify(Path::new("bin/enclos")),
        Err(Refusal::RelativePath)
    );
    for end in ["", ".", "..", "enclos/", "enclos/."] {
        let mut path = bin.clone().into_os_string();
        path.push("/");
        path.push(end);
        assert_eq!(
            identify(Path::new(&path)),
            Err(Refusal::TargetName),
            "{end:?}"
        );
    }
}
