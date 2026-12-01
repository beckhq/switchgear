//! Private-directory and atomic-write helpers.

use rand::RngCore;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

/// Mode for private state directories.
pub const DIR_MODE: u32 = 0o700;
/// Mode for private state files.
pub const FILE_MODE: u32 = 0o600;

/// Creates `dir` (and parents) and restricts it to the owner (`0700` on Unix).
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(DIR_MODE)
                .create(dir)?;
        }
        // Tighten even if it already existed or the umask widened it.
        fs::set_permissions(dir, fs::Permissions::from_mode(DIR_MODE))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
    }
    Ok(())
}

/// Atomically replaces `path` with `contents`.
///
/// Writes a temp file in the same directory (created `0600`), `fsync`s it, renames it
/// over the target, then `fsync`s the directory so the rename itself is durable.
pub fn atomic_write(path: &Path, contents: &[u8]) -> io::Result<()> {
    match atomic_replace(path, contents)? {
        Committed::Durable => Ok(()),
        Committed::DirSyncFailed(e) => Err(e),
    }
}

/// Outcome of an [`atomic_replace`] whose rename succeeded.
#[derive(Debug)]
pub(crate) enum Committed {
    /// The rename and the directory entry are both on stable storage.
    Durable,
    /// The rename happened (readers already see the new contents) but the directory
    /// `fsync` failed, so the rename may not survive a power loss.
    DirSyncFailed(io::Error),
}

/// Like [`atomic_write`], but distinguishes "not replaced" (`Err`) from "replaced, but the
/// directory `fsync` failed" (`Ok(Committed::DirSyncFailed)`), so callers can keep their
/// in-memory view in step with what is now on disk.
pub(crate) fn atomic_replace(path: &Path, contents: &[u8]) -> io::Result<Committed> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let tmp = dir.join(format!(
        ".{name}.tmp.{}.{:016x}",
        std::process::id(),
        rand::thread_rng().next_u64()
    ));

    let result = (|| {
        let mut file = open_private_new(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(FILE_MODE))?;
        }
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        #[cfg(test)]
        faults::before_rename()?;
        fs::rename(&tmp, path)
    })();

    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(match sync_dir(dir) {
        Ok(()) => Committed::Durable,
        Err(e) => Committed::DirSyncFailed(e),
    })
}

/// Test-only fault injection, per thread so parallel tests don't interfere.
#[cfg(test)]
pub(crate) mod faults {
    use std::cell::Cell;
    use std::io;

    thread_local! {
        static RENAMES_ALLOWED: Cell<Option<usize>> = const { Cell::new(None) };
        static FAIL_DIR_SYNC: Cell<bool> = const { Cell::new(false) };
    }

    /// Lets the next `n` atomic replacements succeed and fails every later one before
    /// its rename (`None` turns the fault off).
    pub(crate) fn allow_renames(n: Option<usize>) {
        RENAMES_ALLOWED.with(|c| c.set(n));
    }

    /// Makes the post-rename directory `fsync` fail.
    pub(crate) fn fail_dir_sync(on: bool) {
        FAIL_DIR_SYNC.with(|c| c.set(on));
    }

    pub(super) fn before_rename() -> io::Result<()> {
        RENAMES_ALLOWED.with(|c| match c.get() {
            Some(0) => Err(io::Error::other("injected write failure")),
            Some(n) => {
                c.set(Some(n - 1));
                Ok(())
            }
            None => Ok(()),
        })
    }

    pub(super) fn dir_sync() -> io::Result<()> {
        if FAIL_DIR_SYNC.with(Cell::get) {
            return Err(io::Error::other("injected directory fsync failure"));
        }
        Ok(())
    }
}

fn open_private_new(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(FILE_MODE);
    }
    opts.open(path)
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(test)]
    faults::dir_sync()?;
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    #[cfg(test)]
    faults::dir_sync()?;
    Ok(())
}

/// Opens (creating `0600` if needed) `path` and takes an exclusive, non-blocking OS lock
/// on it. Returns `Ok(None)` if another open file description already holds the lock.
pub(crate) fn try_lock_file(path: &Path) -> io::Result<Option<File>> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(FILE_MODE);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    if is_too_open(path)? {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(FILE_MODE))?;
    }
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(e)) => Err(e),
    }
}

/// True if `path` is readable or writable by group/other (Unix only).
#[cfg(unix)]
pub fn is_too_open(path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    Ok(fs::metadata(path)?.permissions().mode() & 0o077 != 0)
}

#[cfg(not(unix))]
pub fn is_too_open(_path: &Path) -> io::Result<bool> {
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_replaces_and_leaves_no_temp_files() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        ensure_private_dir(&dir).unwrap();
        let target = dir.join("file.json");
        atomic_write(&target, b"one").unwrap();
        atomic_write(&target, b"two").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"two");
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, vec!["file.json".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn modes_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("nested/state");
        ensure_private_dir(&dir).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let target = dir.join("secret.enc");
        // Pre-existing world-readable file is replaced by a 0600 one.
        fs::write(&target, b"old").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        atomic_write(&target, b"new").unwrap();
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!is_too_open(&target).unwrap());

        // An existing, too-open directory gets tightened.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&dir).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}
