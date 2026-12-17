//! Open a file by walking down from the authorized root one component at a time, never following
//! a link, so a directory swapped for a link after the walk cannot lead the read outside the root.

use std::fs::{File, Metadata};
use std::path::{Component, Path};

/// Reported for a file that could not be opened inside the root; the scan goes on and ends incomplete.
pub(crate) const ESCAPED: &str = "file left the scan root or changed before it was read";

#[derive(Debug)]
pub(crate) enum Failure {
    /// A component is a link, is not a directory, or the file is not the one that was classified.
    Escaped,
    /// An ordinary I/O error: permissions, a vanished file, and so on.
    Unreadable,
}

/// Open `relative` under `root`. `expected` is the metadata taken when the file was classified; the
/// opened file must be a regular file with the same identity (device and inode on Unix).
pub(crate) fn open_file(
    root: &Path,
    relative: &Path,
    expected: &Metadata,
) -> Result<File, Failure> {
    let mut names = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(name) => names.push(name),
            _ => return Err(Failure::Escaped),
        }
    }
    let file = open_components(root, &names)?;
    let opened = file.metadata().map_err(|_| Failure::Unreadable)?;
    if !opened.is_file() || !same_file(expected, &opened) {
        return Err(Failure::Escaped);
    }
    Ok(file)
}

#[cfg(unix)]
fn same_file(left: &Metadata, right: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino()
}

/// Without a stable file identity, the component checks in `open_components` are the guard; the
/// walk's cached size is not comparable, since a log that is still growing would look replaced.
#[cfg(not(unix))]
fn same_file(_: &Metadata, _: &Metadata) -> bool {
    true
}

#[cfg(unix)]
fn open_components(root: &Path, names: &[&std::ffi::OsStr]) -> Result<File, Failure> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let (last, parents) = names.split_last().ok_or(Failure::Escaped)?;
    let mut dir = File::open(root).map_err(|_| Failure::Unreadable)?;
    let open_at =
        |dir: &File, name: &std::ffi::OsStr, flags: libc::c_int| -> Result<OwnedFd, Failure> {
            let name = CString::new(name.as_bytes()).map_err(|_| Failure::Escaped)?;
            // SAFETY: `dir` is a live descriptor and `name` is a NUL-terminated string owned here.
            let fd = unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                )
            };
            if fd >= 0 {
                // SAFETY: `fd` was just returned by `openat` and nothing else owns it.
                return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
            }
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::ELOOP | libc::ENOTDIR) => Err(Failure::Escaped),
                _ => Err(Failure::Unreadable),
            }
        };
    for name in parents {
        dir = File::from(open_at(&dir, name, libc::O_RDONLY | libc::O_DIRECTORY)?);
    }
    open_at(
        &dir,
        last,
        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY,
    )
    .map(File::from)
}

#[cfg(not(unix))]
fn open_components(root: &Path, names: &[&std::ffi::OsStr]) -> Result<File, Failure> {
    // Check every component for a link before and after opening: narrower than
    // `openat`, but the same refusal.
    let (last, parents) = names.split_last().ok_or(Failure::Escaped)?;
    let mut path = root.to_path_buf();
    for name in parents {
        path.push(name);
        check_plain(&path, true)?;
    }
    path.push(last);
    check_plain(&path, false)?;
    let file = File::open(&path).map_err(|_| Failure::Unreadable)?;
    check_plain(&path, false)?;
    Ok(file)
}

#[cfg(not(unix))]
fn check_plain(path: &Path, directory: bool) -> Result<(), Failure> {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| Failure::Unreadable)?;
    // `is_symlink` covers symbolic links and junctions, but not cloud placeholders, which are ordinary files.
    let link = metadata.file_type().is_symlink();
    if link || (directory && !metadata.is_dir()) {
        Err(Failure::Escaped)
    } else {
        Ok(())
    }
}
