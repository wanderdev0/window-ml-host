//! fsx.rs — the host's OWN reads: opening a file beneath a directory by descriptor, never following a symlink, so a
//! link planted under the directory cannot point the host at a file outside it.
//!
//! This closes the resolve-then-open race for what the HOST reads (held output). A child process reopens its arguments
//! by name and is bounded by the OS sandbox instead (SHELL.md, "Resolve, then run").

use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Component, Path};

use rustix::fs::{Mode, OFlags};

/// Opens `rel` beneath `dir` read-only. `rel` must be relative and made only of normal components (no `..`, no root,
/// no `.`); every component, the last included, must be a real directory or file, never a symlink. `dir` itself is
/// opened by name: it is the caller's own trusted directory.
pub fn open_beneath(dir: &Path, rel: &Path) -> io::Result<File> {
    let parts = normal_components(rel)?;
    #[cfg(target_os = "linux")]
    match open_beneath_openat2(dir, rel) {
        Err(e) if e.raw_os_error() == Some(rustix::io::Errno::NOSYS.raw_os_error()) => {}
        other => return other,
    }
    open_beneath_walk(dir, &parts)
}

/// Opens the directory at the absolute `path` through no symlink, wherever on the way: for the host to work in the very
/// directory it looked at, by descriptor. On Linux the descriptor only names it (`O_PATH`).
pub fn open_dir_no_links(path: &Path) -> io::Result<OwnedFd> {
    if !path.is_absolute() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "path must be absolute"));
    }
    #[cfg(target_os = "linux")]
    let fd = rustix::fs::openat2(
        rustix::fs::CWD,
        path,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS | rustix::fs::ResolveFlags::NO_MAGICLINKS,
    )?;
    #[cfg(not(target_os = "linux"))]
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW_ANY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(fd)
}

fn normal_components(rel: &Path) -> io::Result<Vec<&std::ffi::OsStr>> {
    let mut parts = Vec::new();
    for c in rel.components() {
        match c {
            Component::Normal(s) => parts.push(s),
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "path must be relative, with no . or ..")),
        }
    }
    if parts.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    }
    Ok(parts)
}

/// Linux 5.6+: one `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`, which the kernel enforces atomically.
#[cfg(target_os = "linux")]
fn open_beneath_openat2(dir: &Path, rel: &Path) -> io::Result<File> {
    use rustix::fs::ResolveFlags;
    let d = rustix::fs::open(dir, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())?;
    let fd = rustix::fs::openat2(
        &d,
        rel,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?;
    Ok(File::from(fd))
}

/// Everywhere else (macOS has no `openat2`): one `openat` per component with `O_NOFOLLOW`, each relative to the
/// descriptor of the directory before it, so a component swapped for a symlink mid-walk fails rather than redirects.
fn open_beneath_walk(dir: &Path, parts: &[&std::ffi::OsStr]) -> io::Result<File> {
    let mut cur = rustix::fs::open(dir, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())?;
    let (last, dirs) = parts.split_last().expect("non-empty");
    for p in dirs {
        cur = rustix::fs::openat(
            &cur,
            *p,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
    }
    let fd = rustix::fs::openat(&cur, *last, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?;
    let f = File::from(fd);
    if !f.metadata()?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
    }
    Ok(f)
}

/// The device and inode of a directory.
pub type DirId = (u64, u64);

/// Opens a directory only to ask what it is: on Linux without the right to read it.
#[cfg(target_os = "linux")]
const LOOK: OFlags = OFlags::PATH.union(OFlags::DIRECTORY).union(OFlags::CLOEXEC);
#[cfg(not(target_os = "linux"))]
const LOOK: OFlags = OFlags::DIRECTORY.union(OFlags::CLOEXEC);

/// `dir` and every directory it lies in, up to `/`, as they are now: read from the descriptor, so it does not matter how
/// `dir` was reached or spelled.
pub fn lies_in(dir: &OwnedFd) -> io::Result<Vec<DirId>> {
    const DEEPEST: usize = 4096;
    let id = |fd: &OwnedFd| rustix::fs::fstat(fd).map(|s| (s.st_dev as u64, s.st_ino));
    let mut cur = dir.try_clone()?;
    let mut out = vec![id(&cur)?];
    while out.len() < DEEPEST {
        cur = rustix::fs::openat(&cur, "..", LOOK, Mode::empty())?;
        let up = id(&cur)?;
        if out.last() == Some(&up) {
            return Ok(out);
        }
        out.push(up);
    }
    Err(io::Error::other("the directory lies too deep"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    // --- open beneath a directory, never through a symlink ---

    fn read(f: io::Result<File>) -> io::Result<String> {
        let mut s = String::new();
        f?.read_to_string(&mut s)?;
        Ok(s)
    }

    #[test]
    fn opens_a_nested_file() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("a/b")).unwrap();
        std::fs::write(d.path().join("a/b/f"), "hi").unwrap();
        assert_eq!(read(open_beneath(d.path(), Path::new("a/b/f"))).unwrap(), "hi");
        assert_eq!(read(open_beneath_walk(d.path(), &["a".as_ref(), "b".as_ref(), "f".as_ref()])).unwrap(), "hi");
    }

    #[test]
    fn refuses_a_symlinked_file_and_a_symlinked_directory() {
        let d = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        std::fs::write(out.path().join("secret"), "no").unwrap();
        std::os::unix::fs::symlink(out.path().join("secret"), d.path().join("link")).unwrap();
        std::os::unix::fs::symlink(out.path(), d.path().join("dirlink")).unwrap();
        assert!(open_beneath(d.path(), Path::new("link")).is_err());
        assert!(open_beneath(d.path(), Path::new("dirlink/secret")).is_err());
        // the portable walk too, which is what macOS runs
        assert!(open_beneath_walk(d.path(), &["link".as_ref()]).is_err());
        assert!(open_beneath_walk(d.path(), &["dirlink".as_ref(), "secret".as_ref()]).is_err());
    }

    #[test]
    fn a_directory_opens_through_no_symlink_on_the_way_or_at_the_end() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        std::fs::create_dir_all(r.join("a/b")).unwrap();
        std::fs::write(r.join("a/f"), "x").unwrap();
        std::os::unix::fs::symlink("a", r.join("way")).unwrap();
        std::os::unix::fs::symlink("b", r.join("a/end")).unwrap();
        assert!(open_dir_no_links(&r.join("a/b")).is_ok());
        for bad in ["way/b", "a/end", "a/f", "a/none"] {
            assert!(open_dir_no_links(&r.join(bad)).is_err(), "{bad}");
        }
        assert!(open_dir_no_links(Path::new("a/b")).is_err(), "relative");
    }

    #[test]
    fn refuses_dot_dot_absolute_and_empty() {
        let d = tempfile::tempdir().unwrap();
        for bad in ["../x", "/etc/passwd", "a/../b", "", "./a"] {
            assert!(open_beneath(d.path(), Path::new(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn refuses_a_directory_as_the_last_component() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        assert!(open_beneath_walk(d.path(), &["sub".as_ref()]).is_err());
    }
}
