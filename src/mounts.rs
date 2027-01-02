//! mounts.rs — a chat session's host directories: the scope check a cell's file request meets (window-ml's
//! FILE_ATTACHMENTS.md, H1 to H8). A mount is a directory inside a configured root that the host holds open; every path
//! in a request is relative to it and walked one component at a time from the held descriptor, never through a symlink.
//! The host refuses what no policy may lift and resolves the facts; the worker judges free or asks over them, and sends
//! back the `basis` it judged on, which a write compares before it lands (docs/PROTOCOL.md, "Mounts").

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use base64::Engine;
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::facts;
use crate::gitconfig;
use crate::gitfacts::Git;
use crate::install::Browser;
use crate::kept;
use crate::put::{self, Staged};
use crate::session::Fail;
use crate::walk;

/// The cell's own paths, which a mount at, under or above would shadow or expose (FILE_ATTACHMENTS.md, H2).
pub const RESERVED: &[&str] = &["/files", "/tmp", "/lib", "/home/pyodide", "/dev", "/proc"];
/// The diff cap: a file at or under it carries a sha256 in its basis.
pub const DIFF_CAP: u64 = 1 << 20;
/// The most bytes one `fetch` returns.
pub const MAX_CHUNK: u64 = 512 * 1024;
/// The ceiling of a call's `cap` for `fetch` and `store` (provisional, FILE_ATTACHMENTS.md H1).
pub const MAX_CAP: u64 = put::MAX_PUT;
/// The most entries one `list` returns.
pub const MAX_LIST: usize = 2000;
/// The longest mount-relative path accepted.
pub const MAX_REL: usize = 4096;
/// The longest session string accepted.
pub const MAX_SESSION: usize = 256;
/// The most mounts one connection holds.
pub const MAX_MOUNTS: usize = 64;
/// The folder every session's own folder lives in, at the top of a mount (FILE_ATTACHMENTS.md, "One folder per
/// session").
pub const SESSIONS: &str = "window-ml-files";
/// The folders inside a session's folder: the uploads as they were given, and what the agent writes.
const SESSION_SUBDIRS: [&str; 2] = ["attached", "agent"];
/// The mode the host makes those directories with (0755), before the umask.
const DIR_MODE: Mode = Mode::RWXU.union(Mode::RGRP).union(Mode::XGRP).union(Mode::ROTH).union(Mode::XOTH);
/// The largest `info/exclude` the host reads to look for its line; a larger one gets no line.
const MAX_EXCLUDE: u64 = 1 << 20;
/// H14: the most bytes of encoded entries a session folder's listing carries (each with one comma). Chrome refuses a
/// host message over 1 MiB and `MAX_OUT` is 1 MiB; the other 256 KiB is for the rest of `done`.
pub const LISTING_BYTES: usize = 768 * 1024;
/// H6: the most bytes an attach store's `<handle>` or `<name>` may be, the common file-name limit (`NAME_MAX`).
pub const MAX_ATTACH_NAME: usize = 255;
/// The mode an attach store makes `<handle>/` with, before the umask (0777).
const HANDLE_MODE: Mode = Mode::RWXU.union(Mode::RWXG).union(Mode::RWXO);

fn fail<T>(code: &'static str, msg: impl Into<String>) -> Result<T, Fail> {
    Err(Fail(code, msg.into()))
}

fn io_fail(e: impl Into<io::Error>) -> Fail {
    Fail("Failed", e.into().to_string())
}

fn changed<T>(rel: &str) -> Result<T, Fail> {
    fail("ChangedSinceJudged", format!("{rel} changed since it was judged; stat it again"))
}

/// A refusal that carries more than a sentence: `EFBIG` names the file's size and the cap.
pub enum Refusal {
    Fail(Fail),
    TooBig { message: String, size: u64, cap: u64 },
}

impl From<Fail> for Refusal {
    fn from(f: Fail) -> Self {
        Refusal::Fail(f)
    }
}

// --- the path rule ---

/// Splits a mount-relative path into its components. Refused on every platform: a NUL, a `\`, a leading `/` (and so
/// `//`), a leading drive letter (`C:`), and a component that is empty, `.`, `..` or all dots. `""` names the mount
/// itself, where `allow_root` says it may.
pub fn rel_parts(rel: &str, allow_root: bool) -> Result<Vec<&str>, Fail> {
    if rel.is_empty() {
        return if allow_root {
            Ok(vec![])
        } else {
            fail("BadRequest", "path names a file in the mount, not the mount")
        };
    }
    if rel.len() > MAX_REL {
        return fail("BadRequest", format!("path is at most {MAX_REL} bytes"));
    }
    if rel.contains('\0') || rel.contains('\\') {
        return fail("BadRequest", "path has no NUL and no backslash");
    }
    if rel.starts_with('/') {
        return fail("BadRequest", "path is relative to the mount: no leading /");
    }
    let b = rel.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return fail("BadRequest", "path is relative to the mount: no drive letter");
    }
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.iter().any(|p| p.is_empty() || p.bytes().all(|c| c == b'.')) {
        return fail("BadRequest", "path's components are not empty, and not made only of dots");
    }
    Ok(parts)
}

// --- what may be mounted ---

/// What `mount` refuses by, besides the roots: the reserved prefixes, the home directory, the host's and the browser's
/// own directories, and the session's existing mounts.
pub struct Limits<'a> {
    pub reserved: Vec<PathBuf>,
    pub home: Option<&'a Path>,
    pub forbidden: Vec<PathBuf>,
    pub roots: &'a [PathBuf],
}

impl Limits<'_> {
    /// The directories no mount may be at, under or above: every known browser's data directory (the profile lives
    /// there; the archive folder is a File System Access handle with no path, so the worker refuses it), the host's
    /// config, and the owner table's state directory. Each is taken as given and as its realpath where it exists.
    pub fn forbidden_dirs(home: Option<&Path>, owners_dir: Option<&Path>) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Some(home) = home {
            for b in [Browser::Chrome, Browser::ChromeBeta, Browser::Chromium, Browser::Brave, Browser::Edge] {
                if let Some(data) = crate::install::manifest_dir(b, home).parent() {
                    out.push(data.to_path_buf());
                }
            }
            out.push(home.join(".config/wmlhost"));
        }
        out.extend(owners_dir.map(Path::to_path_buf));
        let real: Vec<PathBuf> = out.iter().filter_map(|p| p.canonicalize().ok()).collect();
        out.extend(real);
        out
    }
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Why `real` (a realpath) may not be mounted, beside `others` (this session's mounts): `None` when it may.
pub fn mount_refusal(real: &Path, limits: &Limits, others: &[&Path]) -> Option<String> {
    let shown = real.display();
    if let Some(r) = limits.reserved.iter().find(|r| overlaps(real, r)) {
        return Some(format!("{shown} is at, under or above {}, which the sandbox reserves", r.display()));
    }
    if limits.home.is_some_and(|h| h.starts_with(real)) {
        return Some(format!("{shown} is the home directory or above it: mount a project inside it"));
    }
    if let Some(f) = limits.forbidden.iter().find(|f| overlaps(real, f)) {
        return Some(format!("{shown} is at, under or above {}, the browser's or this host's own", f.display()));
    }
    if let Some(m) = others.iter().find(|m| overlaps(real, m)) {
        return Some(format!("{shown} is at, under or above {}, already mounted in this session", m.display()));
    }
    if !facts::in_roots(real, limits.roots) {
        return Some(format!("{shown} is outside every root"));
    }
    None
}

// --- a held mount ---

pub(crate) type DevIno = (u64, u64);

// The `stat` fields' types differ by platform (`st_dev` is an `i32` on macOS).
#[allow(clippy::unnecessary_cast)]
pub(crate) fn dev_ino(st: &Stat) -> DevIno {
    (st.st_dev as u64, st.st_ino as u64)
}

/// Directory `name` in `parent`, opened with `O_NOFOLLOW` and kept only when it is the device and inode `want` an
/// `lstat` of it gave: a directory swapped for another, or for a link, between that `lstat` and this open is `None`.
fn open_dir_at(parent: &OwnedFd, name: &std::ffi::OsStr, want: DevIno) -> Option<OwnedFd> {
    let fd = rustix::fs::openat(parent, name, DIR_FLAGS, Mode::empty()).ok()?;
    rustix::fs::fstat(&fd).is_ok_and(|st| dev_ino(&st) == want).then_some(fd)
}

/// The uploads folder of a mount (the session's folder), the sessions folder holding it, and its frozen `attached/`,
/// held by device and inode.
struct Uploads {
    rel: String,
    sessions: DevIno,
    dir: DevIno,
    attached: DevIno,
}

/// The session folder's name in an `uploads`, which has one shape: `window-ml-files/<one component>`, the component
/// `in_alphabet`, not ending in [`MARKER_SUFFIX`] as a case-insensitive volume compares names, and short enough for
/// its marker's name to fit in 255 bytes. Anything else is `BadRequest`, on a create and on a remount alike. The arms
/// after the alphabet's stay as defence in depth: with the alphabet checked first, only the suffix arm (`x.session`
/// is in it) and the length arm can still fire.
pub fn session_folder(u: &str) -> Result<&str, Fail> {
    let shape = || fail("BadRequest", format!("uploads {u:?} is {SESSIONS}/<the session's folder>"));
    if u.is_empty() {
        return shape();
    }
    match rel_parts(u, false)?.as_slice() {
        [SESSIONS, name] if !in_alphabet(name) => fail(
            "BadRequest",
            format!(
                "uploads {u:?}: a session's folder name is ASCII letters, digits, '.', '_' and '-', starting with a \
                 letter or digit and not ending in '.'"
            ),
        ),
        [SESSIONS, name] if name.chars().any(rewritten_by_a_volume) => fail(
            "BadRequest",
            format!("uploads {u:?}: a session's folder name has a character a volume drops or rewrites"),
        ),
        [SESSIONS, name] if folded(name).ends_with(MARKER_SUFFIX) => {
            fail("BadRequest", format!("uploads {u:?}: a session's folder name never ends in {MARKER_SUFFIX:?}"))
        }
        // A create's temporary folder, or a crash's leftover, is never a session's folder.
        [SESSIONS, name] if folded(name).starts_with(put::TMP_PREFIX) => fail(
            "BadRequest",
            format!("uploads {u:?}: a session's folder name never starts with {:?}", put::TMP_PREFIX),
        ),
        [SESSIONS, name] if name.len() > MAX_FOLDER_NAME => {
            fail("BadRequest", format!("uploads {u:?}: a session's folder name is at most {MAX_FOLDER_NAME} bytes"))
        }
        [SESSIONS, name] => Ok(name),
        _ => shape(),
    }
}

/// Whether `name` is drawn from the alphabet a session folder's name has: ASCII letters, digits, `.`, `_` and `-`, the
/// first a letter or digit and the last not `.`. Every name the worker makes is in it (a date, a slug of `[a-z0-9-]`, an
/// id of `[a-z0-9]` and a numeric suffix, joined by `-`), and no volume this host knows of stores such a name as other
/// bytes: no case to fold but ASCII's, no character to drop, no dot to strip.
fn in_alphabet(name: &str) -> bool {
    let b = name.as_bytes();
    b.first().is_some_and(u8::is_ascii_alphanumeric)
        && b.last() != Some(&b'.')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// H19: the owner marker of the session's folder `window-ml-files/<name>` is the file `window-ml-files/<name>.session`
/// beside it, never inside it, so `/files`, the listing and the sync never see it.
pub const MARKER_SUFFIX: &str = ".session";

/// `name` as a case-insensitive volume compares it, for the two ends a session folder's name is checked at: the
/// [`MARKER_SUFFIX`] and the temporary prefix (`put::TMP_PREFIX`). APFS folds ASCII case, `ſ` (U+017F) to `s`, and `ß`
/// (U+00DF) and `ẞ` (U+1E9E) to `ss`, so `x.SESSION`, `x.ſession` and `x.seßion` all name the marker of `x` there, and
/// `.WMLHOST-PUT-…`, `.wmlhoſt-put-…` or `.wmlhoﬆ-put-…` a temporary name: APFS also folds the ligatures `ﬅ` and `ﬆ`
/// to `st`. A sweep of every code point on APFS, in place of one or two characters of either, found no other, and none
/// it ignores. tests/mounts.rs asks the volume the tests run on for the BMP.
fn folded(name: &str) -> String {
    let mut folded = String::with_capacity(name.len() + 2);
    for c in name.chars() {
        match c {
            '\u{17F}' => folded.push('s'),
            '\u{DF}' | '\u{1E9E}' => folded.push_str("ss"),
            // The Latin ligatures, each as its case fold: APFS folds `ﬅ` and `ﬆ` to `st`, as in `wmlhost`.
            '\u{FB00}' => folded.push_str("ff"),
            '\u{FB01}' => folded.push_str("fi"),
            '\u{FB02}' => folded.push_str("fl"),
            '\u{FB03}' => folded.push_str("ffi"),
            '\u{FB04}' => folded.push_str("ffl"),
            '\u{FB05}' | '\u{FB06}' => folded.push_str("st"),
            c => folded.push(c.to_ascii_lowercase()),
        }
    }
    folded
}

/// A code point some volume drops from a name or stores as another, so a name holding one can reach a marker or a
/// temporary name that [`folded`] does not see: the ones case-insensitive HFS+ ignores (U+200C to U+200F, U+202A to
/// U+202E, U+206A to U+206F, U+FEFF), and the private-use range macOS maps to characters FAT and exFAT cannot store
/// (U+F001 to U+F029, U+F029 stored as `.`). Refused anywhere in a session folder's name, before the filesystem.
fn rewritten_by_a_volume(c: char) -> bool {
    matches!(c, '\u{200C}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{206A}'..='\u{206F}' | '\u{FEFF}' | '\u{F001}'..='\u{F029}')
}

/// The longest session folder name: its marker's name must fit in a 255-byte name.
pub const MAX_FOLDER_NAME: usize = 255 - MARKER_SUFFIX.len();

/// What a marker holds: the SHA-256 of the `session` argument in lowercase hex, and a newline. Never the id itself.
fn marker_bytes(session: &str) -> Vec<u8> {
    format!("{}\n", hex::encode(Sha256::digest(session.as_bytes()))).into_bytes()
}

/// The most of a marker the host reads: one byte past a digest's line, so a longer file is told apart.
const MARKER_READ: u64 = 64 + 1 + 1;

/// Reads the marker `name` in `sessions`: `None` when nothing is there. Opened `O_NOFOLLOW|O_NONBLOCK`, so a symlink
/// is never followed and a FIFO never blocks; anything but a regular file is refused, with the reason.
fn read_marker(sessions: &OwnedFd, name: &str) -> Result<Option<Vec<u8>>, String> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = match rustix::fs::openat(sessions, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => {
            return Err(match put::kind_at(sessions, name) {
                Ok(put::Kind::Symlink) => "its marker is a symlink".into(),
                _ => format!("its marker cannot be read: {e}"),
            });
        }
    };
    let st = rustix::fs::fstat(&fd).map_err(|e| format!("its marker cannot be read: {e}"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err("its marker is not a regular file".into());
    }
    let mut v = Vec::new();
    File::from(fd).take(MARKER_READ).read_to_end(&mut v).map_err(|e| format!("its marker cannot be read: {e}"))?;
    Ok(Some(v))
}

/// Writes `bytes` as the marker `name` in `sessions`: a temp file put in place by rename, so a reader sees no marker
/// or a whole one. With `replace` a marker already there is replaced; without, it is `AlreadyExists`. The temp file
/// never outlives the call. Answers the marker's device and inode, for the read-back.
fn write_marker(sessions: &OwnedFd, name: &str, bytes: &[u8], replace: bool) -> io::Result<DevIno> {
    let tmp = format!("{}marker-{}", put::TMP_PREFIX, crate::store::random_hex(4));
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut f = File::from(rustix::fs::openat(sessions, tmp.as_str(), flags, put::committed_mode())?);
    let r = f.write_all(bytes).and_then(|()| f.sync_all()).and_then(|()| {
        let id = dev_ino(&rustix::fs::fstat(&f)?);
        if replace {
            rustix::fs::renameat(sessions, tmp.as_str(), sessions, name)?;
        } else {
            put::rename_noreplace(sessions, &tmp, name)?;
        }
        Ok(id)
    });
    if r.is_err() {
        let _ = rustix::fs::unlinkat(sessions, tmp.as_str(), AtFlags::empty());
    }
    r
}

/// What a read-back of `window-ml-files` found for a session's folder, by device and inode: whether the volume stored
/// and shows the folder (and, after a create, its marker) under exactly the bytes asked for.
#[derive(Debug, PartialEq)]
enum ReadBack {
    /// The folder is there under exactly the asked name, and so is the marker when one was made.
    Match,
    /// The folder is there under other bytes, or its marker is: the names found, which an undo removes by.
    Mismatch { folder: OsString, marker: Option<OsString> },
    /// No entry is the folder; the marker's name, when one was made and is found.
    Absent { marker: Option<OsString> },
}

/// Compares what a readdir of `window-ml-files` found (`entries`, each name with its `lstat`'s device and inode) with
/// the asked `name` and `marker`: the entry that is the folder `made` must have exactly the bytes of `name`, and, when
/// `made_marker` is given, an entry that is the marker exactly the bytes of `marker`.
fn read_back(
    name: &str,
    marker: &str,
    entries: &[(OsString, DevIno)],
    made: DevIno,
    made_marker: Option<DevIno>,
) -> ReadBack {
    let named = |id: DevIno, want: &str| entries.iter().any(|(n, i)| *i == id && n.as_bytes() == want.as_bytes());
    let found = |id: DevIno| entries.iter().find(|(_, i)| *i == id).map(|(n, _)| n.clone());
    let marker_found = made_marker.and_then(found);
    match found(made) {
        None => ReadBack::Absent { marker: marker_found },
        Some(_) if named(made, name) && made_marker.is_none_or(|m| named(m, marker)) => ReadBack::Match,
        Some(_) if named(made, name) => ReadBack::Mismatch { folder: OsString::from(name), marker: marker_found },
        Some(f) => ReadBack::Mismatch { folder: f, marker: marker_found },
    }
}

/// Every entry of `dir` but `.` and `..`, each with its `lstat`'s device and inode; one gone in between is skipped.
fn entries(dir: &OwnedFd) -> io::Result<Vec<(OsString, DevIno)>> {
    let mut v = Vec::new();
    for e in rustix::fs::Dir::read_from(dir)? {
        let e = e?;
        let n = e.file_name();
        if matches!(n.to_bytes(), b"." | b"..") {
            continue;
        }
        match rustix::fs::statat(dir, n, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => v.push((OsStr::from_bytes(n.to_bytes()).to_os_string(), dev_ino(&st))),
            Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(v)
}

/// Undoes a create whose read-back did not match, by the names the read-back FOUND, never the asked ones: in the folder
/// found as `folder` (opened only while it is the directory `made`), each entry that is one of `subdirs` by device and
/// inode; then the folder, and the marker found as `marker`, each only while that name is still what the create made.
/// Directories go by `rmdir` and the marker by `unlink`, never recursively, so a name that now holds anything else, or
/// a folder something was put in, is left as it is.
fn undo_found(
    sessions: &OwnedFd,
    folder: Option<&OsStr>,
    made: DevIno,
    subdirs: &[DevIno],
    marker: Option<&OsStr>,
    made_marker: DevIno,
) {
    let is = |dir: &OwnedFd, n: &OsStr, id: DevIno| {
        rustix::fs::statat(dir, n, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|st| dev_ino(&st) == id)
    };
    if let Some(f) = folder
        && let Some(fd) = open_dir_at(sessions, f, made)
    {
        for (n, id) in entries(&fd).unwrap_or_default() {
            if subdirs.contains(&id) && is(&fd, &n, id) {
                let _ = rustix::fs::unlinkat(&fd, n.as_os_str(), AtFlags::REMOVEDIR);
            }
        }
        if is(sessions, f, made) {
            let _ = rustix::fs::unlinkat(sessions, f, AtFlags::REMOVEDIR);
        }
    }
    if let Some(m) = marker
        && is(sessions, m, made_marker)
    {
        let _ = rustix::fs::unlinkat(sessions, m, AtFlags::empty());
    }
}

/// What one `mount` made, oldest first, so a call that fails after making it removes it again: directories, and a
/// session folder's marker.
#[derive(Default)]
pub struct Made(Vec<(OwnedFd, String, AtFlags)>);

impl Made {
    /// What the call made as `from` in a directory is now `to` there.
    fn renamed(&mut self, from: &str, to: &str) {
        for (_, name, _) in &mut self.0 {
            if name == from {
                *name = to.to_string();
            }
        }
    }

    /// Removes what the call made, newest first, each directory only while it is empty: nothing the person put there
    /// goes.
    pub fn undo(self) {
        for (dir, name, flags) in self.0.into_iter().rev() {
            let _ = rustix::fs::unlinkat(&dir, name.as_str(), flags);
        }
    }
}

/// An exclusive `flock` on `window-ml-files` while a create runs, released when it drops (a descriptor `Made` keeps of
/// the folder would otherwise hold it). A filesystem with no `flock` creates unlocked: the no-replace rename still
/// keeps two creates of one name from sharing a folder, but the loser's marker can replace the winner's and then be
/// undone, leaving the winner's folder with no marker, adopted by its next rw mount.
struct CreateLock<'a>(&'a OwnedFd);

impl<'a> CreateLock<'a> {
    fn take(dir: &'a OwnedFd) -> io::Result<Option<Self>> {
        match rustix::fs::flock(dir, rustix::fs::FlockOperation::LockExclusive) {
            Ok(()) => Ok(Some(CreateLock(dir))),
            Err(e) if e == Errno::NOTSUP || e == Errno::OPNOTSUPP => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

impl Drop for CreateLock<'_> {
    fn drop(&mut self) {
        let _ = rustix::fs::flock(self.0, rustix::fs::FlockOperation::Unlock);
    }
}

#[cfg(test)]
thread_local! {
    /// The test hook for a failure no outside shape can force: `Some(k)` fails the k-th next directory the host makes.
    static FAIL_MAKE: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Makes directory `name` in `dir` and opens it, never through a symlink, recording it in `made`.
fn make_dir(dir: &OwnedFd, name: &str, made: &mut Made) -> io::Result<OwnedFd> {
    #[cfg(test)]
    if FAIL_MAKE.with(|f| match f.get() {
        Some(0) => {
            f.set(None);
            true
        }
        k => {
            f.set(k.map(|k| k - 1));
            false
        }
    }) {
        return Err(io::Error::other("the test hook failed this mkdir"));
    }
    rustix::fs::mkdirat(dir, name, DIR_MODE)?;
    made.0.push((dir.try_clone()?, name.to_string(), AtFlags::REMOVEDIR));
    Ok(rustix::fs::openat(dir, name, DIR_FLAGS, Mode::empty())?)
}

/// Opens directory `name` in `dir` as part of a session folder's layout: `None` when nothing is there. A symlink (a
/// dangling one included), a file or anything else in its place is `MountRefused`: the folder is never reached through
/// a link, and never adopted from a name that is not a directory.
fn layout_dir(dir: &OwnedFd, name: &str, shown: &str) -> Result<Option<OwnedFd>, Fail> {
    match rustix::fs::openat(dir, name, DIR_FLAGS, Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(Fail(
            "MountRefused",
            match put::kind_at(dir, name) {
                Ok(put::Kind::Symlink) => {
                    format!("{shown} is a symlink: a session's folder is never reached through one")
                }
                Ok(put::Kind::Dir) | Err(_) => format!("{shown} cannot be opened: {e}"),
                Ok(_) => format!("{shown} is not a directory"),
            },
        )),
    }
}

/// Asked about the directory held for a write before anything is written in it: an error is the call's answer.
pub type Gate<'a> = &'a dyn Fn(&OwnedFd) -> Result<(), Fail>;

/// What a `store` says of its file, and what is asked before it.
pub struct Storing<'a> {
    pub size: u64,
    pub judged: Option<Basis>,
    pub cap: u64,
    pub id: &'a str,
    pub gate: Gate<'a>,
}

/// A directory a session mounted.
pub struct Mount {
    pub id: String,
    pub session: String,
    /// The realpath, and the root it lies in.
    pub path: PathBuf,
    pub root: PathBuf,
    pub writable: bool,
    /// Every root as last configured: a `.git` file at the top of one may point into this mount.
    roots: RwLock<Vec<PathBuf>>,
    fd: OwnedFd,
    dev_ino: DevIno,
    uploads: Option<Uploads>,
    /// The path and the root with the host's home written `~`, for the person to read: display only, never read back.
    tilde: Value,
}

/// `p` with the home directory written `~`: `None` when `p` is not the home or under it (or no home is known).
fn tilde_form(p: &Path, home: Option<&Path>) -> Option<String> {
    let home = home?;
    let real = home.canonicalize().ok();
    let rel = [Some(home), real.as_deref()].into_iter().flatten().find_map(|h| p.strip_prefix(h).ok())?;
    let rel = rel.to_str()?;
    Some(if rel.is_empty() { "~".into() } else { format!("~/{rel}") })
}

/// Where a walk to a path's last component ended.
pub struct Walked {
    /// The last component's directory, and the last component; `None` when a directory on the way does not exist.
    pub at: Option<(OwnedFd, String)>,
    /// A directory on the way (the mount included) is the uploads folder, or `attached/`.
    pub in_uploads: bool,
    pub in_attached: bool,
}

const DIR_FLAGS: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY).union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

impl Mount {
    /// Holds `given` (an absolute path) as a mount, refusing what [`mount_refusal`] refuses. With `uploads`, the
    /// session's folder is held too: `create` makes it (refused as `Exists` when it is there already), a remount
    /// requires it (`FolderGone` when it is not) and remakes a missing `attached/` or `agent/`. What the call made is
    /// returned, for the caller to remove if it fails the mount after this.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        id: String,
        session: String,
        given: &str,
        writable: bool,
        uploads: Option<&str>,
        create: bool,
        limits: &Limits,
        others: &[&Path],
    ) -> Result<(Mount, Made), Fail> {
        if given.contains('\0') || !Path::new(given).is_absolute() {
            return fail("BadRequest", "path is an absolute path with no NUL");
        }
        let folder = uploads.map(session_folder).transpose()?;
        if create && folder.is_none() {
            return fail("BadRequest", "create names the folder it makes: give uploads");
        }
        if create && !writable {
            return fail("EROFS", "a read-only mount makes no folder: create is a write");
        }
        let real = match Path::new(given).canonicalize() {
            Ok(p) if p.is_dir() => p,
            _ => return fail("MountRefused", format!("{given} is not an existing directory")),
        };
        if let Some(why) = mount_refusal(&real, limits, others) {
            return fail("MountRefused", why);
        }
        let root = put::root_of(&real, limits.roots).cloned().expect("in a root: checked above");
        let fd = put::open_parent(&real).map_err(|e| Fail("MountRefused", e.to_string()))?;
        let held = dev_ino(&rustix::fs::fstat(&fd).map_err(io_fail)?);
        let tilde = json!({ "path": tilde_form(&real, limits.home), "root": tilde_form(&root, limits.home) });
        let roots = RwLock::new(limits.roots.to_vec());
        let mut m = Mount { id, session, path: real, root, writable, roots, fd, dev_ino: held, uploads: None, tilde };
        let mut made = Made::default();
        if let (Some(u), Some(name)) = (uploads, folder) {
            match m.session_dir(u, name, create, &mut made) {
                Ok(held) => m.uploads = Some(held),
                Err(f) => {
                    made.undo();
                    return Err(f);
                }
            }
        }
        Ok((m, made))
    }

    /// The session's folder `window-ml-files/<name>` and its two folders, made or found, each held by device and inode
    /// (H6): what the walk is held to from this mount on, a remade folder included.
    fn session_dir(&self, u: &str, name: &str, create: bool, made: &mut Made) -> Result<Uploads, Fail> {
        let top = self.top()?;
        let gone = || Fail("FolderGone", format!("{u} is gone: the session needs a new folder (create)"));
        let failed = |what: &str, e: io::Error| Fail("Failed", format!("{what} could not be made: {e}"));
        let sessions = match layout_dir(&top, SESSIONS, SESSIONS)? {
            Some(fd) => fd,
            None if !create => return Err(gone()),
            // Made by another session in the meantime: the sessions folder is shared, so opening it adopts nothing.
            None => match make_dir(&top, SESSIONS, made) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    layout_dir(&top, SESSIONS, SESSIONS)?.ok_or_else(|| failed(SESSIONS, e))?
                }
                r => r.map_err(|e| failed(SESSIONS, e))?,
            },
        };
        let marker = format!("{name}{MARKER_SUFFIX}");
        // A create holds `window-ml-files` locked until it returns, what it made undone on a failure first, so two
        // creates of one name never interleave their markers.
        let _lock = if create { Some(CreateLock::take(&sessions).map_err(|e| failed(SESSIONS, e))?) } else { None };
        let r = self.layout(&sessions, u, name, &marker, create, made);
        if r.is_err() {
            std::mem::take(made).undo();
        }
        r
    }

    /// The rest of [`Self::session_dir`], once `window-ml-files` is open. H19: a create makes the folder under a
    /// temporary name, both its folders in it, writes the marker (a marker there is stale: no folder had the name),
    /// and only then renames the folder into place without replacing. So a folder never stands beside a marker that is
    /// not its own: a remount from a stale marker's session finds no folder (`FolderGone`) until the create's own
    /// marker is there. A crash in between leaves a temporary folder (a `put::TMP_PREFIX` name no session folder
    /// may take), or a marker with no folder, which the next create of that name replaces and a remount reads as gone.
    fn layout(
        &self,
        sessions: &OwnedFd,
        u: &str,
        name: &str,
        marker: &str,
        create: bool,
        made: &mut Made,
    ) -> Result<Uploads, Fail> {
        let gone = || Fail("FolderGone", format!("{u} is gone: the session needs a new folder (create)"));
        let failed = |what: &str, e: io::Error| Fail("Failed", format!("{what} could not be made: {e}"));
        let exists = || Fail("Exists", format!("{u} already exists"));
        let rewritten = || {
            Fail(
                "NameRewritten",
                format!(
                    "{u}: the volume stores or shows the folder's name as other bytes, so it is not a session's folder"
                ),
            )
        };
        // What `made` held before this create's own entries: a read-back that does not match undoes those by the names
        // it found, and leaves the rest (a `window-ml-files` the call made) to the caller's undo.
        let before = made.0.len();
        let (dir, tmp) = if create {
            match put::kind_at(sessions, name) {
                Ok(put::Kind::Absent) => {}
                Ok(_) => return Err(exists()),
                Err(e) => return Err(failed(u, e)),
            }
            let tmp = format!("{}dir-{}", put::TMP_PREFIX, crate::store::random_hex(4));
            (make_dir(sessions, &tmp, made).map_err(|e| failed(u, e))?, Some(tmp))
        } else {
            let dir = layout_dir(sessions, name, u)?.ok_or_else(gone)?;
            // Before the marker is read or written: a folder this volume shows under other bytes is not the one asked
            // for, and nothing is written.
            let held = dev_ino(&rustix::fs::fstat(&dir).map_err(io_fail)?);
            let found = entries(sessions).map_err(io_fail)?;
            if read_back(name, marker, &found, held, None) != ReadBack::Match {
                return Err(rewritten());
            }
            self.own(sessions, marker, u)?;
            (dir, None)
        };
        let mut attached = None;
        let mut subdirs = Vec::new();
        for sub in SESSION_SUBDIRS {
            let shown = format!("{u}/{sub}");
            let fd = match layout_dir(&dir, sub, &shown)? {
                Some(fd) => fd,
                None if !self.writable => {
                    return fail("EROFS", format!("{shown} is missing, and a read-only mount does not remake it"));
                }
                // A create makes both; a remount remakes one the person deleted, empty.
                None => make_dir(&dir, sub, made).map_err(|e| failed(&shown, e))?,
            };
            let id = dev_ino(&rustix::fs::fstat(&fd).map_err(io_fail)?);
            if sub == "attached" {
                attached = Some(id);
            }
            subdirs.push(id);
        }
        if let Some(tmp) = tmp {
            // A marker that cannot be written fails the create, which removes the temporary folder.
            let made_marker = write_marker(sessions, marker, &marker_bytes(&self.session), true)
                .map_err(|e| failed(&format!("{SESSIONS}/{marker}"), e))?;
            made.0.push((sessions.try_clone().map_err(io_fail)?, marker.to_string(), AtFlags::empty()));
            match put::rename_noreplace_dir(sessions, &tmp, name) {
                Ok(()) => made.renamed(&tmp, name),
                Err(Errno::EXIST | Errno::NOTEMPTY) => return Err(exists()),
                Err(e) => return Err(failed(u, e.into())),
            }
            // Still under the lock: the folder and its marker must read back as exactly the bytes asked for. When they
            // do not, what the create made is removed by the names found, and `made` forgets it.
            let folder = dev_ino(&rustix::fs::fstat(&dir).map_err(io_fail)?);
            let found = entries(sessions).map_err(|e| failed(u, e))?;
            let undo = match read_back(name, marker, &found, folder, Some(made_marker)) {
                ReadBack::Match => None,
                ReadBack::Mismatch { folder, marker } => Some((Some(folder), marker)),
                ReadBack::Absent { marker } => Some((None, marker)),
            };
            if let Some((f, m)) = undo {
                undo_found(sessions, f.as_deref(), folder, &subdirs, m.as_deref(), made_marker);
                made.0.truncate(before);
                return Err(rewritten());
            }
        }
        Ok(Uploads {
            rel: u.to_string(),
            sessions: dev_ino(&rustix::fs::fstat(sessions).map_err(io_fail)?),
            dir: dev_ino(&rustix::fs::fstat(&dir).map_err(io_fail)?),
            attached: attached.expect("attached is one of the two"),
        })
    }

    /// H19: a remount goes on only when the folder's marker names this session. A folder with no marker (made before
    /// H19) is adopted once, create-only; when another mount wrote a marker first, it is read again and decided the
    /// same way. Anything else (another session's digest, any other content, a symlink, not a regular file) is
    /// `FolderTaken`, and nothing is written. A read-only mount never writes the marker: it mounts an unadopted folder
    /// without adopting it.
    fn own(&self, sessions: &OwnedFd, marker: &str, u: &str) -> Result<(), Fail> {
        let want = marker_bytes(&self.session);
        let refused = |why: &str| Fail("FolderTaken", format!("{u} belongs to another session: {why}"));
        for _ in 0..2 {
            match read_marker(sessions, marker).map_err(|why| refused(&why))? {
                Some(have) if have == want => return Ok(()),
                Some(_) => return Err(refused("its marker names another session")),
                // A read-only mount writes nothing: it goes on, and the folder stays unadopted for the next rw mount.
                None if !self.writable => return Ok(()),
                None => match write_marker(sessions, marker, &want, false) {
                    Ok(_) => return Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return fail("Failed", format!("{SESSIONS}/{marker} could not be made: {e}")),
                },
            }
        }
        Err(refused("its marker was removed while this mount read it"))
    }

    /// The mount's facts as `mount` answers them.
    pub fn json(&self) -> Value {
        json!({ "id": self.id, "path": self.path, "root": self.root, "mode": self.mode(),
                "uploads": self.uploads.as_ref().map(|u| &u.rel), "tilde": self.tilde })
    }

    fn mode(&self) -> &'static str {
        if self.writable { "rw" } else { "ro" }
    }

    /// H3: the directory the mount's path names now is still the one held. A folder moved away and replaced, or
    /// deleted, refuses every request on the mount.
    pub fn check(&self) -> Result<(), Fail> {
        match rustix::fs::lstat(&self.path) {
            Ok(st) if dev_ino(&st) == self.dev_ino => Ok(()),
            _ => {
                fail("MountReplaced", format!("{} is no longer the folder mounted as {}", self.path.display(), self.id))
            }
        }
    }

    /// The uploads folder's realpath, for mapping `/files` in an argv (H9): `None` when the mount has none. The
    /// folder the name reaches now must still be the one held, as the mount itself must be (H3).
    pub fn uploads_dir(&self) -> Result<Option<PathBuf>, Fail> {
        let Some(u) = &self.uploads else { return Ok(None) };
        let dir = self.path.join(&u.rel);
        let held = |p: &Path, di: DevIno| rustix::fs::lstat(p).is_ok_and(|st| dev_ino(&st) == di);
        if held(&self.path.join(SESSIONS), u.sessions) && held(&dir, u.dir) {
            Ok(Some(dir))
        } else {
            fail("MountReplaced", format!("{} is no longer the uploads folder of {}", dir.display(), self.id))
        }
    }

    /// Whether `path` (absolute, as the host resolved it) is this mount's `attached/` or lies beneath it: by name, and
    /// by the device and inode of each of its existing ancestors, so another name for the folder (a bind mount, a
    /// path the realpath did not fold) is caught too.
    pub fn holds_in_attached(&self, path: &Path) -> bool {
        let Some(u) = &self.uploads else { return false };
        if path.starts_with(self.path.join(&u.rel).join("attached")) {
            return true;
        }
        path.ancestors().any(|a| rustix::fs::lstat(a).is_ok_and(|st| dev_ino(&st) == u.attached))
    }

    /// Whether this mount's `attached/` lies strictly beneath `path`: a recursive write there (`rm -r`, `cp -R x dir`)
    /// can change it without naming it.
    pub fn attached_beneath(&self, path: &Path) -> bool {
        let Some(u) = &self.uploads else { return false };
        let attached = self.path.join(&u.rel).join("attached");
        attached != path && attached.starts_with(path)
    }

    /// A fresh descriptor of the mount's directory.
    fn top(&self) -> Result<OwnedFd, Fail> {
        rustix::fs::openat(&self.fd, ".", DIR_FLAGS, Mode::empty()).map_err(io_fail)
    }

    /// Opens a directory of the mount by walking `parts` (every one a directory).
    fn open_dir(&self, parts: &[&str]) -> Result<OwnedFd, Fail> {
        let mut cur = self.top()?;
        for (i, p) in parts.iter().enumerate() {
            cur = self
                .step(&cur, p, &parts[..=i])?
                .ok_or_else(|| Fail("NotFound", format!("{} does not exist", parts[..=i].join("/"))))?;
        }
        Ok(cur)
    }

    /// Opens directory `name` in `dir`, never through a symlink: `None` when it does not exist.
    fn step(&self, dir: &OwnedFd, name: &str, so_far: &[&str]) -> Result<Option<OwnedFd>, Fail> {
        match rustix::fs::openat(dir, name, DIR_FLAGS, Mode::empty()) {
            Ok(fd) => Ok(Some(fd)),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(e) => {
                let shown = so_far.join("/");
                match put::kind_at(dir, name) {
                    Ok(put::Kind::Symlink) => {
                        fail("IsSymlink", format!("{shown} is a symlink: a path through a symlink is refused"))
                    }
                    Ok(put::Kind::File(_) | put::Kind::Other) => {
                        fail("NotADirectory", format!("{shown} is not a directory"))
                    }
                    _ => Err(io_fail(e)),
                }
            }
        }
    }

    fn mark(&self, fd: &OwnedFd, w: &mut Walked) -> Result<(), Fail> {
        if let Some(u) = &self.uploads {
            let di = dev_ino(&rustix::fs::fstat(fd).map_err(io_fail)?);
            w.in_uploads |= di == u.dir;
            w.in_attached |= di == u.attached;
        }
        Ok(())
    }

    /// H4: walks to the last component of `parts` from the held descriptor, marking the uploads folder and
    /// `attached/` by device and inode as it passes them.
    pub fn walk(&self, parts: &[&str]) -> Result<Walked, Fail> {
        let (last, dirs) = parts.split_last().expect("a path names a file");
        let mut w = Walked { at: None, in_uploads: false, in_attached: false };
        let mut cur = self.top()?;
        self.mark(&cur, &mut w)?;
        for (i, p) in dirs.iter().enumerate() {
            match self.step(&cur, p, &parts[..=i])? {
                Some(fd) => cur = fd,
                None => return Ok(w),
            }
            self.mark(&cur, &mut w)?;
        }
        w.at = Some((cur, last.to_string()));
        Ok(w)
    }

    /// The path relative to the mount's root, as `put` reports one.
    fn root_rel(&self, rel: &str) -> String {
        let base = self.path.strip_prefix(&self.root).unwrap_or(Path::new(""));
        base.join(rel).to_string_lossy().into_owned()
    }

    /// The roots of a new configuration, for a mount that stays through it.
    pub fn set_roots(&self, roots: &[PathBuf]) {
        *self.roots.write().unwrap() = roots.to_vec();
    }

    /// A name no write may touch: a protected name of the root or of a directory a root's `.git` file points at (as
    /// `put` refuses) or anything with a `.git` component, compared case-insensitively (a write under `.git/hooks`
    /// would run as code).
    pub fn protected(&self, rel: &str) -> bool {
        let r = self.root_rel(rel);
        put::is_protected(&r)
            || r.split('/').any(|c| c.eq_ignore_ascii_case(".git"))
            || kept::is_pointed_name(&self.path.join(rel), &self.roots.read().unwrap())
    }

    fn require_writable(&self) -> Result<(), Fail> {
        if self.writable { Ok(()) } else { fail("EROFS", format!("{} is mounted read-only", self.id)) }
    }

    // --- stat ---

    /// The facts of `rel` (H7) and its basis; reads no bytes into the answer.
    pub fn stat(&self, rel: &str, git: &Git) -> Result<Value, Fail> {
        let parts = rel_parts(rel, true)?;
        let full = self.path.join(rel);
        let mut v = json!({ "mount": self.id, "path": rel, "inMount": true, "mode": self.mode(),
                            "secret": facts::looks_secret(&full), "protected": self.protected(rel),
                            "kind": null, "exists": false, "inUploads": false, "inAttached": false,
                            "ignored": null, "gitUndoable": false, "hardLinked": false, "basis": null });
        let repo = gitconfig::inspect(full.parent().unwrap_or(&self.path));
        let repo_rel = repo.as_ref().and_then(|r| full.strip_prefix(&r.root).ok()).map(|p| p.to_string_lossy());
        v["ignored"] = match (&repo, &repo_rel) {
            // Unknown, as `gitUndoable` is, when the repository's config runs code: no query of the host's reads it.
            (Some(r), _) if r.runs_code => Value::Null,
            (Some(r), Some(rr)) if !rr.is_empty() => json!(git.ignored(r, rr)),
            _ => json!(false),
        };
        if parts.is_empty() {
            let mut w = Walked { at: None, in_uploads: false, in_attached: false };
            self.mark(&self.top()?, &mut w)?;
            v["kind"] = json!("dir");
            v["exists"] = json!(true);
            v["inUploads"] = json!(w.in_uploads);
            v["inAttached"] = json!(w.in_attached);
            return Ok(v);
        }
        let w = self.walk(&parts)?;
        v["inUploads"] = json!(w.in_uploads);
        v["inAttached"] = json!(w.in_attached);
        let Some((dir, name)) = w.at else { return Ok(v) };
        let st = match rustix::fs::statat(&dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => return Ok(v),
            Err(e) => return Err(io_fail(e)),
            Ok(st) => st,
        };
        v["exists"] = json!(true);
        let kind = FileType::from_raw_mode(st.st_mode);
        v["kind"] = json!(match kind {
            FileType::RegularFile => "file",
            FileType::Directory => "dir",
            FileType::Symlink => "symlink",
            _ => "other",
        });
        if kind == FileType::Directory
            && let Some(u) = &self.uploads
        {
            v["inUploads"] = json!(w.in_uploads || dev_ino(&st) == u.dir);
            v["inAttached"] = json!(w.in_attached || dev_ino(&st) == u.attached);
        }
        if kind != FileType::RegularFile {
            return Ok(v);
        }
        let Some((file, st)) = open_file(&dir, &name)? else { return changed(rel) };
        v["hardLinked"] = json!(st.st_nlink > 1);
        let basis = Basis::of(&file, &st).map_err(io_fail)?;
        v["gitUndoable"] = match (&repo, &repo_rel) {
            (Some(r), Some(rr)) => json!(git.undoable(r, rr, basis.size, &mut ReadAt::new(&file))),
            _ => json!(false),
        };
        v["basis"] = basis.json();
        Ok(v)
    }

    // --- list ---

    /// One page of a directory's entries, sorted by name; a symlink is listed as one, never followed.
    pub fn list(&self, rel: &str, offset: usize, limit: usize) -> Result<Value, Fail> {
        let parts = rel_parts(rel, true)?;
        let dir = self.open_dir(&parts)?;
        let mut names: Vec<std::ffi::OsString> = Vec::new();
        for e in rustix::fs::Dir::read_from(&dir).map_err(io_fail)? {
            let e = e.map_err(io_fail)?;
            let n = e.file_name().to_bytes();
            if n != b"." && n != b".." {
                names.push(std::ffi::OsStr::from_bytes(n).to_os_string());
            }
        }
        names.sort();
        let total = names.len();
        let limit = limit.clamp(1, MAX_LIST);
        let entries: Vec<Value> = names
            .iter()
            .skip(offset)
            .take(limit)
            .map(|n| {
                let st = rustix::fs::statat(&dir, n.as_os_str(), AtFlags::SYMLINK_NOFOLLOW).ok();
                let kind = st.as_ref().map(|s| match FileType::from_raw_mode(s.st_mode) {
                    FileType::RegularFile => "file",
                    FileType::Directory => "dir",
                    FileType::Symlink => "symlink",
                    _ => "other",
                });
                let mut e = json!({ "name": n.to_string_lossy(), "kind": kind,
                                    "size": st.as_ref().map(|s| s.st_size as u64),
                                    "mtimeNs": st.as_ref().map(|s| mtime_ns(s).to_string()) });
                if n.to_str().is_none() {
                    e["lossy"] = json!(true);
                }
                e
            })
            .collect();
        Ok(json!({ "mount": self.id, "path": rel, "entries": entries, "total": total,
                   "more": offset.saturating_add(limit) < total }))
    }

    // --- listing (H14) ---

    /// The session's folder opened from the held mount, each step checked against the device and inode `mount` held:
    /// `FolderGone` when a step is missing or is no longer the folder held.
    fn open_uploads(&self) -> Result<OwnedFd, Fail> {
        let Some(u) = &self.uploads else { return fail("BadRequest", format!("mount {:?} has no uploads", self.id)) };
        let name = session_folder(&u.rel)?;
        let gone = || Fail("FolderGone", format!("{} is no longer the session's folder of {}", u.rel, self.id));
        let held = |fd: &OwnedFd, di: DevIno| rustix::fs::fstat(fd).is_ok_and(|st| dev_ino(&st) == di);
        let top = self.top()?;
        let sessions = self.step(&top, SESSIONS, &[SESSIONS]).ok().flatten().filter(|fd| held(fd, u.sessions));
        let sessions = sessions.ok_or_else(gone)?;
        let dir = self.step(&sessions, name, &[SESSIONS, name]).ok().flatten().filter(|fd| held(fd, u.dir));
        dir.ok_or_else(gone)
    }

    /// H14: every entry under the session's folder, for `done` and `mount`'s answer; `{ error: { code, message } }`
    /// when the folder cannot be opened. Bounded by [`walk::WALK_CAP`] entries looked at and [`LISTING_BYTES`] of
    /// encoded entries.
    pub fn listing(&self) -> Value {
        self.listing_within(walk::WALK_CAP, LISTING_BYTES)
            .unwrap_or_else(|Fail(code, message)| json!({ "error": { "code": code, "message": message } }))
    }

    /// [`Mount::listing`] with its two bounds given. Depth first, each directory's names in byte order, so two walks of
    /// an unchanged folder answer the same bytes. Nothing is followed: a directory is opened by `openat` with
    /// `O_NOFOLLOW` from its parent's descriptor and must still be the one `lstat` saw. Not descended: `.git` (listed
    /// once as a "dir"), a directory whose name is not UTF-8 (`lossy`), and one that cannot be opened or read
    /// (`unreadable`). An entry gone between the read and its `lstat` is left out.
    pub(crate) fn listing_within(&self, cap: usize, bytes: usize) -> Result<Value, Fail> {
        struct Frame {
            fd: OwnedFd,
            prefix: String,
            names: Vec<std::ffi::OsString>,
            next: usize,
        }
        /// A directory's names, sorted by bytes; `None` when it cannot be read.
        fn names_of(fd: &OwnedFd) -> Option<Vec<std::ffi::OsString>> {
            let mut names = Vec::new();
            for e in rustix::fs::Dir::read_from(fd).ok()? {
                let e = e.ok()?;
                let n = e.file_name().to_bytes();
                if n != b"." && n != b".." {
                    names.push(std::ffi::OsStr::from_bytes(n).to_os_string());
                }
            }
            names.sort();
            Some(names)
        }
        let root = self.open_uploads()?;
        let names = names_of(&root).ok_or_else(|| Fail("FolderGone", format!("{} cannot be read", self.id)))?;
        let mut stack = vec![Frame { fd: root, prefix: String::new(), names, next: 0 }];
        let (mut entries, mut used, mut looked) = (Vec::new(), 0usize, 0usize);
        let mut truncated_by: Option<&str> = None;
        while let Some(f) = stack.last_mut() {
            let Some(n) = f.names.get(f.next).cloned() else {
                stack.pop();
                continue;
            };
            f.next += 1;
            if looked == cap {
                truncated_by = Some("entries");
                break;
            }
            looked += 1;
            let Ok(st) = rustix::fs::statat(&f.fd, n.as_os_str(), AtFlags::SYMLINK_NOFOLLOW) else { continue };
            let kind = match FileType::from_raw_mode(st.st_mode) {
                FileType::RegularFile => "file",
                FileType::Directory => "dir",
                FileType::Symlink => "symlink",
                _ => "other",
            };
            let path = format!("{}{}", f.prefix, n.to_string_lossy());
            let (dev, ino) = dev_ino(&st);
            let mut e = json!({ "path": path, "kind": kind, "size": st.st_size as u64,
                                "mtimeNs": mtime_ns(&st).to_string(), "dev": dev.to_string(), "ino": ino.to_string() });
            let lossy = n.to_str().is_none();
            if lossy {
                e["lossy"] = json!(true);
            }
            let mut below = None;
            if kind == "dir" && !lossy && n.as_bytes() != b".git" {
                match open_dir_at(&f.fd, n.as_os_str(), (dev, ino))
                    .and_then(|fd| names_of(&fd).map(|names| (fd, names)))
                {
                    Some(d) => below = Some(d),
                    None => e["unreadable"] = json!(true),
                }
            }
            // The entry's encoded size, and one comma.
            let size = serde_json::to_vec(&e).map_or(usize::MAX, |v| v.len()).saturating_add(1);
            if used.saturating_add(size) > bytes {
                truncated_by = Some("bytes");
                break;
            }
            used += size;
            entries.push(e);
            if let Some((fd, names)) = below {
                stack.push(Frame { fd, prefix: format!("{path}/"), names, next: 0 });
            }
        }
        let mut v = json!({ "entries": entries, "truncated": truncated_by.is_some() });
        if let Some(by) = truncated_by {
            v["truncatedBy"] = json!(by);
        }
        Ok(v)
    }

    // --- fetch ---

    /// One chunk of a file, after its basis is compared with the one judged (H8) and its size with the cap (H5).
    pub fn fetch(
        &self,
        rel: &str,
        judged: Option<&Basis>,
        offset: u64,
        length: u64,
        cap: u64,
    ) -> Result<Value, Refusal> {
        let parts = rel_parts(rel, false)?;
        let Some((dir, name)) = self.walk(&parts)?.at else { return Ok(changed(rel)?) };
        let Some((file, st)) = open_file(&dir, &name)? else {
            put::kind_refusal(&put::kind_at(&dir, &name).map_err(io_fail)?, rel)?;
            return Ok(changed(rel)?);
        };
        let size = st.st_size as u64;
        if size > cap {
            return Err(Refusal::TooBig {
                message: format!("{rel} is {size} bytes, over the cap of {cap}"),
                size,
                cap,
            });
        }
        let now = Basis::of(&file, &st).map_err(io_fail)?;
        if judged != Some(&now) {
            return Ok(changed(rel)?);
        }
        let len = length.min(MAX_CHUNK).min(size.saturating_sub(offset));
        let mut buf = vec![0u8; len as usize];
        file.read_exact_at(&mut buf, offset).map_err(|_| Fail("ChangedSinceJudged", format!("{rel} shrank")))?;
        Ok(json!({ "mount": self.id, "path": rel, "offset": offset, "size": size,
                   "eof": offset + len >= size,
                   "data": { "$bytes": base64::engine::general_purpose::STANDARD.encode(&buf) } }))
    }

    // --- store, remove, rename ---

    /// H5, H6, H8: checks a whole-file write of `size` bytes to `rel` and holds its directory; writes nothing. The
    /// bytes arrive through `write` and land at `commit`, which compares the basis again. `gate` is asked about the
    /// directory held for it, as in `remove` and `rename`.
    pub fn store(&self, rel: &str, ask: Storing, attach: bool) -> Result<Stored, Refusal> {
        self.require_writable()?;
        let parts = rel_parts(rel, false)?;
        if attach {
            return self.store_attached(rel, &parts, ask);
        }
        let Storing { size, judged, cap, id, gate } = ask;
        let w = self.walk(&parts)?;
        if w.in_attached {
            return Err(Fail("InAttached", format!("{rel} is in attached/, the uploads as they were given")).into());
        }
        if self.protected(rel) {
            return Err(Fail("Protected", format!("{rel} is a protected name, which no write may touch")).into());
        }
        let Some((dir, name)) = w.at else {
            return Err(Fail("NoParent", format!("{rel}'s directory does not exist")).into());
        };
        gate(&dir)?;
        // After the hard refusals, so a write no size could make allowed says why.
        if size > cap {
            return Err(Refusal::TooBig { message: format!("{size} bytes is over the cap of {cap}"), size, cap });
        }
        let kind = put::kind_at(&dir, &name).map_err(io_fail)?;
        put::kind_refusal(&kind, rel)?;
        let mode = match (kind, &judged) {
            (put::Kind::Absent, None) => put::committed_mode(),
            (put::Kind::File(_), Some(b)) => {
                let Some((file, st)) = open_file(&dir, &name)? else { return Ok(changed(rel)?) };
                if st.st_nlink > 1 {
                    return Err(
                        Fail("HardLinked", format!("{rel} has another name: a write would change it too")).into()
                    );
                }
                if Basis::of(&file, &st).map_err(io_fail)? != *b {
                    return Ok(changed(rel)?);
                }
                Mode::from_raw_mode((st.st_mode & 0o777) as _)
            }
            _ => return Ok(changed(rel)?),
        };
        let full = self.path.join(rel);
        let staged = Staged::new(dir, &name, id, size, full, self.root.clone(), self.root_rel(rel));
        Ok(Stored { staged, mount: self.id.clone(), session: self.session.clone(), judged, mode, cap, rel: rel.into() })
    }

    /// H6's attach store: the one write into `attached/`. The target is exactly `<uploads>/attached/<handle>/<name>`,
    /// `attached/` by its name and by the device and inode `mount` held, `<handle>` and `<name>` one component each
    /// with no control character and at most [`MAX_ATTACH_NAME`] bytes; anything else is `BadRequest`. It makes
    /// `<handle>/` when it is missing (0777 less the umask) and writes `<name>` create-only: `Exists` when something is
    /// there, never a replace. Whether to attach at all is the worker's; the host cannot tell who asked.
    fn store_attached(&self, rel: &str, parts: &[&str], ask: Storing) -> Result<Stored, Refusal> {
        let Storing { size, judged, cap, id, gate } = ask;
        let shape = || {
            Fail(
                "BadRequest",
                format!("an attach store's path is <the session's folder>/attached/<handle>/<name>, not {rel}"),
            )
        };
        let Some(u) = &self.uploads else { return Err(shape().into()) };
        let folder = rel_parts(&u.rel, false)?;
        let n = folder.len();
        let [handle, name] = match parts.strip_prefix(folder.as_slice()) {
            Some(["attached", handle, name]) => [*handle, *name],
            _ => return Err(shape().into()),
        };
        for c in [handle, name] {
            if c.len() > MAX_ATTACH_NAME {
                return Err(Fail("BadRequest", format!("an attached name is at most {MAX_ATTACH_NAME} bytes")).into());
            }
            if c.chars().any(char::is_control) {
                return Err(Fail("BadRequest", "an attached name has no control character".to_string()).into());
            }
        }
        if judged.is_some() {
            return Err(Fail("BadRequest", format!("{rel}: an attach store creates, so it takes no basis")).into());
        }
        if size > cap {
            return Err(Refusal::TooBig { message: format!("{size} bytes is over the cap of {cap}"), size, cap });
        }
        let attached = self.open_dir(&parts[..=n])?;
        if dev_ino(&rustix::fs::fstat(&attached).map_err(io_fail)?) != u.attached {
            return Err(Fail(
                "MountReplaced",
                format!("{} is no longer the attached/ of {}", parts[..=n].join("/"), self.id),
            )
            .into());
        }
        gate(&attached)?;
        let dir = match self.step(&attached, handle, &parts[..=n + 1])? {
            Some(d) => d,
            None => {
                match rustix::fs::mkdirat(&attached, handle, HANDLE_MODE) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => return Err(io_fail(e).into()),
                }
                self.step(&attached, handle, &parts[..=n + 1])?
                    .ok_or_else(|| Fail("Failed", format!("{} could not be made", parts[..=n + 1].join("/"))))?
            }
        };
        match put::kind_at(&dir, name).map_err(io_fail)? {
            put::Kind::Absent => {}
            _ => {
                return Err(
                    Fail("Exists", format!("{rel} is there already: an attached file is never replaced")).into()
                );
            }
        }
        let full = self.path.join(rel);
        let staged = Staged::new(dir, name, id, size, full, self.root.clone(), self.root_rel(rel));
        let mode = put::committed_mode();
        Ok(Stored { staged, mount: self.id.clone(), session: self.session.clone(), judged, mode, cap, rel: rel.into() })
    }

    /// Deletes a regular file whose basis is the one judged. In `attached/` too: the worker asks first (H6).
    pub fn remove(&self, rel: &str, judged: Option<&Basis>, gate: Gate) -> Result<Value, Fail> {
        self.require_writable()?;
        let parts = rel_parts(rel, false)?;
        let w = self.walk(&parts)?;
        if self.protected(rel) {
            return fail("Protected", format!("{rel} is a protected name, which no write may touch"));
        }
        let Some((dir, name)) = w.at else { return changed(rel) };
        gate(&dir)?;
        put::kind_refusal(&put::kind_at(&dir, &name).map_err(io_fail)?, rel)?;
        same_basis(&dir, &name, judged, rel)?;
        rustix::fs::unlinkat(&dir, name.as_str(), AtFlags::empty()).map_err(io_fail)?;
        Ok(json!({ "mount": self.id, "path": rel, "removed": true }))
    }

    /// Renames a regular file to a name that is free, both in this mount and neither in `attached/`. A move across
    /// filesystems fails `EXDEV` and is never made a copy and a delete.
    pub fn rename(&self, from: &str, to: &str, judged: Option<&Basis>, gate: Gate) -> Result<Value, Fail> {
        self.require_writable()?;
        let (fp, tp) = (rel_parts(from, false)?, rel_parts(to, false)?);
        let (fw, tw) = (self.walk(&fp)?, self.walk(&tp)?);
        if fw.in_attached || tw.in_attached {
            return fail("InAttached", "a rename into or out of attached/ is refused: the uploads as they were given");
        }
        if let Some(p) = [from, to].into_iter().find(|r| self.protected(r)) {
            return fail("Protected", format!("{p} is a protected name, which no write may touch"));
        }
        let Some((fdir, fname)) = fw.at else { return changed(from) };
        let Some((tdir, tname)) = tw.at else { return fail("NoParent", format!("{to}'s directory does not exist")) };
        gate(&fdir)?;
        gate(&tdir)?;
        put::kind_refusal(&put::kind_at(&fdir, &fname).map_err(io_fail)?, from)?;
        same_basis(&fdir, &fname, judged, from)?;
        match rename_noreplace_at(&fdir, &fname, &tdir, &tname) {
            Ok(()) => Ok(json!({ "mount": self.id, "from": from, "to": to })),
            Err(rustix::io::Errno::EXIST) => fail("Exists", format!("{to} exists")),
            Err(rustix::io::Errno::XDEV) => fail("EXDEV", format!("{from} and {to} are on different filesystems")),
            Err(e) => Err(io_fail(e)),
        }
    }
}

fn same_basis(dir: &OwnedFd, name: &str, judged: Option<&Basis>, rel: &str) -> Result<(), Fail> {
    let Some((file, st)) = open_file(dir, name)? else { return changed(rel) };
    if judged != Some(&Basis::of(&file, &st).map_err(io_fail)?) {
        return changed(rel);
    }
    Ok(())
}

/// [`put::rename_noreplace`] across two directories.
fn rename_noreplace_at(fd: &OwnedFd, from: &str, td: &OwnedFd, to: &str) -> Result<(), rustix::io::Errno> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    match rustix::fs::renameat_with(fd, from, td, to, rustix::fs::RenameFlags::NOREPLACE) {
        Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOSYS | rustix::io::Errno::NOTSUP) => {}
        other => return other,
    }
    rustix::fs::linkat(fd, from, td, to, AtFlags::empty())?;
    rustix::fs::unlinkat(fd, from, AtFlags::empty())
}

/// A store waiting for its bytes or its commit.
pub struct Stored {
    pub staged: Staged,
    pub mount: String,
    pub session: String,
    judged: Option<Basis>,
    mode: Mode,
    /// The most bytes the store may land, a splice's included.
    cap: u64,
    pub rel: String,
}

impl Stored {
    /// H8's compare and swap: with a judged basis the target must still be that file, alone (one link), and is
    /// replaced keeping its permission bits; without one the name must still be free. The residual: the compare and
    /// the rename are two steps, so a writer that lands between them is lost (FILE_ATTACHMENTS.md, H8).
    pub fn commit(&mut self) -> Result<String, Fail> {
        let (judged, rel) = (self.judged.clone(), self.rel.clone());
        self.staged.finish_as(self.mode, "ChangedSinceJudged", &mut |dir, name| match &judged {
            None => Ok(false),
            Some(b) => match open_file(dir, name)? {
                Some((file, st)) if st.st_nlink == 1 && Basis::of(&file, &st).map_err(io_fail)? == *b => Ok(true),
                _ => changed(&rel),
            },
        })
    }
}

impl Stored {
    /// [`Stored::commit`] with a splice: the target is read ONCE, into memory, through the held parent with no
    /// symlink followed, and compared with the judged basis (identity, size, mtime and the hash of the bytes read);
    /// every part's `take` bytes come from that buffer, so no byte of another file, or of this one after the compare,
    /// can land. The judged basis must carry a hash, which it does at or under [`DIFF_CAP`]. The hex sha256 and the size
    /// of the bytes that landed. The residual of [`Stored::commit`] stands: the compare and the rename are two steps.
    pub fn commit_spliced(&mut self, splice: &Splice) -> Result<(String, u64), Refusal> {
        let rel = self.rel.clone();
        let Some(judged) = self.judged.clone() else {
            return Err(
                Fail("BadRequest", format!("{rel} is new: a splice restores bytes of the file it replaces")).into()
            );
        };
        let too_big = |size: u64| Refusal::TooBig {
            message: format!("{rel} is {size} bytes, over the {DIFF_CAP} a splice compares"),
            size,
            cap: DIFF_CAP,
        };
        if judged.sha256.is_none() {
            return Err(too_big(judged.size));
        }
        let (dir, name) = self.staged.target_at();
        let Some((file, st)) = open_file(dir, name)? else { return Err(changed::<()>(&rel).unwrap_err().into()) };
        if st.st_nlink > 1 {
            return Err(Fail("HardLinked", format!("{rel} has another name: a write would change it too")).into());
        }
        let size = st.st_size as u64;
        if size > DIFF_CAP {
            return Err(too_big(size));
        }
        let mut current = vec![0u8; size as usize];
        if file.read_exact_at(&mut current, 0).is_err() {
            return Err(changed::<()>(&rel).unwrap_err().into());
        }
        let (dev, ino) = dev_ino(&st);
        let now =
            Basis { dev, ino, size, mtime_ns: mtime_ns(&st), sha256: Some(hex::encode(Sha256::digest(&current))) };
        if now != judged {
            return Err(changed::<()>(&rel).unwrap_err().into());
        }
        if let Some(p) = splice.parts.iter().find(|p| p.from.checked_add(p.take).is_none_or(|e| e > size)) {
            let (from, take) = (p.from, p.take);
            return Err(Fail("BadRequest", format!("a part takes {take} bytes at {from}, past {rel}'s {size}")).into());
        }
        let landed = splice.landed(self.staged.size);
        if landed > self.cap {
            let cap = self.cap;
            return Err(Refusal::TooBig {
                message: format!("{landed} bytes would land, over the cap of {cap}"),
                size: landed,
                cap,
            });
        }
        let sha256 = self.staged.finish_spliced(
            self.mode,
            &current,
            &splice.parts,
            &mut |dir, name| match open_file(dir, name)? {
                Some((file, st)) if st.st_nlink == 1 && Basis::of(&file, &st).map_err(io_fail)? == judged => Ok(true),
                _ => changed(&rel),
            },
        )?;
        Ok((sha256, landed))
    }
}

// --- the splice (window-ml SECRET_HANDLES.md, "A redacted value written back to its own file is restored") ---

/// The most parts one splice may carry.
pub const MAX_PARTS: usize = 4096;

/// A store's commit that restores bytes of the file it replaces: one part per slot, sorted by `at`, none overlapping
/// another and each inside the sent bytes. Whether each lies inside the file is checked at the commit, against the
/// bytes read there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Splice {
    pub parts: Vec<put::Part>,
}

impl Splice {
    /// Reads a commit's `splice` against the store's `sent` size; absent or null is `None`.
    pub fn parse(v: Option<&Value>, sent: u64) -> Result<Option<Splice>, Fail> {
        let bad = |m: &str| Fail("BadRequest", format!("splice is {{ parts: [{{ at, drop, from, take }}] }}: {m}"));
        let o = match v {
            None | Some(Value::Null) => return Ok(None),
            Some(Value::Object(o)) => o,
            Some(_) => return Err(bad("it is not an object")),
        };
        let Some(Value::Array(list)) = o.get("parts") else { return Err(bad("parts is a list")) };
        if list.len() > MAX_PARTS {
            return Err(bad(&format!("there are at most {MAX_PARTS} parts")));
        }
        let mut parts = Vec::with_capacity(list.len());
        let mut end = 0;
        for p in list {
            let u =
                |k: &str| p.get(k).and_then(Value::as_u64).ok_or_else(|| bad("each field is a non-negative integer"));
            let part = put::Part { at: u("at")?, drop: u("drop")?, from: u("from")?, take: u("take")? };
            if part.at < end {
                return Err(bad("the parts are sorted by at and do not overlap"));
            }
            end = part
                .at
                .checked_add(part.drop)
                .filter(|e| *e <= sent)
                .ok_or_else(|| bad("a part lies past the sent bytes"))?;
            parts.push(part);
        }
        Ok(Some(Splice { parts }))
    }

    /// The size of the bytes that land: the sent size less every part's `drop`, plus every part's `take`.
    pub fn landed(&self, sent: u64) -> u64 {
        let (dropped, taken) = self.parts.iter().fold((0u64, 0u64), |(d, t), p| (d + p.drop, t.saturating_add(p.take)));
        (sent - dropped).saturating_add(taken)
    }
}

// --- the basis ---

/// What a judgment was made on: a file's identity, size and modification time, and its sha256 at or under the diff
/// cap (FILE_ATTACHMENTS.md, H7 and H8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Basis {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i64,
    pub sha256: Option<String>,
}

#[allow(clippy::unnecessary_cast)]
fn mtime_ns(st: &Stat) -> i64 {
    (st.st_mtime as i64).saturating_mul(1_000_000_000).saturating_add(st.st_mtime_nsec as i64)
}

impl Basis {
    /// The basis of an open regular file, from its `fstat`, hashing it from the start when it is at or under the cap.
    pub fn of(file: &File, st: &Stat) -> io::Result<Basis> {
        let size = st.st_size as u64;
        let sha256 = if size <= DIFF_CAP {
            let mut h = Sha256::new();
            let (mut r, mut buf) = (ReadAt::new(file).take(DIFF_CAP + 1), vec![0u8; 64 * 1024]);
            loop {
                match r.read(&mut buf)? {
                    0 => break,
                    n => h.update(&buf[..n]),
                }
            }
            Some(hex::encode(h.finalize()))
        } else {
            None
        };
        let (dev, ino) = dev_ino(st);
        Ok(Basis { dev, ino, size, mtime_ns: mtime_ns(st), sha256 })
    }

    /// The basis as `stat` answers it. Its three 64-bit fields are decimal strings: a JavaScript number keeps an
    /// integer exactly only to 2^53, and the basis has to come back as it was sent.
    pub fn json(&self) -> Value {
        let mut v = json!({ "dev": self.dev.to_string(), "ino": self.ino.to_string(), "size": self.size,
                            "mtimeNs": self.mtime_ns.to_string() });
        if let Some(h) = &self.sha256 {
            v["sha256"] = json!(h);
        }
        v
    }

    /// Reads a basis the worker sends back; absent or null is `None`. A number is taken for a 64-bit field too and
    /// compared as it is, so one that was rounded on the way is another file's basis.
    pub fn parse(v: Option<&Value>) -> Result<Option<Basis>, Fail> {
        let bad = || {
            let shape = "basis is { dev, ino, size, mtimeNs, sha256? } as stat gave it";
            Fail("BadRequest", format!("{shape}: dev, ino and mtimeNs are whole decimal numbers in strings"))
        };
        let o = match v {
            None | Some(Value::Null) => return Ok(None),
            Some(Value::Object(o)) => o,
            Some(_) => return Err(bad()),
        };
        let id = |k: &str| match o.get(k) {
            Some(Value::String(s)) if is_digits(s) => s.parse::<u64>().map_err(|_| bad()),
            v => v.and_then(Value::as_u64).ok_or_else(bad),
        };
        let size = o.get("size").and_then(Value::as_u64).ok_or_else(bad)?;
        let sha256 = match o.get("sha256") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => return Err(bad()),
        };
        let mtime_ns = match o.get("mtimeNs") {
            Some(Value::String(s)) if s != "-0" && is_digits(s.strip_prefix('-').unwrap_or(s)) => {
                s.parse::<i64>().map_err(|_| bad())?
            }
            v => v.and_then(Value::as_i64).ok_or_else(bad)?,
        };
        Ok(Some(Basis { dev: id("dev")?, ino: id("ino")?, size, mtime_ns, sha256 }))
    }
}

/// Whether `s` is a whole number in the one spelling the host gives it: decimal digits and nothing else, no more of
/// them than a 64-bit number has, and no zero before another digit.
fn is_digits(s: &str) -> bool {
    (1..=20).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

/// Opens regular file `name` in `dir` for reading, never through a symlink and never blocking on a FIFO: `None` when
/// it is absent or not a regular file now.
fn open_file(dir: &OwnedFd, name: &str) -> Result<Option<(File, Stat)>, Fail> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = match rustix::fs::openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::LOOP) => return Ok(None),
        Err(e) => return Err(io_fail(e)),
    };
    let st = rustix::fs::fstat(&fd).map_err(io_fail)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Ok(None);
    }
    Ok(Some((File::from(fd), st)))
}

/// Reads a file from the start by position, leaving its offset alone, so one descriptor serves the hash and git.
struct ReadAt<'a> {
    file: &'a File,
    pos: u64,
}

impl<'a> ReadAt<'a> {
    fn new(file: &'a File) -> Self {
        ReadAt { file, pos: 0 }
    }
}

impl Read for ReadAt<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read_at(buf, self.pos)?;
        self.pos += n as u64;
        Ok(n)
    }
}

// --- the exclude line ---

/// The line that keeps the session folders out of git, for a mount at `mount` in the work tree whose top is `top`: the
/// folder's path from the top, anchored, every gitignore metacharacter escaped. `None` when the mount is not under
/// `top`, or a name in the path cannot be written on one line or is not UTF-8.
fn exclude_line(top: &Path, mount: &Path) -> Option<String> {
    let mut line = String::from("/");
    for c in mount.strip_prefix(top).ok()?.components() {
        let name = c.as_os_str().to_str().filter(|n| !n.contains(['\n', '\r']))?;
        for ch in name.chars() {
            if matches!(ch, '\\' | '*' | '?' | '[' | ']' | '!' | '#' | ' ') {
                line.push('\\');
            }
            line.push(ch);
        }
        line.push('/');
    }
    Some(format!("{line}{SESSIONS}/"))
}

/// Writes the exclude line for a mount whose session folder a create just made (FILE_ATTACHMENTS.md, "`.git/info/
/// exclude`"), when the line is absent. Best effort, never a refusal: no repository, a `.git` or gitfile that does not
/// resolve, a symlink anywhere on the way, no `info/` (never created, so a gitfile cannot aim the host at a directory
/// of its choosing), or an exclude that is not a writable regular file all mean no line. The file is the one git
/// reads: the COMMON directory's, for a linked worktree.
pub fn exclude_sessions(mount: &Path) {
    let Some(repo) = gitconfig::inspect(mount) else { return };
    let (Some(common), Some(line)) = (repo.common_dir.as_deref(), exclude_line(&repo.root, mount)) else { return };
    let _ = append_exclude(common, &line);
}

fn append_exclude(common: &Path, line: &str) -> io::Result<()> {
    let common = put::open_parent(common)?;
    let info = rustix::fs::openat(&common, "info", DIR_FLAGS, Mode::empty())?;
    let flags = OFlags::RDWR | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = match rustix::fs::openat(&info, "exclude", flags, Mode::empty()) {
        Err(Errno::NOENT) => {
            rustix::fs::openat(&info, "exclude", flags | OFlags::CREATE | OFlags::EXCL, Mode::from_raw_mode(0o644))?
        }
        r => r?,
    };
    let st = rustix::fs::fstat(&fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_size as u64 > MAX_EXCLUDE {
        return Ok(());
    }
    let mut f = File::from(fd);
    let mut text = Vec::new();
    (&f).take(MAX_EXCLUDE).read_to_end(&mut text)?;
    if text.split(|b| *b == b'\n').any(|l| l.trim_ascii_end() == line.as_bytes()) {
        return Ok(());
    }
    let mut out = Vec::new();
    if !text.is_empty() && !text.ends_with(b"\n") {
        out.push(b'\n');
    }
    out.extend_from_slice(line.as_bytes());
    out.push(b'\n');
    f.write_all(&out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- the path rule ---

    #[test]
    fn a_mount_relative_path_refuses_what_could_leave_or_alias_the_mount() {
        for bad in ["/a", "//srv/x", "a\\b", "C:x", "c:/x", "a//b", "a/./b", "a/../b", "..", "...", "a/", "a\0b"] {
            assert!(rel_parts(bad, true).is_err(), "{bad:?}");
        }
        assert_eq!(rel_parts("a/b.txt", false).unwrap(), ["a", "b.txt"]);
        assert_eq!(rel_parts(".env", false).unwrap(), [".env"]);
        assert!(rel_parts("", false).is_err());
        assert!(rel_parts("", true).unwrap().is_empty());
        assert!(rel_parts(&"a/".repeat(2049), true).is_err());
    }

    // --- what may be mounted ---

    fn limits<'a>(roots: &'a [PathBuf], home: &'a Path) -> Limits<'a> {
        Limits {
            reserved: RESERVED.iter().map(PathBuf::from).collect(),
            home: Some(home),
            forbidden: vec![home.join("Library/Application Support/Google/Chrome")],
            roots,
        }
    }

    #[test]
    fn a_mount_is_refused_at_under_or_above_what_it_must_not_reach() {
        let home = Path::new("/Users/p");
        let roots = [PathBuf::from("/Users/p/git"), PathBuf::from("/tmp"), PathBuf::from("/")];
        let l = limits(&roots, home);
        let refused = |p: &str, others: &[&Path]| mount_refusal(Path::new(p), &l, others);
        for p in ["/tmp", "/tmp/x", "/", "/home", "/home/pyodide/x", "/Users", "/Users/p"] {
            assert!(refused(p, &[]).is_some(), "{p}");
        }
        assert!(refused("/Users/p/Library/Application Support", &[]).is_some(), "above the profile");
        assert!(refused("/Users/p/Library/Application Support/Google/Chrome/Default", &[]).is_some());
        assert!(refused("/Users/p/git/proj", &[]).is_none());
        let other = Path::new("/Users/p/git/proj");
        assert!(refused("/Users/p/git/proj/sub", &[other]).is_some(), "under a mount of this session");
        assert!(refused("/Users/p/git", &[other]).is_some(), "above a mount of this session");
        assert!(refused("/Users/p/git/proj2", &[other]).is_none(), "a sibling by component");
        let only = [PathBuf::from("/Users/p/git")];
        let l2 = limits(&only, home);
        assert!(mount_refusal(Path::new("/Users/p/docs"), &l2, &[]).is_some(), "outside every root");
    }

    // --- the session folder ---

    #[test]
    fn a_create_that_fails_at_any_mkdir_removes_every_directory_it_made_and_nothing_else() {
        // The four directories a create makes, in order: window-ml-files, the session's folder, attached, agent. A
        // failure at each leaves the mount's directory as it was, and another session's folder where it was.
        for other in [false, true] {
            for k in 0..4usize {
                let d = tempfile::tempdir().unwrap();
                let proj = d.path().canonicalize().unwrap();
                if other {
                    std::fs::create_dir_all(proj.join("window-ml-files/other/attached")).unwrap();
                }
                let roots = [proj.clone()];
                let l = Limits { reserved: vec![], home: None, forbidden: vec![], roots: &roots };
                // With window-ml-files already there, the create makes only the last three.
                let at = if other { k.checked_sub(1) } else { Some(k) };
                let Some(at) = at else { continue };
                FAIL_MAKE.with(|f| f.set(Some(at)));
                let given = proj.to_str().unwrap();
                let r = Mount::open("m1".into(), "s".into(), given, true, Some("window-ml-files/s1"), true, &l, &[]);
                FAIL_MAKE.with(|f| f.set(None));
                assert!(r.is_err(), "the hook failed mkdir {k} (other: {other})");
                let left: Vec<_> = walkdir(&proj);
                let want: Vec<String> = if other {
                    vec!["window-ml-files", "window-ml-files/other", "window-ml-files/other/attached"]
                } else {
                    vec![]
                }
                .into_iter()
                .map(String::from)
                .collect();
                assert_eq!(left, want, "mkdir {k} failed (other: {other})");
            }
        }
    }

    #[test]
    fn a_create_refused_after_it_succeeded_removes_its_folder_and_marker_by_their_final_names() {
        // The session refuses a mount after `open` (Busy, an overlap) by undoing what it made: the folder, renamed
        // into place from its temporary name, and its marker must both go, another session's folder staying.
        let d = tempfile::tempdir().unwrap();
        let proj = d.path().canonicalize().unwrap();
        std::fs::create_dir_all(proj.join("window-ml-files/other/attached")).unwrap();
        let roots = [proj.clone()];
        let l = Limits { reserved: vec![], home: None, forbidden: vec![], roots: &roots };
        let given = proj.to_str().unwrap();
        let (_m, made) =
            Mount::open("m1".into(), "s".into(), given, true, Some("window-ml-files/s1"), true, &l, &[]).unwrap();
        assert!(proj.join("window-ml-files/s1/attached").is_dir() && proj.join("window-ml-files/s1.session").is_file());
        made.undo();
        assert_eq!(walkdir(&proj), ["window-ml-files", "window-ml-files/other", "window-ml-files/other/attached"]);
    }

    // --- the read-back of a session folder's name ---

    fn os(n: &str) -> OsString {
        OsString::from(n)
    }

    #[test]
    fn a_read_back_matches_only_the_exact_bytes_of_the_folder_and_its_marker() {
        let (dir, mk, other) = ((1, 10), (1, 11), (1, 12));
        let exact = [(os("n-1"), dir), (os("n-1.session"), mk), (os("x"), other)];
        assert_eq!(read_back("n-1", "n-1.session", &exact, dir, Some(mk)), ReadBack::Match);
        assert_eq!(read_back("n-1", "n-1.session", &exact, dir, None), ReadBack::Match, "a remount checks the folder");
        // The volume shows the folder, or only its marker, under other bytes: the names found are what an undo uses.
        let folder_rewritten = [(os("N-1"), dir), (os("n-1.session"), mk)];
        assert_eq!(
            read_back("n-1", "n-1.session", &folder_rewritten, dir, Some(mk)),
            ReadBack::Mismatch { folder: os("N-1"), marker: Some(os("n-1.session")) }
        );
        assert_eq!(
            read_back("n-1", "n-1.session", &folder_rewritten, dir, None),
            ReadBack::Mismatch { folder: os("N-1"), marker: None },
            "a remount refuses a folder shown under other bytes"
        );
        let marker_rewritten = [(os("n-1"), dir), (os("N-1~1.SES"), mk)];
        assert_eq!(
            read_back("n-1", "n-1.session", &marker_rewritten, dir, Some(mk)),
            ReadBack::Mismatch { folder: os("n-1"), marker: Some(os("N-1~1.SES")) }
        );
        // An entry with the asked bytes that is another file is not the folder.
        let swapped = [(os("n-1"), other), (os("n-1x"), dir), (os("n-1.session"), mk)];
        assert_eq!(
            read_back("n-1", "n-1.session", &swapped, dir, Some(mk)),
            ReadBack::Mismatch { folder: os("n-1x"), marker: Some(os("n-1.session")) }
        );
        // No entry is the folder: the marker's name, when it is found, is still given for the undo.
        assert_eq!(
            read_back("n-1", "n-1.session", &[(os("n-1"), other), (os("m"), mk)], dir, Some(mk)),
            ReadBack::Absent { marker: Some(os("m")) }
        );
        assert_eq!(read_back("n-1", "n-1.session", &[], dir, Some(mk)), ReadBack::Absent { marker: None });
        // A marker missing after a create is no match either.
        assert_eq!(
            read_back("n-1", "n-1.session", &[(os("n-1"), dir)], dir, Some(mk)),
            ReadBack::Mismatch { folder: os("n-1"), marker: None }
        );
        // A second name for the marker (a hard link) beside the exact one still matches.
        let linked = [(os("n-1"), dir), (os("z"), mk), (os("n-1.session"), mk)];
        assert_eq!(read_back("n-1", "n-1.session", &linked, dir, Some(mk)), ReadBack::Match);
    }

    /// A session's folder made as a create makes it, in `sessions`: the folder with its two folders, and the marker.
    fn made_folder(sessions: &Path, name: &str) -> (DevIno, Vec<DevIno>, DevIno) {
        use std::os::unix::fs::MetadataExt;
        let id = |p: &Path| {
            let m = std::fs::symlink_metadata(p).unwrap();
            (m.dev(), m.ino())
        };
        std::fs::create_dir_all(sessions.join(name).join("attached")).unwrap();
        std::fs::create_dir_all(sessions.join(name).join("agent")).unwrap();
        std::fs::write(sessions.join(format!("{name}.session")), b"d\n").unwrap();
        let subs = vec![id(&sessions.join(name).join("attached")), id(&sessions.join(name).join("agent"))];
        (id(&sessions.join(name)), subs, id(&sessions.join(format!("{name}.session"))))
    }

    fn open_sessions(p: &Path) -> OwnedFd {
        rustix::fs::open(p, DIR_FLAGS, Mode::empty()).unwrap()
    }

    #[test]
    fn an_undo_after_a_rewritten_name_removes_what_the_create_made_by_the_names_found() {
        // The volume's rewrite is stood in for by a rename between the create and the read-back: the read-back finds
        // the other names, and the undo removes by them, leaving nothing of the create and another folder as it was.
        let d = tempfile::tempdir().unwrap();
        let sessions = d.path().join("window-ml-files");
        std::fs::create_dir_all(sessions.join("other/attached")).unwrap();
        let (folder, subs, marker) = made_folder(&sessions, "n-1");
        std::fs::rename(sessions.join("n-1"), sessions.join("N-1")).unwrap();
        std::fs::rename(sessions.join("n-1.session"), sessions.join("N-1~1.SES")).unwrap();
        let fd = open_sessions(&sessions);
        let r = read_back("n-1", "n-1.session", &entries(&fd).unwrap(), folder, Some(marker));
        let ReadBack::Mismatch { folder: f, marker: m } = r else { panic!("{r:?}") };
        assert_eq!((f.as_os_str(), m.as_deref()), (OsStr::new("N-1"), Some(OsStr::new("N-1~1.SES"))));
        undo_found(&fd, Some(&f), folder, &subs, m.as_deref(), marker);
        assert_eq!(walkdir(d.path()), ["window-ml-files", "window-ml-files/other", "window-ml-files/other/attached"]);
    }

    #[test]
    fn an_undo_leaves_a_foreign_folder_under_the_found_name_and_a_folder_something_was_put_in() {
        // C1: between the read-back and the undo the found name comes to hold a folder this create did not make, with
        // a file in it; it is left whole. The create's own folder, under a third name, is not the found name: it stays
        // too, since the undo removes only by the names the read-back found.
        let d = tempfile::tempdir().unwrap();
        let sessions = d.path().join("window-ml-files");
        let (folder, subs, marker) = made_folder(&sessions, "n-1");
        std::fs::rename(sessions.join("n-1"), sessions.join("N-1")).unwrap();
        let fd = open_sessions(&sessions);
        let r = read_back("n-1", "n-1.session", &entries(&fd).unwrap(), folder, Some(marker));
        assert_eq!(r, ReadBack::Mismatch { folder: os("N-1"), marker: Some(os("n-1.session")) }, "the create refuses");
        std::fs::rename(sessions.join("N-1"), sessions.join("moved")).unwrap();
        std::fs::create_dir_all(sessions.join("N-1/attached")).unwrap();
        std::fs::write(sessions.join("N-1/kept.txt"), b"kept").unwrap();
        undo_found(&fd, Some(OsStr::new("N-1")), folder, &subs, Some(OsStr::new("n-1.session")), marker);
        assert_eq!(std::fs::read(sessions.join("N-1/kept.txt")).unwrap(), b"kept");
        assert!(sessions.join("N-1/attached").is_dir(), "a foreign attached/ is not the create's");
        assert!(sessions.join("moved/attached").is_dir(), "never recursive, never by another name");
        assert!(!sessions.join("n-1.session").exists(), "the marker was the create's, by device and inode");
        // A create's folder something was put in keeps it, and so stays: rmdir only.
        let d2 = tempfile::tempdir().unwrap();
        let s2 = d2.path().join("window-ml-files");
        let (folder, subs, marker) = made_folder(&s2, "n-2");
        std::fs::write(s2.join("n-2/attached/a.txt"), b"a").unwrap();
        undo_found(&open_sessions(&s2), Some(OsStr::new("n-2")), folder, &subs, None, marker);
        assert_eq!(std::fs::read(s2.join("n-2/attached/a.txt")).unwrap(), b"a");
        assert!(!s2.join("n-2/agent").exists(), "the empty one the create made goes");
        assert!(s2.join("n-2.session").exists(), "no marker name was found, so none is removed");
    }

    #[test]
    fn an_undo_leaves_a_file_the_create_did_not_make_under_the_found_marker_name() {
        // Between the read-back and the undo the marker's found name comes to hold another file: it is not the
        // create's by device and inode, so it stays.
        let d = tempfile::tempdir().unwrap();
        let sessions = d.path().join("window-ml-files");
        let (folder, subs, marker) = made_folder(&sessions, "n-1");
        std::fs::write(sessions.join("n-1.keep"), b"foreign").unwrap();
        std::fs::rename(sessions.join("n-1.keep"), sessions.join("n-1.session")).unwrap();
        undo_found(
            &open_sessions(&sessions),
            Some(OsStr::new("n-1")),
            folder,
            &subs,
            Some(OsStr::new("n-1.session")),
            marker,
        );
        assert_eq!(std::fs::read(sessions.join("n-1.session")).unwrap(), b"foreign");
        assert!(!sessions.join("n-1").exists(), "the create's folder, by device and inode, goes");
    }

    #[test]
    fn an_undo_leaves_an_empty_folder_the_create_did_not_make_inside_its_folder() {
        // Only the two folders the create made are removed from inside it: another empty one stays, and so does the
        // create's folder that holds it.
        let d = tempfile::tempdir().unwrap();
        let sessions = d.path().join("window-ml-files");
        let (folder, subs, marker) = made_folder(&sessions, "n-1");
        std::fs::create_dir(sessions.join("n-1/extra")).unwrap();
        undo_found(&open_sessions(&sessions), Some(OsStr::new("n-1")), folder, &subs, None, marker);
        assert!(sessions.join("n-1/extra").is_dir(), "an empty folder the create did not make");
        assert!(!sessions.join("n-1/agent").exists(), "the empty one the create made goes");
        assert!(!sessions.join("n-1/attached").exists(), "and the other");
    }

    fn walkdir(root: &Path) -> Vec<String> {
        let mut out = Vec::new();
        let mut todo = vec![root.to_path_buf()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                out.push(p.strip_prefix(root).unwrap().to_string_lossy().into_owned());
                if p.is_dir() {
                    todo.push(p);
                }
            }
        }
        out.sort();
        out
    }

    #[test]
    fn the_tilde_form_writes_the_home_as_a_tilde_and_nothing_else() {
        let home = Some(Path::new("/Users/p"));
        assert_eq!(tilde_form(Path::new("/Users/p/git/proj"), home).as_deref(), Some("~/git/proj"));
        assert_eq!(tilde_form(Path::new("/Users/p"), home).as_deref(), Some("~"));
        assert_eq!(tilde_form(Path::new("/Users/pq/x"), home), None, "by component, not by prefix");
        assert_eq!(tilde_form(Path::new("/srv/x"), home), None);
        assert_eq!(tilde_form(Path::new("/Users/p/x"), None), None);
    }

    #[test]
    fn the_exclude_line_is_the_folders_path_from_the_top_with_every_metacharacter_escaped() {
        let top = Path::new("/w");
        assert_eq!(exclude_line(top, Path::new("/w")).as_deref(), Some("/window-ml-files/"));
        assert_eq!(exclude_line(top, Path::new("/w/a/b")).as_deref(), Some("/a/b/window-ml-files/"));
        assert_eq!(
            exclude_line(top, Path::new("/w/a[b]/#c/!d/e f/g*?\\h")).as_deref(),
            Some("/a\\[b\\]/\\#c/\\!d/e\\ f/g\\*\\?\\\\h/window-ml-files/")
        );
        assert_eq!(exclude_line(top, Path::new("/w/a\nb")), None, "a name with a newline gets no line");
        assert_eq!(exclude_line(top, Path::new("/elsewhere")), None);
    }

    // --- the basis ---

    #[test]
    fn a_basis_reads_back_as_it_was_written_and_hashes_only_at_or_under_the_cap() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("s"), "hi").unwrap();
        let f = File::open(d.path().join("s")).unwrap();
        let st = rustix::fs::fstat(&f).unwrap();
        let b = Basis::of(&f, &st).unwrap();
        assert_eq!(b.sha256.as_deref(), Some("8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4"));
        assert_eq!(Basis::parse(Some(&b.json())).unwrap(), Some(b));
        std::fs::write(d.path().join("big"), vec![0u8; DIFF_CAP as usize + 1]).unwrap();
        let f = File::open(d.path().join("big")).unwrap();
        assert_eq!(Basis::of(&f, &rustix::fs::fstat(&f).unwrap()).unwrap().sha256, None);
        assert_eq!(Basis::parse(None).unwrap(), None);
        assert!(Basis::parse(Some(&json!({ "dev": 1 }))).is_err());
    }

    // --- the session folder's listing (H14) ---

    /// A mount of a fresh project with a session's folder made by `create`; the folder's path.
    fn session_mount() -> (tempfile::TempDir, PathBuf, Mount) {
        let d = tempfile::tempdir().unwrap();
        let proj = d.path().canonicalize().unwrap();
        let roots = [proj.clone()];
        let l = Limits { reserved: vec![], home: None, forbidden: vec![], roots: &roots };
        let given = proj.to_str().unwrap();
        let (m, _) =
            Mount::open("m1".into(), "s".into(), given, true, Some("window-ml-files/s1"), true, &l, &[]).unwrap();
        (d, proj.join("window-ml-files/s1"), m)
    }

    fn paths(v: &Value) -> Vec<String> {
        v["entries"].as_array().unwrap().iter().map(|e| e["path"].as_str().unwrap().to_string()).collect()
    }

    fn entry<'a>(v: &'a Value, path: &str) -> &'a Value {
        v["entries"].as_array().unwrap().iter().find(|e| e["path"] == path).unwrap_or_else(|| panic!("{path}: {v}"))
    }

    #[test]
    fn a_listing_is_depth_first_in_byte_order_and_two_walks_answer_the_same_bytes() {
        let (_d, f, m) = session_mount();
        // "B" and "c": on a case-insensitive volume "b" would be "B".
        for p in ["a/z", "a-b", "B", "c", "a/.git/x", ".git/HEAD", "agent/out/r.txt"] {
            std::fs::create_dir_all(f.join(p).parent().unwrap()).unwrap();
            std::fs::write(f.join(p), "x").unwrap();
        }
        let v = m.listing();
        let want = [".git", "B", "a", "a/.git", "a/z", "a-b", "agent", "agent/out", "agent/out/r.txt", "attached", "c"];
        assert_eq!(paths(&v), want, "{v}");
        assert_eq!(v["truncated"], json!(false));
        assert!(v.get("truncatedBy").is_none());
        assert_eq!(entry(&v, ".git")["kind"], json!("dir"), ".git is listed once and not descended");
        assert_eq!(serde_json::to_vec(&v).unwrap(), serde_json::to_vec(&m.listing()).unwrap());
    }

    #[test]
    fn an_entrys_fields_are_its_lstat() {
        let (_d, f, m) = session_mount();
        std::fs::write(f.join("agent/r.txt"), "twelve bytes").unwrap();
        let v = m.listing();
        let e = entry(&v, "agent/r.txt");
        let md = std::fs::symlink_metadata(f.join("agent/r.txt")).unwrap();
        use std::os::unix::fs::MetadataExt;
        let mtime = md.mtime() * 1_000_000_000 + md.mtime_nsec();
        assert_eq!(
            e,
            &json!({ "path": "agent/r.txt", "kind": "file", "size": 12, "mtimeNs": mtime.to_string(),
                    "dev": md.dev().to_string(), "ino": md.ino().to_string() })
        );
    }

    #[test]
    fn a_symlink_and_a_fifo_are_listed_by_kind_and_never_followed() {
        let (d, f, m) = session_mount();
        let outside = d.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "no").unwrap();
        std::os::unix::fs::symlink(&outside, f.join("agent/link")).unwrap();
        std::os::unix::fs::symlink(d.path().join("missing"), f.join("agent/dangling")).unwrap();
        assert!(std::process::Command::new("mkfifo").arg(f.join("agent/pipe")).status().unwrap().success());
        let v = m.listing();
        assert_eq!(paths(&v), ["agent", "agent/dangling", "agent/link", "agent/pipe", "attached"], "{v}");
        assert_eq!(entry(&v, "agent/link")["kind"], json!("symlink"));
        assert_eq!(entry(&v, "agent/dangling")["kind"], json!("symlink"));
        assert_eq!(entry(&v, "agent/pipe")["kind"], json!("other"));
    }

    #[test]
    fn an_unreadable_directory_is_marked_and_not_descended() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, f, m) = session_mount();
        std::fs::create_dir(f.join("agent/shut")).unwrap();
        std::fs::write(f.join("agent/shut/in.txt"), "x").unwrap();
        std::fs::set_permissions(f.join("agent/shut"), std::fs::Permissions::from_mode(0o000)).unwrap();
        let v = m.listing();
        std::fs::set_permissions(f.join("agent/shut"), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(paths(&v), ["agent", "agent/shut", "attached"], "{v}");
        assert_eq!(entry(&v, "agent/shut")["unreadable"], json!(true));
        assert!(entry(&v, "agent").get("unreadable").is_none());
    }

    /// Linux only: macOS refuses a name that is not UTF-8.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_name_that_is_not_utf8_is_listed_lossily_and_not_descended() {
        let (_d, f, m) = session_mount();
        let bad = f.join("agent").join(std::ffi::OsStr::from_bytes(b"x\xff"));
        std::fs::create_dir(&bad).unwrap();
        std::fs::write(bad.join("in.txt"), "x").unwrap();
        let v = m.listing();
        assert_eq!(paths(&v), ["agent", "agent/x\u{fffd}", "attached"], "{v}");
        assert_eq!(entry(&v, "agent/x\u{fffd}")["lossy"], json!(true));
    }

    #[test]
    fn the_entries_bound_counts_entries_looked_at_and_an_exact_fit_is_not_truncated() {
        let (_d, f, m) = session_mount();
        std::fs::write(f.join("agent/a"), "x").unwrap();
        // agent, agent/a, attached: three entries.
        let v = m.listing_within(3, usize::MAX).unwrap();
        assert_eq!((paths(&v).len(), v["truncated"].clone()), (3, json!(false)), "{v}");
        let v = m.listing_within(2, usize::MAX).unwrap();
        assert_eq!(paths(&v), ["agent", "agent/a"]);
        assert_eq!((v["truncated"].clone(), v["truncatedBy"].clone()), (json!(true), json!("entries")));
    }

    #[test]
    fn the_bytes_bound_counts_each_encoded_entry_and_a_comma() {
        let (_d, f, m) = session_mount();
        std::fs::write(f.join("agent/a"), "x").unwrap();
        let all = m.listing();
        let size = |e: &Value| serde_json::to_vec(e).unwrap().len() + 1;
        let two: usize = all["entries"].as_array().unwrap()[..2].iter().map(size).sum();
        let v = m.listing_within(usize::MAX, two).unwrap();
        assert_eq!(paths(&v), ["agent", "agent/a"], "{v}");
        assert_eq!((v["truncated"].clone(), v["truncatedBy"].clone()), (json!(true), json!("bytes")));
        let v = m.listing_within(usize::MAX, two - 1).unwrap();
        assert_eq!(paths(&v), ["agent"]);
    }

    #[test]
    fn at_the_default_bounds_a_large_folder_stops_within_the_byte_bound() {
        let (_d, f, m) = session_mount();
        for i in 0..9000 {
            std::fs::write(f.join(format!("agent/{i:05}.txt")), "").unwrap();
        }
        let v = m.listing();
        assert_eq!((v["truncated"].clone(), v["truncatedBy"].clone()), (json!(true), json!("bytes")));
        let n = v["entries"].as_array().unwrap().len();
        let encoded: usize =
            v["entries"].as_array().unwrap().iter().map(|e| serde_json::to_vec(e).unwrap().len() + 1).sum();
        assert!(encoded <= LISTING_BYTES && n > 6000, "{n} entries, {encoded} bytes");
        assert!(serde_json::to_vec(&v).unwrap().len() < crate::framing::MAX_OUT - 200 * 1024);
    }

    /// The walk's defence against a directory swapped between its `lstat` and its open: the open must land on the
    /// device and inode the `lstat` gave, and never through a link.
    #[test]
    fn a_directory_is_opened_only_when_it_is_the_one_lstat_saw_and_never_through_a_link() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("real")).unwrap();
        std::fs::create_dir(d.path().join("other")).unwrap();
        std::os::unix::fs::symlink(d.path().join("real"), d.path().join("link")).unwrap();
        let parent = rustix::fs::open(d.path(), DIR_FLAGS, Mode::empty()).unwrap();
        let di = |n: &str| dev_ino(&rustix::fs::lstat(d.path().join(n)).unwrap());
        let real = std::ffi::OsStr::new("real");
        assert!(open_dir_at(&parent, real, di("real")).is_some(), "the directory lstat saw");
        assert!(open_dir_at(&parent, real, di("other")).is_none(), "another directory's device and inode");
        let link = std::ffi::OsStr::new("link");
        assert!(open_dir_at(&parent, link, di("real")).is_none(), "a link carrying its target's own device and inode");
    }

    /// The walk's cost, measured by hand: `WMLHOST_LISTING_BENCH=<a project holding window-ml-files/s1> cargo test
    /// --release --lib listing_timing -- --ignored --nocapture`. Prints the time at the default bounds, then unbounded.
    #[test]
    #[ignore]
    fn listing_timing() {
        let proj = PathBuf::from(std::env::var("WMLHOST_LISTING_BENCH").expect("WMLHOST_LISTING_BENCH"));
        let roots = [proj.clone()];
        let l = Limits { reserved: vec![], home: None, forbidden: vec![], roots: &roots };
        let given = proj.to_str().unwrap();
        let (m, _) =
            Mount::open("m1".into(), "s".into(), given, false, Some("window-ml-files/s1"), false, &l, &[]).unwrap();
        for (what, cap, bytes) in [("bounded", walk::WALK_CAP, LISTING_BYTES), ("unbounded", usize::MAX, usize::MAX)] {
            let t = std::time::Instant::now();
            let v = m.listing_within(cap, bytes).unwrap();
            let n = v["entries"].as_array().unwrap().len();
            let size = serde_json::to_vec(&v).unwrap().len();
            println!("{what}: {n} entries, {size} bytes, {:?}, truncatedBy {}", t.elapsed(), v["truncatedBy"]);
        }
    }

    #[test]
    fn a_folder_moved_away_or_replaced_is_folder_gone() {
        let (d, f, m) = session_mount();
        std::fs::rename(&f, d.path().join("away")).unwrap();
        assert_eq!(m.listing()["error"]["code"], json!("FolderGone"));
        std::fs::create_dir(&f).unwrap();
        assert_eq!(
            m.listing()["error"]["code"],
            json!("FolderGone"),
            "a new folder under the name is not the one held"
        );
        std::fs::remove_dir(&f).unwrap();
        std::fs::rename(d.path().join("away"), &f).unwrap();
        assert_eq!(m.listing()["truncated"], json!(false), "the folder held, back in its place");
    }
}
