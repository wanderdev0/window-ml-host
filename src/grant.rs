//! grant.rs — the grant `git-worktree` (docs/PROTOCOL.md, `start`): whether one `git worktree add`, `prune` or `remove`
//! may have what it needs beyond the ordinary sandbox, decided from the disk as it is, and what that is ([`Lift`]).

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io::ErrorKind;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{AtFlags, Mode, OFlags};
use serde_json::{Value, json};

use crate::facts;
use crate::fsx;
use crate::gitconfig;
use crate::gitfacts::Git;
use crate::hide_list::{self, Effect};
use crate::launcher;
use crate::listed;
use crate::mounts::SESSIONS;
use crate::put;

/// The one kind there is, as `hello.grants` lists it and `start.grant.kind` names it.
pub const KIND: &str = "git-worktree";
/// The most directories beside a folder that is removed: on Linux each is bound read-only for the call.
pub const MAX_BESIDE: usize = 1000;
/// The most names looked at in a folder before it is removed.
pub const MAX_IN_FOLDER: usize = 1_000_000;
/// The most names `done.grant.unexpected` lists, and the most bytes they take as JSON.
pub const MAX_UNEXPECTED: usize = 256;
const MAX_UNEXPECTED_BYTES: usize = 128 * 1024;
const MOVED: &str = "a directory the command works in was replaced while it was starting: run the command again";
/// A `gitdir` file holds one path; a longer file is not read.
const MAX_GITDIR: u64 = 8192;

/// What one call may write beyond its temp directory, every path real. Nothing else in any root is writable for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lift {
    /// `git` is the repository's git directory, with `existing` the entries its `worktrees` held; `folder` is the empty
    /// directory the host made, and `entry` the one name git makes in `worktrees`.
    Add { git: PathBuf, existing: Vec<PathBuf>, folder: PathBuf, entry: PathBuf },
    /// Removal only: `folder` and `entry` whole. `beside` are the other directories next to `folder`, and `others` the
    /// other entries next to `entry`: Linux gives the right to remove a directory for all the names in its parent.
    Remove { folder: PathBuf, beside: Vec<PathBuf>, entry: PathBuf, others: Vec<PathBuf> },
    /// Removal only: what is in `worktrees`.
    Prune { worktrees: PathBuf },
}

/// Which directory a path led to: its device and inode.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Same {
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
}

impl Same {
    fn of(path: PathBuf, fd: &OwnedFd) -> std::io::Result<Same> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::File::from(fd.try_clone()?).metadata()?;
        Ok(Same { path, dev: m.dev(), ino: m.ino() })
    }

    pub fn id(&self) -> fsx::DirId {
        (self.dev, self.ino)
    }

    /// The directory itself, opened through no symlink; an error when the path leads to another one by now.
    pub fn open(&self) -> std::io::Result<OwnedFd> {
        let fd = fsx::open_dir_no_links(&self.path)?;
        if Same::of(self.path.clone(), &fd)? != *self {
            return Err(std::io::Error::other("another directory is there now"));
        }
        Ok(fd)
    }
}

/// A directory that was checked, held open from then on: what the host makes and removes in it goes through the
/// descriptor, and its inode number names no other directory meanwhile.
#[derive(Debug, Clone)]
pub struct Held {
    pub same: Same,
    fd: Arc<OwnedFd>,
}

impl PartialEq for Held {
    fn eq(&self, o: &Held) -> bool {
        self.same == o.same
    }
}
impl Eq for Held {}

impl Held {
    pub fn open(path: &Path) -> std::io::Result<Held> {
        let fd = fsx::open_dir_no_links(path)?;
        Ok(Held { same: Same::of(path.to_path_buf(), &fd)?, fd: Arc::new(fd) })
    }

    /// The directory `name` in this one, itself.
    fn at(&self, name: &OsStr) -> std::io::Result<Held> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rustix::fs::openat(&*self.fd, name, flags, Mode::empty())?;
        Ok(Held { same: Same::of(self.same.path.join(name), &fd)?, fd: Arc::new(fd) })
    }

    /// Makes the directory `name` in this one.
    pub fn make(&self, name: &OsStr) -> std::io::Result<Held> {
        rustix::fs::mkdirat(&*self.fd, name, Mode::from_raw_mode(0o777))?;
        self.at(name)
    }

    /// Removes `child`, made here, if it is still the one in its place and empty.
    fn unmake(&self, child: &Held) {
        let name = child.same.path.file_name().unwrap_or_default();
        if self.at(name).is_ok_and(|c| c == *child) {
            let _ = rustix::fs::unlinkat(&*self.fd, name, AtFlags::REMOVEDIR);
        }
    }

    /// Removes the directory `name` in this one with what is in it. git's entry is a few levels deep.
    fn unmake_all(&self, name: &OsStr) {
        if self.at(name).is_ok_and(|c| clear(&c.fd, 16).is_ok()) {
            let _ = rustix::fs::unlinkat(&*self.fd, name, AtFlags::REMOVEDIR);
        }
    }
}

/// Removes everything in `dir`, through descriptors only: no symlink is followed.
fn clear(dir: &OwnedFd, depth: usize) -> std::io::Result<()> {
    for e in rustix::fs::Dir::read_from(dir)?.filter_map(Result::ok) {
        let name = e.file_name();
        if matches!(name.to_bytes(), b"." | b"..") || rustix::fs::unlinkat(dir, name, AtFlags::empty()).is_ok() {
            continue;
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let sub = rustix::fs::openat(dir, name, flags, Mode::empty())?;
        if depth > 0 {
            clear(&sub, depth - 1)?;
        }
        rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR)?;
    }
    Ok(())
}

/// What the shim in a Linux sandbox compares before the program runs: the directories the call was checked against, and
/// those that are to be read-only there.
#[derive(Debug, Clone, Default)]
pub struct Checks {
    pub same: Vec<Same>,
    pub read_only: Vec<Same>,
}

/// Which directory each of `paths` is now.
fn sames(paths: &[PathBuf]) -> Result<Vec<Same>, String> {
    let same = |p: &PathBuf| Same::of(p.clone(), &fsx::open_dir_no_links(p)?);
    paths.iter().map(same).collect::<std::io::Result<_>>().map_err(|_| MOVED.to_string())
}

/// Whether every path still leads to the directory that was checked.
pub fn unmoved(held: &[Held]) -> Result<(), String> {
    match held.iter().all(|h| h.same.open().is_ok()) {
        true => Ok(()),
        false => Err(MOVED.into()),
    }
}

/// The command of a call that asks for the grant, as argv names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Add(String),
    Prune,
    Remove(String),
}

/// Reads argv after the program: one `--no-pager` at most, then one of the three commands in the one form each has.
pub fn command(argv: &[String]) -> Option<Command> {
    let mut words: Vec<&str> = argv.iter().skip(1).map(String::as_str).collect();
    if words.first() == Some(&"--no-pager") {
        words.remove(0);
    }
    // An operand that starts with `-` would be read as an option.
    let operand = |w: &str| !w.is_empty() && !w.starts_with('-');
    match words.strip_prefix(&["worktree"])? {
        ["prune"] => Some(Command::Prune),
        ["remove", path] if operand(path) => Some(Command::Remove(path.to_string())),
        ["add", rest @ ..] => {
            let (no_track, rest) = match rest {
                ["--no-track", rest @ ..] => (true, rest),
                _ => (false, rest),
            };
            let (branch, rest) = match rest {
                ["-b", b, rest @ ..] if operand(b) => (true, rest),
                _ => (false, rest),
            };
            match rest {
                [path] if operand(path) => Some(Command::Add(path.to_string())),
                // A branch made from a remote's one tracks it unless told not to, which writes the configuration.
                [path, commit] if operand(path) && operand(commit) && (!branch || no_track) => {
                    Some(Command::Add(path.to_string()))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// What the decision reads of a call.
#[derive(Debug, Clone)]
pub struct Ask {
    pub argv: Vec<String>,
    /// The file that runs, by its real path.
    pub program: PathBuf,
    pub cwd: PathBuf,
    pub roots: Vec<PathBuf>,
    /// The session's program directories, where the host finds its own git.
    pub path: Vec<PathBuf>,
    /// The person's hide list, in ascending precedence.
    pub hides: Vec<hide_list::Entry>,
}

/// A call that may have the grant, by the checks that need no lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The repository's root, which is a root of the call.
    pub repo: PathBuf,
    pub what: What,
    /// Every directory the decision rests on, from before it was looked at: the call's folder, the repository's git
    /// directory, and the one `<path>` is in; for a `remove` the folder and its entry too.
    pub held: Vec<Held>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    /// The folder to make.
    Add(PathBuf),
    Prune,
    /// The folder to remove, and its entry.
    Remove(PathBuf, PathBuf),
}

impl Checked {
    pub fn worktrees(&self) -> PathBuf {
        self.git().join("worktrees")
    }

    pub fn git(&self) -> PathBuf {
        self.repo.join(".git")
    }

    /// The directory at `path`, one of those the decision rests on.
    pub fn held(&self, path: Option<&Path>) -> Result<&Held, String> {
        self.held.iter().find(|h| Some(h.same.path.as_path()) == path).ok_or_else(|| MOVED.to_string())
    }
}

/// Decides everything about the call itself, its repository and its path; the reason when it may not have the grant.
pub fn check(ask: &Ask) -> Result<Checked, String> {
    let command = command(&ask.argv).ok_or(
        "a grant is for `git worktree add [--no-track] [-b <branch>] <path> [<commit>]`, `git worktree prune` and \
         `git worktree remove <path>`, with no other option; with -b, a <commit> needs --no-track",
    )?;
    if facts::in_roots(&ask.program, &ask.roots) || own_git(&ask.path).as_deref() != Some(&ask.program) {
        return Err("the program is not the git this host uses itself".into());
    }
    let hold = |p: &Path| Held::open(p).map_err(|_| MOVED.to_string());
    let mut held = vec![hold(&ask.cwd)?];
    let repo = repository(&ask.cwd, &ask.roots)?;
    held.push(hold(&repo.join(".git"))?);
    let worktrees = repo.join(".git").join("worktrees");
    entries(&worktrees)?;
    let what = match command {
        Command::Prune => What::Prune,
        Command::Add(given) => {
            let folder = place(&given, &ask.cwd, ask)?;
            held.push(hold(folder.parent().unwrap_or(&folder))?);
            absent(&folder)?;
            What::Add(folder)
        }
        Command::Remove(given) => {
            let folder = place(&given, &ask.cwd, ask)?;
            let not = |_| "the path is not a linked worktree of this repository".to_string();
            held.push(hold(folder.parent().unwrap_or(&folder))?);
            held.push(Held::open(&folder).map_err(not)?);
            let entry = entry_of(&folder, &worktrees)?;
            held.extend([hold(&worktrees)?, hold(&entry)?]);
            is_all_its_own(&folder, ask, MAX_IN_FOLDER)?;
            What::Remove(folder, entry)
        }
    };
    unmoved(&held)?;
    Ok(Checked { repo, what, held })
}

/// The git the host's own queries run, by the file that runs.
fn own_git(path: &[PathBuf]) -> Option<PathBuf> {
    let git = Git::on(path).program?.canonicalize().ok()?;
    match launcher::behind(&git) {
        None => Some(git),
        Some(real) => real.ok(),
    }
}

/// The root whose repository's main work tree `cwd` is in.
fn repository(cwd: &Path, roots: &[PathBuf]) -> Result<PathBuf, String> {
    let r = gitconfig::inspect(cwd).ok_or("the command does not run in a git repository")?;
    let git = r.root.join(".git");
    if !roots.contains(&r.root) || !is_real_dir(&git) || cwd.starts_with(&git) {
        return Err("the command must run in the main work tree of a repository at the top of a root, not in a \
                    linked worktree, a submodule or a repository further down"
            .into());
    }
    // Which key it is, `repo.reasons` says: a reason may name a path the repository's own files name, wherever it is.
    let listed = || listed::find(std::slice::from_ref(&r.root)).reasons(&r.root);
    if r.runs_code || !r.reasons.is_empty() || !listed().is_empty() {
        return Err("the repository's own configuration can make git run a program".into());
    }
    Ok(r.root)
}

fn is_real_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
}

/// The names in `worktrees`, each a real directory as it is itself; none when it does not exist.
pub fn entries(worktrees: &Path) -> Result<BTreeSet<OsString>, String> {
    match std::fs::symlink_metadata(worktrees) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Ok(m) if m.is_dir() => {}
        _ => return Err("the repository's .git/worktrees is not a directory".into()),
    }
    let unread = |_| "the repository's .git/worktrees cannot be read".to_string();
    let mut names = BTreeSet::new();
    for e in std::fs::read_dir(worktrees).map_err(unread)? {
        let e = e.map_err(unread)?;
        if !e.file_type().is_ok_and(|t| t.is_dir()) {
            return Err(format!("{:?} in the repository's .git/worktrees is not a directory", e.file_name()));
        }
        names.insert(e.file_name());
    }
    Ok(names)
}

/// Where `given` leads: below a root, through no symlink there, and at a name a worktree's folder may have.
fn place(given: &str, cwd: &Path, ask: &Ask) -> Result<PathBuf, String> {
    let spelled = spelled(given, cwd)
        .ok_or("the path may start with ./ or with ../, and has no other . or .. part, nor one after ./")?;
    let outside = || "the path is not below a root".to_string();
    // The highest directory on the way that is a root: from there on no part is a symlink.
    let ways: Vec<&Path> = spelled.ancestors().skip(1).collect();
    let top =
        *ways.iter().rev().find(|a| a.canonicalize().is_ok_and(|c| ask.roots.contains(&c))).ok_or_else(outside)?;
    let parent = spelled.parent().ok_or_else(outside)?;
    for a in parent.ancestors().take_while(|a| *a != top) {
        match std::fs::symlink_metadata(a) {
            Ok(m) if m.is_dir() => {}
            Ok(m) if m.is_symlink() => return Err("a part of the path is a symlink".into()),
            Err(e) if !matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return Err(unseen(&e)),
            _ => return Err("the directory the path is in does not exist".into()),
        }
    }
    let name = spelled.file_name().ok_or_else(outside)?;
    let full = parent.canonicalize().map_err(|_| outside())?.join(name);
    let root = put::root_of(&full, &ask.roots).filter(|r| **r != full).ok_or_else(outside)?;
    let parts = |p: &Path| p.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect::<Vec<_>>();
    let kept = gitconfig::in_kept_repositories(&full) || crate::kept::is_pointed_name(&full, &ask.roots);
    if kept || parts(&full).iter().any(|c| c == ".git") {
        return Err("the path is in a git directory".into());
    }
    // A name is protected at any depth here, as macOS holds it.
    let rel = parts(full.strip_prefix(root).map_err(|_| outside())?);
    if facts::looks_secret(&full) || (0..rel.len()).any(|i| put::is_protected(&rel[i..].join("/"))) {
        return Err("the path has a protected name in it".into());
    }
    if rel.iter().any(|c| c == SESSIONS) {
        return Err("the path is in a folder of uploads".into());
    }
    let held = |p: &Path| is_hidden(&ask.hides, p);
    if full.ancestors().any(held) {
        return Err("a rule of the person's hide list holds the path".into());
    }
    Ok(full)
}

fn is_hidden(hides: &[hide_list::Entry], p: &Path) -> bool {
    !hides.is_empty() && hide_list::decide(hides, &p.to_string_lossy()).is_some_and(|e| e.effect == Effect::Hide)
}

/// `given` as an absolute path with no `.` or `..` part. A `cwd` is a real path, so its last parts are what `..` leaves.
fn spelled(given: &str, cwd: &Path) -> Option<PathBuf> {
    let (mut base, mut rest) = (cwd.to_path_buf(), given);
    if given.starts_with('/') {
        base = PathBuf::from("/");
    } else if let Some(r) = given.strip_prefix("./") {
        rest = r;
    } else {
        while let Some(r) = rest.strip_prefix("../") {
            if !base.pop() {
                return None;
            }
            rest = r.trim_start_matches('/');
        }
    }
    let parts: Vec<&str> = rest.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() || parts.iter().any(|p| matches!(*p, "." | "..")) {
        return None;
    }
    base.extend(parts);
    Some(base)
}

/// Why a path could not be looked at, in fixed words: neither the path nor the system's text.
fn unseen(e: &std::io::Error) -> String {
    let long = e.raw_os_error() == Some(rustix::io::Errno::NAMETOOLONG.raw_os_error());
    if long { "a name in the path is too long" } else { "the path cannot be looked at" }.into()
}

/// Nothing is at `folder`, not even a symlink that leads nowhere. (Its parent is a directory: [`place`].)
fn absent(folder: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(folder) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(unseen(&e)),
        Ok(_) => Err("something is at the path already".into()),
    }
}

/// The entry of the linked worktree at `folder`: its `.git` file and the entry's `gitdir` name each other.
fn entry_of(folder: &Path, worktrees: &Path) -> Result<PathBuf, String> {
    let not = || "the path is not a linked worktree of this repository".to_string();
    let dotgit = folder.join(".git");
    let is_file = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file());
    if !is_real_dir(folder) || !is_file(&dotgit) {
        return Err(not());
    }
    let named = gitconfig::gitfile_path(&dotgit).ok_or_else(not)?;
    let entry = folder.join(named).canonicalize().map_err(|_| not())?;
    if entry.parent() != Some(worktrees) || !is_file(&entry.join("gitdir")) || !leads_to(&entry, folder) {
        return Err(not());
    }
    Ok(entry)
}

/// Whether the `gitdir` file of `entry` names the `.git` in `folder`.
fn leads_to(entry: &Path, folder: &Path) -> bool {
    named_by(entry).and_then(|p| p.canonicalize().ok()).as_deref() == Some(folder)
}

/// Whether `entry` names the path `folder`, whatever is there.
fn names(entry: &Path, folder: &Path) -> bool {
    named_by(entry).is_some_and(|p| {
        p.file_name() == folder.file_name()
            && p.parent().and_then(|d| d.canonicalize().ok()).as_deref() == folder.parent()
    })
}

/// The worktree folder that git's `entry` names.
fn named_by(entry: &Path) -> Option<PathBuf> {
    use std::io::Read;
    let file = entry.join("gitdir");
    if !std::fs::symlink_metadata(&file).is_ok_and(|m| m.is_file() && m.len() <= MAX_GITDIR) {
        return None;
    }
    let mut text = Vec::new();
    if !std::fs::File::open(&file).is_ok_and(|f| f.take(MAX_GITDIR).read_to_end(&mut text).is_ok()) {
        return None;
    }
    while matches!(text.last(), Some(b'\n' | b'\r')) {
        text.pop();
    }
    let named = entry.join(OsStr::from_bytes(&text));
    named.parent().filter(|_| named.file_name() == Some(OsStr::new(".git"))).map(Path::to_path_buf)
}

/// Nothing in `folder` belongs to anything but the worktree itself: no root, no other repository, nothing the person's
/// hide list holds or could hold there.
fn is_all_its_own(folder: &Path, ask: &Ask, most: usize) -> Result<(), String> {
    if ask.roots.iter().any(|r| r.starts_with(folder)) {
        return Err("the path is a root, or holds one".into());
    }
    let hidden = "a rule of the person's hide list holds something in the path";
    let hides = ask.hides.iter().filter(|e| e.effect == Effect::Hide);
    if hides.map(|e| e.pattern.literal_prefix()).any(|p| p.starts_with(folder)) {
        return Err(hidden.into());
    }
    let unread = || "a directory in the path cannot be read".to_string();
    let (mut stack, mut seen) = (vec![folder.to_path_buf()], 0usize);
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).map_err(|_| unread())? {
            let e = e.map_err(|_| unread())?;
            seen += 1;
            if seen > most {
                return Err(format!("the path holds more than {most} files, more than one call looks through"));
            }
            if dir != folder && e.file_name().eq_ignore_ascii_case(".git") {
                return Err("the path holds another repository".into());
            }
            if e.file_name().eq_ignore_ascii_case(SESSIONS) {
                return Err("the path holds a folder of uploads".into());
            }
            if is_hidden(&ask.hides, &e.path()) {
                return Err(hidden.into());
            }
            if e.file_type().map_err(|_| unread())?.is_dir() {
                stack.push(e.path());
            }
        }
    }
    Ok(())
}

/// The directories next to `folder`, for the sandbox to hold. `Err` past [`MAX_BESIDE`].
pub fn beside(folder: &Path) -> Result<Vec<PathBuf>, String> {
    let parent = folder.parent().unwrap_or(folder);
    let mut out: Vec<PathBuf> = std::fs::read_dir(parent)
        .map_err(|_| "the directory the path is in cannot be read".to_string())?
        .flatten()
        .filter(|e| e.path() != folder && e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .collect();
    if out.len() > MAX_BESIDE {
        return Err(format!(
            "{} has more than {MAX_BESIDE} other directories, more than this sandbox protects one by one while it \
             removes one of them",
            gitconfig::shown_path(parent)
        ));
    }
    out.sort();
    Ok(out)
}

/// The name git gives the entry of a new worktree at `folder` when nothing has it yet: the last part of the path, with
/// what a ref's name may not hold replaced as git replaces it.
pub fn entry_name(folder: &Path) -> OsString {
    let name = folder.file_name().unwrap_or_default().as_bytes();
    if name == b"@" {
        return OsString::from("-");
    }
    let mut out: Vec<u8> = Vec::with_capacity(name.len());
    let mut last = 0u8;
    for &c in name {
        match c {
            // Two dots become one.
            b'.' if last == b'.' => {}
            b'{' if last == b'@' => out.push(b'-'),
            0..=b' ' | 0x7f | b'~' | b'^' | b':' | b'?' | b'[' | b'\\' | b'*' => out.push(b'-'),
            _ => out.push(c),
        }
        last = c;
    }
    if name.starts_with(b".")
        && let Some(first) = out.first_mut()
    {
        *first = b'-';
    }
    if name.ends_with(b".lock") {
        while let Some(rest) = out.strip_suffix(b".lock") {
            out.truncate(rest.len());
        }
    }
    OsString::from_vec(out)
}

/// The path of the entry git makes: [`entry_name`], or that with the first number for which `taken` does not hold.
pub fn entry_path(worktrees: &Path, folder: &Path, taken: impl Fn(&Path) -> bool) -> PathBuf {
    let name = entry_name(folder);
    let numbered = |n: u32| {
        let mut s = name.clone();
        if n > 0 {
            s.push(n.to_string());
        }
        worktrees.join(s)
    };
    (0..).map(numbered).find(|p| !taken(p)).unwrap_or_else(|| numbered(0))
}

/// What a call that has the grant is watched for, and what its `done` says of it.
#[derive(Debug, Clone)]
pub struct Run {
    pub lift: Lift,
    pub worktrees: PathBuf,
    /// The names in `worktrees` before the call.
    pub before: BTreeSet<OsString>,
    pub roots: Vec<PathBuf>,
    /// The directories the call was checked against, with what the host made for it: each is compared again before the
    /// sandbox is built and, on Linux, in it.
    pub held: Vec<Held>,
    /// On Linux, the directories bound read-only beside what the call may write.
    pub read_only: Vec<Same>,
    /// On macOS, the roots a `remove` runs alone on: its profile names paths, and no other call may move a directory to
    /// one of them.
    pub alone: Vec<PathBuf>,
    /// The folder a `remove` takes away: no file goes into it or out of it meanwhile.
    pub removing: Option<fsx::DirId>,
}

impl Lift {
    /// Which directories bubblewrap binds read-only beside what this lifts.
    pub fn read_only(&self) -> Result<Vec<Same>, String> {
        match self {
            Lift::Add { existing, .. } => sames(existing),
            Lift::Remove { beside, others, .. } => sames(&[beside.as_slice(), others].concat()),
            Lift::Prune { .. } => Ok(vec![]),
        }
    }
}

impl Run {
    pub fn checks(&self) -> Checks {
        Checks { same: self.held.iter().map(|h| h.same.clone()).collect(), read_only: self.read_only.clone() }
    }

    fn at(&self, p: Option<&Path>) -> Option<&Held> {
        self.held.iter().find(|h| Some(h.same.path.as_path()) == p)
    }

    /// Whether an `add` ended with another directory at `<path>` than the one the host made for it. The entry git made
    /// then goes: it would name a directory this call was not for.
    pub fn undo_replaced(&self) -> bool {
        let Lift::Add { folder, .. } = &self.lift else { return false };
        if folder.symlink_metadata().is_err() || self.at(Some(folder)).is_some_and(|h| h.same.open().is_ok()) {
            return false;
        }
        if let Some(trees) = self.at(Some(&self.worktrees)) {
            let new = entries(&self.worktrees).unwrap_or_default();
            for n in new.difference(&self.before).filter(|n| names(&self.worktrees.join(n), folder)) {
                trees.unmake_all(n);
            }
        }
        true
    }

    /// The folder of a `remove` that is not gone, wherever it lies by now: asked of the directory held since the check, so
    /// a parent that is away for the moment does not pass for a removal.
    pub fn left(&self) -> Option<&Path> {
        let Lift::Remove { folder, .. } = &self.lift else { return None };
        let held = self.at(Some(folder))?;
        // macOS counts links for a directory that is gone too. A linked worktree has its `.git` until git removes it.
        rustix::fs::statat(&*held.fd, ".git", AtFlags::SYMLINK_NOFOLLOW).is_ok().then_some(folder)
    }

    /// The subtree whose protected names the command itself makes or removes, and which of the two.
    pub fn expected(&self) -> (&Path, &'static str) {
        match &self.lift {
            Lift::Add { entry, .. } => (entry, "created"),
            Lift::Remove { entry, .. } => (entry, "removed"),
            Lift::Prune { worktrees } => (worktrees, "removed"),
        }
    }

    /// After an `add` that failed: the folder the host made goes, if nothing is in it.
    pub fn undo_folder(&self) {
        if let Lift::Add { folder, .. } = &self.lift
            && let (Some(parent), Some(made)) = (self.at(folder.parent()), self.at(Some(folder)))
        {
            parent.unmake(made);
        }
    }

    /// `done.grant`, from the disk as it is now. `given` are the entries this host gave other calls, which are not
    /// unexpected.
    pub fn report(&self, given: &[PathBuf]) -> Value {
        let now: BTreeSet<OsString> = std::fs::read_dir(&self.worktrees)
            .map(|rd| rd.flatten().map(|e| e.file_name()).collect())
            .unwrap_or_default();
        let new: Vec<PathBuf> = now.difference(&self.before).map(|n| self.worktrees.join(n)).collect();
        let (folder, entry) = match &self.lift {
            Lift::Prune { .. } => (None, None),
            Lift::Remove { folder, entry, .. } => (Some(folder), Some(entry)),
            // The entry that names the folder, whichever name it got; else the one worked out before the call.
            Lift::Add { folder, entry, .. } => {
                (Some(folder), new.iter().find(|e| leads_to(e, folder)).or(Some(entry).filter(|e| !given.contains(e))))
            }
        };
        let left = self.left();
        let named = |p: Option<&PathBuf>| {
            let p = p.filter(|p| left == Some(p.as_path()) || p.symlink_metadata().is_ok())?;
            let root = put::root_of(p, &self.roots)?;
            Some(json!({ "root": root.to_string_lossy(), "name": p.strip_prefix(root).ok()?.to_string_lossy() }))
        };
        let others = new.iter().filter(|p| Some(*p) != entry && !given.contains(p));
        let (mut unexpected, mut bytes, mut cut) = (Vec::new(), 0usize, false);
        for p in others {
            let name = json!(p.file_name().unwrap_or_default().to_string_lossy());
            bytes += name.to_string().len() + 1;
            if unexpected.len() == MAX_UNEXPECTED || bytes > MAX_UNEXPECTED_BYTES {
                cut = true;
                break;
            }
            unexpected.push(name);
        }
        let mut v = json!({ "kind": KIND, "entry": named(entry), "folder": named(folder), "unexpected": unexpected });
        if cut {
            v["unexpectedTruncated"] = json!(true);
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command as Run_;

    fn real() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().canonicalize().unwrap();
        (d, p)
    }

    /// Git with no configuration of the machine; whether it exited 0.
    fn git(dir: &Path, args: &[&OsStr]) -> bool {
        let mut c = Run_::new("git");
        c.current_dir(dir).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1");
        c.args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"]).args(args);
        c.output().unwrap().status.success()
    }

    fn git_words(dir: &Path, args: &[&str]) {
        assert!(git(dir, &args.iter().map(OsStr::new).collect::<Vec<_>>()), "git {args:?}");
    }

    fn repo(dir: &Path) {
        git_words(dir, &["init", "-q", "-b", "main"]);
        git_words(dir, &["commit", "-q", "--allow-empty", "-m", "one"]);
    }

    // --- the grammar: one form for each command ---

    #[test]
    fn argv_is_one_of_the_three_commands_in_its_one_form() {
        let read = |line: &str| command(&line.split(' ').map(String::from).collect::<Vec<_>>());
        let add = |p: &str| Some(Command::Add(p.into()));
        for (line, want) in [
            ("git worktree add wt", add("wt")),
            ("git worktree add wt HEAD~1", add("wt")),
            ("git worktree add -b topic wt", add("wt")),
            ("git worktree add --no-track wt main", add("wt")),
            ("git worktree add --no-track -b topic wt origin/main", add("wt")),
            ("git --no-pager worktree add wt", add("wt")),
            ("any/spelling worktree prune", Some(Command::Prune)),
            ("git worktree remove ../wt", Some(Command::Remove("../wt".into()))),
        ] {
            assert_eq!(read(line), want, "{line}");
        }
        for line in [
            "git",
            "git worktree",
            "git worktree list",
            "git worktree add",
            "git worktree add ",
            "git worktree add wt a b",
            "git worktree add -b topic wt origin/main",
            "git worktree add -b topic --no-track wt main",
            "git worktree add -B topic wt",
            "git worktree add -b -f wt",
            "git worktree add -f wt",
            "git worktree add --detach wt",
            "git worktree add -- wt",
            "git worktree add wt -f",
            "git worktree add wt --lock",
            "git worktree prune -v",
            "git worktree remove",
            "git worktree remove -f wt",
            "git worktree remove --force wt",
            "git worktree remove wt wt2",
            "git --no-pager --no-pager worktree prune",
            "git -C x worktree prune",
            "git -c a=b worktree prune",
            "git status",
        ] {
            assert_eq!(read(line), None, "{line}");
        }
    }

    #[test]
    fn a_path_is_resolved_against_the_calls_folder_with_dot_parts_only_at_its_start() {
        let at = |given: &str| spelled(given, Path::new("/r/a/b"));
        for (given, want) in [
            ("wt", "/r/a/b/wt"),
            ("sub/wt", "/r/a/b/sub/wt"),
            ("sub//wt/", "/r/a/b/sub/wt"),
            ("./wt", "/r/a/b/wt"),
            ("../wt", "/r/a/wt"),
            ("../../wt", "/r/wt"),
            ("/x/wt", "/x/wt"),
            ("...", "/r/a/b/..."),
        ] {
            assert_eq!(at(given), Some(PathBuf::from(want)), "{given}");
        }
        for given in [
            ".",
            "..",
            "./",
            "../",
            "/",
            "",
            "wt/.",
            "wt/..",
            "sub/../wt",
            "./../wt",
            "././wt",
            ".././wt",
            "/x/../wt",
            "../../../../wt",
        ] {
            assert_eq!(at(given), None, "{given:?}");
        }
    }

    // --- the entry's name, against git's own ---

    #[test]
    fn the_entry_has_the_name_git_gives_it() {
        let (_d, r) = real();
        let main = r.join("main");
        std::fs::create_dir(&main).unwrap();
        repo(&main);
        let trees = main.join(".git").join("worktrees");
        // guards: a name worked out differently from git's would name an entry the call never makes.
        let names: &[&[u8]] = &[
            b"@",
            b"plain",
            b"plain",
            b"plain",
            b"two words",
            b"a..b",
            b"a...b",
            b".hidden",
            b"..dots",
            b"...",
            b"x.lock",
            b"x.lock.lock",
            b"x.lock.",
            b".lock",
            b"@@",
            b"a@{b",
            b"@{",
            b"a{b",
            b"end.",
            b"end..",
            b"a~b^c:d?e[f*g",
            b"back\\slash",
            b"tab\there",
            b"new\nline",
            b"del\x7f",
            "gr\u{fc}n".as_bytes(),
            "\u{65e5}\u{672c}".as_bytes(),
            b"-dash",
            b"a.lock.b",
            b"9",
            b"a.LOCK",
            b"CON",
            b"~",
            b"a b.lock",
            b".a.lock",
        ];
        for (i, name) in names.iter().enumerate() {
            let parent = r.join(format!("p{i}"));
            std::fs::create_dir(&parent).unwrap();
            let folder = parent.join(OsStr::from_bytes(name));
            // As the host does, the folder is there and empty.
            std::fs::create_dir(&folder).unwrap();
            let before = entries(&trees).unwrap();
            let want = entry_path(&trees, &folder, |p| p.symlink_metadata().is_ok());
            let shown = String::from_utf8_lossy(name);
            let ran = git(
                &main,
                &["worktree", "add", "-q", "--detach"]
                    .map(OsStr::new)
                    .into_iter()
                    .chain([folder.as_os_str()])
                    .collect::<Vec<_>>(),
            );
            // For `@` git makes the entry and then looks for it under another name.
            assert!(ran || *name == *b"@", "git refused {shown:?}");
            let now = entries(&trees).unwrap();
            let made: Vec<&OsString> = now.difference(&before).collect();
            assert_eq!(made, [want.file_name().unwrap()], "{shown:?}");
            if !ran {
                continue;
            }
            assert!(leads_to(&want, &folder), "{shown:?}");
            assert_eq!(entry_of(&folder, &trees), Ok(want), "{shown:?}");
        }
    }

    // --- a folder to remove: how many names are looked at ---

    #[test]
    fn a_folder_with_more_names_than_one_call_looks_through_is_refused() {
        let (_d, r) = real();
        let folder = r.join("wt");
        std::fs::create_dir_all(folder.join("sub")).unwrap();
        for f in [".git", "a", "sub/b"] {
            std::fs::write(folder.join(f), "x").unwrap();
        }
        let ask = Ask { argv: vec![], program: r.clone(), cwd: r.clone(), roots: vec![r], path: vec![], hides: vec![] };
        assert_eq!(is_all_its_own(&folder, &ask, 4), Ok(()));
        let e = is_all_its_own(&folder, &ask, 3).unwrap_err();
        assert_eq!(e, "the path holds more than 3 files, more than one call looks through");
    }

    // --- the directory that was checked ---

    #[test]
    fn every_directory_a_decision_rests_on_is_compared_again() {
        let (_d, r) = real();
        repo(&r);
        std::fs::create_dir_all(r.join("in/deep")).unwrap();
        git_words(&r, &["worktree", "add", "-q", "in/wt"]);
        let path: Vec<PathBuf> = std::env::split_paths(&std::env::var_os("PATH").unwrap()).collect();
        let held_by = |args: &[&str]| {
            let argv = ["git", "worktree"].iter().chain(args).map(|s| s.to_string()).collect();
            let program = own_git(&path).unwrap();
            let roots = vec![r.clone()];
            let ask = Ask { argv, program, cwd: r.join("in"), roots, path: path.clone(), hides: vec![] };
            check(&ask).unwrap().held
        };
        let git = r.join(".git");
        let (cwd, trees) = (r.join("in"), git.join("worktrees"));
        // guards: a directory left out of this list would be used as it was at the check.
        for (args, want) in [
            (&["prune"][..], vec![cwd.clone(), git.clone()]),
            (&["add", "deep/new"], vec![cwd.clone(), git.clone(), r.join("in/deep")]),
            (&["remove", "wt"], vec![cwd.clone(), git, cwd.clone(), r.join("in/wt"), trees.clone(), trees.join("wt")]),
        ] {
            let held = held_by(args);
            assert_eq!(held.iter().map(|h| h.same.path.clone()).collect::<Vec<_>>(), want, "{args:?}");
            for dir in &want {
                let aside = r.join("aside");
                std::fs::rename(dir, &aside).unwrap();
                std::fs::create_dir(dir).unwrap();
                assert_eq!(unmoved(&held), Err(MOVED.to_string()), "{args:?}: {dir:?}");
                std::fs::remove_dir(dir).unwrap();
                std::fs::rename(&aside, dir).unwrap();
            }
            unmoved(&held).unwrap();
        }
    }

    #[test]
    fn a_folder_is_made_and_removed_in_the_directory_that_was_checked() {
        let (_d, r) = real();
        let (sub, aside) = (r.join("sub"), r.join("aside"));
        std::fs::create_dir(&sub).unwrap();
        std::fs::create_dir(r.join("other")).unwrap();
        let held = Held::open(&sub).unwrap();
        unmoved(std::slice::from_ref(&held)).unwrap();
        std::fs::rename(&sub, &aside).unwrap();
        std::os::unix::fs::symlink("other", &sub).unwrap();
        assert_eq!(unmoved(std::slice::from_ref(&held)), Err(MOVED.to_string()));
        let made = held.make(OsStr::new("wt")).unwrap();
        assert!(aside.join("wt").is_dir() && !r.join("other/wt").exists());
        // Another directory of that name is no match, and is left; nor is one that is not empty.
        std::fs::rename(aside.join("wt"), aside.join("kept")).unwrap();
        std::fs::create_dir(aside.join("wt")).unwrap();
        held.unmake(&made);
        assert!(aside.join("wt").exists());
        std::fs::remove_dir(aside.join("wt")).unwrap();
        std::fs::rename(aside.join("kept"), aside.join("wt")).unwrap();
        std::fs::write(aside.join("wt/f"), "x").unwrap();
        held.unmake(&made);
        assert!(aside.join("wt").exists());
        std::fs::remove_file(aside.join("wt/f")).unwrap();
        held.unmake(&made);
        assert!(!aside.join("wt").exists());
        // A real directory in its place is no match either, and it is one again once it is back.
        std::fs::remove_file(&sub).unwrap();
        std::fs::create_dir(&sub).unwrap();
        assert!(unmoved(std::slice::from_ref(&held)).is_err());
        std::fs::remove_dir(&sub).unwrap();
        std::fs::rename(&aside, &sub).unwrap();
        unmoved(&[held]).unwrap();
    }

    // --- what `done.grant` says ---

    #[test]
    fn the_report_reads_the_disk_and_names_no_more_than_its_bound() {
        let (_d, r) = real();
        let worktrees = r.join(".git/worktrees");
        let (folder, entry) = (r.join("wt"), worktrees.join("wt"));
        std::fs::create_dir_all(&entry).unwrap();
        std::fs::create_dir(&folder).unwrap();
        let held = vec![Held::open(&r).unwrap(), Held::open(&folder).unwrap()];
        let lift = Lift::Add { git: r.join(".git"), existing: vec![], folder, entry: entry.clone() };
        let run = Run {
            lift,
            worktrees: worktrees.clone(),
            before: BTreeSet::new(),
            roots: vec![r.clone()],
            held,
            read_only: vec![],
            alone: vec![],
            removing: None,
        };
        let named = |n: &str| json!({ "root": r.to_string_lossy(), "name": n });
        let v = run.report(&[]);
        assert_eq!(
            v,
            json!({ "kind": KIND, "entry": named(".git/worktrees/wt"), "folder": named("wt"), "unexpected": [] })
        );
        std::fs::create_dir(worktrees.join("other")).unwrap();
        assert_eq!(run.report(&[])["unexpected"], json!(["other"]));
        // What this host gave another call is that call's, and is not reported here.
        assert_eq!(run.report(&[worktrees.join("other")])["unexpected"], json!([]));
        for i in 0..MAX_UNEXPECTED {
            std::fs::create_dir(worktrees.join(format!("n{i}"))).unwrap();
        }
        let v = run.report(&[]);
        assert_eq!(v["unexpected"].as_array().unwrap().len(), MAX_UNEXPECTED);
        assert_eq!(v["unexpectedTruncated"], true);
        // Nothing on the disk: nothing is named.
        std::fs::remove_dir(&entry).unwrap();
        run.undo_folder();
        let v = run.report(&[]);
        assert_eq!((&v["entry"], &v["folder"]), (&Value::Null, &Value::Null));
    }
}
