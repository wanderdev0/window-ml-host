//! grant.rs — the grant `git-worktree` (docs/PROTOCOL.md, `start`): whether one `git worktree add`, `prune` or `remove`
//! may have what it needs beyond the ordinary sandbox, decided from the disk as it is, and what that is ([`Lift`]).

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io::ErrorKind;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::facts;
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
        self.repo.join(".git").join("worktrees")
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
    let repo = repository(&ask.cwd, &ask.roots)?;
    let worktrees = repo.join(".git").join("worktrees");
    entries(&worktrees)?;
    let what = match command {
        Command::Prune => What::Prune,
        Command::Add(given) => {
            let folder = place(&given, &ask.cwd, ask)?;
            absent(&folder)?;
            What::Add(folder)
        }
        Command::Remove(given) => {
            let folder = place(&given, &ask.cwd, ask)?;
            let entry = entry_of(&folder, &worktrees)?;
            is_all_its_own(&folder, ask)?;
            What::Remove(folder, entry)
        }
    };
    Ok(Checked { repo, what })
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
        return Err("the command runs in the main work tree of a repository at the top of a root, not in a linked \
                    worktree, a submodule or a repository further down"
            .into());
    }
    let mut reasons = r.reasons;
    reasons.extend(listed::find(std::slice::from_ref(&r.root)).reasons(&r.root));
    if r.runs_code || !reasons.is_empty() {
        let why = reasons.first().map(|w| format!(": {w}")).unwrap_or_default();
        return Err(format!("the repository's own configuration can make git run a program{why}"));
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

/// Nothing is at `folder`, not even a symlink that leads nowhere. (Its parent is a directory: [`place`].)
fn absent(folder: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(folder) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        _ => Err("something is at the path already".into()),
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
    use std::io::Read;
    let file = entry.join("gitdir");
    if !std::fs::symlink_metadata(&file).is_ok_and(|m| m.is_file() && m.len() <= MAX_GITDIR) {
        return false;
    }
    let mut text = Vec::new();
    if !std::fs::File::open(&file).is_ok_and(|f| f.take(MAX_GITDIR).read_to_end(&mut text).is_ok()) {
        return false;
    }
    while matches!(text.last(), Some(b'\n' | b'\r')) {
        text.pop();
    }
    let named = entry.join(OsStr::from_bytes(&text));
    named.file_name() == Some(OsStr::new(".git"))
        && named.parent().and_then(|p| p.canonicalize().ok()).as_deref() == Some(folder)
}

/// Nothing in `folder` belongs to anything but the worktree itself: no root, no other repository, nothing the person's
/// hide list holds or could hold there.
fn is_all_its_own(folder: &Path, ask: &Ask) -> Result<(), String> {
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
            if seen > MAX_IN_FOLDER {
                return Err(format!(
                    "the path holds more than {MAX_IN_FOLDER} files, more than one call looks through"
                ));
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
            parent.display()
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
}

impl Run {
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
        if let Lift::Add { folder, .. } = &self.lift {
            let _ = std::fs::remove_dir(folder);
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
        let named = |p: Option<&PathBuf>| {
            let p = p.filter(|p| p.symlink_metadata().is_ok())?;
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
