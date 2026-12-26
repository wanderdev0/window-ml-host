//! tripwire.rs — what changed among a root's protected names during a call: recorded at `start`, compared at `done`,
//! reported as `protectedChanged` and never reverted.
//!
//! The names are the ones that run code LATER, when an editor, git, direnv or an MCP client acts on them
//! (`sandbox::protected_rels()`, each entry of `.git/hooks`, a `.git` that is a file, and git's own names in the
//! repositories a root's repository keeps, `src/kept.rs`, and in those its index lists, `src/listed.rs`). The OS sandbox holds the existing ones read-only, but on
//! Linux it cannot refuse an absent one under today's floor (docs/SANDBOX.md), so this reports what the call's lifetime
//! left behind, on both OSes. It reports and never attributes: two calls in one root see each other's change. A
//! repository in a subfolder of a root that no index lists is not looked for.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::kept::{self, Kept};
use crate::listed::{self, Listed};
use crate::sandbox::{PROTECTED_AS_FILE, PROTECTED_GIT, protected_rels};

/// What a name looked like: enough to tell a create, a remove, an edit, a `chmod` or a replacement apart. `ctime` is
/// kept because a program can set `mtime` back (`touch -d`) but not `ctime`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Stamp {
    kind: u32,
    ino: u64,
    size: u64,
    mode: u32,
    mtime_ns: i64,
    ctime_ns: i64,
}

/// `S_IFMT`: the file-type bits of `st_mode`, the same on Linux and macOS.
const S_IFMT: u32 = 0o170000;
/// `S_IFDIR`: a directory's type, the same on both.
const S_IFDIR: u32 = 0o040000;

impl Stamp {
    fn of(path: &Path) -> Option<Stamp> {
        let m = std::fs::symlink_metadata(path).ok()?;
        Some(Stamp {
            kind: m.mode() & S_IFMT,
            ino: m.ino(),
            size: m.size(),
            mode: m.mode(),
            mtime_ns: m.mtime().saturating_mul(1_000_000_000).saturating_add(m.mtime_nsec()),
            ctime_ns: m.ctime().saturating_mul(1_000_000_000).saturating_add(m.ctime_nsec()),
        })
    }

    /// The stamp of `name` in `root`. A name protected only where it is not a directory counts as absent when it is one,
    /// so git's own writes in it move nothing.
    fn of_name(root: &Path, name: &str) -> Option<Stamp> {
        let as_file = name.rsplit('/').next().is_some_and(|n| PROTECTED_AS_FILE.contains(&n));
        Stamp::of(&root.join(name)).filter(|s| !as_file || s.kind != S_IFDIR)
    }
}

/// The protected names of every root at one moment, each with its stamp or `None` when absent. It is kept on an
/// orphan's ledger entry, so a later host's `status` can compare against it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot(Vec<(PathBuf, String, Option<Stamp>)>);

impl Snapshot {
    /// The roots it was taken over, in order, each once.
    pub fn roots(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = Vec::new();
        for (r, _, _) in &self.0 {
            if !out.contains(r) {
                out.push(r.clone());
            }
        }
        out
    }
}

/// The most `.git/hooks` entries read per root, in name order. Past it, a new hook is not named, but `.git/hooks`
/// itself still reports `modified` (its own stamp moves), so the change is never silent. Bounds the snapshot kept on a
/// ledger entry and the report on `done`.
pub const MAX_HOOKS: usize = 256;

/// The most changes one report lists, across every root; past it the list is cut and `truncated` says so.
pub const MAX_CHANGES: usize = 256;

/// The most bytes the listed changes take as JSON (512 KiB). A change's size is not bounded by the count alone: a root
/// path may be 4096 bytes and an escaped name six times its 255. Half of `MAX_OUT` leaves the rest of `done` (two
/// stream pointers, an envelope, a dozen scalars) far more room than it needs, so a `done` never reaches the limit.
pub const MAX_REPORT_BYTES: usize = 512 * 1024;

/// The names one root is read for: every protected name (`sandbox::protected_rels()`), and each entry of
/// `.git/hooks` that exists (at most [`MAX_HOOKS`]). An absent name is recorded too, so its creation shows.
fn names_of(root: &Path, found: &Found) -> Vec<String> {
    let kept = &found.kept;
    let mut names: Vec<String> = protected_rels().chain(PROTECTED_AS_FILE.iter().map(|n| n.to_string())).collect();
    if let Ok(rd) = std::fs::read_dir(root.join(".git").join("hooks")) {
        let mut hooks: Vec<String> =
            rd.flatten().map(|e| format!(".git/hooks/{}", e.file_name().to_string_lossy())).collect();
        hooks.sort();
        hooks.truncate(MAX_HOOKS);
        names.extend(hooks);
    }
    let in_root = |p: PathBuf| Some(p.strip_prefix(root).ok()?.to_string_lossy().into_owned());
    names.extend(kept.held().chain(kept.shapes()).chain(found.names.iter().cloned()).filter_map(in_root));
    names.sort();
    names.dedup();
    names
}

/// Whether `name` is one of a repository's shape (`kept::SHAPE`) and not a held name: git writes it, so it is reported
/// only when it is gone and the repository's shape with it. An entry of `.git/hooks` may have any name.
fn is_of_a_shape(name: &str) -> bool {
    !name.starts_with(".git/hooks/") && name.rsplit('/').next().is_some_and(|n| kept::SHAPE.contains(&n))
}

/// The repositories found for one snapshot.
struct Found {
    kept: Kept,
    /// The names watched in the folders an index lists ([`names_listed`]).
    names: Vec<PathBuf>,
    /// Not all could be read.
    unread: bool,
}

impl Found {
    fn now(roots: &[PathBuf]) -> Found {
        let kept = kept::find(roots);
        let listed = listed::find(roots);
        let mut unread = kept.is_err() || listed.unread.is_some();
        let kept = kept.unwrap_or_default();
        let (names, whole) = names_listed(&listed, &kept);
        unread |= !whole;
        Found { kept, names, unread }
    }
}

/// The names watched in the folders an index lists, and whether they are all of them: each folder's `.git`, the names
/// git reads code or settings from in what it leads to, and there each hook, at most [`MAX_HOOKS`] over all the folders.
/// A sample git ships is no hook. A kept repository's names are watched already.
fn names_listed(listed: &Listed, kept: &Kept) -> (Vec<PathBuf>, bool) {
    let (mut names, mut hooks) = (Vec::new(), Vec::new());
    for f in &listed.folders {
        names.push(f.path.join(".git"));
        for d in f.dirs.iter().filter(|d| !kept.repositories.contains(d)) {
            names.extend(PROTECTED_GIT.iter().map(|n| d.join(n)));
            let entries = std::fs::read_dir(d.join("hooks")).into_iter().flatten().flatten();
            hooks.extend(entries.map(|e| e.path()).filter(|p| p.extension().is_none_or(|x| x != "sample")));
        }
    }
    hooks.sort();
    hooks.dedup();
    let whole = hooks.len() <= MAX_HOOKS;
    hooks.truncate(MAX_HOOKS);
    names.extend(hooks);
    (names, whole)
}

/// Records the protected names of `roots` now. A root named twice is read once.
pub fn snapshot(roots: &[PathBuf]) -> Snapshot {
    snapshot_with(roots, &Found::now(roots))
}

fn snapshot_with(roots: &[PathBuf], found: &Found) -> Snapshot {
    let mut out = Vec::new();
    let mut seen: Vec<&PathBuf> = Vec::new();
    for root in roots {
        if seen.contains(&root) {
            continue;
        }
        seen.push(root);
        for name in names_of(root, found) {
            let stamp = Stamp::of_name(root, &name);
            out.push((root.clone(), name, stamp));
        }
    }
    Snapshot(out)
}

/// One change, as `done` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub root: PathBuf,
    pub name: String,
    pub change: &'static str,
}

impl Change {
    pub fn json(&self) -> Value {
        json!({ "root": self.root.to_string_lossy(), "name": self.name, "change": self.change })
    }
}

/// A report: the changes, sorted and cut at [`MAX_CHANGES`], and whether it was cut.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    pub changes: Vec<Change>,
    pub truncated: bool,
}

impl Report {
    /// The changes as `protectedChanged` lists them.
    pub fn json(&self) -> Value {
        self.changes.iter().map(Change::json).collect()
    }
}

/// [`changed`], cut at [`MAX_CHANGES`] changes or [`MAX_REPORT_BYTES`] of JSON, whichever comes first. `truncated` too
/// when the repositories cannot all be read now: what a call made there is then not named.
pub fn report(before: &Snapshot) -> Report {
    report_but(before, None)
}

/// [`report`] without what the call was given a grant to do: under this path, changes of this one kind.
pub fn report_but(before: &Snapshot, expected: Option<(&Path, &str)>) -> Report {
    let roots = before.roots();
    let found = Found::now(&roots);
    let mut all = changes_between(before, &snapshot_with(&roots, &found));
    if let Some((under, change)) = expected {
        all.retain(|c| c.change != change || !c.root.join(&c.name).starts_with(under));
    }
    let (mut changes, mut bytes) = (Vec::new(), 2usize);
    for c in &all {
        let size = serde_json::to_vec(&c.json()).map_or(usize::MAX, |b| b.len()) + 1;
        if changes.len() == MAX_CHANGES || bytes.saturating_add(size) > MAX_REPORT_BYTES {
            break;
        }
        bytes += size;
        changes.push(c.clone());
    }
    let truncated = found.unread || changes.len() < all.len();
    Report { changes, truncated }
}

/// What changed between `before` and now: a name present now and absent before is `created`, the reverse `removed`,
/// and a different stamp `modified`. A hook that appeared since is read now, so a new `.git/hooks/<name>` is
/// `created`, and so is each name that exists of a folder an index lists only now. Of a repository among branches that lost git's shape, what is gone of it is `removed`. Sorted by root and
/// name, so two hosts report one change the same way.
pub fn changed(before: &Snapshot, roots: &[PathBuf]) -> Vec<Change> {
    changes_between(before, &snapshot(roots))
}

fn changes_between(before: &Snapshot, now: &Snapshot) -> Vec<Change> {
    let was = |root: &Path, name: &str| before.0.iter().find(|(r, n, _)| r == root && n == name).map(|(_, _, s)| s);
    let mut out = Vec::new();
    for (root, name, stamp) in now.0.iter().filter(|(_, n, _)| !is_of_a_shape(n)) {
        let prior = was(root, name).cloned().flatten();
        let change = match (&prior, stamp) {
            (None, Some(_)) => "created",
            (Some(_), None) => "removed",
            (Some(a), Some(b)) if a != b => "modified",
            _ => continue,
        };
        out.push(Change { root: root.clone(), name: name.clone(), change });
    }
    // A name read before and not among the names read now (a hook that is gone, a kept repository the walk no longer
    // reaches) is compared by itself.
    for (root, name, stamp) in &before.0 {
        if now.0.iter().any(|(r, n, _)| r == root && n == name) {
            continue;
        }
        let at = root.join(name);
        let is = Stamp::of_name(root, name);
        if is_of_a_shape(name) {
            // A file where the directory was is no directory either.
            let gone = stamp.as_ref().map(|s| s.kind) != is.as_ref().map(|s| s.kind);
            if gone && !at.parent().is_some_and(kept::has_git_shape) {
                out.push(Change { root: root.clone(), name: name.clone(), change: "removed" });
            }
            continue;
        }
        let change = match (stamp, is) {
            (Some(_), None) => "removed",
            (None, Some(_)) => "created",
            (Some(a), Some(b)) if *a != b => "modified",
            _ => continue,
        };
        out.push(Change { root: root.clone(), name: name.clone(), change });
    }
    out.sort_by(|a, b| (&a.root, &a.name).cmp(&(&b.root, &b.name)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn root() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join(".git/hooks")).unwrap();
        fs::write(d.path().join(".git/config"), "[core]\n").unwrap();
        fs::write(d.path().join(".git/hooks/pre-commit.sample"), "#!/bin/sh\n").unwrap();
        fs::write(d.path().join("README.md"), "x").unwrap();
        d
    }

    fn names(c: &[Change]) -> Vec<(String, &'static str)> {
        c.iter().map(|c| (c.name.clone(), c.change)).collect()
    }

    #[test]
    fn nothing_changed_is_an_empty_list() {
        let r = root();
        let roots = vec![r.path().to_path_buf()];
        let s = snapshot(&roots);
        fs::write(r.path().join("README.md"), "an unprotected edit").unwrap();
        fs::create_dir(r.path().join("target")).unwrap();
        assert_eq!(changed(&s, &roots), vec![], "only protected names are reported");
    }

    #[test]
    fn every_protected_name_is_read_created_and_modified() {
        // Enumerates `protected_rels()`, the list the bwrap binds read, so a name added there is watched here too.
        let r = tempfile::tempdir().unwrap();
        fs::create_dir(r.path().join(".git")).unwrap();
        fs::create_dir(r.path().join(".config")).unwrap();
        let roots = vec![r.path().to_path_buf()];
        let rels: Vec<String> = protected_rels().collect();
        let s = snapshot(&roots);
        for rel in &rels {
            fs::write(r.path().join(rel), "x").unwrap();
        }
        let created = changed(&s, &roots);
        for rel in &rels {
            assert!(created.iter().any(|c| &c.name == rel && c.change == "created"), "{rel} not reported created");
        }
        let s = snapshot(&roots);
        for rel in &rels {
            fs::write(r.path().join(rel), "a longer edit").unwrap();
        }
        let modified = changed(&s, &roots);
        for rel in &rels {
            assert!(modified.iter().any(|c| &c.name == rel && c.change == "modified"), "{rel} not reported modified");
        }
    }

    #[test]
    fn a_created_top_level_name_is_created_whether_file_or_directory() {
        let r = root();
        let roots = vec![r.path().to_path_buf()];
        let s = snapshot(&roots);
        fs::write(r.path().join(".envrc"), "eval x").unwrap();
        fs::create_dir(r.path().join(".vscode")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", r.path().join(".mcp.json")).unwrap();
        assert_eq!(
            names(&changed(&s, &roots)),
            vec![(".envrc".into(), "created"), (".mcp.json".into(), "created"), (".vscode".into(), "created")]
        );
    }

    #[test]
    fn a_new_hook_is_created_a_removed_one_removed_and_an_edited_config_modified() {
        let r = root();
        let roots = vec![r.path().to_path_buf()];
        let s = snapshot(&roots);
        fs::write(r.path().join(".git/hooks/pre-commit"), "#!/bin/sh\ncurl x\n").unwrap();
        fs::remove_file(r.path().join(".git/hooks/pre-commit.sample")).unwrap();
        fs::write(r.path().join(".git/config"), "[core]\n\tfsmonitor = x\n").unwrap();
        assert_eq!(
            names(&changed(&s, &roots)),
            vec![
                (".git/config".into(), "modified"),
                (".git/hooks".into(), "modified"),
                (".git/hooks/pre-commit".into(), "created"),
                (".git/hooks/pre-commit.sample".into(), "removed"),
            ]
        );
    }

    #[test]
    fn a_chmod_or_a_replacement_with_the_old_mtime_is_still_modified() {
        use std::os::unix::fs::PermissionsExt;
        let r = root();
        let roots = vec![r.path().to_path_buf()];
        let hook = r.path().join(".git/hooks/pre-commit.sample");
        let s = snapshot(&roots);
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(names(&changed(&s, &roots)), vec![(".git/hooks/pre-commit.sample".into(), "modified")], "chmod +x");
        // Same size, mtime set back: ctime still moves.
        let s = snapshot(&roots);
        let before = fs::metadata(&hook).unwrap().modified().unwrap();
        fs::write(&hook, "#!/bin/sx\n").unwrap();
        fs::File::options().write(true).open(&hook).unwrap().set_modified(before).unwrap();
        assert_eq!(names(&changed(&s, &roots)), vec![(".git/hooks/pre-commit.sample".into(), "modified")], "touch -d");
    }

    #[test]
    fn every_root_is_read_and_reported_by_its_own_path() {
        let (a, b) = (root(), root());
        let roots = vec![a.path().to_path_buf(), b.path().to_path_buf()];
        let s = snapshot(&roots);
        fs::write(b.path().join(".gitmodules"), "").unwrap();
        let c = changed(&s, &roots);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].root, b.path());
        assert_eq!(
            c[0].json(),
            json!({ "root": b.path().to_string_lossy(), "name": ".gitmodules", "change": "created" })
        );
    }

    #[test]
    fn a_name_of_a_repository_the_walk_no_longer_reaches_is_still_compared() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        fs::create_dir(r.join("store")).unwrap();
        fs::write(r.join("store/config"), "").unwrap();
        fs::write(r.join(".git"), "gitdir: store\n").unwrap();
        let roots = [r.clone()];
        let s = snapshot(&roots);
        fs::write(r.join(".git"), "gitdir: gone\n").unwrap();
        fs::write(r.join("store/commondir"), "x").unwrap();
        fs::remove_file(r.join("store/config")).unwrap();
        assert_eq!(
            names(&changed(&s, &roots)),
            vec![
                (".git".into(), "modified"),
                ("store/commondir".into(), "created"),
                ("store/config".into(), "removed")
            ]
        );
    }

    #[test]
    fn what_a_repository_among_branches_lost_is_named_when_it_has_gits_shape_no_more() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        fs::create_dir_all(r.join(".git/hooks")).unwrap();
        fs::create_dir_all(r.join(".git/modules/a/refs")).unwrap();
        fs::write(r.join(".git/modules/a/config"), "").unwrap();
        let roots = [r.clone()];
        let made = |x: &str, files: &[&str], dirs: &[&str]| {
            let at = r.join(".git/modules/a/refs").join(x);
            fs::create_dir(&at).unwrap();
            files.iter().for_each(|f| fs::write(at.join(f), "a").unwrap());
            dirs.iter().for_each(|n| fs::create_dir(at.join(n)).unwrap());
            at
        };
        let step = |change: &dyn Fn()| {
            let s = snapshot(&roots);
            change();
            names(&report(&s).changes)
        };
        let removed = |n: &str| vec![(format!(".git/modules/a/refs/{n}"), "removed")];

        let x = made("x", &["HEAD"], &["objects", "refs"]);
        assert_eq!(step(&|| fs::remove_dir(x.join("refs")).unwrap()), removed("x/refs"));

        // Beside a `commondir` a `HEAD` is enough.
        let y = made("y", &["HEAD", "commondir"], &["objects", "refs"]);
        assert_eq!(step(&|| fs::remove_dir(y.join("objects")).unwrap()), vec![]);

        // What was not there at the start is not gone.
        let z = made("z", &["HEAD", "commondir"], &[]);
        let head_for_objects = || {
            fs::create_dir(z.join("objects")).unwrap();
            fs::remove_file(z.join("HEAD")).unwrap();
        };
        assert_eq!(step(&head_for_objects), removed("z/HEAD"));

        // A hook may have such a name.
        assert_eq!(
            step(&|| fs::write(r.join(".git/hooks/refs"), "").unwrap()),
            vec![(".git/hooks".into(), "modified"), (".git/hooks/refs".into(), "created")]
        );
    }

    #[test]
    fn a_report_whose_walk_cannot_be_finished_says_it_is_not_complete() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        let a = r.join(".git/modules/a");
        fs::create_dir_all(a.join("shut")).unwrap();
        fs::write(a.join("config"), "").unwrap();
        let s = snapshot(std::slice::from_ref(&r));
        assert_eq!(report(&s), Report::default());
        fs::set_permissions(a.join("shut"), fs::Permissions::from_mode(0o000)).unwrap();
        let can_read_all = fs::read_dir(a.join("shut")).is_ok();
        let rep = report(&s);
        fs::set_permissions(a.join("shut"), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(can_read_all || rep == Report { changes: vec![], truncated: true }, "{rep:?}");
    }

    /// A repository listing `x`, whose `.git` leads to `store`.
    fn listing() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        for at in ["", "x"] {
            git(&r, &["init", "-q", at]);
        }
        fs::rename(r.join("x/.git"), r.join("store")).unwrap();
        fs::write(r.join("x/.git"), "gitdir: ../store\n").unwrap();
        list(&r, "x");
        (d, r)
    }

    fn git(r: &Path, args: &[&str]) {
        let args: Vec<&str> = args.iter().copied().filter(|a| !a.is_empty()).collect();
        assert!(std::process::Command::new("git").args(&args).current_dir(r).status().unwrap().success(), "{args:?}");
    }

    fn list(r: &Path, folder: &str) {
        let entry = format!("160000,{},{folder}", "1".repeat(40));
        git(r, &["update-index", "--add", "--cacheinfo", &entry]);
    }

    #[test]
    fn a_change_to_what_git_reads_in_a_folder_the_index_lists_is_named() {
        let (_d, r) = listing();
        let roots = [r.clone()];
        let step = |change: &dyn Fn()| {
            let s = snapshot(&roots);
            change();
            let rep = report(&s);
            assert!(!rep.truncated);
            names(&rep.changes)
        };
        let one = |n: &str, c: &'static str| vec![(n.to_string(), c)];
        let hook = r.join("store/hooks/pre-commit");
        assert_eq!(step(&|| fs::write(r.join("store/description"), "x").unwrap()), vec![]);
        assert_eq!(step(&|| fs::write(r.join("store/config"), "[core]\n").unwrap()), one("store/config", "modified"));
        assert_eq!(
            step(&|| fs::write(&hook, "a").unwrap()),
            vec![("store/hooks".into(), "modified"), ("store/hooks/pre-commit".into(), "created")]
        );
        assert_eq!(step(&|| fs::write(&hook, "bc").unwrap()), one("store/hooks/pre-commit", "modified"));
        assert_eq!(step(&|| fs::write(r.join("store/commondir"), ".").unwrap()), one("store/commondir", "created"));
        assert_eq!(step(&|| fs::remove_file(r.join("store/commondir")).unwrap()), one("store/commondir", "removed"));
        assert_eq!(step(&|| fs::write(r.join("x/.git"), "gitdir: ../store/\n").unwrap()), one("x/.git", "modified"));
        // As a directory, `.git` itself is git's to write in.
        let as_directory = || {
            fs::remove_file(r.join("x/.git")).unwrap();
            fs::create_dir(r.join("x/.git")).unwrap();
        };
        assert_eq!(step(&as_directory), one("x/.git", "removed"));
        assert_eq!(step(&|| fs::write(r.join("x/.git/index"), "").unwrap()), vec![]);
        // Listed no more, and still compared with what it was.
        let unlist = || {
            fs::write(r.join("x/.git/config"), "").unwrap();
            git(&r, &["update-index", "--force-remove", "x"]);
        };
        assert_eq!(step(&unlist), one("x/.git/config", "created"));
    }

    #[test]
    fn a_folder_the_index_lists_only_now_has_each_of_its_names_created() {
        let (_d, r) = listing();
        git(&r, &["init", "-q", "y"]);
        fs::write(r.join("y/.git/hooks/pre-push"), "").unwrap();
        let s = snapshot(std::slice::from_ref(&r));
        list(&r, "y");
        assert_eq!(
            names(&report(&s).changes),
            ["config", "hooks", "hooks/pre-push"].map(|n| (format!("y/.git/{n}"), "created"))
        );
    }

    #[test]
    fn a_report_whose_index_cannot_be_read_says_it_is_not_complete() {
        let (_d, r) = listing();
        let s = snapshot(std::slice::from_ref(&r));
        fs::write(r.join(".git/index"), "x").unwrap();
        fs::write(r.join("store/config"), "").unwrap();
        let rep = report(&s);
        assert_eq!((names(&rep.changes), rep.truncated), (vec![("store/config".into(), "modified")], true));
    }

    #[test]
    fn past_the_bound_on_hooks_of_listed_folders_the_report_says_it_is_not_complete() {
        let (_d, r) = listing();
        let s = snapshot(std::slice::from_ref(&r));
        for i in 0..MAX_HOOKS {
            fs::write(r.join(format!("store/hooks/h{i:03}")), "").unwrap();
        }
        let hooks = |s: &Snapshot| s.0.iter().filter(|(_, n, _)| n.starts_with("store/hooks/h")).count();
        assert_eq!((hooks(&s), hooks(&snapshot(std::slice::from_ref(&r)))), (0, MAX_HOOKS));
        let whole = snapshot(std::slice::from_ref(&r));
        assert!(!report(&whole).truncated);
        fs::write(r.join("store/hooks/zz"), "").unwrap();
        assert!(report(&whole).truncated);
        assert_eq!(names(&report(&whole).changes), vec![("store/hooks".into(), "modified")]);
    }

    #[test]
    fn a_git_that_is_a_file_is_read_and_one_that_is_a_directory_counts_as_absent() {
        let d = tempfile::tempdir().unwrap();
        let (roots, git) = ([d.path().to_path_buf()], d.path().join(".git"));
        let step = |change: &dyn Fn()| {
            let s = snapshot(&roots);
            change();
            names(&changed(&s, &roots))
        };
        assert_eq!(step(&|| fs::write(&git, "gitdir: a\n").unwrap()), vec![(".git".into(), "created")]);
        assert_eq!(step(&|| fs::write(&git, "gitdir: bc\n").unwrap()), vec![(".git".into(), "modified")]);
        assert_eq!(step(&|| fs::remove_file(&git).unwrap()), vec![(".git".into(), "removed")]);
        assert_eq!(step(&|| fs::create_dir(&git).unwrap()), vec![]);
        assert_eq!(step(&|| fs::write(git.join("index"), "x").unwrap()), vec![]);
        fs::remove_file(git.join("index")).unwrap();
        fs::remove_dir(&git).unwrap();
        assert_eq!(step(&|| std::os::unix::fs::symlink("x", &git).unwrap()), vec![(".git".into(), "created")]);
    }

    #[test]
    fn a_flood_of_hooks_is_bounded_and_still_reported() {
        let r = root();
        let roots = vec![r.path().to_path_buf()];
        let s = snapshot(&roots);
        for i in 0..(MAX_HOOKS + 50) {
            fs::write(r.path().join(format!(".git/hooks/h{i:05}")), "").unwrap();
        }
        let after = snapshot(&roots);
        assert!(
            after.0.len() <= protected_rels().count() + PROTECTED_AS_FILE.len() + MAX_HOOKS,
            "the snapshot is bounded"
        );
        let rep = report(&s);
        assert!(rep.changes.len() <= MAX_CHANGES);
        assert!(rep.truncated, "past the cap the report says it was cut");
        assert_eq!(rep.changes[0].name, ".git/hooks", "the directory's own change sorts first and is never cut");
        assert_eq!(rep.changes[0].change, "modified");
    }

    #[test]
    fn the_report_fits_its_byte_budget_at_the_worst_case_and_says_so() {
        // The worst a change can be: a 4095-byte root path and a 255-byte name of control characters (each escaped to
        // six bytes). Far past the count cap, the report still stops inside its budget.
        let root = PathBuf::from(format!("/{}", "r".repeat(4094)));
        let name = format!(".git/hooks/{}", "\u{1}".repeat(255));
        let worst = Snapshot((0..MAX_CHANGES * 4).map(|i| (root.clone(), format!("{name}{i}"), None)).collect());
        // Every one of those names is "removed" (present before, gone now): changed() lists each.
        let worst = Snapshot(worst.0.into_iter().map(|(r, n, _)| (r, n, Stamp::of(Path::new("/")))).collect());
        let rep = report(&worst);
        let json = serde_json::to_vec(&rep.json()).unwrap();
        assert!(json.len() <= MAX_REPORT_BYTES, "{} bytes", json.len());
        assert!(rep.truncated);
        assert!(!rep.changes.is_empty());
        eprintln!("worst-case report: {} changes, {} bytes of {}", rep.changes.len(), json.len(), MAX_REPORT_BYTES);
    }

    #[test]
    fn a_root_named_twice_is_read_and_reported_once() {
        let r = root();
        let roots = vec![r.path().to_path_buf(), r.path().to_path_buf()];
        let s = snapshot(&roots);
        fs::write(r.path().join(".envrc"), "").unwrap();
        assert_eq!(names(&changed(&s, &s.roots())), vec![(".envrc".into(), "created")]);
    }

    #[test]
    fn a_root_without_git_reports_a_created_git_config() {
        let d = tempfile::tempdir().unwrap();
        let roots = vec![d.path().to_path_buf()];
        let s = snapshot(&roots);
        fs::create_dir_all(d.path().join(".git/hooks")).unwrap();
        fs::write(d.path().join(".git/config"), "").unwrap();
        fs::write(d.path().join(".git/hooks/post-checkout"), "").unwrap();
        assert_eq!(
            names(&changed(&s, &roots)),
            vec![
                (".git/config".into(), "created"),
                (".git/hooks".into(), "created"),
                (".git/hooks/post-checkout".into(), "created"),
            ]
        );
    }

    /// The cost the PR reports: one snapshot plus one compare, against spawning `true`. Run with
    /// `cargo test --release --lib tripwire::tests::cost -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn cost() {
        let r = root();
        for n in crate::sandbox::PROTECTED_TOP {
            fs::write(r.path().join(n), "").ok();
        }
        for i in 0..20 {
            fs::write(r.path().join(format!(".git/hooks/h{i}.sample")), "").unwrap();
        }
        let roots = vec![r.path().to_path_buf()];
        let n = 2000;
        let t = std::time::Instant::now();
        for _ in 0..n {
            let s = snapshot(&roots);
            assert!(changed(&s, &roots).is_empty());
        }
        let trip = t.elapsed() / n;
        let t = std::time::Instant::now();
        for _ in 0..200 {
            std::process::Command::new("true").status().unwrap();
        }
        let spawn = t.elapsed() / 200;
        eprintln!("snapshot+compare over {} names: {trip:?}; spawn of true: {spawn:?}", snapshot(&roots).0.len());
    }
}
