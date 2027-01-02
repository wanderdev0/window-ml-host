//! gitfacts.rs — the host's OWN git queries about one file in a mount: whether git ignores it, and whether git can
//! undo a write to it (window-ml's FILE_ATTACHMENTS.md, H7).
//!
//! These spawns are the host's, not a call's, so they run under a stricter belt than a call does: the person's global
//! and system config are not read (`git lfs install` puts a `filter.lfs.clean` there, which a content compare would
//! run), `GIT_DIR` and `GIT_WORK_TREE` are named so a repository's `core.worktree` cannot point the query elsewhere, and
//! no command that compares the work tree's content (`diff`, `status`, `add`) is ever run: undoability is decided by
//! hashing the file's bytes with `--no-filters` and comparing the blob with the index's and HEAD's entries.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::gitconfig::RepoConfig;
use crate::launcher;

/// How long one of the host's git queries may take before it is killed and its answer is unknown.
const GIT_TIMEOUT: Duration = Duration::from_secs(10);
/// The most bytes of a file hashed to decide undoability; past it the answer is false (asks), never a guess.
pub const MAX_HASHED: u64 = 64 << 20;
/// The most bytes of a query's stdout kept.
const MAX_STDOUT: usize = 1 << 20;

/// What the host's git queries need: the git program, found on the session's PATH.
pub struct Git {
    found: Option<PathBuf>,
    /// The file that runs, looked up at the first query: a caller that asks git nothing starts nothing.
    runs: OnceLock<Option<PathBuf>>,
    /// [`GIT_TIMEOUT`]; only a test has another.
    limit: Duration,
}

impl Git {
    /// Finds `git` on `path` the way `spawn` finds a program.
    pub fn on(path: &[PathBuf]) -> Git {
        let found = path.iter().map(|d| d.join("git")).find(|p| p.is_file());
        Git { found, runs: OnceLock::new(), limit: GIT_TIMEOUT }
    }

    /// The git that runs: the one found or, where that is macOS's launcher, the git behind it. `None` when there is no
    /// git; the launcher is never started.
    pub fn program(&self) -> Option<&Path> {
        self.runs.get_or_init(|| runs(self.found.as_deref()?, &launcher::behind)).as_deref()
    }

    /// The same git with another limit for each query.
    #[cfg(test)]
    pub(crate) fn with_limit(self, limit: Duration) -> Git {
        Git { limit, ..self }
    }

    /// Runs one query in the repository: `(exit code, stdout)`, `None` when git is missing, failed to start, or ran past
    /// the timeout (killed). `stdin` is written whole and closed.
    fn query(&self, repo: &RepoConfig, args: &[&str], stdin: Option<&mut (dyn Read + Send)>) -> Option<(i32, Vec<u8>)> {
        self.query_env(repo, &[], None, args, stdin)
    }

    /// [`Git::query`] with `extra` set over the belt and run in `cwd` (default: the work tree): the snapshot's scratch
    /// index and private object directory (src/snapshot.rs).
    pub(crate) fn query_env(
        &self,
        repo: &RepoConfig,
        extra: &[(String, String)],
        cwd: Option<&Path>,
        args: &[&str],
        stdin: Option<&mut (dyn Read + Send)>,
    ) -> Option<(i32, Vec<u8>)> {
        self.query_capped(repo, extra, cwd, args, stdin, MAX_STDOUT)
    }

    /// [`Git::query_env`] keeping at most `cap` bytes of stdout. A caller that must not act on a cut listing checks
    /// for `stdout.len() == cap`: the rest is drained unread.
    pub(crate) fn query_capped<A: AsRef<std::ffi::OsStr>>(
        &self,
        repo: &RepoConfig,
        extra: &[(String, String)],
        cwd: Option<&Path>,
        args: &[A],
        stdin: Option<&mut (dyn Read + Send)>,
        cap: usize,
    ) -> Option<(i32, Vec<u8>)> {
        let program = self.program()?;
        let git_dir = repo.git_dir.as_ref()?;
        let mut c = Command::new(program);
        c.env_clear()
            .envs(belt(git_dir, &repo.root))
            .envs(extra.iter().cloned())
            .current_dir(cwd.unwrap_or(&repo.root))
            .args(args)
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = c.spawn().ok()?;
        let mut w = if stdin.is_some() { Some(child.stdin.take()?) } else { None };
        let mut out = child.stdout.take()?;
        // The writer, the reader and the timeout run at once: git stops reading stdin while its stdout is full, so a
        // copy that finished before the reader started would block for ever on a large input, with no timeout.
        std::thread::scope(|scope| {
            let reader = scope.spawn(move || {
                let mut buf = Vec::new();
                let _ = out.by_ref().take(cap as u64).read_to_end(&mut buf);
                // Drain the rest so git is never blocked on a full pipe.
                let _ = std::io::copy(&mut out, &mut std::io::sink());
                buf
            });
            if let (Some(input), Some(mut w)) = (stdin, w.take()) {
                scope.spawn(move || {
                    // A write error (git exited early, or was killed) shows in the exit status below.
                    let _ = std::io::copy(input, &mut w);
                    let _ = w.flush();
                    // Dropping `w` closes git's stdin.
                });
            }
            let started = Instant::now();
            let status = loop {
                match child.try_wait() {
                    Ok(Some(s)) => break s,
                    Ok(None) if started.elapsed() < self.limit => std::thread::sleep(Duration::from_millis(2)),
                    _ => {
                        // Killing git closes both pipes, so the writer and the reader return and the scope ends.
                        let _ = child.kill();
                        let _ = child.wait();
                        return None;
                    }
                }
            };
            let stdout = reader.join().ok()?;
            Some((status.code()?, stdout))
        })
    }

    /// Whether git ignores `rel` (relative to the work tree): `None` when git cannot be asked.
    pub fn ignored(&self, repo: &RepoConfig, rel: &str) -> Option<bool> {
        match self.query(repo, &["check-ignore", "-q", "--", rel], None)? {
            (0, _) => Some(true),
            (1, _) => Some(false),
            _ => None,
        }
    }

    /// Whether a `git checkout` of `rel` would give back the bytes `content` holds now: the file is tracked at stage 0,
    /// carries no assume-unchanged or skip-worktree bit (either hides a change from git), and its blob is the index's
    /// and HEAD's. `None` when the repository's config runs code (the undo itself would run it) or git cannot be asked;
    /// `false` for an untracked, modified or ignored file, one over [`MAX_HASHED`], or a repository with no commit.
    pub fn undoable(&self, repo: &RepoConfig, rel: &str, size: u64, content: &mut (dyn Read + Send)) -> Option<bool> {
        if repo.runs_code || repo.git_dir.is_none() {
            return None;
        }
        let (code, out) = self.query(repo, &["ls-files", "-s", "-v", "-z", "--", rel], None)?;
        if code != 0 {
            return None;
        }
        let Some(index) = parse_ls_files(&out, rel) else { return Some(false) };
        if !index.plain {
            return Some(false);
        }
        let head = match self.query(repo, &["ls-tree", "-z", "HEAD", "--", rel], None)? {
            (0, out) => parse_ls_tree(&out, rel),
            // No HEAD: a repository with no commit has nothing to check out.
            _ => None,
        };
        let Some(head) = head else { return Some(false) };
        if head != index.blob || size > MAX_HASHED {
            return Some(false);
        }
        let mut limited = content.take(MAX_HASHED);
        let (code, out) = self.query(repo, &["hash-object", "--no-filters", "--stdin"], Some(&mut limited))?;
        if code != 0 {
            return None;
        }
        Some(String::from_utf8_lossy(&out).trim() == index.blob)
    }
}

/// The file to run for the git at `found`, with the lookup behind a launcher given, so a test can answer it. Any other
/// git runs by the path it was found at: a shim may go by the name it was started with.
fn runs(found: &Path, behind: &dyn Fn(&Path) -> Option<Result<PathBuf, String>>) -> Option<PathBuf> {
    match behind(&found.canonicalize().ok()?) {
        None => Some(found.to_path_buf()),
        Some(git) => git.ok(),
    }
}

/// How many `GIT_CONFIG_KEY_<n>` entries [`belt`] sets: a caller adding its own starts numbering here.
pub const BELT_CONFIG: usize = 5;

/// The environment of every host git query: nothing of the host's but `HOME`'s absence, the person's global and system
/// config off, the repository named and no other used, no optional locks, no prompt, no pager, no fsmonitor, and no
/// automatic maintenance or gc (either would write into the repository's object store, or start a detached process that
/// does).
pub fn belt(git_dir: &Path, work_tree: &Path) -> Vec<(String, String)> {
    let p = |p: &Path| p.to_string_lossy().into_owned();
    [
        ("GIT_DIR", p(git_dir)),
        ("GIT_WORK_TREE", p(work_tree)),
        ("GIT_CONFIG_GLOBAL", "/dev/null".into()),
        ("GIT_CONFIG_NOSYSTEM", "1".into()),
        ("GIT_OPTIONAL_LOCKS", "0".into()),
        ("GIT_TERMINAL_PROMPT", "0".into()),
        ("GIT_CONFIG_COUNT", BELT_CONFIG.to_string()),
        ("GIT_CONFIG_KEY_0", "core.fsmonitor".into()),
        ("GIT_CONFIG_VALUE_0", "false".into()),
        ("GIT_CONFIG_KEY_1", "core.pager".into()),
        ("GIT_CONFIG_VALUE_1", "cat".into()),
        ("GIT_CONFIG_KEY_2", "maintenance.auto".into()),
        ("GIT_CONFIG_VALUE_2", "false".into()),
        ("GIT_CONFIG_KEY_3", "gc.auto".into()),
        ("GIT_CONFIG_VALUE_3", "0".into()),
        ("GIT_CONFIG_KEY_4", "safe.bareRepository".into()),
        ("GIT_CONFIG_VALUE_4", "explicit".into()),
        ("LC_ALL", "C".into()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}

/// One index entry of `git ls-files -s -v -z`.
#[derive(Debug, PartialEq)]
struct IndexEntry {
    blob: String,
    /// Stage 0, a regular file's mode, and tag `H` (cached, neither assume-unchanged nor skip-worktree).
    plain: bool,
}

/// Reads the entry for exactly `rel` from `<tag> <mode> <blob> <stage>\t<path>\0` records.
fn parse_ls_files(out: &[u8], rel: &str) -> Option<IndexEntry> {
    out.split(|b| *b == 0).find_map(|rec| {
        let rec = std::str::from_utf8(rec).ok()?;
        let (meta, path) = rec.split_once('\t')?;
        if path != rel {
            return None;
        }
        let mut f = meta.split(' ');
        let (tag, mode, blob, stage) = (f.next()?, f.next()?, f.next()?, f.next()?);
        let plain = tag == "H" && stage == "0" && (mode == "100644" || mode == "100755");
        Some(IndexEntry { blob: blob.to_string(), plain })
    })
}

/// Reads HEAD's blob for exactly `rel` from `<mode> <type> <blob>\t<path>\0` records.
fn parse_ls_tree(out: &[u8], rel: &str) -> Option<String> {
    out.split(|b| *b == 0).find_map(|rec| {
        let rec = std::str::from_utf8(rec).ok()?;
        let (meta, path) = rec.split_once('\t')?;
        let mut f = meta.split(' ');
        let (_mode, kind, blob) = (f.next()?, f.next()?, f.next()?);
        (path == rel && kind == "blob").then(|| blob.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot_report::CallSnapshot;

    // --- reading git's records ---

    #[test]
    fn an_index_entry_is_plain_only_when_cached_at_stage_zero() {
        let rec = |tag: &str, stage: &str| format!("{tag} 100644 abc {stage}\ta.txt\0").into_bytes();
        assert_eq!(parse_ls_files(&rec("H", "0"), "a.txt"), Some(IndexEntry { blob: "abc".into(), plain: true }));
        assert!(!parse_ls_files(&rec("h", "0"), "a.txt").unwrap().plain, "assume-unchanged");
        assert!(!parse_ls_files(&rec("S", "0"), "a.txt").unwrap().plain, "skip-worktree");
        assert!(!parse_ls_files(&rec("H", "2"), "a.txt").unwrap().plain, "a conflict stage");
        assert_eq!(parse_ls_files(&rec("H", "0"), "b.txt"), None, "only the exact path");
        assert!(!parse_ls_files(b"H 120000 abc 0\ta.txt\0", "a.txt").unwrap().plain, "a symlink entry");
    }

    #[test]
    fn a_head_entry_is_a_blob_at_the_exact_path() {
        assert_eq!(parse_ls_tree(b"100644 blob abc\ta.txt\0", "a.txt").as_deref(), Some("abc"));
        assert_eq!(parse_ls_tree(b"040000 tree abc\ta.txt\0", "a.txt"), None);
        assert_eq!(parse_ls_tree(b"100644 blob abc\tsub/a.txt\0", "a.txt"), None);
    }

    // --- which git runs ---

    #[test]
    fn the_git_behind_a_launcher_runs_and_any_other_runs_by_the_path_it_was_found_at() {
        let d = tempfile::tempdir().unwrap();
        let (found, real) = (d.path().join("git"), d.path().canonicalize().unwrap().join("shim"));
        std::fs::write(&real, "x").unwrap();
        std::os::unix::fs::symlink(&real, &found).unwrap();
        assert_eq!(runs(&found, &|_| None).as_deref(), Some(&*found), "a shim keeps the name it was started with");
        let behind = |p: &Path| {
            assert_eq!(p, real, "the launcher is known by its real path");
            Some(Ok(PathBuf::from("/dev-folder/usr/bin/git")))
        };
        assert_eq!(runs(&found, &behind), Some("/dev-folder/usr/bin/git".into()));
        // pin: a launcher with no git behind it is no git, and is not started.
        assert_eq!(runs(&found, &|_| Some(Err("none".into()))), None);
        assert_eq!(runs(&d.path().join("missing"), &|_| None), None);
    }

    #[test]
    fn with_no_git_behind_the_launcher_every_query_is_unknown_and_the_snapshot_says_why() {
        let (d, repo) = repository();
        std::fs::write(repo.root.join("a"), "x").unwrap();
        let found =
            Git::on(&std::env::split_paths(&std::env::var_os("PATH").unwrap()).collect::<Vec<_>>()).found.unwrap();
        let git = |behind: Option<Result<PathBuf, String>>| Git {
            runs: OnceLock::from(runs(&found, &|_| behind.clone())),
            found: Some(found.clone()),
            limit: GIT_TIMEOUT,
        };
        let answers = |git: Git| {
            let (ignored, undoable) = (git.ignored(&repo, "a"), git.undoable(&repo, "a", 1, &mut &b"x"[..]));
            let snapshot = CallSnapshot::take(git, &repo, &d.path().join("scratch"), None);
            (ignored, undoable, snapshot.map(|_| ()))
        };
        assert_eq!(answers(git(None)), (Some(false), Some(false), Ok(())), "control: the git found is no launcher");
        let none = git(Some(Err(launcher::NO_GIT.into())));
        assert_eq!(answers(none), (None, None, Err("git could not be run".into())));
    }

    /// An empty repository, as the host reads it.
    fn repository() -> (tempfile::TempDir, RepoConfig) {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        assert!(Command::new("git").args(["init", "-q"]).current_dir(&r).status().unwrap().success());
        let repo = crate::gitconfig::inspect(&r).unwrap();
        (d, repo)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_hosts_git_on_usr_bin_is_the_one_behind_the_launcher() {
        let git = Git::on(&["/usr/bin".into()]);
        let program = git.program().expect("this Mac has a developer folder");
        assert_ne!(program, Path::new("/usr/bin/git"));
        assert_eq!(launcher::behind(Path::new("/usr/bin/git")), Some(Ok(program.to_path_buf())));
    }

    // --- the belt ---

    #[test]
    fn the_belt_turns_off_automatic_maintenance_and_gc_and_numbers_its_keys_from_zero() {
        let b: std::collections::HashMap<_, _> = belt(Path::new("/g"), Path::new("/w")).into_iter().collect();
        assert_eq!(b["GIT_CONFIG_COUNT"], BELT_CONFIG.to_string());
        let pairs: Vec<(String, String)> = (0..BELT_CONFIG)
            .map(|i| (b[&format!("GIT_CONFIG_KEY_{i}")].clone(), b[&format!("GIT_CONFIG_VALUE_{i}")].clone()))
            .collect();
        for want in [
            ("maintenance.auto", "false"),
            ("gc.auto", "0"),
            ("core.fsmonitor", "false"),
            ("core.pager", "cat"),
            ("safe.bareRepository", "explicit"),
        ] {
            assert!(pairs.contains(&(want.0.into(), want.1.into())), "{want:?} in {pairs:?}");
        }
        assert!(!b.contains_key(&format!("GIT_CONFIG_KEY_{BELT_CONFIG}")), "a caller's first key is free");
    }
}
