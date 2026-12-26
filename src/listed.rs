//! listed.rs — the repositories git goes into from the one around a call's root or cwd, because its index lists their
//! folder (`git status` looks into each): where each lies, the ones their own indexes list included. Read from the disk
//! at each question, for the report of what a call changed (src/tripwire.rs) and for `repoConfigRunsCode`.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::facts::resolve_path;
use crate::gitconfig::{self, gitfile_path, index_facts, is_plain, is_seen_repository, named_path, read_path_file};
use crate::index::{self, Left, TOO_MANY, gitlinks};

/// The most listed folders with a `.git` read for one question.
pub const MAX_FOLDERS: usize = 256;

/// A folder an index lists that holds a `.git`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    /// The folder, real.
    pub path: PathBuf,
    /// The directories its `.git` leads to: the git directory, and the one its `commondir` names. A path that does not
    /// exist is listed too. Empty when the `.git` names none.
    pub dirs: Vec<PathBuf>,
}

impl Folder {
    /// The first directory its `.git` leads to that does not exist: git finds no repository in the folder.
    pub fn missing(&self) -> Option<&PathBuf> {
        self.dirs.iter().find(|d| d.symlink_metadata().is_err_and(|e| e.kind() == ErrorKind::NotFound))
    }
}

/// The folders found, sorted and once each, and why there may be more.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listed {
    pub folders: Vec<Folder>,
    pub unread: Option<&'static str>,
}

impl Listed {
    /// The directories the `.git` files of the folders lead to that do not exist.
    pub fn missing(&self) -> Vec<PathBuf> {
        self.folders.iter().filter_map(|f| f.missing().cloned()).collect()
    }

    /// Why git, run in the repository at `base` these were found from, may run a program one of them names: the reasons
    /// of the first folder whose config does, each after the folder, or that not all could be read. Empty when it does
    /// not.
    pub fn reasons(&self, base: &Path) -> Vec<String> {
        for f in self.folders.iter().filter(|f| f.missing().is_none()) {
            let Some(repo) = gitconfig::inspect(&f.path).filter(|r| r.runs_code) else { continue };
            let name = f.path.strip_prefix(base).unwrap_or(&f.path).to_string_lossy();
            let name = if is_plain(&name) { name.into_owned() } else { "a folder".into() };
            return repo.reasons.iter().map(|r| format!("in {name}, which git's index lists: {r}")).collect();
        }
        self.unread
            .map(|why| format!("the index of a repository {why}, so a folder it lists may name a program"))
            .into_iter()
            .collect()
    }
}

/// Finds the folders listed for the repositories around `from`.
pub fn find(from: &[PathBuf]) -> Listed {
    find_within(from, MAX_FOLDERS, Left::WHOLE)
}

fn find_within(from: &[PathBuf], most: usize, mut left: Left) -> Listed {
    let mut out = Listed::default();
    // Each repository to read, as its folder and the directories its `.git` leads to.
    let mut next: Vec<Folder> = from.iter().filter_map(|d| around(d)).collect();
    let mut read: Vec<Folder> = Vec::new();
    while let Some(repo) = next.pop() {
        if read.contains(&repo) {
            continue;
        }
        let found = listed_by(&repo, &mut left);
        read.push(repo);
        let found = found.unwrap_or_else(|why| {
            out.unread = Some(why);
            vec![]
        });
        for f in found {
            if out.folders.contains(&f) {
                continue;
            }
            if out.folders.len() == most {
                out.unread = Some(TOO_MANY);
                break;
            }
            out.folders.push(f.clone());
            next.push(f);
        }
    }
    out.folders.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// The repository git uses in `dir`: the nearest `.git` that is one.
fn around(dir: &Path) -> Option<Folder> {
    dir.canonicalize().ok()?.ancestors().filter_map(at).find(is_one)
}

fn is_one(f: &Folder) -> bool {
    f.dirs.first().is_some_and(|d| is_seen_repository(d, f.dirs.last().unwrap_or(d)))
}

/// The `.git` of `folder`, a real path; `None` when it certainly has none.
fn at(folder: &Path) -> Option<Folder> {
    let dot = folder.join(".git");
    let kind = match dot.symlink_metadata() {
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return None,
        md => md.map(|m| m.file_type()).ok(),
    };
    let real = |given: PathBuf| resolve_path(&given.to_string_lossy(), folder).path;
    let gitdir = match kind {
        Some(k) if k.is_dir() => Some(dot),
        Some(k) if k.is_symlink() && !dot.is_file() => match dot.canonicalize() {
            Ok(d) => Some(d),
            Err(_) => std::fs::read_link(&dot).ok().map(real),
        },
        Some(_) => gitfile_path(&dot).map(real),
        None => None,
    };
    let mut dirs: Vec<PathBuf> = gitdir.into_iter().collect();
    if let Some(text) = dirs.first().and_then(|d| read_path_file(&d.join("commondir")).ok()) {
        dirs.push(resolve_path(named_path(&text), &dirs[0]).path);
    }
    dirs.dedup();
    Some(Folder { path: folder.to_path_buf(), dirs })
}

/// The folders with a `.git` that the index of `repo` lists.
fn listed_by(repo: &Folder, left: &mut Left) -> Result<Vec<Folder>, &'static str> {
    if !is_one(repo) {
        return Ok(vec![]);
    }
    let (gitdir, common) = (&repo.dirs[0], repo.dirs.last().unwrap_or(&repo.dirs[0]));
    let (hash, elsewhere) = index_facts(gitdir, common).ok_or(index::NOT_READ)?;
    let work = match elsewhere {
        None => repo.path.clone(),
        // Git stops at a work tree that is not there.
        Some(w) => match w.canonicalize() {
            Ok(w) => w,
            Err(_) => return Ok(vec![]),
        },
    };
    let links = gitlinks(gitdir, &work, hash, left)?;
    Ok(links.iter().filter(|l| is_reached(&work, l)).filter_map(|l| at(&work.join(l).canonicalize().ok()?)).collect())
}

/// Whether git goes into `link` in `work`: a directory with no symlink on the way.
fn is_reached(work: &Path, link: &Path) -> bool {
    let mut at = work.to_path_buf();
    link.components().all(|c| {
        at.push(c);
        at.symlink_metadata().is_ok_and(|m| m.is_dir())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;

    fn git(at: &Path, args: &[&str]) {
        let mut c = Command::new("git");
        c.args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]).args(args);
        c.env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").current_dir(at);
        let out = c.output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn repository(at: &Path) {
        fs::create_dir_all(at).unwrap();
        git(at, &["init", "-q"]);
        git(at, &["commit", "-q", "--allow-empty", "-m", "a"]);
    }

    fn root() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        repository(&r);
        (d, r)
    }

    fn list(r: &Path, folder: &str) {
        let entry = format!("160000,{},{folder}", "1".repeat(40));
        git(r, &["update-index", "--add", "--cacheinfo", &entry]);
    }

    fn found(r: &Path) -> Listed {
        find(&[r.to_path_buf()])
    }

    // --- which folders ---

    #[test]
    fn a_listed_folder_is_found_with_what_its_git_leads_to_and_so_are_the_ones_it_lists() {
        let (_d, r) = root();
        for x in ["dir", "dir/inner", "file", "link", "unlisted"] {
            repository(&r.join(x));
        }
        fs::rename(r.join("file/.git"), r.join("store")).unwrap();
        fs::write(r.join("file/.git"), "gitdir: ../store\n").unwrap();
        fs::rename(r.join("link/.git"), r.join("other")).unwrap();
        std::os::unix::fs::symlink("../other", r.join("link/.git")).unwrap();
        git(&r.join("dir"), &["worktree", "add", "-q", r.join("tree").to_str().unwrap()]);
        fs::create_dir(r.join("empty")).unwrap();
        for x in ["dir", "file", "link", "tree", "empty", "gone"] {
            list(&r, x);
        }
        list(&r.join("dir"), "inner");
        let folder =
            |p: &str, dirs: &[&str]| Folder { path: r.join(p), dirs: dirs.iter().map(|d| r.join(d)).collect() };
        let all = vec![
            folder("dir", &["dir/.git"]),
            folder("dir/inner", &["dir/inner/.git"]),
            folder("file", &["store"]),
            folder("link", &["other"]),
            folder("tree", &["dir/.git/worktrees/tree", "dir/.git"]),
        ];
        assert_eq!(found(&r), Listed { folders: all, unread: None });
        // From a folder further in, the repository around it is the one read.
        fs::create_dir_all(r.join("a/b")).unwrap();
        assert_eq!(found(&r.join("a/b")), found(&r));
        let inner = found(&r.join("dir"));
        assert_eq!(inner.folders, [folder("dir/inner", &["dir/inner/.git"])]);
    }

    #[test]
    fn git_goes_into_no_folder_behind_a_symlink() {
        let (_d, r) = root();
        repository(&r.join("real/x"));
        std::os::unix::fs::symlink("real", r.join("way")).unwrap();
        list(&r, "way/x");
        assert_eq!(found(&r), Listed::default());
    }

    #[test]
    fn a_folder_whose_git_leads_to_nothing_that_exists_says_what_is_missing() {
        let (_d, r) = root();
        for x in ["d/a", "d/b", "store"] {
            fs::create_dir_all(r.join(x)).unwrap();
            list(&r, x);
        }
        fs::write(r.join("d/a/.git"), "gitdir: ../gone\n").unwrap();
        fs::write(r.join("d/b/.git"), "gitdir: ../../store\n").unwrap();
        assert_eq!(found(&r).missing(), [r.join("d/gone")]);
        // The directory a `commondir` names is one it leads to.
        fs::write(r.join("store/commondir"), "../common\n").unwrap();
        assert_eq!(found(&r).missing(), [r.join("d/gone"), r.join("common")]);
        assert_eq!(found(&r).reasons(&r), [] as [String; 0], "git finds no repository in either");
    }

    #[test]
    fn the_names_are_of_the_work_tree_the_config_names() {
        let (_d, r) = root();
        repository(&r.join("x"));
        repository(&r.join("w/y"));
        list(&r, "x");
        list(&r.join("x"), "y");
        assert_eq!(found(&r).folders.len(), 1, "x has no y");
        git(&r.join("x"), &["config", "core.worktree", "../../w"]);
        let paths: Vec<PathBuf> = found(&r).folders.into_iter().map(|f| f.path).collect();
        assert_eq!(paths, [r.join("w/y"), r.join("x")]);
    }

    #[test]
    fn a_work_tree_that_is_not_there_has_no_folders_and_a_config_not_read_is_said() {
        let (_d, r) = root();
        repository(&r.join("x"));
        repository(&r.join("x/y"));
        list(&r, "x");
        list(&r.join("x"), "y");
        let paths = |l: &Listed| l.folders.iter().map(|f| f.path.clone()).collect::<Vec<_>>();
        assert_eq!(paths(&found(&r)), [r.join("x"), r.join("x/y")]);
        let config = r.join("x/.git/config");
        fs::write(&config, "[core]\n\tworktree = ../../gone\n").unwrap();
        assert_eq!((paths(&found(&r)), found(&r).unread), (vec![r.join("x")], None));
        fs::remove_file(&config).unwrap();
        fs::create_dir(&config).unwrap();
        assert_eq!((paths(&found(&r)), found(&r).unread), (vec![r.join("x")], Some(index::NOT_READ)));
    }

    #[test]
    fn a_repository_with_sha256_ids_lists_its_folders() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        git(&r, &["init", "-q", "--object-format", "sha256"]);
        git(&r, &["init", "-q", "x"]);
        git(&r, &["update-index", "--add", "--cacheinfo", &format!("160000,{},x", "1".repeat(64))]);
        assert_eq!((found(&r).folders.len(), found(&r).unread), (1, None));
    }

    // --- when a listed folder names a program ---

    #[test]
    fn the_reasons_name_the_folder_and_the_key() {
        let (_d, r) = root();
        repository(&r.join("lib/x"));
        repository(&r.join("lib/x/y"));
        list(&r, "lib/x");
        list(&r.join("lib/x"), "y");
        assert_eq!(found(&r).reasons(&r), [] as [String; 0]);
        git(&r.join("lib/x/y"), &["config", "core.fsmonitor", "secret-value"]);
        let [reason] = &found(&r).reasons(&r)[..] else { panic!("one reason") };
        assert!(
            reason.starts_with("in lib/x/y, which git's index lists: ") && reason.contains("core.fsmonitor"),
            "{reason}"
        );
        assert!(!reason.contains("secret-value"), "{reason}");
        // A name that is not plain characters is not shown.
        fs::rename(r.join("lib/x/y"), r.join("lib/x/y (z)")).unwrap();
        list(&r.join("lib/x"), "y (z)");
        let reasons = found(&r).reasons(&r);
        assert!(reasons[0].starts_with("in a folder, which git's index lists: "), "{reasons:?}");
    }

    #[test]
    fn past_a_bound_or_with_an_index_not_read_the_list_says_so() {
        let (_d, r) = root();
        for x in ["a", "b", "c"] {
            repository(&r.join(x));
            list(&r, x);
        }
        let at = |most, bytes| find_within(std::slice::from_ref(&r), most, Left { bytes, ..Left::WHOLE });
        assert_eq!((at(3, 1 << 20).folders.len(), at(3, 1 << 20).unread), (3, None));
        assert_eq!((at(2, 1 << 20).folders.len(), at(2, 1 << 20).unread), (2, Some(TOO_MANY)));
        assert_eq!(at(3, 10).unread, Some(index::TOO_LARGE));
        let said = |l: Listed| l.reasons(&r).join("|");
        assert_eq!(
            said(at(2, 1 << 20)),
            "the index of a repository lists more folders than the host reads, so a folder it lists may name a program"
        );
        assert_eq!(
            said(at(3, 10)),
            "the index of a repository is larger than the host reads, so a folder it lists may name a program"
        );
        fs::write(r.join(".git/index"), "x").unwrap();
        assert_eq!(
            said(found(&r)),
            "the index of a repository could not be read, so a folder it lists may name a program"
        );
    }

    /// What one question costs: `cargo test --release --lib listed::tests::cost -- --ignored --nocapture`, with
    /// `WML_LIST` naming the repositories to read, `:` between them.
    #[test]
    #[ignore]
    fn cost() {
        for r in std::env::var("WML_LIST").unwrap_or_default().split(':').filter(|r| !r.is_empty()) {
            let mut took: Vec<_> = (0..21)
                .map(|_| {
                    let t = std::time::Instant::now();
                    std::hint::black_box(found(Path::new(r)));
                    t.elapsed()
                })
                .collect();
            took.sort();
            let l = found(Path::new(r));
            let (n, unread) = (l.folders.len(), l.unread);
            eprintln!("{:?} (slowest {:?}), {n} folders, unread: {unread:?}, {r}", took[10], took[20]);
        }
    }
}
