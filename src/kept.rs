//! kept.rs — the repositories git reads for a call's roots, wherever they lie in the roots: the one a root's `.git`
//! file or symlink points at, a worktree's main one, and what each keeps, its submodules under `modules`, its worktrees
//! under `worktrees`, theirs in turn. Found by a bounded walk before a sandboxed call starts, so the sandbox holds the
//! protected names of each. Past a bound, or at a directory that cannot be read, the call is refused with the reason.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::gitconfig::{common_dir, gitfile_path};
use crate::sandbox::PROTECTED_GIT;

/// The most repositories held for one call, over all its roots.
pub const MAX_REPOSITORIES: usize = 256;

/// The most names read for one call, over all its roots.
pub const MAX_NAMES: usize = 100_000;

/// The directories of a git directory that keep other repositories.
pub const KEEPERS: [&str; 2] = ["modules", "worktrees"];

/// The directories of a repository whose names are its branches' and tags': one called like a protected name is a
/// branch, unless it lies in a directory with git's own shape (`has_git_shape`).
pub const BRANCH_DIRS: [&str; 2] = ["refs", "logs"];

/// The names that together are git's own shape ([`Kept::shapes`]).
pub const SHAPE: [&str; 3] = ["HEAD", "objects", "refs"];

/// What the walk found, every path real and inside a root, each list sorted (a parent before what is in it).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Kept {
    /// Each existing `modules` and `worktrees` directory of a git directory: a call makes and removes no name in one.
    pub keepers: Vec<PathBuf>,
    /// Each directory that holds a protected name, or in a `refs` or `logs` has git's own shape: git may use it as a
    /// repository.
    pub repositories: Vec<PathBuf>,
    /// Those of the repositories that git reads for a root and that are not a `.git` directory at a root's top: a root's
    /// `.git` file or symlink names it, or a worktree's `commondir`.
    pub pointed: Vec<PathBuf>,
    /// Those of the repositories that lie in the `refs` or `logs` of another one.
    pub among_branches: Vec<PathBuf>,
    /// Directories that do not exist and that the `.git` file of a folder an index lists leads to (src/listed.rs): on
    /// macOS a call does not make one. The walk does not look for them.
    pub missing: Vec<PathBuf>,
}

impl Kept {
    /// The directories of branch names of every repository found, whether they exist or not. In one, only the names of a
    /// repository listed in `among_branches` are held.
    pub fn branch_dirs(&self) -> impl Iterator<Item = PathBuf> + '_ {
        self.repositories.iter().flat_map(|r| BRANCH_DIRS.iter().map(move |n| r.join(n)))
    }

    /// Whether `p` is such a directory or lies in one.
    pub fn is_among_branches(&self, p: &Path) -> bool {
        self.branch_dirs().any(|d| p.starts_with(d))
    }

    /// Whether `p`, neither a keeper nor a repository, lies in a keeper outside every repository in it.
    pub fn is_between(&self, p: &Path) -> bool {
        let deepest = |of: &[PathBuf]| of.iter().filter(|d| p.starts_with(d)).map(|d| d.components().count()).max();
        deepest(&self.keepers) > deepest(&self.repositories)
    }

    /// Every name held in the repositories and the keepers, the absent ones included.
    pub fn held(&self) -> impl Iterator<Item = PathBuf> + '_ {
        self.repositories.iter().chain(&self.keepers).flat_map(|r| PROTECTED_GIT.iter().map(move |n| r.join(n)))
    }

    /// What makes each repository among branches one, as far as it exists: without it the repository is held no more.
    pub fn shapes(&self) -> impl Iterator<Item = PathBuf> + '_ {
        let all = self.among_branches.iter().flat_map(|r| SHAPE.iter().map(move |n| r.join(n)));
        all.filter(|p| p.symlink_metadata().is_ok())
    }
}

/// The two bounds, as values so that a test reaches them with a few files.
#[derive(Debug, Clone, Copy)]
struct Bounds {
    repositories: usize,
    names: usize,
}

/// Finds what the roots' repositories keep, or says why the call cannot be held.
pub fn find(roots: &[PathBuf]) -> Result<Kept, String> {
    find_within(roots, Bounds { repositories: MAX_REPOSITORIES, names: MAX_NAMES })
}

fn find_within(roots: &[PathBuf], bounds: Bounds) -> Result<Kept, String> {
    let real: Vec<PathBuf> = roots.iter().filter_map(|r| r.canonicalize().ok()).collect();
    let mut kept = Kept::default();
    let mut names = 0usize;
    let mut seen: Vec<PathBuf> = Vec::new();
    // These are held as each root's own names are.
    let own: Vec<PathBuf> = real.iter().map(|r| r.join(".git")).filter(|d| is_real_dir(d)).collect();
    for (root, dir) in roots.iter().flat_map(|r| git_dirs(r).into_iter().map(move |d| (r, d))) {
        // Outside every root nothing is writable, so there is nothing to hold.
        if !real.iter().any(|r| dir.starts_with(r)) {
            continue;
        }
        let pointed = !own.contains(&dir);
        if pointed {
            kept.pointed.push(dir.clone());
            if !kept.repositories.contains(&dir) {
                kept.repositories.push(dir.clone());
            }
        }
        for keeper in KEEPERS {
            let top = dir.join(keeper);
            // Two roots may share one (a worktree's root beside its repository's).
            if seen.contains(&top) || !is_real_dir(&top) {
                continue;
            }
            seen.push(top.clone());
            walk(root, top, &mut kept, &mut names, bounds)?;
        }
        if kept.repositories.len() > bounds.repositories {
            return Err(too_many_repositories(root));
        }
    }
    for list in [&mut kept.keepers, &mut kept.repositories, &mut kept.pointed, &mut kept.among_branches] {
        list.sort();
        list.dedup();
    }
    Ok(kept)
}

/// Whether `full`, a resolved path, is a protected name of a repository that git reads for a root, or beneath one. Read from the disk at each question, and compared in any case, as `put::is_protected` does.
pub fn is_pointed_name(full: &Path, roots: &[PathBuf]) -> bool {
    let full = full.to_string_lossy().to_lowercase();
    roots.iter().flat_map(|r| git_dirs(r)).any(|dir| {
        let dir = dir.to_string_lossy().to_lowercase();
        let Some(rel) = full.strip_prefix(&dir).and_then(|r| r.strip_prefix('/')) else { return false };
        let mut parts = rel.split('/');
        let first = parts.next().unwrap_or_default();
        PROTECTED_GIT.contains(&first) || KEEPERS.contains(&first) && parts.any(|c| PROTECTED_GIT.contains(&c))
    })
}

/// The directories git reads for the repository at `root`'s top, resolved: what `.git` is or names, and for a linked
/// worktree its main repository's too. None when there is none, or it points at nothing that exists.
fn git_dirs(root: &Path) -> Vec<PathBuf> {
    let dot = root.join(".git");
    let named = if dot.is_dir() { Some(dot) } else { gitfile_path(&dot).map(|p| root.join(p)) };
    let Some(dir) = named.and_then(|d| d.canonicalize().ok()).filter(|d| d.is_dir()) else { return Vec::new() };
    let common = common_dir(&dir);
    std::iter::once(dir).chain(common).collect()
}

/// Whether git would take `dir` for a repository by what is in it: `HEAD`, `objects` and `refs`. (With a `commondir` git
/// asks for `HEAD` alone, so that is enough beside one.)
pub fn has_git_shape(dir: &Path) -> bool {
    dir.join("HEAD").symlink_metadata().is_ok()
        && (dir.join("commondir").is_file() || dir.join("objects").is_dir() && dir.join("refs").is_dir())
}

fn is_real_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
}

/// Reads everything below the keeper `top`. A symlink is not followed, and a held name is not read: the whole of it is
/// held.
fn walk(root: &Path, top: PathBuf, kept: &mut Kept, names: &mut usize, bounds: Bounds) -> Result<(), String> {
    kept.keepers.push(top.clone());
    // Each directory with whether it is, or lies in, a `refs` or `logs` of a repository.
    let mut stack = vec![(top, false)];
    while let Some((dir, branches)) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            // Gone since its parent was read.
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => return Err(unreadable(root)),
        };
        let mut below = Vec::new();
        let mut holds = false;
        for entry in entries {
            let entry = entry.map_err(|_| unreadable(root))?;
            *names += 1;
            if *names > bounds.names {
                return Err(too_many_names(root));
            }
            let name = entry.file_name();
            if is_one_of(&name.to_string_lossy(), PROTECTED_GIT) {
                holds = true;
                continue;
            }
            if entry.file_type().map_err(|_| unreadable(root))?.is_dir() {
                below.push(entry.path());
            }
        }
        // A keeper that holds a name has a submodule or a worktree called that: held, and still no repository.
        let repository = !kept.keepers.contains(&dir) && if branches { has_git_shape(&dir) } else { holds };
        if repository && branches {
            kept.among_branches.push(dir.clone());
        }
        if repository && !kept.repositories.contains(&dir) {
            kept.repositories.push(dir.clone());
            if kept.repositories.len() > bounds.repositories {
                return Err(too_many_repositories(root));
            }
        }
        // Only a repository's own `modules` and `worktrees` keep others: a branch may have the name too.
        if repository {
            for b in &below {
                if b.file_name().is_some_and(|n| is_one_of(&n.to_string_lossy(), &KEEPERS)) {
                    kept.keepers.push(b.clone());
                }
            }
        }
        // A repository's own directories are read as a repository's, wherever it lies.
        let named = |b: &Path, of: &[&str]| b.file_name().is_some_and(|n| is_one_of(&n.to_string_lossy(), of));
        stack.extend(below.into_iter().map(|b| {
            let branches = if repository { named(&b, &BRANCH_DIRS) } else { branches };
            (b, branches)
        }));
    }
    Ok(())
}

/// Whether `name` is one of `names` as the file system compares them: in any case on macOS.
fn is_one_of(name: &str, names: &[&str]) -> bool {
    names.iter().any(|n| if cfg!(target_os = "macos") { n.eq_ignore_ascii_case(name) } else { *n == name })
}

fn too_many_repositories(root: &Path) -> String {
    format!(
        "the root {} has more than {MAX_REPOSITORIES} repositories under .git/modules and .git/worktrees, more than this \
         sandbox can protect one by one: remove worktrees or submodules it no longer needs, or use a root with fewer",
        root.display()
    )
}

fn too_many_names(root: &Path) -> String {
    format!(
        "the root {} has more than {MAX_NAMES} files under .git/modules and .git/worktrees, more than one call looks \
         through: run git gc in its submodules outside the sandbox, or use a smaller root",
        root.display()
    )
}

fn unreadable(root: &Path) -> String {
    format!(
        "the root {} has a directory under .git/modules or .git/worktrees that cannot be read, so its files cannot be \
         protected: make it readable, or use another root",
        root.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn root() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        (d, r)
    }

    fn repository(at: &Path) {
        fs::create_dir_all(at.join("refs/heads")).unwrap();
        fs::write(at.join("config"), "").unwrap();
    }

    const ROOMY: Bounds = Bounds { repositories: 256, names: 1000 };

    #[test]
    fn finds_submodules_worktrees_and_theirs() {
        let (_d, r) = root();
        let g = r.join(".git");
        let all = ["modules/a", "modules/a/modules/b", "modules/a/worktrees/w", "modules/libs/x", "worktrees/t"];
        for k in all {
            repository(&g.join(k));
        }
        fs::remove_file(g.join("worktrees/t/config")).unwrap();
        fs::write(g.join("worktrees/t/commondir"), "../..").unwrap();
        let k = find(std::slice::from_ref(&r)).unwrap();
        assert_eq!(k.repositories, all.map(|a| g.join(a)));
        let keepers = ["modules", "modules/a/modules", "modules/a/worktrees", "worktrees"];
        assert_eq!(k.keepers, keepers.map(|a| g.join(a)));
        let listed = (all.len() + keepers.len()) * PROTECTED_GIT.len();
        assert_eq!(k.held().count(), listed, "an absent name is listed too");
    }

    #[test]
    fn among_branches_a_directory_is_a_repository_only_with_gits_own_shape() {
        let (_d, r) = root();
        let a = r.join(".git/modules/a");
        repository(&a);
        for branch in ["refs/heads/fix/hooks", "refs/remotes/origin/config", "logs/refs/heads/fix/hooks"] {
            fs::create_dir_all(a.join(branch).parent().unwrap()).unwrap();
            fs::write(a.join(branch), "").unwrap();
        }
        let k = find(std::slice::from_ref(&r)).unwrap();
        assert_eq!((k.repositories, k.among_branches), (vec![a.clone()], vec![]));
        // One with the shape is held, with or without a protected name in it yet, and so is what it keeps.
        let x = a.join("refs/x");
        for d in ["objects", "refs", "modules"] {
            fs::create_dir_all(x.join(d)).unwrap();
        }
        repository(&x.join("modules/y"));
        assert_eq!(find(std::slice::from_ref(&r)).unwrap().among_branches, [] as [PathBuf; 0], "no HEAD");
        fs::write(x.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let k = find(&[r]).unwrap();
        assert_eq!(k.repositories, [a, x.clone(), x.join("modules/y")]);
        assert_eq!(k.among_branches, std::slice::from_ref(&x));
        assert!(k.keepers.contains(&x.join("modules")) && k.is_among_branches(&x.join("modules/y")));
    }

    #[test]
    fn a_submodule_called_like_a_held_name_leaves_its_keeper_a_keeper() {
        let (_d, r) = root();
        let m = r.join(".git/modules");
        repository(&m.join("config"));
        repository(&m.join("a"));
        let k = find(&[r]).unwrap();
        assert_eq!((k.keepers.clone(), k.repositories.clone()), (vec![m.clone()], vec![m.join("a")]));
        assert!(k.held().any(|h| h == m.join("config")));
    }

    #[test]
    fn a_root_without_a_repository_or_without_kept_ones_has_nothing_to_hold() {
        let (_d, r) = root();
        assert_eq!(find(std::slice::from_ref(&r)).unwrap(), Kept::default());
        repository(&r.join(".git"));
        assert_eq!(find(&[r]).unwrap(), Kept::default());
    }

    #[test]
    fn a_git_file_is_followed_to_a_directory_inside_a_root_only() {
        let (_d, r) = root();
        let (_e, outside) = root();
        repository(&r.join("main/.git/worktrees/w"));
        fs::create_dir(r.join("w")).unwrap();
        fs::write(r.join("w/.git"), "gitdir: ../main/.git/worktrees/w\n").unwrap();
        let there = r.join("main/.git/worktrees/w");
        let k = find(&[r.join("w"), r.join("main")]).unwrap();
        assert_eq!(k.repositories, std::slice::from_ref(&there), "listed once for both roots");
        assert_eq!(k.pointed, [there]);
        assert_eq!(find(&[r.join("w")]).unwrap(), Kept::default(), "outside the only root nothing is writable");
        repository(&outside.join("kept"));
        fs::write(r.join("w/.git"), format!("gitdir: {}\n", outside.join("kept").display())).unwrap();
        assert_eq!(find(&[r.join("w")]).unwrap(), Kept::default());
        fs::write(r.join("w/.git"), "gitdir: ../gone\n").unwrap();
        assert_eq!(find(&[r.join("w")]).unwrap(), Kept::default());
        // The path is read as git reads it: a space at its end is part of the name.
        repository(&r.join("w/kept "));
        fs::write(r.join("w/.git"), "gitdir: kept \n").unwrap();
        assert_eq!(find(&[r.join("w")]).unwrap().pointed, [r.join("w/kept ")]);
    }

    #[test]
    fn a_git_that_is_not_a_regular_file_is_not_opened() {
        let (_d, r) = root();
        assert!(std::process::Command::new("mkfifo").arg(r.join(".git")).status().unwrap().success());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(find(&[r]));
        });
        let found = rx.recv_timeout(std::time::Duration::from_secs(10)).expect("find returns");
        assert_eq!(found, Ok(Kept::default()));
    }

    #[test]
    fn a_symlink_is_not_followed_and_a_held_directory_is_not_read() {
        let (_d, r) = root();
        let g = r.join(".git");
        repository(&g.join("modules/a"));
        repository(&g.join("modules/a/hooks/inner"));
        repository(&r.join("elsewhere"));
        std::os::unix::fs::symlink(r.join("elsewhere"), g.join("modules/link")).unwrap();
        assert_eq!(find(&[r]).unwrap().repositories, [g.join("modules/a")]);
    }

    #[test]
    fn past_the_bound_on_repositories_the_reason_says_what_to_do() {
        let (_d, r) = root();
        for n in ["a", "b", "c"] {
            repository(&r.join(".git/modules").join(n));
        }
        let at = |repositories| find_within(std::slice::from_ref(&r), Bounds { repositories, ..ROOMY });
        assert!(at(3).is_ok());
        let want = format!(
            "the root {} has more than 256 repositories under .git/modules and .git/worktrees, more than this sandbox \
             can protect one by one: remove worktrees or submodules it no longer needs, or use a root with fewer",
            r.display()
        );
        assert_eq!(at(2).unwrap_err(), want);
    }

    #[test]
    fn past_the_bound_on_names_the_reason_says_what_to_do() {
        let (_d, r) = root();
        repository(&r.join(".git/modules/a"));
        // `a`, then `refs` and `config` in it, then `heads`.
        let at = |names| find_within(std::slice::from_ref(&r), Bounds { names, ..ROOMY });
        assert!(at(4).is_ok());
        let want = format!(
            "the root {} has more than 100000 files under .git/modules and .git/worktrees, more than one call looks \
             through: run git gc in its submodules outside the sandbox, or use a smaller root",
            r.display()
        );
        assert_eq!(at(3).unwrap_err(), want);
    }

    #[test]
    fn a_directory_that_cannot_be_read_is_a_reason() {
        let (_d, r) = root();
        let shut = r.join(".git/modules/a/objects");
        repository(&r.join(".git/modules/a"));
        fs::create_dir(&shut).unwrap();
        fs::set_permissions(&shut, fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads a directory of any mode.
        let reads_all = fs::read_dir(&shut).is_ok();
        let got = find(std::slice::from_ref(&r));
        fs::set_permissions(&shut, fs::Permissions::from_mode(0o700)).unwrap();
        if reads_all {
            return;
        }
        let want = format!(
            "the root {} has a directory under .git/modules or .git/worktrees that cannot be read, so its files cannot \
             be protected: make it readable, or use another root",
            r.display()
        );
        assert_eq!(got.unwrap_err(), want);
    }
}
