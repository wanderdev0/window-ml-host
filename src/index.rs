//! index.rs — the folders a git index lists as repositories of their own (its gitlinks: submodules, and any folder with
//! a `.git` that was added), read from the index file by the host itself: no git is started, and nothing the repository
//! configures is run. Versions 2 to 4, a split index and a sparse one are read. An index the host cannot read whole is
//! an error with the reason, never a shorter list.

use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{Mode, OFlags};

/// The most bytes of index files read for one question, over all the repositories it reads.
pub const MAX_BYTES: u64 = 128 << 20;

/// The two reasons an index is not read whole, as a person reads them after "the index of a repository".
pub const TOO_LARGE: &str = "is larger than the host reads";
pub const NOT_READ: &str = "could not be read";

const GITLINK: u32 = 0o160000;
const DIRECTORY: u32 = 0o040000;
const TYPE: u32 = 0o170000;

/// The gitlinks of the repository at `gitdir`, as paths in its work tree, once each. `hash` is the length of its object
/// ids in bytes; what is read comes off `left`. No index lists nothing. A folder a sparse index keeps closed
/// is not looked into: as long as it is not in the work tree, git does not either, and once it is there it is an error.
pub fn gitlinks(gitdir: &Path, work: &Path, hash: usize, left: &mut u64) -> Result<Vec<PathBuf>, &'static str> {
    let Some(own) = read(&gitdir.join("index"), left)? else { return Ok(vec![]) };
    let mut index = parse(&own, hash).ok_or(NOT_READ)?;
    if let Some(base) = &index.base {
        let name: String = base.iter().map(|b| format!("{b:02x}")).collect();
        let shared = read(&gitdir.join(format!("sharedindex.{name}")), left)?.ok_or(NOT_READ)?;
        let shared = parse(&shared, hash).filter(|s| s.base.is_none()).ok_or(NOT_READ)?;
        // One of these the index has dropped since is listed too: more than git reads, never less.
        index.links.extend(shared.links);
        index.closed.extend(shared.closed);
    }
    let paths = |of: Vec<Vec<u8>>| of.iter().map(|n| plain(n)).collect::<Option<Vec<PathBuf>>>().ok_or(NOT_READ);
    if paths(index.closed)?.iter().any(|d| work.join(d).symlink_metadata().is_ok()) {
        return Err(NOT_READ);
    }
    let mut links = paths(index.links)?;
    links.sort();
    links.dedup();
    Ok(links)
}

/// The path of an entry when it is one git writes: UTF-8, relative, with no `.`, `..` or `.git` in it.
fn plain(name: &[u8]) -> Option<PathBuf> {
    let p = Path::new(std::ffi::OsStr::from_bytes(name));
    let normal = |c: Component| matches!(c, Component::Normal(n) if !n.eq_ignore_ascii_case(".git"));
    let ok = !name.is_empty() && p.to_str().is_some() && p.components().all(normal);
    ok.then(|| p.components().collect())
}

/// The bytes of the regular file `p`, `None` when there is none. Opened without waiting, so a FIFO does not hold the
/// host.
fn read(p: &Path, left: &mut u64) -> Result<Option<Vec<u8>>, &'static str> {
    let file = match rustix::fs::open(p, OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => std::fs::File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(_) => return Err(NOT_READ),
    };
    let meta = file.metadata().map_err(|_| NOT_READ)?;
    if !meta.is_file() {
        return Err(NOT_READ);
    }
    if meta.len() > *left {
        return Err(TOO_LARGE);
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(*left + 1).read_to_end(&mut bytes).map_err(|_| NOT_READ)?;
    *left = left.checked_sub(bytes.len() as u64).ok_or(TOO_LARGE)?;
    Ok(Some(bytes))
}

/// What one index file lists, names as written.
#[derive(Debug, Default, PartialEq)]
struct Listing {
    links: Vec<Vec<u8>>,
    /// The folders a sparse index keeps as one entry.
    closed: Vec<Vec<u8>>,
    /// The object id naming the shared index this one adds to.
    base: Option<Vec<u8>>,
}

/// Takes `n` bytes off the front.
fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = b.split_at_checked(n)?;
    *b = tail;
    Some(head)
}

fn u32_of(b: &mut &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(take(b, 4)?.try_into().ok()?))
}

/// Reads one index file (git's gitformat-index). `None` for anything that is not one the host knows. The checksum at
/// the end is not compared, as git does not when it reads one.
fn parse(file: &[u8], hash: usize) -> Option<Listing> {
    let mut b = file.get(..file.len().checked_sub(hash)?)?;
    if take(&mut b, 4)? != b"DIRC" {
        return None;
    }
    let version = u32_of(&mut b).filter(|v| (2..=4).contains(v))?;
    let entries = u32_of(&mut b)?;
    let mut out = Listing::default();
    // Version 4 writes each name as what it changes of the one before.
    let mut name: Vec<u8> = Vec::new();
    for _ in 0..entries {
        let stat = take(&mut b, 40)?;
        let mode = u32::from_be_bytes(stat[24..28].try_into().ok()?);
        take(&mut b, hash)?;
        let flags = take(&mut b, 2)?;
        let extended = flags[0] & 0x40 != 0;
        if extended {
            take(&mut b, 2)?;
        }
        if version == 4 {
            name.truncate(name.len().checked_sub(varint(&mut b)?)?);
        } else {
            name.clear();
        }
        let len = b.iter().position(|c| *c == 0)?;
        name.extend(take(&mut b, len)?);
        let padding = if version == 4 { 1 } else { 8 - (40 + hash + 2 + if extended { 2 } else { 0 } + len) % 8 };
        take(&mut b, padding)?;
        match mode & TYPE {
            GITLINK => out.links.push(name.clone()),
            DIRECTORY => out.closed.push(name.clone()),
            _ => {}
        }
    }
    while !b.is_empty() {
        let kind = take(&mut b, 4)?;
        let size = u32_of(&mut b)? as usize;
        let body = take(&mut b, size)?;
        if kind == b"link" {
            let base = body.get(..hash)?;
            out.base = base.iter().any(|x| *x != 0).then(|| base.to_vec());
        }
    }
    Some(out)
}

/// The number git writes with seven bits a byte, one added at each byte that has another after it.
fn varint(b: &mut &[u8]) -> Option<usize> {
    let mut c = take(b, 1)?[0];
    let mut v = usize::from(c & 127);
    while c & 128 != 0 {
        c = take(b, 1)?[0];
        v = v.checked_add(1)?.checked_mul(128)?.checked_add(usize::from(c & 127))?;
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn git(at: &Path, args: &[&str]) {
        let mut c = Command::new("git");
        c.args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]).args(args);
        c.env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").current_dir(at);
        let out = c.output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// A repository listing three folders of their own among files, two with names longer than the length field holds or
    /// sharing a prefix.
    fn listing(format: &str) -> (tempfile::TempDir, PathBuf, Vec<PathBuf>) {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        git(&r, &["init", "-q", "--object-format", format]);
        std::fs::create_dir(r.join("sub")).unwrap();
        for f in ["a", "sub/a", "sub/b", "z"] {
            std::fs::write(r.join(f), "x").unwrap();
        }
        git(&r, &["add", "."]);
        let id = "1".repeat(if format == "sha1" { 40 } else { 64 });
        let long = format!("sub/{}/x", vec!["n".repeat(200); 21].join("/"));
        let mut links = vec!["sub/ab".to_string(), "sub/lib".into(), long];
        links.sort();
        for l in &links {
            git(&r, &["update-index", "--add", "--cacheinfo", &format!("160000,{id},{l}")]);
        }
        (d, r, links.into_iter().map(PathBuf::from).collect())
    }

    fn read_all(r: &Path, hash: usize) -> Result<Vec<PathBuf>, &'static str> {
        gitlinks(&r.join(".git"), r, hash, &mut { MAX_BYTES })
    }

    // --- what git writes ---

    #[test]
    fn every_version_and_both_hashes_list_the_same_folders() {
        for (format, hash) in [("sha1", 20), ("sha256", 32)] {
            let (_d, r, links) = listing(format);
            for version in ["2", "3", "4"] {
                git(&r, &["update-index", "--index-version", version]);
                // An entry with the extended flags.
                git(&r, &["update-index", "--skip-worktree", "z"]);
                assert_eq!(read_all(&r, hash), Ok(links.clone()), "{format}, version {version}");
                git(&r, &["update-index", "--no-skip-worktree", "z"]);
                assert_eq!(read_all(&r, hash), Ok(links.clone()), "{format}, version {version}, plain");
            }
        }
    }

    #[test]
    fn a_split_index_lists_what_both_files_do() {
        let (_d, r, mut links) = listing("sha1");
        git(&r, &["update-index", "--split-index"]);
        git(&r, &["update-index", "--add", "--cacheinfo", &format!("160000,{},w", "1".repeat(40))]);
        links.push("w".into());
        let shared = std::fs::read_dir(r.join(".git")).unwrap().flatten().map(|e| e.path());
        let shared: Vec<PathBuf> = shared.filter(|p| p.to_string_lossy().contains("sharedindex.")).collect();
        assert!(!shared.is_empty(), "git split it");
        assert_eq!(read_all(&r, 20), Ok(links));
        shared.iter().for_each(|p| std::fs::remove_file(p).unwrap());
        assert_eq!(read_all(&r, 20), Err(NOT_READ));
    }

    #[test]
    fn a_folder_a_sparse_index_keeps_closed_is_an_error_once_it_is_in_the_work_tree() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        git(&r, &["init", "-q"]);
        for n in ["in", "out"] {
            std::fs::create_dir(r.join(n)).unwrap();
            std::fs::write(r.join(n).join("f"), "x").unwrap();
        }
        git(&r, &["add", "."]);
        git(&r, &["commit", "-q", "-m", "a"]);
        git(&r, &["sparse-checkout", "set", "--cone", "--sparse-index", "in"]);
        let own = std::fs::read(r.join(".git/index")).unwrap();
        assert_eq!(parse(&own, 20).unwrap().closed, [b"out/".to_vec()], "git closed it");
        assert_eq!(read_all(&r, 20), Ok(vec![]));
        std::fs::create_dir(r.join("out")).unwrap();
        assert_eq!(read_all(&r, 20), Err(NOT_READ));
    }

    // --- what the host does not read ---

    #[test]
    fn no_index_lists_nothing_and_one_that_is_not_a_file_or_is_cut_is_an_error() {
        let (_d, r, _) = listing("sha1");
        let index = r.join(".git/index");
        let whole = std::fs::read(&index).unwrap();
        for cut in 0..whole.len() - 1 {
            let _ = parse(&whole[..cut], 20);
        }
        std::fs::write(&index, &whole[..whole.len() / 2]).unwrap();
        assert_eq!(read_all(&r, 20), Err(NOT_READ));
        std::fs::write(&index, "").unwrap();
        assert_eq!(read_all(&r, 20), Err(NOT_READ));
        std::fs::remove_file(&index).unwrap();
        assert_eq!(read_all(&r, 20), Ok(vec![]));
        assert!(Command::new("mkfifo").arg(&index).status().unwrap().success());
        assert_eq!(read_all(&r, 20), Err(NOT_READ));
    }

    #[test]
    fn past_the_bound_the_index_is_too_large() {
        let (_d, r, links) = listing("sha1");
        let size = std::fs::metadata(r.join(".git/index")).unwrap().len();
        let at = |mut left: u64| gitlinks(&r.join(".git"), &r, 20, &mut left).map(|l| (l, left));
        assert_eq!(at(size), Ok((links, 0)));
        assert_eq!(at(size - 1), Err(TOO_LARGE));
    }

    #[test]
    fn a_name_git_does_not_write_is_an_error() {
        for bad in ["", "/etc", "../x", "a/../../x", "a/.git/b", "a/.GIT"] {
            assert_eq!(plain(bad.as_bytes()), None, "{bad}");
        }
        assert_eq!(plain(b"a/\xff"), None);
        assert_eq!(plain(b"a/b/"), Some("a/b".into()));
    }
}
