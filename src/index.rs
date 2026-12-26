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

/// The most bytes of names of listed folders kept for one question, and the most parts of them looked up on the disk.
pub const MAX_NAMES: usize = 1 << 20;
pub const MAX_PARTS: usize = 20_000;

/// What one question may still read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Left {
    pub bytes: u64,
    pub names: usize,
    pub parts: usize,
}

impl Left {
    pub const WHOLE: Left = Left { bytes: MAX_BYTES, names: MAX_NAMES, parts: MAX_PARTS };

    /// Takes one listed name off; `None` past a bound. The length comes first: a name past it is not looked through.
    fn list(&mut self, name: &[u8]) -> Option<()> {
        self.names = self.names.checked_sub(name.len())?;
        self.parts = self.parts.checked_sub(1 + name.iter().filter(|c| **c == b'/').count())?;
        Some(())
    }
}

/// The three reasons an index is not read whole, as a person reads them after "the index of a repository".
pub const TOO_LARGE: &str = "is larger than the host reads";
pub const TOO_MANY: &str = "lists more folders than the host reads";
pub const NOT_READ: &str = "could not be read";

const GITLINK: u32 = 0o160000;
const DIRECTORY: u32 = 0o040000;
const TYPE: u32 = 0o170000;

/// The gitlinks of the repository at `gitdir`, as paths in its work tree, once each. `hash` is the length of its object
/// ids in bytes; what is read comes off `left`. No index lists nothing. A folder a sparse index keeps closed
/// is not looked into: as long as it is not in the work tree, git does not either, and once it is there it is an error.
pub fn gitlinks(gitdir: &Path, work: &Path, hash: usize, left: &mut Left) -> Result<Vec<PathBuf>, &'static str> {
    let Some(own) = read(&gitdir.join("index"), left)? else { return Ok(vec![]) };
    let mut index = parse(&own, hash, left).ok_or(NOT_READ)?;
    if let Some(base) = &index.base {
        let name: String = base.iter().map(|b| format!("{b:02x}")).collect();
        let shared = read(&gitdir.join(format!("sharedindex.{name}")), left)?.ok_or(NOT_READ)?;
        let shared = parse(&shared, hash, left).filter(|s| s.base.is_none()).ok_or(NOT_READ)?;
        // One of these the index has dropped since is listed too: more than git reads, never less.
        index.links.extend(shared.links);
        index.closed.extend(shared.closed);
        index.over |= shared.over;
    }
    if index.over {
        return Err(TOO_MANY);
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
fn read(p: &Path, left: &mut Left) -> Result<Option<Vec<u8>>, &'static str> {
    let file = match rustix::fs::open(p, OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => std::fs::File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(_) => return Err(NOT_READ),
    };
    let meta = file.metadata().map_err(|_| NOT_READ)?;
    if !meta.is_file() {
        return Err(NOT_READ);
    }
    if meta.len() > left.bytes {
        return Err(TOO_LARGE);
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(left.bytes + 1).read_to_end(&mut bytes).map_err(|_| NOT_READ)?;
    left.bytes = left.bytes.checked_sub(bytes.len() as u64).ok_or(TOO_LARGE)?;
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
    /// It lists more than was left to read, and the rest was not looked at.
    over: bool,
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
/// the end is not compared, as git does not when it reads one. What git reads more than one way (the length of a name, and
/// where the entries and extensions start when it reads with threads) has to say the same in each.
fn parse(file: &[u8], hash: usize, left: &mut Left) -> Option<Listing> {
    let mut b = file.get(..file.len().checked_sub(hash)?)?;
    if take(&mut b, 4)? != b"DIRC" {
        return None;
    }
    let version = u32_of(&mut b).filter(|v| (2..=4).contains(v))?;
    let entries = u32_of(&mut b)?;
    let mut out = Listing::default();
    // Version 4 writes each name as what it changes of the one before.
    let mut name: Vec<u8> = Vec::new();
    let end = file.len() - hash;
    // Where each entry starts, and whether its name is written without the one before.
    let mut starts: Vec<(usize, bool)> = Vec::new();
    for _ in 0..entries {
        let start = end - b.len();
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
        starts.push((start, name.is_empty()));
        let len = b.iter().position(|c| *c == 0)?;
        name.extend(take(&mut b, len)?);
        // The length written, as much of it as the field holds.
        if usize::from(u16::from_be_bytes([flags[0], flags[1]]) & 0xfff) != name.len().min(0xfff) {
            return None;
        }
        let padding = if version == 4 { 1 } else { 8 - (40 + hash + 2 + if extended { 2 } else { 0 } + len) % 8 };
        take(&mut b, padding)?;
        if matches!(mode & TYPE, GITLINK | DIRECTORY) && left.list(&name).is_none() {
            out.over = true;
            return Some(out);
        }
        match mode & TYPE {
            GITLINK => out.links.push(name.clone()),
            DIRECTORY => out.closed.push(name.clone()),
            _ => {}
        }
    }
    let extensions = end - b.len();
    // Git looks for this one at its place before the checksum, whatever the extensions before it say: with the hash of
    // 20 bytes it counts in every repository, and with the one it writes.
    for n in [20, hash] {
        let last = file.get(end.saturating_sub(12 + n)..end)?;
        if last.starts_with(b"EOIE") && u32_of(&mut &last[8..])? as usize != extensions {
            return None;
        }
    }
    while !b.is_empty() {
        let kind = take(&mut b, 4)?;
        let size = u32_of(&mut b)? as usize;
        let body = take(&mut b, size)?;
        if kind == b"IEOT" && !is_table_of(body, &starts) {
            return None;
        }
        if kind == b"link" {
            let base = body.get(..hash)?;
            out.base = base.iter().any(|x| *x != 0).then(|| base.to_vec());
        }
    }
    Some(out)
}

/// Whether the blocks an `IEOT` extension names, each by its offset and its number of entries, are the entries as they
/// follow each other.
fn is_table_of(body: &[u8], starts: &[(usize, bool)]) -> bool {
    let Some((_version, mut b)) = body.split_at_checked(4) else { return false };
    let mut next = 0usize;
    while !b.is_empty() {
        let (Some(offset), Some(count)) = (u32_of(&mut b), u32_of(&mut b)) else { return false };
        if starts.get(next) != Some(&(offset as usize, true)) {
            return false;
        }
        next += count as usize;
    }
    next == starts.len()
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

    fn read_with(r: &Path, mut left: Left) -> Result<Vec<PathBuf>, &'static str> {
        gitlinks(&r.join(".git"), r, 20, &mut left)
    }

    fn read_all(r: &Path, hash: usize) -> Result<Vec<PathBuf>, &'static str> {
        gitlinks(&r.join(".git"), r, hash, &mut { Left::WHOLE })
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
        assert_eq!(parse(&own, 20, &mut { Left::WHOLE }).unwrap().closed, [b"out/".to_vec()], "git closed it");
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
            let _ = parse(&whole[..cut], 20, &mut { Left::WHOLE });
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
        let at = |bytes: u64| {
            let mut left = Left { bytes, ..Left::WHOLE };
            gitlinks(&r.join(".git"), &r, 20, &mut left).map(|l| (l, left.bytes))
        };
        assert_eq!(at(size), Ok((links, 0)));
        assert_eq!(at(size - 1), Err(TOO_LARGE));
    }

    // --- an index made by hand ---

    /// An entry of version 2 with the length `written` for its name.
    fn entry_with(mode: u32, name: &str, written: usize) -> Vec<u8> {
        let mut e = [vec![0; 24], mode.to_be_bytes().to_vec(), vec![0; 12], vec![0x11; 20]].concat();
        e.extend((written as u16).to_be_bytes());
        e.extend(name.as_bytes());
        e.extend(vec![0; 8 - (62 + name.len()) % 8]);
        e
    }

    fn entry(mode: u32, name: &str) -> Vec<u8> {
        entry_with(mode, name, name.len().min(0xfff))
    }

    fn index_of(version: u32, entries: u32, rest: &[Vec<u8>]) -> Vec<u8> {
        let mut f = [b"DIRC".to_vec(), version.to_be_bytes().to_vec(), entries.to_be_bytes().to_vec()].concat();
        f.extend(rest.concat());
        f.extend([0; 20]);
        f
    }

    fn extension(name: &str, body: &[u8]) -> Vec<u8> {
        [name.as_bytes(), &(body.len() as u32).to_be_bytes(), body].concat()
    }

    fn numbers(of: &[usize]) -> Vec<u8> {
        of.iter().flat_map(|n| (*n as u32).to_be_bytes()).collect()
    }

    /// What `parse` lists, `None` where it reads no index.
    fn listed(file: &[u8]) -> Option<Vec<String>> {
        let l = parse(file, 20, &mut { Left::WHOLE })?;
        Some(l.links.iter().map(|n| String::from_utf8_lossy(n).into_owned()).collect())
    }

    #[test]
    fn a_length_that_is_not_the_names_is_an_error() {
        let with = |n| index_of(2, 2, &[entry_with(0o100644, "a", n), entry(GITLINK, "x")]);
        assert_eq!(listed(&with(1)), Some(vec!["x".into()]));
        for n in [0, 2, 1000, 0xfff] {
            assert_eq!(listed(&with(n)), None, "{n}");
        }
        // In version 4 the length is of the whole name, the part shared with the one before included.
        let v4 = |n| {
            let head = |n| entry_with(GITLINK, "", n)[..62].to_vec();
            index_of(4, 2, &[[&head(3)[..], b"\0abc\0"].concat(), [&head(n)[..], b"\x01x\0"].concat()])
        };
        assert_eq!(listed(&v4(3)), Some(vec!["abc".into(), "abx".into()]));
        assert_eq!(listed(&v4(1)), None);
    }

    #[test]
    fn tables_that_start_the_entries_or_the_extensions_elsewhere_are_an_error() {
        let entries = [entry(0o100644, "a"), entry(0o100644, "b"), entry(GITLINK, "x")];
        let [_, b, x] = [12, 12 + entries[0].len(), 12 + entries[0].len() + entries[1].len()];
        let end = x + entries[2].len();
        let table = |of: &[usize]| extension("IEOT", &numbers(&[&[1], of].concat()));
        let ending = |at: usize| extension("EOIE", &[numbers(&[at]), vec![0; 20]].concat());
        let with = |rest: &[Vec<u8>]| listed(&index_of(2, 3, &[&entries[..], rest].concat()));
        let all = Some(vec!["x".to_string()]);
        assert_eq!(with(&[]), all);
        assert_eq!(with(&[table(&[12, 2, x, 1]), ending(end)]), all);
        for blocks in [&[12, 1, x, 2][..], &[12, 2, end, 1], &[12, 2], &[12, 2, x, 2], &[b, 3], &[12, 3, 7], &[]] {
            assert_eq!(with(&[table(blocks), ending(end)]), None, "{blocks:?}");
        }
        assert_eq!(with(&[table(&[12, 3]), ending(end + 8)]), None);
        // The last bytes before the checksum are the ones git asks, in another extension too.
        let hidden = |at| extension("ZZZZ", &[vec![0; 9], ending(at)].concat());
        assert_eq!(with(&[hidden(end)]), all);
        assert_eq!(with(&[hidden(end + 8)]), None);
    }

    #[test]
    fn with_sha256_ids_the_end_marker_counts_at_both_its_places() {
        // No entry, so the extensions start at 12.
        let with = |n: usize, at| {
            let marker = extension("EOIE", &[numbers(&[at]), vec![0; n]].concat());
            let mut f = index_of(2, 0, &[extension("ZZZZ", &marker)]);
            f.extend([0; 12]);
            parse(&f, 32, &mut { Left::WHOLE }).is_some()
        };
        for n in [20, 32] {
            assert!(with(n, 12) && !with(n, 20), "{n}");
        }
    }

    #[test]
    fn a_block_of_version_4_whose_first_name_keeps_a_part_of_the_one_before_is_an_error() {
        let head = |len| {
            let mut e = entry_with(GITLINK, "", len);
            e.truncate(62);
            e
        };
        let entries = |strip: u8, name: &[u8], whole| {
            [[head(3), b"\0abc\0".to_vec()].concat(), [head(whole), vec![strip], name.to_vec(), vec![0]].concat()]
        };
        let with = |e: [Vec<u8>; 2]| {
            let table = extension("IEOT", &numbers(&[1, 12, 1, 12 + e[0].len(), 1]));
            listed(&index_of(4, 2, &[&e[..], &[table]].concat()))
        };
        assert_eq!(with(entries(3, b"abx", 3)), Some(vec!["abc".into(), "abx".into()]));
        assert_eq!(with(entries(1, b"x", 3)), None);
    }

    #[test]
    fn a_shared_index_counts_with_its_closed_folders_and_adds_to_no_other() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().to_path_buf();
        std::fs::create_dir(r.join(".git")).unwrap();
        let link = |n: u8| extension("link", &[n; 20]);
        let write = |f: String, bytes: Vec<u8>| std::fs::write(r.join(".git").join(f), bytes).unwrap();
        let shared = |n: &str| format!("sharedindex.{}", n.repeat(20));
        write("index".into(), index_of(2, 0, &[link(0x22)]));
        write(shared("22"), index_of(2, 2, &[entry(DIRECTORY, "out/"), entry(GITLINK, "x")]));
        assert_eq!(read_all(&r, 20), Ok(vec!["x".into()]));
        std::fs::create_dir(r.join("out")).unwrap();
        assert_eq!(read_all(&r, 20), Err(NOT_READ));
        write(shared("22"), index_of(2, 1, &[entry(GITLINK, "x"), link(0x33)]));
        write(shared("33"), index_of(2, 0, &[]));
        assert_eq!(read_all(&r, 20), Err(NOT_READ));
    }

    #[test]
    fn past_a_bound_on_the_names_listed_the_index_lists_too_many() {
        let (_d, r, links) = listing("sha1");
        let names = links.iter().map(|l| l.as_os_str().len()).sum();
        let parts = links.iter().map(|l| l.components().count()).sum();
        let at = |names, parts| read_with(&r, Left { names, parts, ..Left::WHOLE });
        assert_eq!(at(names, parts), Ok(links.clone()));
        assert_eq!(at(names - 1, parts), Err(TOO_MANY));
        assert_eq!(at(names, parts - 1), Err(TOO_MANY));
        // Split, both files count.
        git(&r, &["update-index", "--split-index"]);
        git(&r, &["update-index", "--add", "--cacheinfo", &format!("160000,{},w", "1".repeat(40))]);
        assert_eq!(at(names + 1, parts + 1).map(|l| l.len()), Ok(links.len() + 1));
        assert_eq!(at(names, parts + 1), Err(TOO_MANY));
        // Folders a sparse index keeps closed are looked up too.
        let closed = index_of(2, 1, &[entry(DIRECTORY, "out/")]);
        assert!(!parse(&closed, 20, &mut { Left { parts: 2, ..Left::WHOLE } }).unwrap().over);
        assert!(parse(&closed, 20, &mut { Left { parts: 1, ..Left::WHOLE } }).unwrap().over);
    }

    /// One long name every entry of version 4 repeats, and more short ones than are looked up.
    #[test]
    fn a_small_index_that_lists_much_is_not_kept() {
        let mut head = entry_with(GITLINK, "", 0xfff);
        head.truncate(62);
        let long = [&head[..], b"\0", &[b'y'; 200_000], b"\0"].concat();
        let next = [&head[..], b"\x01z\0"].concat();
        let f = index_of(4, 20_000, &[vec![long], vec![next; 19_999]].concat());
        let l = parse(&f, 20, &mut { Left::WHOLE }).unwrap();
        assert!(l.over && l.links.len() == MAX_NAMES / 200_000, "{} kept", l.links.len());
        let short: Vec<Vec<u8>> = (0..=MAX_PARTS).map(|i| entry(GITLINK, &format!("{i:x}"))).collect();
        let l = parse(&index_of(2, short.len() as u32, &short), 20, &mut { Left::WHOLE }).unwrap();
        assert!(l.over && l.links.len() == MAX_PARTS, "{} kept", l.links.len());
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
