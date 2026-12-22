//! held.rs — the record of what the hides held, kept in `held.json` across host processes: each root-top file held by
//! inode, and each target a hidden symlink reached. A later call holds them still, so a call that renames or removes
//! the name that held a file does not widen what the next call reads, after the host restarts as before it.
//!
//! The record lives in a private per-user state directory ([`default_dir`]) that no call reads or writes (the plan's
//! `hidden`). Missing, it is empty. Unreadable, corrupt or of a newer format, it is left as it is and not written: the
//! host then remembers in memory only, as an older host did, and `hello` says so (`held.kept` false).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The format this host reads and writes. A record of a higher format is left alone.
pub const FORMAT: u64 = 1;
/// The record's file name in the state directory.
const FILE: &str = "held.json";
/// The most bytes a record may hold to be read: far past what a person's hides hold. A larger file is not this host's.
const MAX_BYTES: u64 = 8 << 20;

/// A root-top file a call was held from, by device and inode, and the root it was held in (pruned with it).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct File {
    pub dev: u64,
    pub ino: u64,
    pub root: PathBuf,
}

/// A target a `hide` on a symlink reached. Held while that hide stays in the list unchanged and the file at `target`
/// is still this inode, whatever became of the link; dropped otherwise, and with the root the link was in.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Link {
    /// The hide's id.
    pub hide: String,
    /// A digest of the hide's compiled pattern: an edited pattern is another hide.
    pub pattern: String,
    /// The real path the link reached.
    pub target: PathBuf,
    pub dev: u64,
    pub ino: u64,
    /// The root the link was in (its parent where it was in none).
    pub root: PathBuf,
}

/// Everything the record holds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Memory {
    #[serde(default)]
    pub files: Vec<File>,
    #[serde(default)]
    pub links: Vec<Link>,
}

/// What one call's hide list did to the links: the hides it holds (id and pattern digest), the records whose file is
/// no longer the inode recorded, and the links its walk found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkRecall {
    pub hides: Vec<(String, String)>,
    pub gone: Vec<Link>,
    pub found: Vec<Link>,
}

#[derive(Serialize, Deserialize)]
struct OnDisk {
    format: u64,
    #[serde(flatten)]
    memory: Memory,
}

impl Memory {
    /// The held files' (device, inode) pairs, as the sandbox matches them.
    pub fn inodes(&self) -> crate::sandbox::Earlier {
        self.files.iter().map(|f| (f.dev, f.ino)).collect()
    }

    /// Folds one call's links in: a record goes with its hide (removed or edited) and when its file changed, and what
    /// the walk found is added.
    pub fn apply_links(&mut self, r: &LinkRecall) {
        self.links.retain(|l| r.hides.contains(&(l.hide.clone(), l.pattern.clone())) && !r.gone.contains(l));
        self.links.extend(r.found.iter().cloned());
        self.normalize();
    }

    /// Sorted, without duplicates, and without a record whose root no longer exists.
    pub fn normalize(&mut self) {
        let exists = |p: &Path| std::fs::symlink_metadata(p).is_ok();
        self.files.retain(|f| exists(&f.root));
        self.links.retain(|l| exists(&l.root));
        self.files.sort();
        self.files.dedup();
        self.links.sort();
        self.links.dedup();
    }
}

/// The digest a [`Link`] names its hide's pattern by.
pub fn pattern_key(p: &crate::hide_list::Pattern) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(format!("{p:?}").as_bytes()))
}

/// The state directory: `WMLHOST_STATE_DIR` when it is absolute, else the platform's per-user state location under
/// `home` (`~/Library/Application Support/wmlhost` on macOS, `$XDG_STATE_HOME/wmlhost` or `~/.local/state/wmlhost`
/// elsewhere). `None` without either: the record is then kept in memory only.
pub fn default_dir(state_dir: Option<String>, xdg_state: Option<String>, home: Option<PathBuf>) -> Option<PathBuf> {
    if let Some(d) = state_dir.filter(|d| Path::new(d).is_absolute()) {
        return Some(PathBuf::from(d));
    }
    if cfg!(target_os = "macos") {
        return home.filter(|h| h.is_absolute()).map(|h| h.join("Library/Application Support/wmlhost"));
    }
    match xdg_state.filter(|d| Path::new(d).is_absolute()) {
        Some(d) => Some(PathBuf::from(d).join("wmlhost")),
        None => home.filter(|h| h.is_absolute()).map(|h| h.join(".local/state/wmlhost")),
    }
}

/// Why the record is not kept, as `hello` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unkept {
    /// The directory cannot be made private to this user, or the file cannot be read.
    Unreadable,
    /// The file is not JSON this host wrote.
    Corrupt,
    /// The file is of a format newer than this host's.
    Newer,
}

impl Unkept {
    pub fn name(self) -> &'static str {
        match self {
            Unkept::Unreadable => "unreadable",
            Unkept::Corrupt => "corrupt",
            Unkept::Newer => "newer",
        }
    }
}

/// The record file in a state directory, once it was found usable.
pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// Opens the record in `dir`, creating the directory private (0700) if it is missing; the store and what it holds,
    /// or why it is not kept.
    pub fn open(dir: &Path) -> Result<(Store, Memory), Unkept> {
        if !private_dir(dir) {
            return Err(Unkept::Unreadable);
        }
        let s = Store { dir: dir.to_path_buf() };
        let m = s.read()?;
        Ok((s, m))
    }

    /// Reads the record as it is now: empty when missing, records whose root is gone left out.
    fn read(&self) -> Result<Memory, Unkept> {
        use std::io::Read;
        let f = match std::fs::File::open(self.dir.join(FILE)) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Memory::default()),
            Err(_) => return Err(Unkept::Unreadable),
        };
        if !f.metadata().is_ok_and(|m| m.is_file()) {
            return Err(Unkept::Unreadable);
        }
        let mut text = Vec::new();
        if f.take(MAX_BYTES + 1).read_to_end(&mut text).is_err() {
            return Err(Unkept::Unreadable);
        }
        if text.len() as u64 > MAX_BYTES {
            return Err(Unkept::Corrupt);
        }
        let v: serde_json::Value = serde_json::from_slice(&text).map_err(|_| Unkept::Corrupt)?;
        match v.get("format").and_then(serde_json::Value::as_u64) {
            Some(FORMAT) => {}
            Some(n) if n > FORMAT => return Err(Unkept::Newer),
            _ => return Err(Unkept::Corrupt),
        }
        let mut m = serde_json::from_value::<OnDisk>(v).map_err(|_| Unkept::Corrupt)?.memory;
        m.normalize();
        Ok(m)
    }

    /// Applies `f` to the record as it is on disk now (another host may have written it), under the directory's lock,
    /// and writes the result in one rename. The memory written, or why it was not: a record that turned unusable since
    /// it was opened is left as it is.
    pub fn update(&self, f: impl FnOnce(&mut Memory)) -> Result<Memory, Unkept> {
        let _lock = lock(&self.dir);
        let before = self.read()?;
        let mut m = before.clone();
        f(&mut m);
        m.normalize();
        if m != before || !self.dir.join(FILE).exists() && m != Memory::default() {
            write_private(&self.dir, &serde_json::to_vec(&OnDisk { format: FORMAT, memory: m.clone() }).expect("JSON"))
                .map_err(|_| Unkept::Unreadable)?;
        }
        Ok(m)
    }
}

/// Whether `dir` is (made, if missing) a directory this user owns that nobody else may enter.
fn private_dir(dir: &Path) -> bool {
    private_dir_of(dir, rustix::process::getuid().as_raw())
}

/// Whether `dir` is (made, if missing) a directory `uid` owns that nobody else may enter.
fn private_dir_of(dir: &Path, uid: u32) -> bool {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir);
    std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && m.uid() == uid && m.mode() & 0o077 == 0)
}

/// An exclusive lock over the record, released when dropped; `None` (the write still goes in one rename) when it
/// cannot be taken.
fn lock(dir: &Path) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(dir.join("held.lock"))
        .ok()?;
    rustix::fs::flock(&f, rustix::fs::FlockOperation::LockExclusive).ok()?;
    Some(f)
}

/// Writes `bytes` as the record, 0600, through a temp file renamed over it.
fn write_private(dir: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = dir.join(format!("{FILE}.{}.tmp", std::process::id()));
    let mut f = std::fs::OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, dir.join(FILE)).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(hide: &str, root: &Path, ino: u64) -> Link {
        Link { hide: hide.into(), pattern: "p".into(), target: root.join("t"), dev: 1, ino, root: root.to_path_buf() }
    }

    // --- the record file: missing is empty, anything else this host did not write is left alone ---

    #[test]
    fn a_missing_record_is_empty_and_an_update_writes_it_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("state");
        let (s, m) = Store::open(&dir).unwrap();
        assert_eq!(m, Memory::default());
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        let root = d.path().to_path_buf();
        s.update(|m| m.files.push(File { dev: 1, ino: 2, root: root.clone() })).unwrap();
        assert_eq!(std::fs::metadata(dir.join(FILE)).unwrap().permissions().mode() & 0o777, 0o600);
        let (_, again) = Store::open(&dir).unwrap();
        assert_eq!(again.files, [File { dev: 1, ino: 2, root }]);
    }

    #[test]
    fn a_corrupt_or_newer_record_is_read_as_unkept_and_left_untouched() {
        for (text, why) in [
            (&b"{not json"[..], Unkept::Corrupt),
            (br#"{"format": 2, "files": []}"#, Unkept::Newer),
            (br#"{"files": []}"#, Unkept::Corrupt),
            (br#"{"format": 1, "files": [{"dev": "x"}]}"#, Unkept::Corrupt),
        ] {
            let d = tempfile::tempdir().unwrap();
            let dir = d.path().join("state");
            assert!(private_dir(&dir));
            std::fs::write(dir.join(FILE), text).unwrap();
            assert_eq!(Store::open(&dir).err(), Some(why), "{}", String::from_utf8_lossy(text));
            assert_eq!(std::fs::read(dir.join(FILE)).unwrap(), text, "the file is left as it was");
        }
    }

    #[test]
    fn a_state_dir_others_may_enter_is_not_used() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("state");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(Store::open(&dir).err(), Some(Unkept::Unreadable));
    }

    #[test]
    fn an_unreadable_record_is_unkept_and_left_untouched() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::getuid().is_root() {
            return; // root reads a 000 file
        }
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("state");
        let root = d.path().to_path_buf();
        let (s, _) = Store::open(&dir).unwrap();
        s.update(|m| m.files.push(File { dev: 1, ino: 2, root: root.clone() })).unwrap();
        let before = std::fs::read(dir.join(FILE)).unwrap();
        std::fs::set_permissions(dir.join(FILE), std::fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(Store::open(&dir).err(), Some(Unkept::Unreadable));
        assert_eq!(
            s.update(|m| m.files.clear()).err(),
            Some(Unkept::Unreadable),
            "an update does not read it as empty"
        );
        std::fs::set_permissions(dir.join(FILE), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::read(dir.join(FILE)).unwrap(), before, "the file is left as it was");
    }

    #[test]
    fn a_state_dir_another_user_owns_is_not_used() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("state");
        let me = rustix::process::getuid().as_raw();
        assert!(private_dir_of(&dir, me));
        assert!(!private_dir_of(&dir, me.wrapping_add(1)), "a 0700 dir of another user is not private to this one");
    }

    #[test]
    fn two_hosts_on_one_record_keep_each_others_entries() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("state");
        let root = d.path().to_path_buf();
        let (a, _) = Store::open(&dir).unwrap();
        let (b, _) = Store::open(&dir).unwrap();
        a.update(|m| m.files.push(File { dev: 1, ino: 2, root: root.clone() })).unwrap();
        b.update(|m| m.files.push(File { dev: 1, ino: 3, root: root.clone() })).unwrap();
        let (_, m) = Store::open(&dir).unwrap();
        assert_eq!(m.files, [File { dev: 1, ino: 2, root: root.clone() }, File { dev: 1, ino: 3, root }]);
    }

    #[test]
    fn a_record_whose_root_is_gone_is_pruned_on_read() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("state");
        let (live, gone) = (d.path().join("live"), d.path().join("gone"));
        std::fs::create_dir(&live).unwrap();
        std::fs::create_dir(&gone).unwrap();
        let (s, _) = Store::open(&dir).unwrap();
        s.update(|m| {
            m.links = vec![link("h1", &live, 1), link("h1", &gone, 2)];
            m.files = vec![File { dev: 1, ino: 3, root: live.clone() }, File { dev: 1, ino: 4, root: gone.clone() }];
        })
        .unwrap();
        std::fs::remove_dir(&gone).unwrap();
        let (_, m) = Store::open(&dir).unwrap();
        assert_eq!(m.links, [link("h1", &live, 1)]);
        assert_eq!(m.files, [File { dev: 1, ino: 3, root: live }]);
    }

    // --- one call's links fold in ---

    #[test]
    fn a_link_record_goes_with_its_hide_or_its_file_and_a_found_one_is_added() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().to_path_buf();
        let mut m = Memory { files: vec![], links: vec![link("h1", &r, 1), link("h2", &r, 2), link("h3", &r, 3)] };
        m.apply_links(&LinkRecall {
            hides: vec![("h1".into(), "p".into()), ("h3".into(), "p".into()), ("h4".into(), "p".into())],
            gone: vec![link("h3", &r, 3)],
            found: vec![link("h4", &r, 4)],
        });
        assert_eq!(m.links, [link("h1", &r, 1), link("h4", &r, 4)], "h2 removed, h3's file changed, h4 found");
        // An edited pattern is another hide: the record goes.
        m.apply_links(&LinkRecall { hides: vec![("h1".into(), "q".into())], ..Default::default() });
        assert!(m.links.is_empty());
    }

    // --- where the record lives ---

    #[test]
    fn the_state_dir_is_the_override_else_the_platforms_per_user_state_location() {
        let home = Some(PathBuf::from("/home/u"));
        assert_eq!(default_dir(Some("/s".into()), None, home.clone()), Some(PathBuf::from("/s")));
        let platform = default_dir(Some("rel".into()), Some("/x".into()), home.clone());
        if cfg!(target_os = "macos") {
            assert_eq!(platform, Some(PathBuf::from("/home/u/Library/Application Support/wmlhost")));
        } else {
            assert_eq!(platform, Some(PathBuf::from("/x/wmlhost")));
            assert_eq!(
                default_dir(None, Some("rel".into()), home),
                Some(PathBuf::from("/home/u/.local/state/wmlhost"))
            );
        }
        assert_eq!(default_dir(None, None, None), None);
        assert_eq!(default_dir(None, None, Some("rel".into())), None);
    }
}
