//! launcher.rs — macOS's `/usr/bin/git` starts another git, the one in the selected developer folder: which file that is.
//!
//! A program-only call may exec its own program and no other, so the host runs the git the launcher would start by its
//! own path. Only git: a launcher that sets up its program's environment (clang's finds the system headers) cannot be
//! replaced by the program's path (docs/SANDBOX.md).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::facts::executable;
use crate::owners::private_dir;

/// The one launcher the host looks behind, by its real path.
const GIT: &str = "/usr/bin/git";
/// The library that reads the selection. A git that does not load it is a program of its own and runs as it is.
const LIBRARY: &[u8] = b"/usr/lib/libxcselect.dylib";
/// A launcher is about 200 KB; a larger file is a git, and is not read.
const MAX_LAUNCHER: u64 = 1 << 20;
/// Prints the selected developer folder. It starts nothing and asks the person nothing.
const SELECT: &str = "/usr/bin/xcode-select";
const SELECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The longest folder read from it (PATH_MAX is 1024 on macOS).
const MAX_FOLDER: usize = 4096;

/// Said when a launcher has no git to start. It names no path: the model reads it.
pub const NO_GIT: &str = "git: no developer folder is selected on this Mac, or it holds no git";

/// The git that `program` (a realpath) starts: `None` when it is not the launcher, and an error when it is one with no
/// git behind it. Nothing of the call is read, its environment included.
pub fn behind(program: &Path) -> Option<Result<PathBuf, String>> {
    is_launcher(program).then(|| git_in(selected_folder()))
}

#[cfg(target_os = "macos")]
fn is_launcher(program: &Path) -> bool {
    program == Path::new(GIT) && loads_selector(program)
}

#[cfg(not(target_os = "macos"))]
fn is_launcher(_program: &Path) -> bool {
    let _ = (GIT, loads_selector as fn(&Path) -> bool);
    false
}

/// Whether the file at `p` names the library that reads the selection.
fn loads_selector(p: &Path) -> bool {
    let Ok(f) = std::fs::File::open(p) else { return false };
    let mut bytes = Vec::new();
    f.metadata().is_ok_and(|m| m.is_file() && m.len() <= MAX_LAUNCHER)
        && f.take(MAX_LAUNCHER).read_to_end(&mut bytes).is_ok()
        && bytes.windows(LIBRARY.len()).any(|w| w == LIBRARY)
}

/// The git of a developer folder, checked as any program is.
fn git_in(folder: Option<PathBuf>) -> Result<PathBuf, String> {
    folder.and_then(|d| executable(&d.join("usr/bin/git"))).filter(|g| !is_launcher(g)).ok_or_else(|| NO_GIT.into())
}

/// The directory a credentialed call finds git in ([`place`]).
pub struct Place {
    /// First on the call's `PATH`. It holds one name, `git`.
    pub bin: PathBuf,
    /// Every name in the directory and the directory itself: what the call may read there.
    pub names: Vec<PathBuf>,
}

/// A directory in `state`, the host's own state directory, in which a call finds `git`, a realpath `<folder>/bin/git`, by
/// a link of that name. Apple's git looks for its helpers and templates beside the `bin` it was started from, so the
/// folder's `libexec` and `share` have a link there too. There is one for each folder, for every call of every host; each
/// link is checked here and made where it is not as it should be. `None` when the directory cannot be used, or `bin`
/// holds another name.
pub fn place(state: &Path, git: &Path) -> Option<Place> {
    use sha2::{Digest as _, Sha256};
    use std::os::unix::ffi::OsStrExt as _;
    let folder = git.parent().filter(|b| b.ends_with("bin"))?.parent()?;
    if !private_dir(state) {
        return None;
    }
    let which = hex::encode(Sha256::digest(folder.as_os_str().as_bytes()));
    let dir = state.canonicalize().ok()?.join(format!("git-{}", &which[..16]));
    let bin = dir.join("bin");
    if !private_dir(&dir) || !private_dir(&bin) {
        return None;
    }
    let links = [(bin.join("git"), git.into()), (dir.join("libexec"), folder.join("libexec"))];
    let links = links.into_iter().chain([(dir.join("share"), folder.join("share"))]);
    let mut names = vec![dir.clone(), bin.clone()];
    for (at, to) in links {
        if std::fs::read_link(&at).ok().as_ref() != Some(&to) {
            // Renamed into place, so a call that runs now finds one link or the other.
            let new = dir.join(format!("new-{}", crate::store::random_hex(8)));
            std::os::unix::fs::symlink(&to, &new).ok()?;
            if std::fs::rename(&new, &at).is_err() {
                let _ = std::fs::remove_file(&new);
                return None;
            }
        }
        names.push(at);
    }
    let alone = std::fs::read_dir(&bin).ok()?.all(|e| e.is_ok_and(|e| e.file_name() == "git"));
    alone.then_some(Place { bin, names })
}

/// The developer folder this Mac has selected. The environment is empty: `DEVELOPER_DIR` there would be printed back
/// unchecked. Asked for each call, so a changed selection applies to the next one.
fn selected_folder() -> Option<PathBuf> {
    folder_from(&first_output(Command::new(SELECT).arg("-p"), SELECT_TIMEOUT)?)
}

/// What a program that exits 0 within `limit` printed, up to one byte past `MAX_FOLDER` and its newline.
fn first_output(c: &mut Command, limit: Duration) -> Option<Vec<u8>> {
    let c = c.env_clear().current_dir("/").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    let deadline = Instant::now() + limit;
    let mut child = c.spawn().ok()?;
    let mut out = child.stdout.take()?;
    // Read on a thread with a deadline: a descendant that kept stdout open must not hold the call.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = out.by_ref().take(MAX_FOLDER as u64 + 2).read_to_end(&mut b);
        let _ = tx.send(b);
    });
    loop {
        match child.try_wait() {
            Ok(Some(s)) if s.success() => {
                return rx.recv_timeout(deadline.saturating_duration_since(Instant::now())).ok();
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(2)),
            Ok(Some(_)) => return None,
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// The folder in that output: one absolute path of at most `MAX_FOLDER` bytes, with no newline or NUL in it.
fn folder_from(b: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let b = b.strip_suffix(b"\n").unwrap_or(b);
    let ok = b.starts_with(b"/") && b.len() <= MAX_FOLDER && !b.iter().any(|c| matches!(c, b'\n' | b'\r' | 0));
    ok.then(|| PathBuf::from(std::ffi::OsStr::from_bytes(b)))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// An executable script at `p`, written by a child: on Linux a file this process holds open for writing cannot be
    /// started, and another test's fork can hold a copy of that descriptor after it is closed here.
    pub(crate) fn script(p: &Path, body: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let write = "printf %s \"$2\" > \"$1\" && chmod 755 \"$1\"";
        let s = Command::new("/bin/sh").args(["-c", write, "sh"]).arg(p).arg(body).status().unwrap();
        assert!(s.success(), "{p:?} was not written");
    }

    // --- the directory a call finds git in ---

    #[test]
    fn a_folders_git_has_one_directory_that_is_checked_and_mended_at_each_use() {
        use std::os::unix::fs::symlink;
        let base = tempfile::tempdir().unwrap();
        let state = base.path().canonicalize().unwrap().join("state");
        let git = Path::new("/folder/usr/bin/git");
        let p = place(&state, git).unwrap();
        let dir = p.bin.parent().unwrap().to_path_buf();
        assert_eq!((dir.parent(), p.bin.file_name()), (Some(state.as_path()), Some("bin".as_ref())));
        let held = |d: &Path| {
            let mut n: Vec<_> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name()).collect();
            n.sort();
            n
        };
        let as_made = || {
            assert_eq!(
                (held(&dir), held(&p.bin)),
                (["bin", "libexec", "share"].map(Into::into).to_vec(), vec!["git".into()])
            );
            for (at, to) in [("bin/git", "bin/git"), ("libexec", "libexec"), ("share", "share")] {
                assert_eq!(std::fs::read_link(dir.join(at)).unwrap(), Path::new("/folder/usr").join(to));
            }
        };
        as_made();
        let all =
            ["", "bin", "bin/git", "libexec", "share"].map(|n| if n.is_empty() { dir.clone() } else { dir.join(n) });
        assert_eq!(p.names, all);
        // A link that leads elsewhere, one that is gone, and a file in its place.
        for at in ["bin/git", "libexec", "share"] {
            std::fs::remove_file(dir.join(at)).unwrap();
            assert_eq!(place(&state, git).unwrap().bin, p.bin);
            as_made();
            std::fs::remove_file(dir.join(at)).unwrap();
            symlink("/elsewhere", dir.join(at)).unwrap();
            place(&state, git).unwrap();
            as_made();
            std::fs::remove_file(dir.join(at)).unwrap();
            std::fs::write(dir.join(at), "x").unwrap();
            place(&state, git).unwrap();
            as_made();
        }
        assert_ne!(place(&state, Path::new("/other/usr/bin/git")).unwrap().bin, p.bin, "another folder has its own");
        // What is refused: another name on the PATH, a directory others may write, and one that is a link.
        std::fs::write(p.bin.join("gh"), "x").unwrap();
        assert!(place(&state, git).is_none(), "another name in bin");
        std::fs::remove_file(p.bin.join("gh")).unwrap();
        std::fs::set_permissions(&p.bin, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(place(&state, git).is_none(), "bin is writable by others");
        std::fs::set_permissions(&p.bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(place(&state, git).is_some());
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(place(&state, git).is_none(), "others may look into the state directory");
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::rename(&dir, state.join("moved")).unwrap();
        symlink(state.join("moved"), &dir).unwrap();
        assert!(place(&state, git).is_none(), "the directory is a link");
    }

    // --- which folder is selected ---

    #[test]
    fn a_folder_is_one_absolute_path_and_anything_else_is_none() {
        assert_eq!(folder_from(b"/Library/Developer/X\n"), Some(PathBuf::from("/Library/Developer/X")));
        assert_eq!(folder_from(b"/a b"), Some(PathBuf::from("/a b")));
        let longest = [b"/".as_slice(), &[b'a'; MAX_FOLDER - 1]].concat();
        assert!(folder_from(&longest).is_some());
        let longer = [longest.as_slice(), b"a"].concat();
        for bad in
            [&b""[..], b"\n", b"relative/x\n", b"/a\n/b\n", b"/a\n\n", b"/a\0b\n", b"/a\r\n", b" /a\n", &longer[..]]
        {
            assert_eq!(folder_from(bad), None, "{:?}", String::from_utf8_lossy(&bad[..bad.len().min(20)]));
        }
    }

    #[test]
    fn a_lookup_that_fails_hangs_or_is_missing_answers_nothing_and_sees_no_environment() {
        let d = tempfile::tempdir().unwrap();
        let limit = Duration::from_millis(600);
        let p = d.path().join("select");
        script(&p, "#!/bin/sh\necho \"/x${DEVELOPER_DIR}\"\n");
        let mut c = Command::new(&p);
        assert_eq!(first_output(c.env("DEVELOPER_DIR", "/planted"), SELECT_TIMEOUT).as_deref(), Some(&b"/x\n"[..]));
        script(&p, "#!/bin/sh\necho /x\nexit 2\n");
        assert_eq!(first_output(&mut Command::new(&p), SELECT_TIMEOUT), None);
        script(&p, "#!/bin/sh\necho /x\nexec sleep 30\n");
        let started = Instant::now();
        assert_eq!(first_output(&mut Command::new(&p), limit), None);
        // A child left behind that holds stdout open.
        script(&p, "#!/bin/sh\nsleep 5 &\necho /x\n");
        assert_eq!(first_output(&mut Command::new(&p), limit), None);
        assert!(started.elapsed() < Duration::from_secs(5), "each is given up at its limit");
        assert_eq!(first_output(&mut Command::new(d.path().join("missing")), limit), None);
    }

    // --- the git in it ---

    #[test]
    fn no_folder_or_one_with_no_runnable_git_is_the_plain_refusal() {
        let d = tempfile::tempdir().unwrap();
        let folder = || Some(d.path().to_path_buf());
        let refused = Err(NO_GIT.to_string());
        assert_eq!(git_in(None), refused);
        assert_eq!(git_in(folder()), refused);
        let git = d.path().join("usr/bin/git");
        std::fs::create_dir_all(&git).unwrap();
        assert_eq!(git_in(folder()), refused, "a directory");
        std::fs::remove_dir(&git).unwrap();
        std::fs::write(&git, "x").unwrap();
        std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(git_in(folder()), refused, "not executable");
        std::fs::remove_file(&git).unwrap();
        let real = d.path().join("real/git");
        script(&real, "#!/bin/sh\n");
        std::os::unix::fs::symlink(&real, &git).unwrap();
        assert_eq!(git_in(folder()), Ok(real.canonicalize().unwrap()), "by its real path");
        assert!(!NO_GIT.contains('/'), "the model reads it: no path");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_folder_whose_git_is_the_launcher_itself_is_the_plain_refusal() {
        assert!(is_launcher(Path::new(GIT)), "control: {GIT} is the launcher on this Mac");
        assert_eq!(git_in(Some("/".into())), Err(NO_GIT.to_string()), "the folder `/`");
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("usr/bin")).unwrap();
        std::os::unix::fs::symlink(GIT, d.path().join("usr/bin/git")).unwrap();
        assert_eq!(git_in(Some(d.path().to_path_buf())), Err(NO_GIT.to_string()), "a link to it");
    }

    #[test]
    fn a_file_is_a_launcher_by_the_library_it_loads_and_its_size() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("git");
        std::fs::write(&p, [b"\xca\xfe\xba\xbe", LIBRARY, b"\0"].concat()).unwrap();
        assert!(loads_selector(&p));
        assert!(!is_launcher(&p), "only at its own path");
        std::fs::File::options().write(true).open(&p).unwrap().set_len(MAX_LAUNCHER + 1).unwrap();
        assert!(!loads_selector(&p), "a real git is larger than a launcher");
        std::fs::write(&p, "git").unwrap();
        assert!(!loads_selector(&p));
        assert!(!loads_selector(&d.path().join("missing")) && !loads_selector(d.path()));
    }

    #[test]
    fn only_git_is_looked_behind() {
        for p in ["/usr/bin/clang", "/usr/bin/git-upload-pack", "/usr/bin/xcrun", "/bin/ls", "/opt/homebrew/bin/git"] {
            assert!(behind(Path::new(p)).is_none(), "{p}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_systems_git_resolves_to_a_git_that_is_not_the_launcher() {
        let Some(found) = behind(Path::new(GIT)) else { panic!("{GIT} is not recognised as the launcher") };
        let git = found.expect("this Mac has a developer folder selected");
        assert_ne!(git, Path::new(GIT));
        let o = Command::new(&git).arg("--version").output().unwrap();
        assert!(String::from_utf8_lossy(&o.stdout).starts_with("git version "), "{git:?}");
    }
}
