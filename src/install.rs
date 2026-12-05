//! install.rs — registers the host with Chromium-family browsers: writes the native messaging host manifest that names
//! this binary and the one extension allowed to start it.

use clap::{Parser, Subcommand, ValueEnum};
use std::path::{Path, PathBuf};

/// The native messaging host name the extension connects to (`chrome.runtime.connectNative`).
pub const HOST_NAME: &str = "dev.wander.window_ml_host";

/// The name the host was registered under before 0.12: `install` and `uninstall` remove a manifest left under it, when
/// it is one this installer wrote ([`is_ours`]).
pub const OLD_HOST_NAME: &str = "com.parawanderer.window_ml_host";

/// The largest file [`is_ours`] reads: a manifest is a few hundred bytes.
const OLD_MANIFEST_MAX: u64 = 64 * 1024;

/// Whether `file` is a host manifest this installer wrote under [`OLD_HOST_NAME`]: a regular file (a symlink is not
/// followed) of at most `OLD_MANIFEST_MAX` (64 KiB), a JSON object whose `name` is the old name and whose `path` names a
/// `wmlhost` binary. Anything else under that name is someone else's and is left alone.
pub fn is_ours(file: &Path) -> bool {
    let Ok(md) = std::fs::symlink_metadata(file) else { return false };
    if !md.is_file() || md.len() > OLD_MANIFEST_MAX {
        return false;
    }
    let Ok(text) = std::fs::read_to_string(file) else { return false };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { return false };
    v["name"] == OLD_HOST_NAME
        && v["path"]
            .as_str()
            .is_some_and(|p| Path::new(p).is_absolute() && Path::new(p).file_name() == Some("wmlhost".as_ref()))
}

/// Removes the manifest left under [`OLD_HOST_NAME`] in `dir` when it is ours ([`is_ours`]), and says what it did: a
/// file under that name that is not ours is named as left alone. Nothing there, nothing said.
fn remove_old(dir: &Path, dry_run: bool, lines: &mut Vec<String>) -> Result<(), String> {
    let old = dir.join(format!("{OLD_HOST_NAME}.json"));
    if std::fs::symlink_metadata(&old).is_err() {
        return Ok(());
    }
    if !is_ours(&old) {
        lines.push(format!("left {}: not a manifest this installer wrote", old.display()));
        return Ok(());
    }
    if dry_run {
        lines.push(format!("would remove the old {}", old.display()));
        return Ok(());
    }
    std::fs::remove_file(&old).map_err(|e| format!("{}: {e}", old.display()))?;
    lines.push(format!("removed the old {}", old.display()));
    Ok(())
}

/// A browser whose per-user NativeMessagingHosts directory the installer knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Browser {
    Chrome,
    ChromeBeta,
    Chromium,
    Brave,
    Edge,
}

/// The per-user directory a browser reads host manifests from, under `home`, on this platform.
pub fn manifest_dir(browser: Browser, home: &Path) -> PathBuf {
    let rel = if cfg!(target_os = "macos") {
        match browser {
            Browser::Chrome => "Library/Application Support/Google/Chrome",
            Browser::ChromeBeta => "Library/Application Support/Google/Chrome Beta",
            Browser::Chromium => "Library/Application Support/Chromium",
            Browser::Brave => "Library/Application Support/BraveSoftware/Brave-Browser",
            Browser::Edge => "Library/Application Support/Microsoft Edge",
        }
    } else {
        match browser {
            Browser::Chrome => ".config/google-chrome",
            Browser::ChromeBeta => ".config/google-chrome-beta",
            Browser::Chromium => ".config/chromium",
            Browser::Brave => ".config/BraveSoftware/Brave-Browser",
            Browser::Edge => ".config/microsoft-edge",
        }
    };
    home.join(rel).join("NativeMessagingHosts")
}

/// Every per-user directory a browser may read host manifests from, its own first. Brave on macOS is given Chrome's
/// as well: Brave 1.100.62 on macOS 26 answered "Specified native messaging host not found" with a valid manifest in
/// its own folder, after a full restart, and found the same file in Chrome's (2026-12-05). Writing both covers a Brave
/// that reads either.
pub fn manifest_dirs(browser: Browser, home: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![manifest_dir(browser, home)];
    if cfg!(target_os = "macos") && browser == Browser::Brave {
        dirs.push(manifest_dir(Browser::Chrome, home));
    }
    dirs
}

/// What `uninstall --browser brave` on macOS prints after removing Chrome's copy: Chrome reads that file too.
pub const CHROME_TOO: &str = "Chrome reads that folder too, so Chrome no longer finds the host; to keep it in Chrome, run `wmlhost install --browser chrome --extension-id <id>` again";

/// Why `install --browser brave` on macOS keeps the origins Chrome's manifest already allows.
pub const KEPT: &str =
    "Chrome reads that file too, so it allows both; `wmlhost uninstall --browser chrome` removes it, every id with it";

/// How `install` opens each line naming a manifest path that holds something other than a regular file.
pub const REFUSED_AT: &str = "refused";

/// How `uninstall` opens the line naming a directory at a manifest path, which it leaves and exits 1 for.
pub const UNINSTALL_SKIPPED: &str = "skipped";

/// The line after the refusals: what to do, and that nothing was written.
pub const REFUSED_FIX: &str = "a manifest is written only as a regular file; nothing was written. Remove what is at that path and run install again";

/// The directories for `browsers`, each once, in first-seen order: `--browser chrome --browser brave` on macOS
/// writes Chrome's folder once.
fn dirs_for(browsers: &[Browser], home: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for b in browsers {
        for d in manifest_dirs(*b, home) {
            if !out.contains(&d) {
                out.push(d);
            }
        }
    }
    out
}

/// Whether `id` is an extension id: 32 letters a-p.
fn is_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// The origin a manifest allows for extension `id`.
fn origin_of(id: &str) -> String {
    format!("chrome-extension://{id}/")
}

/// Whether `o` is an origin this installer writes: `chrome-extension://<32 letters a-p>/`.
fn is_origin(o: &str) -> bool {
    o.strip_prefix("chrome-extension://").and_then(|r| r.strip_suffix('/')).is_some_and(is_extension_id)
}

/// The manifest JSON for `binary`, allowing only `extension_id`. Refuses an id that is not 32 letters a-p.
pub fn manifest_json(binary: &Path, extension_id: &str) -> Result<String, String> {
    if !is_extension_id(extension_id) {
        return Err(format!("extension id must be 32 characters in a-p, got {extension_id:?}"));
    }
    manifest_json_for(binary, &[origin_of(extension_id)])
}

/// What sits at `file` when it is there and is not a regular file (a symlink is not followed), as words for the
/// refusal; `None` when nothing is there or a regular file is.
fn not_regular(file: &Path) -> Option<&'static str> {
    let ft = std::fs::symlink_metadata(file).ok()?.file_type();
    if ft.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if ft.is_fifo() {
            return Some("a FIFO");
        }
        if ft.is_socket() {
            return Some("a socket");
        }
        if ft.is_block_device() || ft.is_char_device() {
            return Some("a device");
        }
    }
    Some(if ft.is_symlink() {
        "a symbolic link"
    } else if ft.is_dir() {
        "a directory"
    } else {
        "not a regular file"
    })
}

/// What a folder held under [`HOST_NAME`] before an install wrote it.
#[derive(Debug, PartialEq, Eq)]
enum Held {
    /// No file there.
    Nothing,
    /// A manifest under the current name: its `allowed_origins`, every one an origin this installer writes.
    Origins(Vec<String>),
    /// Something else: over 64 KiB, unreadable, not JSON, another name, or an origin of another shape. (Not a regular
    /// file is read as this too, but `install` refuses that path before it gets here.)
    Unreadable,
}

/// Reads what `file` holds as a current-name manifest; a symlink is not followed.
fn held(file: &Path) -> Held {
    let Ok(md) = std::fs::symlink_metadata(file) else { return Held::Nothing };
    if !md.is_file() || md.len() > OLD_MANIFEST_MAX {
        return Held::Unreadable;
    }
    let Ok(text) = std::fs::read_to_string(file) else { return Held::Unreadable };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { return Held::Unreadable };
    let Some(list) = v["allowed_origins"].as_array().filter(|_| v["name"] == HOST_NAME) else {
        return Held::Unreadable;
    };
    let origins: Option<Vec<String>> =
        list.iter().map(|o| o.as_str().filter(|o| is_origin(o)).map(str::to_string)).collect();
    // Each origin once, in the order held.
    origins.map_or(Held::Unreadable, |list| {
        let mut once: Vec<String> = Vec::new();
        for o in list {
            if !once.contains(&o) {
                once.push(o);
            }
        }
        Held::Origins(once)
    })
}

/// The manifest JSON for `binary`, allowing `origins` in that order.
fn manifest_json_for(binary: &Path, origins: &[String]) -> Result<String, String> {
    if !binary.is_absolute() {
        return Err(format!("binary path must be absolute, got {}", binary.display()));
    }
    let path = binary.to_str().ok_or_else(|| format!("binary path is not valid UTF-8: {}", binary.display()))?;
    let value = serde_json::json!({
        "name": HOST_NAME,
        "description": "window.ml process host",
        "path": path,
        "type": "stdio",
        "allowed_origins": origins,
    });
    serde_json::to_string_pretty(&value).map_err(|e| e.to_string())
}

#[derive(Parser)]
#[command(name = "wmlhost", no_binary_name = true)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write the host manifest into each browser's NativeMessagingHosts directory.
    Install {
        /// The extension id allowed to start the host.
        #[arg(long)]
        extension_id: String,
        /// Browser(s) to register with; repeatable.
        #[arg(long, value_enum, default_value = "chrome")]
        browser: Vec<BrowserArg>,
        /// The host binary; defaults to this executable.
        #[arg(long)]
        binary: Option<PathBuf>,
        /// Print what would be written and write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove the host manifest from each browser's NativeMessagingHosts directory.
    Uninstall {
        /// Browser(s) to unregister from; repeatable.
        #[arg(long, value_enum, default_value = "chrome")]
        browser: Vec<BrowserArg>,
        /// Print what would be removed and remove nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum BrowserArg {
    Chrome,
    ChromeBeta,
    Chromium,
    Brave,
    Edge,
    All,
}

/// Expands `--browser` values (with `all`) into distinct browsers, in first-seen order.
fn expand(args: &[BrowserArg]) -> Vec<Browser> {
    let mut out: Vec<Browser> = Vec::new();
    for a in args {
        let list: &[Browser] = match a {
            BrowserArg::Chrome => &[Browser::Chrome],
            BrowserArg::ChromeBeta => &[Browser::ChromeBeta],
            BrowserArg::Chromium => &[Browser::Chromium],
            BrowserArg::Brave => &[Browser::Brave],
            BrowserArg::Edge => &[Browser::Edge],
            BrowserArg::All => {
                &[Browser::Chrome, Browser::ChromeBeta, Browser::Chromium, Browser::Brave, Browser::Edge]
            }
        };
        for b in list {
            if !out.contains(b) {
                out.push(*b);
            }
        }
    }
    out
}

/// Runs `install`/`uninstall` against `home` (`args[0]` is the subcommand) and returns the lines it prints.
pub fn run(args: &[String], home: &Path) -> Result<Vec<String>, String> {
    let cli = Cli::try_parse_from(args).map_err(|e| e.to_string())?;
    let mut lines = Vec::new();
    match cli.cmd {
        Cmd::Install { extension_id, browser, binary, dry_run } => {
            let binary = match binary {
                Some(b) => b,
                None => std::env::current_exe()
                    .and_then(|p| p.canonicalize())
                    .map_err(|e| format!("cannot resolve this executable: {e}"))?,
            };
            let json = manifest_json(&binary, &extension_id)?;
            let browsers = expand(&browser);
            let chrome_by_brave = (!browsers.contains(&Browser::Chrome)).then(|| manifest_dir(Browser::Chrome, home));
            // Every target first: a symlink, a FIFO or a directory at a manifest's path is refused, and then nothing is
            // written anywhere. Writing would follow the link, block on the FIFO, or fail halfway through the folders.
            let refused: Vec<String> = dirs_for(&browsers, home)
                .iter()
                .map(|dir| dir.join(format!("{HOST_NAME}.json")))
                .filter_map(|file| not_regular(&file).map(|what| format!("{REFUSED_AT} {}: {what}", file.display())))
                .collect();
            if !refused.is_empty() {
                return Err(format!("{}\n{REFUSED_FIX}", refused.join("\n")));
            }
            for dir in dirs_for(&browsers, home) {
                let file = dir.join(format!("{HOST_NAME}.json"));
                let (keep, replace) = if dry_run { ("would keep", "would replace") } else { ("keeping", "replacing") };
                // Chrome's folder reached only through Brave on macOS: Chrome reads that file too, so the origins it
                // already allows are kept beside this one (existing first, each once).
                let json = if chrome_by_brave.as_ref() == Some(&dir) {
                    match held(&file) {
                        Held::Nothing => json.clone(),
                        Held::Unreadable => {
                            lines.push(format!("{replace} {}: not a manifest this installer can read", file.display()));
                            json.clone()
                        }
                        Held::Origins(mut origins) => {
                            let kept: Vec<String> =
                                origins.iter().filter(|o| **o != origin_of(&extension_id)).cloned().collect();
                            if !origins.contains(&origin_of(&extension_id)) {
                                origins.push(origin_of(&extension_id));
                            }
                            if !kept.is_empty() {
                                lines.push(format!("{keep} {} in {}: {KEPT}", kept.join(", "), file.display()));
                            }
                            manifest_json_for(&binary, &origins)?
                        }
                    }
                } else {
                    json.clone()
                };
                if dry_run {
                    lines.push(format!("would write {}", file.display()));
                    lines.push(json.clone());
                    remove_old(&dir, true, &mut lines)?;
                    continue;
                }
                std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                std::fs::write(&file, &json).map_err(|e| format!("{}: {e}", file.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644))
                        .map_err(|e| format!("{}: {e}", file.display()))?;
                }
                lines.push(format!("wrote {}", file.display()));
                remove_old(&dir, false, &mut lines)?;
            }
        }
        Cmd::Uninstall { browser, dry_run } => {
            let browsers = expand(&browser);
            // Chrome's folder reached only through Brave on macOS (manifest_dirs): Chrome loses its registration too.
            let chrome_by_brave = (!browsers.contains(&Browser::Chrome)).then(|| manifest_dir(Browser::Chrome, home));
            let mut skipped = false;
            for dir in dirs_for(&browsers, home) {
                let file = dir.join(format!("{HOST_NAME}.json"));
                // Decided on the path itself, never its target: a symlink there, live or dangling, is the entry that
                // registers the host, so the link is removed and what it points at is left alone. A directory is
                // named and skipped, and the later folders are still done.
                let at = std::fs::symlink_metadata(&file).ok().map(|md| md.file_type());
                if at.is_some_and(|ft| ft.is_dir()) {
                    lines.push(format!("{UNINSTALL_SKIPPED} {}: a directory", file.display()));
                    skipped = true;
                } else if at.is_some() {
                    if dry_run {
                        lines.push(format!("would remove {}", file.display()));
                    } else {
                        std::fs::remove_file(&file).map_err(|e| format!("{}: {e}", file.display()))?;
                        lines.push(format!("removed {}", file.display()));
                    }
                    if chrome_by_brave.as_ref() == Some(&dir) {
                        lines.push(CHROME_TOO.to_string());
                    }
                }
                remove_old(&dir, dry_run, &mut lines)?;
            }
            if skipped {
                return Err(lines.join("\n"));
            }
        }
    }
    Ok(lines)
}

/// `wmlhost install` / `wmlhost uninstall`: parses its own arguments (everything after the subcommand) and returns
/// the process exit code.
pub fn main(args: &[String]) -> i32 {
    // A parse error is usage (2); clap's own `--help` output also lands here and exits 2 too.
    if let Err(e) = Cli::try_parse_from(args) {
        eprintln!("{e}");
        return 2;
    }
    let Some(home) = std::env::var_os("HOME") else {
        eprintln!("wmlhost: HOME is not set");
        return 1;
    };
    match run(args, Path::new(&home)) {
        Ok(lines) => {
            for l in lines {
                println!("{l}");
            }
            0
        }
        Err(e) => {
            eprintln!("wmlhost: {e}");
            1
        }
    }
}

// --- installer ---
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const ID: &str = "abcdefghijklmnopabcdefghijklmnop";

    fn sv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    fn file_for(b: Browser, home: &Path) -> PathBuf {
        manifest_dir(b, home).join(format!("{HOST_NAME}.json"))
    }

    #[test]
    fn manifest_json_accepts_a_valid_id() {
        let j = manifest_json(Path::new("/abs/wmlhost"), ID).unwrap();
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        let o = v.as_object().unwrap();
        assert_eq!(o.len(), 5);
        assert_eq!(v["name"], HOST_NAME);
        assert_eq!(v["description"], "window.ml process host");
        assert_eq!(v["path"], "/abs/wmlhost");
        assert_eq!(v["type"], "stdio");
        assert_eq!(v["allowed_origins"], serde_json::json!([format!("chrome-extension://{ID}/")]));
    }

    #[test]
    fn manifest_json_refuses_bad_input() {
        let bin = Path::new("/abs/wmlhost");
        assert!(manifest_json(bin, &ID[..31]).is_err());
        assert!(manifest_json(bin, "qbcdefghijklmnopabcdefghijklmnop").is_err());
        assert!(manifest_json(bin, &ID.to_uppercase()).is_err());
        assert!(manifest_json(Path::new("wmlhost"), ID).is_err());
    }

    #[test]
    fn manifest_json_round_trips_an_awkward_path() {
        let p = "/abs/we\"ird dir/wmlhost";
        let v: serde_json::Value = serde_json::from_str(&manifest_json(Path::new(p), ID).unwrap()).unwrap();
        assert_eq!(v["path"], p);
    }

    #[test]
    fn install_writes_two_browsers() {
        let tmp = tempfile::tempdir().unwrap();
        let lines = run(
            &sv(&[
                "install",
                "--extension-id",
                ID,
                "--browser",
                "chrome",
                "--browser",
                "brave",
                "--binary",
                "/abs/wmlhost",
            ]),
            tmp.path(),
        )
        .unwrap();
        assert_eq!(lines.len(), 2);
        let expected = manifest_json(Path::new("/abs/wmlhost"), ID).unwrap();
        for b in [Browser::Chrome, Browser::Brave] {
            let f = file_for(b, tmp.path());
            assert!(lines.contains(&format!("wrote {}", f.display())));
            assert_eq!(std::fs::read_to_string(&f).unwrap(), expected);
            assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o644);
        }
        assert!(!file_for(Browser::Edge, tmp.path()).exists());
    }

    #[test]
    fn install_all_writes_five() {
        let tmp = tempfile::tempdir().unwrap();
        let lines =
            run(&sv(&["install", "--extension-id", ID, "--browser", "all", "--binary", "/abs/wmlhost"]), tmp.path())
                .unwrap();
        assert_eq!(lines.len(), 5);
        for b in [Browser::Chrome, Browser::ChromeBeta, Browser::Chromium, Browser::Brave, Browser::Edge] {
            assert!(file_for(b, tmp.path()).exists());
        }
    }

    #[test]
    fn install_dry_run_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let lines =
            run(&sv(&["install", "--extension-id", ID, "--binary", "/abs/wmlhost", "--dry-run"]), tmp.path()).unwrap();
        assert!(lines.iter().any(|l| l.contains("NativeMessagingHosts")));
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[test]
    fn install_refuses_a_bad_id_and_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(run(&sv(&["install", "--extension-id", "nope", "--binary", "/abs/w"]), tmp.path()).is_err());
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[test]
    fn uninstall_removes_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        run(&sv(&["install", "--extension-id", ID, "--browser", "all", "--binary", "/abs/wmlhost"]), tmp.path())
            .unwrap();
        let lines = run(&sv(&["uninstall", "--browser", "all"]), tmp.path()).unwrap();
        assert_eq!(lines.len(), 5);
        assert!(lines.iter().all(|l| l.starts_with("removed ")));
        assert!(!file_for(Browser::Chrome, tmp.path()).exists());
        assert_eq!(run(&sv(&["uninstall", "--browser", "all"]), tmp.path()).unwrap(), Vec::<String>::new());
    }

    /// A manifest the installer before 0.12 wrote, under the old name, in `b`'s folder: a literal of what main's
    /// `manifest_json` wrote at the rename, so a later change to `manifest_json` does not move the fixture with it.
    fn write_old(b: Browser, home: &Path, path: &str) -> PathBuf {
        let dir = manifest_dir(b, home);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join(format!("{OLD_HOST_NAME}.json"));
        let j = format!(
            r#"{{
  "allowed_origins": [
    "chrome-extension://{ID}/"
  ],
  "description": "window.ml process host",
  "name": "com.parawanderer.window_ml_host",
  "path": "{path}",
  "type": "stdio"
}}"#
        );
        std::fs::write(&f, j).unwrap();
        f
    }

    fn install_chrome(home: &Path) -> Vec<String> {
        run(&sv(&["install", "--extension-id", ID, "--binary", "/abs/wmlhost"]), home).unwrap()
    }

    // --- the rename from the old host name (upgrade) ---
    #[test]
    fn install_over_an_old_install_removes_the_old_manifest_and_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let old = write_old(Browser::Chrome, tmp.path(), "/old/bin/wmlhost");
        let lines = install_chrome(tmp.path());
        assert!(!old.exists(), "the old manifest is still there: {lines:?}");
        assert!(file_for(Browser::Chrome, tmp.path()).exists());
        assert!(lines.contains(&format!("removed the old {}", old.display())), "{lines:?}");
        // A second install finds nothing to remove and says nothing about it.
        assert_eq!(install_chrome(tmp.path()).len(), 1);
    }

    #[test]
    fn install_dry_run_names_the_old_manifest_and_removes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let old = write_old(Browser::Chrome, tmp.path(), "/old/bin/wmlhost");
        let lines =
            run(&sv(&["install", "--extension-id", ID, "--binary", "/abs/wmlhost", "--dry-run"]), tmp.path()).unwrap();
        assert!(old.exists());
        assert!(lines.contains(&format!("would remove the old {}", old.display())), "{lines:?}");
    }

    #[test]
    fn install_touches_the_old_name_only_in_the_browsers_it_writes_to() {
        let tmp = tempfile::tempdir().unwrap();
        let brave = write_old(Browser::Brave, tmp.path(), "/old/bin/wmlhost");
        install_chrome(tmp.path());
        assert!(brave.exists(), "a browser not asked for was changed");
    }

    #[test]
    fn uninstall_removes_both_names() {
        let tmp = tempfile::tempdir().unwrap();
        install_chrome(tmp.path());
        let old = write_old(Browser::Chrome, tmp.path(), "/old/bin/wmlhost");
        let lines = run(&sv(&["uninstall"]), tmp.path()).unwrap();
        assert!(!old.exists() && !file_for(Browser::Chrome, tmp.path()).exists(), "{lines:?}");
        assert_eq!(lines.len(), 2, "{lines:?}");
        // Only the old one left: uninstall still removes it.
        let old = write_old(Browser::Chrome, tmp.path(), "/old/bin/wmlhost");
        run(&sv(&["uninstall"]), tmp.path()).unwrap();
        assert!(!old.exists());
    }

    #[test]
    fn uninstall_dry_run_names_both_and_removes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        install_chrome(tmp.path());
        let new = file_for(Browser::Chrome, tmp.path());
        let old = write_old(Browser::Chrome, tmp.path(), "/old/bin/wmlhost");
        let lines = run(&sv(&["uninstall", "--dry-run"]), tmp.path()).unwrap();
        assert!(old.exists() && new.exists(), "a dry run removed something: {lines:?}");
        assert!(lines.contains(&format!("would remove {}", new.display())), "{lines:?}");
        assert!(lines.contains(&format!("would remove the old {}", old.display())), "{lines:?}");
    }

    // --- the old name: what is not ours is left alone (adversarial) ---
    #[test]
    fn a_file_under_the_old_name_that_is_not_ours_is_left_alone_and_named() {
        let not_ours = [
            // another program's manifest that took the name
            r#"{"name":"com.parawanderer.window_ml_host","path":"/usr/bin/other","type":"stdio"}"#.to_string(),
            // a path that only ends like ours
            r#"{"name":"com.parawanderer.window_ml_host","path":"/usr/bin/notwmlhost","type":"stdio"}"#.to_string(),
            // a relative path
            r#"{"name":"com.parawanderer.window_ml_host","path":"wmlhost","type":"stdio"}"#.to_string(),
            // our binary, another host name
            r#"{"name":"com.example.other","path":"/abs/wmlhost","type":"stdio"}"#.to_string(),
            "not json".to_string(),
            format!(r#"{{"name":"{OLD_HOST_NAME}","path":"/abs/wmlhost","pad":"{}"}}"#, "x".repeat(70_000)),
        ];
        for body in not_ours {
            let tmp = tempfile::tempdir().unwrap();
            let dir = manifest_dir(Browser::Chrome, tmp.path());
            std::fs::create_dir_all(&dir).unwrap();
            let old = dir.join(format!("{OLD_HOST_NAME}.json"));
            std::fs::write(&old, &body).unwrap();
            for args in [sv(&["install", "--extension-id", ID, "--binary", "/abs/wmlhost"]), sv(&["uninstall"])] {
                let lines = run(&args, tmp.path()).unwrap();
                assert_eq!(std::fs::read_to_string(&old).unwrap(), body, "changed by {args:?}");
                assert!(lines.iter().any(|l| l.starts_with(&format!("left {}", old.display()))), "{lines:?}");
            }
        }
    }

    #[test]
    fn a_symlink_under_the_old_name_is_left_alone_and_its_target_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        // The link points at a manifest that would pass as ours: the link itself is not a file we wrote.
        let elsewhere = tmp.path().join("elsewhere.json");
        let j = manifest_json(Path::new("/abs/wmlhost"), ID).unwrap().replace(HOST_NAME, OLD_HOST_NAME);
        std::fs::write(&elsewhere, &j).unwrap();
        let dir = manifest_dir(Browser::Chrome, tmp.path());
        std::fs::create_dir_all(&dir).unwrap();
        let old = dir.join(format!("{OLD_HOST_NAME}.json"));
        std::os::unix::fs::symlink(&elsewhere, &old).unwrap();
        let left = format!("left {}", old.display());
        for args in [sv(&["install", "--extension-id", ID, "--binary", "/abs/wmlhost"]), sv(&["uninstall"])] {
            let lines = run(&args, tmp.path()).unwrap();
            assert!(lines.iter().any(|l| l.starts_with(&left)), "the link is not named: {lines:?}");
            assert!(std::fs::symlink_metadata(&old).unwrap().file_type().is_symlink(), "the link went: {args:?}");
            assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), j, "the target changed: {args:?}");
        }
        // A dangling link is left alone too.
        std::fs::remove_file(&elsewhere).unwrap();
        let lines = run(&sv(&["uninstall"]), tmp.path()).unwrap();
        assert!(lines.iter().any(|l| l.starts_with(&left)), "the dangling link is not named: {lines:?}");
        assert!(std::fs::symlink_metadata(&old).is_ok());
    }

    // --- Brave on macOS also gets Chrome's folder ---
    fn install_brave(home: &Path) -> Vec<String> {
        run(&sv(&["install", "--extension-id", ID, "--browser", "brave", "--binary", "/abs/wmlhost"]), home).unwrap()
    }

    #[test]
    fn brave_alone_writes_its_folder_and_on_macos_chromes() {
        let tmp = tempfile::tempdir().unwrap();
        let lines = install_brave(tmp.path());
        let expected = manifest_json(Path::new("/abs/wmlhost"), ID).unwrap();
        let mut want = vec![file_for(Browser::Brave, tmp.path())];
        if cfg!(target_os = "macos") {
            want.push(file_for(Browser::Chrome, tmp.path()));
        }
        assert_eq!(lines, want.iter().map(|f| format!("wrote {}", f.display())).collect::<Vec<_>>());
        for f in &want {
            assert_eq!(std::fs::read_to_string(f).unwrap(), expected);
        }
        if !cfg!(target_os = "macos") {
            assert!(!file_for(Browser::Chrome, tmp.path()).exists(), "Brave off macOS wrote Chrome's folder");
        }
    }

    #[test]
    fn brave_uninstall_removes_what_brave_install_wrote() {
        let tmp = tempfile::tempdir().unwrap();
        install_brave(tmp.path());
        let dry = run(&sv(&["uninstall", "--browser", "brave", "--dry-run"]), tmp.path()).unwrap();
        let lines = run(&sv(&["uninstall", "--browser", "brave"]), tmp.path()).unwrap();
        let mut want = vec![format!("removed {}", file_for(Browser::Brave, tmp.path()).display())];
        if cfg!(target_os = "macos") {
            want.push(format!("removed {}", file_for(Browser::Chrome, tmp.path()).display()));
            want.push(CHROME_TOO.to_string());
        }
        assert_eq!(lines, want);
        assert_eq!(dry.iter().filter(|l| *l == CHROME_TOO).count(), usize::from(cfg!(target_os = "macos")), "{dry:?}");
        assert!(!file_for(Browser::Brave, tmp.path()).exists());
        assert!(!file_for(Browser::Chrome, tmp.path()).exists());
    }

    #[test]
    fn uninstall_naming_chrome_and_brave_says_nothing_about_chrome_losing_it() {
        let tmp = tempfile::tempdir().unwrap();
        run(&sv(&["install", "--extension-id", ID, "--browser", "all", "--binary", "/abs/wmlhost"]), tmp.path())
            .unwrap();
        let lines = run(&sv(&["uninstall", "--browser", "chrome", "--browser", "brave"]), tmp.path()).unwrap();
        assert!(!lines.iter().any(|l| l == CHROME_TOO), "{lines:?}");
        assert_eq!(lines.len(), 2, "{lines:?}");
    }

    #[test]
    fn brave_install_removes_an_old_manifest_from_chromes_folder_on_macos() {
        let tmp = tempfile::tempdir().unwrap();
        let old = write_old(Browser::Chrome, tmp.path(), "/old/bin/wmlhost");
        install_brave(tmp.path());
        assert_eq!(old.exists(), !cfg!(target_os = "macos"));
    }

    // --- Brave on macOS: the origins Chrome's manifest already allows are kept ---
    const ID2: &str = "ponmlkjihgfedcbaponmlkjihgfedcba";

    fn install_as(id: &str, browsers: &[&str], home: &Path) -> Vec<String> {
        let mut a = vec!["install", "--extension-id", id, "--binary", "/abs/wmlhost"];
        for b in browsers {
            a.extend(["--browser", b]);
        }
        run(&sv(&a), home).unwrap()
    }

    fn origins_in(f: &Path) -> Vec<String> {
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(f).unwrap()).unwrap();
        v["allowed_origins"].as_array().unwrap().iter().map(|o| o.as_str().unwrap().to_string()).collect()
    }

    #[test]
    fn brave_after_chrome_with_another_id_keeps_chromes_origin_and_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        install_as(ID2, &["chrome"], tmp.path());
        let lines = install_as(ID, &["brave"], tmp.path());
        let chrome = file_for(Browser::Chrome, tmp.path());
        assert_eq!(origins_in(&file_for(Browser::Brave, tmp.path())), vec![origin_of(ID)]);
        if cfg!(target_os = "macos") {
            assert_eq!(origins_in(&chrome), vec![origin_of(ID2), origin_of(ID)]);
            let keep = format!("keeping {} in {}: {KEPT}", origin_of(ID2), chrome.display());
            assert!(lines.contains(&keep), "{lines:?}");
            // A dry run says the same and changes nothing.
            install_as(ID2, &["chrome"], tmp.path());
            let dry = run(
                &sv(&["install", "--extension-id", ID, "--browser", "brave", "--binary", "/abs/wmlhost", "--dry-run"]),
                tmp.path(),
            )
            .unwrap();
            assert!(dry.contains(&format!("would keep {} in {}: {KEPT}", origin_of(ID2), chrome.display())), "{dry:?}");
            assert_eq!(origins_in(&chrome), vec![origin_of(ID2)]);
        } else {
            assert_eq!(origins_in(&chrome), vec![origin_of(ID2)], "Brave off macOS changed Chrome's manifest");
        }
    }

    #[test]
    fn brave_twice_with_one_id_allows_it_once_and_keeps_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        install_as(ID, &["brave"], tmp.path());
        let lines = install_as(ID, &["brave"], tmp.path());
        assert!(!lines.iter().any(|l| l.starts_with("keeping")), "{lines:?}");
        if cfg!(target_os = "macos") {
            let chrome = file_for(Browser::Chrome, tmp.path());
            assert_eq!(
                std::fs::read_to_string(&chrome).unwrap(),
                manifest_json(Path::new("/abs/wmlhost"), ID).unwrap()
            );
        }
    }

    /// Naming Chrome is a direct Chrome install: it replaces, as `--browser chrome` alone does, so the person gets
    /// exactly the id they asked for in the browser they named.
    #[test]
    fn chrome_and_brave_named_together_replace_chromes_origins() {
        let tmp = tempfile::tempdir().unwrap();
        install_as(ID2, &["chrome"], tmp.path());
        let lines = install_as(ID, &["chrome", "brave"], tmp.path());
        assert_eq!(origins_in(&file_for(Browser::Chrome, tmp.path())), vec![origin_of(ID)]);
        assert!(!lines.iter().any(|l| l.starts_with("keeping")), "{lines:?}");
        assert_eq!(lines.len(), 2, "{lines:?}");
    }

    #[test]
    fn brave_replaces_a_chrome_manifest_it_cannot_read_and_says_so() {
        let bad = [
            "not json".to_string(),
            format!(r#"{{"name":"com.example.other","allowed_origins":["{}"]}}"#, origin_of(ID2)),
            format!(r#"{{"name":"{HOST_NAME}","allowed_origins":["{}","https://example.com/"]}}"#, origin_of(ID2)),
            format!(r#"{{"name":"{HOST_NAME}","allowed_origins":"{}"}}"#, origin_of(ID2)),
            // origins of another shape: a path after the id, a letter past p, upper case
            format!(r#"{{"name":"{HOST_NAME}","allowed_origins":["{}x"]}}"#, origin_of(ID2)),
            format!(r#"{{"name":"{HOST_NAME}","allowed_origins":["{}"]}}"#, origin_of(&ID2.replacen('p', "q", 1))),
            format!(r#"{{"name":"{HOST_NAME}","allowed_origins":["{}"]}}"#, origin_of(&ID2.to_uppercase())),
            // a current-name manifest allowing ID2, padded past 64 KiB
            format!(
                r#"{{"name":"{HOST_NAME}","allowed_origins":["{}"],"pad":"{}"}}"#,
                origin_of(ID2),
                "x".repeat(70_000)
            ),
        ];
        for body in bad {
            let tmp = tempfile::tempdir().unwrap();
            let chrome = file_for(Browser::Chrome, tmp.path());
            std::fs::create_dir_all(chrome.parent().unwrap()).unwrap();
            std::fs::write(&chrome, &body).unwrap();
            let lines = install_as(ID, &["brave"], tmp.path());
            if cfg!(target_os = "macos") {
                let said = format!("replacing {}: not a manifest this installer can read", chrome.display());
                assert!(lines.contains(&said), "{body}: {lines:?}");
                assert_eq!(origins_in(&chrome), vec![origin_of(ID)], "{body}");
            } else {
                assert_eq!(std::fs::read_to_string(&chrome).unwrap(), body);
            }
        }
    }

    /// A symlink at Chrome's manifest path is neither read nor written through, even when it points at a manifest that
    /// would be kept: the install is refused and the link's target keeps its bytes.
    #[test]
    fn brave_does_not_keep_origins_through_a_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let elsewhere = tmp.path().join("elsewhere.json");
        let theirs = manifest_json(Path::new("/abs/wmlhost"), ID2).unwrap();
        std::fs::write(&elsewhere, &theirs).unwrap();
        let chrome = file_for(Browser::Chrome, tmp.path());
        std::fs::create_dir_all(chrome.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &chrome).unwrap();
        if cfg!(target_os = "macos") {
            let err = install_err(&["brave"], false, tmp.path());
            assert!(err.contains(&format!("{REFUSED_AT} {}: a symbolic link", chrome.display())), "{err}");
            assert!(!err.contains("keeping"), "{err}");
            assert!(!file_for(Browser::Brave, tmp.path()).exists(), "Brave's own folder was written");
        } else {
            install_as(ID, &["brave"], tmp.path());
        }
        assert!(std::fs::symlink_metadata(&chrome).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), theirs, "the link's target changed");
    }

    // --- a manifest path that holds something other than a regular file ---

    /// The things the refusal is for, each with the words the refusal names it by. "dangling" is a symlink to a missing
    /// path: a check that follows the link sees nothing there and writes through it, creating the target.
    const NON_REGULAR: [(&str, &str); 4] =
        [("symlink", "a symbolic link"), ("dangling", "a symbolic link"), ("fifo", "a FIFO"), ("dir", "a directory")];

    /// Puts `kind` at `path` (its folder made first); a symlink points at a file elsewhere under `home`, a dangling one at
    /// a missing path there.
    fn plant(kind: &str, path: &Path, home: &Path) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        match kind {
            "symlink" => {
                let target = home.join("target");
                std::fs::write(&target, "target bytes").unwrap();
                std::os::unix::fs::symlink(&target, path).unwrap();
            }
            "dangling" => std::os::unix::fs::symlink(home.join("missing"), path).unwrap(),
            "fifo" => assert!(std::process::Command::new("mkfifo").arg(path).status().unwrap().success()),
            "dir" => std::fs::create_dir(path).unwrap(),
            _ => unreachable!(),
        }
    }

    /// Whether `kind` is still what sits at `path`: a symlink's target still holds its bytes, a dangling link's target
    /// was not created.
    fn still(kind: &str, path: &Path) -> bool {
        let ft = std::fs::symlink_metadata(path).unwrap().file_type();
        match kind {
            "symlink" => ft.is_symlink() && std::fs::read_to_string(path).unwrap() == "target bytes",
            "dangling" => ft.is_symlink() && std::fs::symlink_metadata(std::fs::read_link(path).unwrap()).is_err(),
            "fifo" => std::os::unix::fs::FileTypeExt::is_fifo(&ft),
            "dir" => ft.is_dir() && std::fs::read_dir(path).unwrap().next().is_none(),
            _ => unreachable!(),
        }
    }

    /// `install` for `browsers`, which must fail; its error text.
    fn install_err(browsers: &[&str], dry_run: bool, home: &Path) -> String {
        let mut a = vec!["install", "--extension-id", ID, "--binary", "/abs/wmlhost"];
        for b in browsers {
            a.extend(["--browser", b]);
        }
        if dry_run {
            a.push("--dry-run");
        }
        run(&sv(&a), home).unwrap_err()
    }

    #[test]
    fn install_refuses_a_non_regular_file_at_the_manifest_path_and_names_it() {
        for (kind, what) in NON_REGULAR {
            let tmp = tempfile::tempdir().unwrap();
            let chrome = file_for(Browser::Chrome, tmp.path());
            plant(kind, &chrome, tmp.path());
            let err = install_err(&["chrome"], false, tmp.path());
            assert!(err.contains(&format!("{REFUSED_AT} {}: {what}", chrome.display())), "{kind}: {err}");
            assert!(err.ends_with(REFUSED_FIX), "{kind}: {err}");
            assert!(still(kind, &chrome), "{kind}: changed");
        }
    }

    #[test]
    fn one_refused_path_writes_nothing_in_any_folder() {
        for (kind, _) in NON_REGULAR {
            let tmp = tempfile::tempdir().unwrap();
            let edge = file_for(Browser::Edge, tmp.path());
            plant(kind, &edge, tmp.path());
            install_err(&["chrome", "edge"], false, tmp.path());
            assert!(!file_for(Browser::Chrome, tmp.path()).exists(), "{kind}: Chrome's folder was written");
            assert!(still(kind, &edge), "{kind}: changed");
        }
    }

    #[test]
    fn every_refused_path_is_named() {
        let tmp = tempfile::tempdir().unwrap();
        let chrome = file_for(Browser::Chrome, tmp.path());
        let edge = file_for(Browser::Edge, tmp.path());
        plant("dir", &chrome, tmp.path());
        plant("fifo", &edge, tmp.path());
        let err = install_err(&["chrome", "edge"], false, tmp.path());
        assert!(err.contains(&format!("{REFUSED_AT} {}: a directory", chrome.display())), "{err}");
        assert!(err.contains(&format!("{REFUSED_AT} {}: a FIFO", edge.display())), "{err}");
    }

    #[test]
    fn a_dry_run_refuses_the_same_way() {
        for (kind, what) in NON_REGULAR {
            let tmp = tempfile::tempdir().unwrap();
            let chrome = file_for(Browser::Chrome, tmp.path());
            plant(kind, &chrome, tmp.path());
            let err = install_err(&["chrome"], true, tmp.path());
            assert!(err.contains(&format!("{REFUSED_AT} {}: {what}", chrome.display())), "{kind}: {err}");
            assert!(still(kind, &chrome), "{kind}: changed");
        }
    }

    /// Through Brave on macOS, Chrome's path is refused like a direct one, and Brave's own folder is not written.
    /// Elsewhere Brave does not touch Chrome's folder, so the install goes ahead and leaves it alone.
    #[test]
    fn brave_refuses_a_non_regular_file_at_chromes_manifest_path() {
        for (kind, what) in NON_REGULAR {
            let tmp = tempfile::tempdir().unwrap();
            let chrome = file_for(Browser::Chrome, tmp.path());
            plant(kind, &chrome, tmp.path());
            if cfg!(target_os = "macos") {
                let err = install_err(&["brave"], false, tmp.path());
                assert!(err.contains(&format!("{REFUSED_AT} {}: {what}", chrome.display())), "{kind}: {err}");
                assert!(!file_for(Browser::Brave, tmp.path()).exists(), "{kind}: Brave's folder was written");
            } else {
                install_as(ID, &["brave"], tmp.path());
                assert!(file_for(Browser::Brave, tmp.path()).is_file());
            }
            assert!(still(kind, &chrome), "{kind}: changed");
        }
    }

    #[test]
    fn brave_refuses_a_non_regular_file_at_its_own_manifest_path() {
        for (kind, what) in NON_REGULAR {
            let tmp = tempfile::tempdir().unwrap();
            let brave = file_for(Browser::Brave, tmp.path());
            plant(kind, &brave, tmp.path());
            let err = install_err(&["brave"], false, tmp.path());
            assert!(err.contains(&format!("{REFUSED_AT} {}: {what}", brave.display())), "{kind}: {err}");
            assert!(!file_for(Browser::Chrome, tmp.path()).exists(), "{kind}: Chrome's folder was written");
            assert!(still(kind, &brave), "{kind}: changed");
        }
    }

    #[test]
    fn a_held_origin_listed_twice_is_kept_once() {
        let tmp = tempfile::tempdir().unwrap();
        let chrome = file_for(Browser::Chrome, tmp.path());
        std::fs::create_dir_all(chrome.parent().unwrap()).unwrap();
        let o = origin_of(ID2);
        std::fs::write(&chrome, format!(r#"{{"name":"{HOST_NAME}","allowed_origins":["{o}","{o}"]}}"#)).unwrap();
        let lines = install_as(ID, &["brave"], tmp.path());
        if cfg!(target_os = "macos") {
            assert_eq!(origins_in(&chrome), vec![origin_of(ID2), origin_of(ID)]);
            assert!(lines.contains(&format!("keeping {o} in {}: {KEPT}", chrome.display())), "{lines:?}");
        }
    }

    #[test]
    fn an_old_name_manifest_adds_nothing_to_chromes_origins() {
        let tmp = tempfile::tempdir().unwrap();
        let old = write_old(Browser::Chrome, tmp.path(), "/old/bin/wmlhost");
        let lines = install_as(ID, &["brave"], tmp.path());
        assert!(!lines.iter().any(|l| l.starts_with("keeping")), "{lines:?}");
        if cfg!(target_os = "macos") {
            assert!(!old.exists());
            assert_eq!(origins_in(&file_for(Browser::Chrome, tmp.path())), vec![origin_of(ID)]);
        }
    }

    #[test]
    fn brave_uninstall_says_nothing_about_chrome_when_chrome_held_no_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let brave = file_for(Browser::Brave, tmp.path());
        std::fs::create_dir_all(brave.parent().unwrap()).unwrap();
        std::fs::write(&brave, manifest_json(Path::new("/abs/wmlhost"), ID).unwrap()).unwrap();
        let lines = run(&sv(&["uninstall", "--browser", "brave"]), tmp.path()).unwrap();
        assert_eq!(lines, vec![format!("removed {}", brave.display())]);
    }

    #[test]
    fn brave_uninstall_removes_an_old_manifest_from_chromes_folder_on_macos() {
        let tmp = tempfile::tempdir().unwrap();
        let old = write_old(Browser::Chrome, tmp.path(), "/old/bin/wmlhost");
        run(&sv(&["uninstall", "--browser", "brave"]), tmp.path()).unwrap();
        assert_eq!(old.exists(), !cfg!(target_os = "macos"));
    }

    #[test]
    fn manifest_dirs_add_chromes_folder_only_for_brave_on_macos() {
        let home = Path::new("/h");
        for b in [Browser::Chrome, Browser::ChromeBeta, Browser::Chromium, Browser::Edge] {
            assert_eq!(manifest_dirs(b, home), vec![manifest_dir(b, home)]);
        }
        let brave = manifest_dirs(Browser::Brave, home);
        if cfg!(target_os = "macos") {
            assert_eq!(brave, vec![manifest_dir(Browser::Brave, home), manifest_dir(Browser::Chrome, home)]);
        } else {
            assert_eq!(brave, vec![manifest_dir(Browser::Brave, home)]);
        }
    }

    #[test]
    fn manifest_dir_chrome_path() {
        let home = Path::new("/h");
        let want = if cfg!(target_os = "macos") {
            "/h/Library/Application Support/Google/Chrome/NativeMessagingHosts"
        } else {
            "/h/.config/google-chrome/NativeMessagingHosts"
        };
        assert_eq!(manifest_dir(Browser::Chrome, home), PathBuf::from(want));
    }

    #[test]
    fn bad_arguments_are_a_parse_error() {
        assert_eq!(main(&sv(&["install"])), 2);
    }

    // --- uninstall decides on the manifest path itself, never its target ---

    #[test]
    fn uninstall_removes_a_live_symlink_and_leaves_its_target() {
        let tmp = tempfile::tempdir().unwrap();
        let chrome = file_for(Browser::Chrome, tmp.path());
        plant("symlink", &chrome, tmp.path());
        let lines = run(&sv(&["uninstall"]), tmp.path()).unwrap();
        assert!(lines.contains(&format!("removed {}", chrome.display())), "{lines:?}");
        assert!(std::fs::symlink_metadata(&chrome).is_err(), "the link is still there");
        assert_eq!(std::fs::read_to_string(tmp.path().join("target")).unwrap(), "target bytes");
    }

    #[test]
    fn uninstall_dry_run_names_a_live_symlink_and_removes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let chrome = file_for(Browser::Chrome, tmp.path());
        plant("symlink", &chrome, tmp.path());
        let lines = run(&sv(&["uninstall", "--dry-run"]), tmp.path()).unwrap();
        assert!(lines.contains(&format!("would remove {}", chrome.display())), "{lines:?}");
        assert!(std::fs::symlink_metadata(&chrome).is_ok(), "the dry run removed the link");
        assert_eq!(std::fs::read_to_string(tmp.path().join("target")).unwrap(), "target bytes");
    }

    #[test]
    fn uninstall_removes_a_dangling_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let chrome = file_for(Browser::Chrome, tmp.path());
        plant("dangling", &chrome, tmp.path());
        let lines = run(&sv(&["uninstall"]), tmp.path()).unwrap();
        assert!(lines.contains(&format!("removed {}", chrome.display())), "{lines:?}");
        assert!(std::fs::symlink_metadata(&chrome).is_err(), "the link is still there");
        assert!(!tmp.path().join("missing").exists());
    }

    /// A directory at Chrome's path is named and left; Edge's folder, later in order, is still uninstalled; exit 1.
    #[test]
    fn uninstall_skips_a_directory_does_the_later_folders_and_fails() {
        let tmp = tempfile::tempdir().unwrap();
        install_as(ID, &["edge"], tmp.path());
        let chrome = file_for(Browser::Chrome, tmp.path());
        let edge = file_for(Browser::Edge, tmp.path());
        plant("dir", &chrome, tmp.path());
        let err = run(&sv(&["uninstall", "--browser", "chrome", "--browser", "edge"]), tmp.path()).unwrap_err();
        assert!(err.contains(&format!("{UNINSTALL_SKIPPED} {}: a directory", chrome.display())), "{err}");
        assert!(err.contains(&format!("removed {}", edge.display())), "{err}");
        assert!(!edge.exists(), "Edge's manifest is still there");
        assert!(still("dir", &chrome));
    }

    #[test]
    fn uninstall_dry_run_names_a_directory_and_removes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        install_as(ID, &["edge"], tmp.path());
        let chrome = file_for(Browser::Chrome, tmp.path());
        let edge = file_for(Browser::Edge, tmp.path());
        plant("dir", &chrome, tmp.path());
        let err =
            run(&sv(&["uninstall", "--browser", "chrome", "--browser", "edge", "--dry-run"]), tmp.path()).unwrap_err();
        assert!(err.contains(&format!("{UNINSTALL_SKIPPED} {}: a directory", chrome.display())), "{err}");
        assert!(err.contains(&format!("would remove {}", edge.display())), "{err}");
        assert!(edge.is_file());
        assert!(still("dir", &chrome));
    }
}
