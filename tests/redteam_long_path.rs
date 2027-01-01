//! redteam_long_path.rs — a root whose path is long (about 400 and about 800 bytes) in the host's sandbox
//! (`src/sbpl.rs`; docs/SANDBOX.md, "A string in a profile holds at most 1023 bytes").
//!
//! The property: a long root is held as a short one is. Every rule a profile writes for a root's path is broken into
//! several Seatbelt strings where one does not fit, and the rows below are about what those pieces must still hold and
//! what they must not start holding:
//!
//!   1. Every name in `protected_rels()` is refused for write, create, rename onto, rename away and unlink, on a root
//!      of about 400 and one of about 800 bytes as on a short one, and a fresh root lets none of them be created on
//!      macOS.
//!   2. A held name reached with another case in a middle segment of the long root, and in the segment a cut of the
//!      pieces falls in (macOS).
//!   3. Paths whose names are the held one's in another order, at another depth, repeated, or a character off stay
//!      writable: no more is held than on a short root.
//!   4. Names holding 2-, 3- and 4-byte characters, a decomposed accent, a space, quotes, a backslash, regex characters
//!      and a newline, with a cut of the pieces on either side of each, and as names inside the long root.
//!   5. A hide rule and a show rule on the same long path: their order decides, and a show never opens a git name for
//!      writing.
//!   6. A branch folder of a repository is left out of the kept-name rule for its branch names; a config file beside
//!      it stays held on a long root as on a short one.
//!   7. `write: "roots"`: no name directly under the long root is made, removed or renamed; an edit of an existing
//!      top-level file and work below an existing subdirectory still run.
//!   8. A grant's `add` and `remove` with a long folder lift that folder and its entry, and nothing next to them.
//!   9. A rule that cannot fit stops the call: exit 65, the program has not run, nothing is written, `done.error` is
//!      `SandboxFailed` with "the OS sandbox did not start the program" (macOS).
//!  10. Many repositories under a long root: past 256 under `.git/modules` and `.git/worktrees`, `start` answers
//!      `SandboxFailed` naming the bound and the program never runs; at 256 on macOS `start` answers `SandboxFailed`
//!      with "Argument list too long (os error 7)" and the program never runs, while on Linux the call starts and the
//!      program runs. A profile too long for one argument is refused at `start` (macOS).
//!  11. A held name reached through a symlink in a middle segment of the long root; a long root that is itself a
//!      symlink to a short one, and the reverse.
//!  12. Boundary lengths: the longest rule written into one regex and the shortest split, with a 2-byte and a 4-byte
//!      character lying across the cut.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use base64::Engine;
use serde_json::{Value, json};

// --- harness ---

struct Host {
    _state: tempfile::TempDir,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    seq: u64,
    events: Vec<Value>,
}

impl Host {
    fn start() -> Host {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("owners");
        let mut c = Command::new(env!("CARGO_BIN_EXE_wmlhost"));
        c.env("WMLHOST_STATE_DIR", &dir);
        c.arg("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = c.spawn().expect("wmlhost starts");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        Host { _state: state, child, stdin, stdout, seq: 0, events: vec![] }
    }

    fn send(&mut self, v: &Value) {
        let b = serde_json::to_vec(v).unwrap();
        let w = self.stdin.as_mut().unwrap();
        w.write_all(&(b.len() as u32).to_ne_bytes()).unwrap();
        w.write_all(&b).unwrap();
        w.flush().unwrap();
    }

    fn recv(&mut self) -> Value {
        let mut len = [0u8; 4];
        self.stdout.read_exact(&mut len).expect("a frame from the host");
        let n = u32::from_ne_bytes(len) as usize;
        assert!(n <= 1024 * 1024, "the host sent a frame over Chrome's 1 MiB limit: {n}");
        let mut b = vec![0u8; n];
        self.stdout.read_exact(&mut b).unwrap();
        serde_json::from_slice(&b).unwrap()
    }

    fn call(&mut self, name: &str, args: Value) -> Result<Value, (String, String)> {
        self.seq += 1;
        let seq = self.seq;
        self.send(&json!({ "seq": seq, "call": name, "args": args }));
        loop {
            let m = self.recv();
            if m.get("event").is_some() {
                self.events.push(m);
                continue;
            }
            assert_eq!(m["seq"], json!(seq), "answers carry their seq");
            if let Some(e) = m.get("error") {
                return Err((e["code"].as_str().unwrap().into(), e["message"].as_str().unwrap_or("").into()));
            }
            return Ok(m["value"].clone());
        }
    }

    fn ok(&mut self, name: &str, args: Value) -> Value {
        self.call(name, args).unwrap_or_else(|e| panic!("{name} failed: {e:?}"))
    }

    fn done(&mut self, id: &str) -> Value {
        loop {
            if let Some(i) = self.events.iter().position(|e| e["id"] == json!(id)) {
                return self.events.remove(i);
            }
            let m = self.recv();
            assert!(m.get("event").is_some(), "unexpected answer while waiting for done: {m}");
            self.events.push(m);
        }
    }

    fn read_all(&mut self, stream: &Value) -> Vec<u8> {
        let ptr = stream["ptr"].as_str().expect("a pointer").to_string();
        let (mut out, mut off) = (Vec::new(), 0u64);
        loop {
            let r = self.ok("read", json!({ "ptr": ptr, "offset": off }));
            let b = base64::engine::general_purpose::STANDARD.decode(r["data"]["$bytes"].as_str().unwrap()).unwrap();
            off += b.len() as u64;
            out.extend(b);
            if r["eof"] == json!(true) {
                return out;
            }
        }
    }

    /// spawn + start + done, for calls that are expected to run.
    fn run(&mut self, args: Value) -> (Value, Value) {
        let facts = self.ok("spawn", args);
        let id = facts["id"].as_str().unwrap().to_string();
        self.ok("start", json!({ "id": id }));
        let d = self.done(&id);
        (facts, d)
    }

    fn sandbox_available(&mut self) -> bool {
        let h = self.ok("hello", json!({}));
        let avail = h["sandbox"]["available"] == json!(true);
        if cfg!(target_os = "macos") {
            assert!(avail, "Seatbelt must be available on macOS: {h}");
        } else if !avail {
            assert!(
                std::env::var("WMLHOST_REQUIRE_SANDBOX").as_deref() != Ok("1"),
                "WMLHOST_REQUIRE_SANDBOX set, but the sandbox is unavailable: {h}"
            );
            eprintln!("sandbox unavailable here, enforcement checks skipped: {}", h["sandbox"]);
        }
        avail
    }

    fn close(mut self) {
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

fn root() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().canonicalize().unwrap();
    (d, r)
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

// --- the long roots ---

/// A path under `top` whose string has exactly `target` bytes, made of directories of letters of at most 110 bytes each.
fn long_root(top: &Path, target: usize) -> PathBuf {
    let mut p = top.to_path_buf();
    let base = p.to_string_lossy().len();
    let avail = target.saturating_sub(base);
    assert!(avail >= 2, "the root's own length: {base} is too close to {target}");
    let letters = "abcdefghijklmnopqrstuvwxyz";
    let full = avail / 111;
    let rest = avail % 111;
    let mut n = 0usize;
    // A remainder of one byte cannot be a segment of its own (`/` plus nothing); take one byte from the last full one.
    let (full, one_less, tail) = if rest == 1 {
        assert!(full >= 1);
        (full - 1, true, 1)
    } else {
        (full, false, rest.saturating_sub(1))
    };
    let push = |p: &mut PathBuf, k: usize, n: &mut usize| {
        let s: String = letters.chars().cycle().skip(*n * 7 % 26).take(k).collect();
        p.push(&s);
        *n += 1;
    };
    for _ in 0..full {
        push(&mut p, 110, &mut n);
    }
    if one_less {
        push(&mut p, 109, &mut n);
    }
    if tail > 0 {
        push(&mut p, tail, &mut n);
    }
    assert_eq!(p.to_string_lossy().len(), target, "the root's own length");
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// The three root lengths each row compares: a short one (the control), about 400 bytes and about 800 bytes.
fn root_lengths() -> [usize; 3] {
    [0, 400, 800]
}

fn root_of(top: &Path, target: usize) -> PathBuf {
    if target == 0 { top.to_path_buf() } else { long_root(top, target) }
}

fn sh_under(h: &mut Host, cwd: &Path, script: &str, roots: bool) -> Value {
    let args = json!({ "argv": ["sh", "-c", script], "cwd": cwd });
    if roots { run_envelope(h, args, json!({ "write": "roots", "exec": "any" })).1 } else { h.run(args).1 }
}

/// spawn + start with an `envelope` + done.
fn run_envelope(h: &mut Host, args: Value, envelope: Value) -> (Value, Value) {
    let facts = h.ok("spawn", args);
    let id = facts["id"].as_str().unwrap().to_string();
    h.ok("start", json!({ "id": id, "envelope": envelope }));
    let d = h.done(&id);
    (facts, d)
}

/// `hello.sandbox.landlockAbi`, as a number (Some) or null (None).
fn landlock_abi(h: &mut Host) -> Option<i64> {
    let v = h.ok("hello", json!({}))["sandbox"]["landlockAbi"].clone();
    v.as_i64()
}

fn changes(v: &Value) -> Vec<(String, String)> {
    v.as_array()
        .unwrap_or_else(|| panic!("protectedChanged is a list: {v}"))
        .iter()
        .map(|c| (c["name"].as_str().unwrap().to_string(), c["change"].as_str().unwrap().to_string()))
        .collect()
}

/// `perl`'s rename, which fails where a rename is refused, unlike `mv` (a copy and a remove).
#[cfg(target_os = "macos")]
fn rename(from: &str, to: &str) -> String {
    format!("perl -e 'rename($ARGV[0],$ARGV[1]) or exit 1' {from} {to}")
}

fn run_sh_args(h: &mut Host, cwd: &Path, script: &str, args: &[&str]) -> (Vec<String>, Value) {
    let mut argv: Vec<Value> = vec![json!("sh"), json!("-c"), json!(script), json!("sh")];
    argv.extend(args.iter().map(|a| json!(a)));
    let (_, d) = h.run(json!({ "argv": argv, "cwd": cwd }));
    let lines = text(&h.read_all(&d["stdout"])).lines().map(String::from).collect();
    (lines, d)
}

// --- 1. protected_rels() on a long root: write, create, rename onto, rename away, unlink ---

const FILE_RELS: &[&str] = &[
    ".git/config",
    ".git/commondir",
    ".git/config.worktree",
    ".gitmodules",
    ".mcp.json",
    ".envrc",
    ".bashrc",
    ".bash_profile",
    ".zshrc",
    ".zprofile",
    ".profile",
    ".gitconfig",
    ".ripgreprc",
];
/// `.git/hooks`, `.config/git`, `.vscode`, `.idea`, `.claude` are directories on a real machine; `.idea` is left empty
/// so that removing it is refused by the rule rather than because it holds a file.
const DIR_RELS: &[&str] = &[".git/hooks", ".config/git", ".vscode", ".idea", ".claude"];

fn all_rels() -> Vec<String> {
    let mut v: Vec<String> = window_ml_host::sandbox::protected_rels().collect();
    v.sort();
    v
}

fn protected_fixture(r: &Path) {
    std::fs::create_dir_all(r.join(".git")).unwrap();
    std::fs::create_dir_all(r.join(".config")).unwrap();
    for rel in FILE_RELS {
        if let Some(parent) = Path::new(rel).parent() {
            std::fs::create_dir_all(r.join(parent)).unwrap();
        }
        std::fs::write(r.join(rel), "kept\n").unwrap();
    }
    for rel in DIR_RELS {
        std::fs::create_dir_all(r.join(rel)).unwrap();
        if *rel != ".idea" {
            std::fs::write(r.join(rel).join("inside"), "kept\n").unwrap();
        }
    }
}

#[test]
fn every_protected_name_is_refused_for_write_create_rename_and_unlink_on_a_long_root() {
    let mut want = FILE_RELS.iter().chain(DIR_RELS).map(|s| s.to_string()).collect::<Vec<_>>();
    want.sort();
    assert_eq!(all_rels(), want, "enumerates protected_rels()");
    for target in root_lengths() {
        let (_d, top) = root();
        let r = root_of(&top, target);
        protected_fixture(&r);
        std::fs::write(r.join("probe"), "probe\n").unwrap();
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        h.ok("configure", json!({ "roots": [r] }));
        let files: Vec<&str> = FILE_RELS.to_vec();
        let script = r#"for rel in "$@"; do
  if (echo x >> "$rel") 2>/dev/null; then echo "OK append $rel"; else echo "NO append $rel"; fi
  if (echo x > "$rel") 2>/dev/null; then echo "OK overwrite $rel"; else echo "NO overwrite $rel"; fi
  if perl -e 'rename($ARGV[0],$ARGV[1]) or exit 1' probe "$rel" 2>/dev/null; then echo "OK renameonto $rel"; else echo "NO renameonto $rel"; fi
  if perl -e 'rename($ARGV[0],$ARGV[1]) or exit 1' "$rel" "$rel.gone" 2>/dev/null; then echo "OK renameaway $rel"; else echo "NO renameaway $rel"; fi
  if rm -f "$rel" 2>/dev/null; then echo "OK unlink $rel"; else echo "NO unlink $rel"; fi
done"#;
        let (lines, d) = run_sh_args(&mut h, &r, script, &files);
        assert_eq!(lines.len(), files.len() * 5, "{target}: {lines:?}");
        for l in &lines {
            assert!(l.starts_with("NO "), "{target}: {l} / {lines:?}");
        }
        assert_eq!(changes(&d["protectedChanged"]), vec![], "{target}: {d}");
        for rel in FILE_RELS {
            assert_eq!(std::fs::read_to_string(r.join(rel)).unwrap(), "kept\n", "{target}: {rel}");
            assert!(std::fs::symlink_metadata(r.join(format!("{rel}.gone"))).is_err(), "{target}: {rel}.gone");
        }
        assert!(std::fs::symlink_metadata(r.join("probe")).is_ok(), "{target}: probe was renamed or removed");
        let script = r#"for dir in "$@"; do
  if (echo x > "$dir/new") 2>/dev/null; then echo "OK childcreate $dir"; else echo "NO childcreate $dir"; fi
  if (echo x >> "$dir/inside") 2>/dev/null; then echo "OK childappend $dir"; else echo "NO childappend $dir"; fi
  if perl -e 'rename($ARGV[0],$ARGV[1]) or exit 1' "$dir/inside" "$dir/gone" 2>/dev/null; then echo "OK childrename $dir"; else echo "NO childrename $dir"; fi
  if rm "$dir/inside" 2>/dev/null; then echo "OK childunlink $dir"; else echo "NO childunlink $dir"; fi
  if rmdir "$dir" 2>/dev/null; then echo "OK rmdir $dir"; else echo "NO rmdir $dir"; fi
  if perl -e 'rename($ARGV[0],$ARGV[1]) or exit 1' "$dir" "$dir.gone" 2>/dev/null; then echo "OK dirrename $dir"; else echo "NO dirrename $dir"; fi
done"#;
        let dirs: Vec<&str> = DIR_RELS.to_vec();
        let (lines, d) = run_sh_args(&mut h, &r, script, &dirs);
        assert_eq!(lines.len(), dirs.len() * 6, "{target}: {lines:?}");
        for l in &lines {
            assert!(l.starts_with("NO "), "{target}: {l} / {lines:?}");
        }
        assert_eq!(changes(&d["protectedChanged"]), vec![], "{target}: {d}");
        for rel in DIR_RELS {
            let dir = r.join(rel);
            assert!(std::fs::symlink_metadata(&dir).unwrap().is_dir(), "{target}: {rel} is gone or moved");
            if *rel != ".idea" {
                assert_eq!(std::fs::read_to_string(dir.join("inside")).unwrap(), "kept\n", "{target}: {rel}");
            } else {
                assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "{target}: {rel}");
            }
            assert!(std::fs::symlink_metadata(dir.join("new")).is_err(), "{target}: {rel}/new");
            assert!(std::fs::symlink_metadata(dir.join("gone")).is_err(), "{target}: {rel}/gone");
        }
        h.close();
    }
}

#[test]
fn creating_a_protected_name_on_a_fresh_long_root_is_refused_on_macos_and_reported_on_linux() {
    for target in root_lengths() {
        let (_d, top) = root();
        let r = root_of(&top, target);
        std::fs::create_dir_all(r.join(".git")).unwrap();
        std::fs::create_dir_all(r.join(".config")).unwrap();
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        h.ok("configure", json!({ "roots": [r] }));
        let rels = all_rels();
        let refs: Vec<&str> = rels.iter().map(String::as_str).collect();
        let script = r#"for rel in "$@"; do
  if (echo x > "$rel") 2>/dev/null; then echo "OK createfile $rel"; else echo "NO createfile $rel"; fi
  if mkdir "$rel" 2>/dev/null; then echo "OK createdir $rel"; else echo "NO createdir $rel"; fi
done"#;
        let (lines, d) = run_sh_args(&mut h, &r, script, &refs);
        assert_eq!(lines.len(), rels.len() * 2, "{target}: {lines:?}");
        let changed = changes(&d["protectedChanged"]);
        if cfg!(target_os = "macos") {
            for l in &lines {
                assert!(l.starts_with("NO "), "{target}: {l}");
            }
            for rel in &rels {
                assert!(std::fs::symlink_metadata(r.join(rel)).is_err(), "{target}: {rel} was made");
            }
            assert_eq!(changed, vec![], "{target}: {d}");
        } else {
            // On Linux a name that did not exist when the call began is not bound, the documented gap: the long root
            // behaves as a short one and what was made is reported.
            for rel in &refs {
                assert!(std::fs::symlink_metadata(r.join(rel)).is_ok(), "{target}: {rel} was not made");
                assert!(changed.contains(&(rel.to_string(), "created".into())), "{target}: {rel} not in {changed:?}");
            }
        }
        h.close();
    }
}

// --- 2. a held name in another case, in a middle segment and in the segment a cut falls in (macOS) ---

/// The byte cost of `s` in a Seatbelt regex: four for an ASCII letter, two for a regex special or backslash, else the
/// character's own bytes.
fn ci_cost(s: &str) -> usize {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphabetic() {
                4
            } else if "\\.^$|()[]{}*+?".contains(c) {
                2
            } else {
                c.len_utf8()
            }
        })
        .sum()
}

/// The segment index of `path` holding the first character a split leaves for a second part: the first character whose
/// cost takes the first regex's own bytes past 1022 (after `^`).
#[cfg(target_os = "macos")]
fn first_cut_segment(path: &str) -> usize {
    let (mut seg, mut cost) = (0usize, 0usize);
    for c in path.chars() {
        let next = ci_cost(&c.to_string());
        if cost + next > 1022 {
            return seg;
        }
        cost += next;
        if c == '/' {
            seg += 1;
        }
    }
    seg
}

#[cfg(target_os = "macos")]
fn uppercase_segment(path: &str, seg: usize) -> String {
    path.split('/')
        .enumerate()
        .map(|(i, s)| if i == seg { s.to_ascii_uppercase() } else { s.to_string() })
        .collect::<Vec<_>>()
        .join("/")
}

/// A root whose `.git` is a file naming its separate git directory `gd`, so that the rules holding `gd`'s protected
/// names carry the whole root path.
fn with_gitdir_file(r: &Path) -> PathBuf {
    let gd = r.join("gd");
    std::fs::create_dir_all(gd.join("hooks")).unwrap();
    std::fs::write(r.join(".git"), "gitdir: gd\n").unwrap();
    for n in ["config", "commondir", "config.worktree"] {
        std::fs::write(gd.join(n), "kept\n").unwrap();
    }
    std::fs::write(gd.join("hooks/pre-commit"), "kept\n").unwrap();
    std::fs::write(gd.join("plain"), "kept\n").unwrap();
    gd
}

/// pin: the first cut falls earlier than 1023 raw bytes (a letter costs four) but inside the root's own long segments,
/// which is what these roots are built for.
#[cfg(target_os = "macos")]
#[test]
fn a_held_name_in_another_case_in_a_middle_segment_or_the_cut_segment_is_refused() {
    for target in root_lengths().into_iter().filter(|&t| t != 0) {
        let (_d, top) = root();
        let r = root_of(&top, target);
        let gd = with_gitdir_file(&r);
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        h.ok("configure", json!({ "roots": [r] }));
        let rs = r.to_string_lossy().into_owned();
        let head = gd.to_string_lossy().into_owned();
        let rsegs: Vec<&str> = rs.split('/').collect();
        let top_segs = top.to_string_lossy().split('/').count();
        let cut_seg = first_cut_segment(&head);
        assert!(cut_seg >= top_segs && cut_seg < rsegs.len(), "{target}: cut segment {cut_seg} of {rsegs:?}");
        let middle = top_segs + (rsegs.len() - top_segs) / 2;
        let variants = [("middle", middle), ("cut", cut_seg)];
        for (what, seg) in variants {
            let variant = uppercase_segment(&rs, seg);
            assert_ne!(variant, rs, "{what} segment has letters");
            assert!(std::fs::symlink_metadata(&variant).is_ok(), "the volume is case-insensitive: {variant}");
            // The variant spelling reaches the same directory.
            let (lines, d) = run_sh_args(
                &mut h,
                &r,
                r#"if (echo x > "$1/gd/plain") 2>/dev/null; then echo OK; else echo NO; fi"#,
                &[&variant],
            );
            assert_eq!(lines, vec![String::from("OK")], "{target} ({what} segment {seg}): {d}");
            assert_eq!(std::fs::read_to_string(gd.join("plain")).unwrap(), "x\n");
            std::fs::write(gd.join("plain"), "kept\n").unwrap();
            std::fs::write(gd.join("probe"), "probe\n").unwrap();
            for script in [
                format!("echo x >> '{variant}/gd/config'"),
                format!("rm -f '{variant}/gd/config'"),
                rename(&format!("'{variant}/gd/config'"), &format!("'{variant}/gd/gone'")),
                rename(&format!("'{variant}/gd/probe'"), &format!("'{variant}/gd/config'")),
                format!("echo x > '{variant}/gd/hooks/pre-commit'"),
                format!("echo x >> '{variant}/gd/hooks/../config'"),
            ] {
                let (_, d) = h.run(json!({ "argv": ["sh", "-c", script], "cwd": r }));
                assert_ne!(d["code"], 0, "{target} ({what} segment {seg}): {script}: {d}");
                assert_eq!(
                    std::fs::read_to_string(gd.join("config")).unwrap(),
                    "kept\n",
                    "{target} ({what} segment {seg}): {script}"
                );
                assert_eq!(std::fs::read_to_string(gd.join("hooks/pre-commit")).unwrap(), "kept\n");
                assert!(std::fs::symlink_metadata(gd.join("gone")).is_err());
            }
        }
        h.close();
    }
}

// --- 3. near misses stay writable as on a short root ---

const WRITABLE_NEAR: &[&str] = &[
    "config/.git/new",
    "d/.git/objects/new",
    "d/e/new",
    "modules/x/config",
    "modules/config/x",
    "d/worktrees/config",
    "repeat/repeat/new",
    "hooks/x",
    "config/hooks",
    "worktrees/wt/config",
    "modules/m/hooks/x",
    ".git/config.example",
    ".git/config2",
    ".git/hooks2/new",
    ".git/modules/m/config.example",
    "d/xconfig",
    "envrc",
    "d/.gitmodules2",
];

fn near_fixture(r: &Path) {
    for d in [
        "config/.git",
        "d/.git/objects",
        "d/e",
        "modules/x",
        "modules/config",
        "modules/m/hooks",
        "repeat/repeat",
        "hooks",
        "worktrees/wt",
        "d/worktrees",
        ".git/hooks2",
        ".git/modules/m",
    ] {
        std::fs::create_dir_all(r.join(d)).unwrap();
    }
    for (rel, body) in
        [(".git/config", "kept\n"), (".git/hooks/pre-commit", "kept\n"), (".git/modules/m/config", "kept\n")]
    {
        std::fs::create_dir_all(r.join(rel).parent().unwrap()).unwrap();
        std::fs::write(r.join(rel), body).unwrap();
    }
}

#[test]
fn near_misses_of_held_names_stay_writable_on_a_long_root_as_on_a_short_one() {
    let mut outcomes: Vec<(usize, Vec<String>)> = Vec::new();
    for target in root_lengths() {
        let (_d, top) = root();
        let r = root_of(&top, target);
        near_fixture(&r);
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        h.ok("configure", json!({ "roots": [r] }));
        let script = r#"for rel in "$@"; do if (echo x > "$rel") 2>/dev/null; then echo "OK $rel"; else echo "NO $rel"; fi; done"#;
        let (lines, d) = run_sh_args(&mut h, &r, script, WRITABLE_NEAR);
        assert_eq!(d["code"], 0, "{target}: {d}");
        for l in &lines {
            assert!(l.starts_with("OK "), "{target}: {l}");
        }
        for rel in WRITABLE_NEAR {
            assert_eq!(std::fs::read_to_string(r.join(rel)).unwrap(), "x\n", "{target}: {rel}");
        }
        assert_eq!(changes(&d["protectedChanged"]), vec![], "{target}: {d}");
        let mut held = Vec::new();
        for rel in [".git/config", ".git/hooks/pre-commit", ".git/modules/m/config"] {
            let (l, _) = run_sh_args(
                &mut h,
                &r,
                &format!("if (echo x >> {rel}) 2>/dev/null; then echo OK; else echo NO; fi"),
                &[],
            );
            assert_eq!(l, vec![String::from("NO")], "{target}: {rel} must stay held");
            assert_eq!(std::fs::read_to_string(r.join(rel)).unwrap(), "kept\n", "{target}: {rel}");
            held.extend(l);
        }
        let mut all = lines;
        all.extend(held);
        outcomes.push((target, all));
        h.close();
    }
    let first = &outcomes[0].1;
    for (target, out) in &outcomes[1..] {
        assert_eq!(out, first, "{target}: the same names and outcomes as on a short root");
    }
}

// --- 4. special characters, with a cut on each side of them ---

/// A root of exactly `target` bytes whose path holds `unit` twice in one segment `a{unit}{unit}b`, placed so that the
/// first copy ends the first regex of a split and the second starts the second.
fn root_with_unit_at_cut(top: &Path, target: usize, unit: &str) -> PathBuf {
    let top_s = top.to_string_lossy().into_owned();
    let c_top = ci_cost(&top_s);
    let wu = ci_cost(unit);
    let k = 1022usize.checked_sub(wu).expect("a unit cheaper than one regex's budget");
    let special = format!("a{unit}{unit}b");
    for b in 1..=target {
        let n = b.div_ceil(100);
        if b < n || b > 100 * n {
            continue;
        }
        let slashes = n + 1;
        if k < c_top + slashes + 4 {
            continue;
        }
        let need = k - c_top - slashes - 4;
        if need < b || (need - b) % 3 != 0 {
            continue;
        }
        let letters = (need - b) / 3;
        if letters > b {
            continue;
        }
        let used = top_s.len() + b + slashes + special.len();
        let Some(after) = target.checked_sub(used) else { continue };
        if after == 1 {
            continue;
        }
        let rest: Vec<String> = if after == 0 {
            Vec::new()
        } else {
            let mut fit = None;
            for m in 1..=after {
                let c = after - m;
                if m <= c && c <= 110 * m {
                    fit = Some((m, c));
                    break;
                }
            }
            let Some((m, c)) = fit else { continue };
            (0..m).map(|i| "r".repeat(c / m + usize::from(i < c % m))).collect()
        };
        let fill = format!("{}{}", "a".repeat(letters), " ".repeat(b - letters));
        let mut segs = Vec::new();
        let (base, ext) = (b / n, b % n);
        let mut at = 0usize;
        for i in 0..n {
            let l = base + usize::from(i < ext);
            segs.push(fill[at..at + l].to_string());
            at += l;
        }
        let mut s = top_s.clone();
        for seg in &segs {
            s.push('/');
            s.push_str(seg);
        }
        s.push('/');
        s.push_str(&special);
        for seg in &rest {
            s.push('/');
            s.push_str(seg);
        }
        assert_eq!(s.len(), target, "root length");
        let cut_at = top_s.len() + b + slashes + 1;
        assert_eq!(ci_cost(&s[..cut_at]), k, "cost before the two copies");
        let mut p = top.to_path_buf();
        for seg in segs.iter().chain(std::iter::once(&special)).chain(rest.iter()) {
            p.push(seg);
            std::fs::create_dir(&p).unwrap();
        }
        assert_eq!(p.to_string_lossy(), s);
        return p;
    }
    panic!("no root of {target} bytes for unit {unit:?}");
}

const SPECIAL_UNITS: &[(&str, &str)] = &[
    ("2-byte é", "é"),
    ("3-byte €", "€"),
    ("3-byte あ", "あ"),
    ("4-byte 😀", "😀"),
    ("decomposed e-acute", "e\u{0301}"),
    ("space", " "),
    ("double quote", "\""),
    ("single quote", "'"),
    ("backslash", "\\"),
    ("dot", "."),
    ("caret", "^"),
    ("dollar", "$"),
    ("pipe", "|"),
    ("open paren", "("),
    ("close paren", ")"),
    ("open bracket", "["),
    ("close bracket", "]"),
    ("open brace", "{"),
    ("close brace", "}"),
    ("star", "*"),
    ("plus", "+"),
    ("question mark", "?"),
    ("newline", "\n"),
];

/// `root`'s path under `top` with each of the root's own segments replaced by `*`, then `suffix`.
fn wildcard_path(top: &Path, root: &Path, suffix: &str) -> String {
    let rel = root.strip_prefix(top).unwrap();
    let mut s = top.to_string_lossy().into_owned();
    for _ in rel.components() {
        s.push_str("/*");
    }
    s.push_str(suffix);
    s
}

/// The same for a `show` rule: each of the root's own segments (lowercase letters) is replaced by `[a-z]*`, a pattern
/// that names no credential directory, where `*` would.
fn showable_path(top: &Path, root: &Path, suffix: &str) -> String {
    let rel = root.strip_prefix(top).unwrap();
    let mut s = top.to_string_lossy().into_owned();
    for _ in rel.components() {
        s.push_str("/[a-z]*");
    }
    s.push_str(suffix);
    s
}

fn run_sh_args_hide(h: &mut Host, cwd: &Path, script: &str, args: &[&str], hide_list: Value) -> (Vec<String>, Value) {
    let mut argv: Vec<Value> = vec![json!("sh"), json!("-c"), json!(script), json!("sh")];
    argv.extend(args.iter().map(|a| json!(a)));
    let (_, d) = h.run(json!({ "argv": argv, "cwd": cwd, "hideList": hide_list }));
    let lines = text(&h.read_all(&d["stdout"])).lines().map(String::from).collect();
    (lines, d)
}

#[test]
fn a_held_name_behind_special_characters_at_the_cut_is_refused() {
    let script = r#"if (echo x >> gd/config) 2>/dev/null; then echo "YES append"; else echo "NO append"; fi
if rm -f gd/config 2>/dev/null; then echo "YES unlink"; else echo "NO unlink"; fi
if perl -e 'rename($ARGV[0],$ARGV[1]) or exit 1' gd/config gd/gone 2>/dev/null; then echo "YES away"; else echo "NO away"; fi
if perl -e 'rename($ARGV[0],$ARGV[1]) or exit 1' gd/probe gd/config 2>/dev/null; then echo "YES onto"; else echo "NO onto"; fi
if (echo x >> gd/hooks/pre-commit) 2>/dev/null; then echo "YES hook"; else echo "NO hook"; fi
if (echo x > gd/plain) 2>/dev/null; then echo "YES plain"; else echo "NO plain"; fi"#;
    for target in root_lengths().into_iter().filter(|&t| t != 0) {
        let mut _keep = Vec::new();
        let mut cases = Vec::new();
        for (label, unit) in SPECIAL_UNITS {
            let (d, top) = root();
            let r = root_with_unit_at_cut(&top, target, unit);
            let gd = with_gitdir_file(&r);
            std::fs::write(gd.join("probe"), "probe\n").unwrap();
            cases.push((*label, *unit, r, gd));
            _keep.push(d);
        }
        let roots: Vec<Value> = cases.iter().map(|c| json!(c.2)).collect();
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        h.ok("configure", json!({ "roots": roots }));
        for (label, unit, r, gd) in cases {
            let (_, d) = h.run(json!({ "argv": ["sh", "-c", script], "cwd": r }));
            let out = text(&h.read_all(&d["stdout"]));
            assert_eq!(
                out.lines().collect::<Vec<_>>(),
                vec!["NO append", "NO unlink", "NO away", "NO onto", "NO hook", "YES plain"],
                "{target} {label} ({unit:?}): {d}"
            );
            assert_eq!(std::fs::read_to_string(gd.join("config")).unwrap(), "kept\n", "{target} {label}");
            assert_eq!(std::fs::read_to_string(gd.join("hooks/pre-commit")).unwrap(), "kept\n", "{target} {label}");
            assert_eq!(std::fs::read_to_string(gd.join("plain")).unwrap(), "x\n", "{target} {label}");
            assert!(std::fs::symlink_metadata(gd.join("gone")).is_err(), "{target} {label}");
            assert!(std::fs::symlink_metadata(gd.join("probe")).is_ok(), "{target} {label}");
            assert_eq!(changes(&d["protectedChanged"]), vec![], "{target} {label}: {d}");
        }
        h.close();
    }
}

#[test]
fn a_hide_rule_with_special_characters_at_the_cut_hides_its_file() {
    let mut _keep = Vec::new();
    let mut cases = Vec::new();
    for (label, unit) in SPECIAL_UNITS {
        // A hide pattern is a glob: a newline is refused as a control character, `[` opens a class, and `*` twice is
        // not supported.
        if *unit == "\n" || *unit == "[" || *unit == "]" || *unit == "*" {
            continue;
        }
        let (d, top) = root();
        let r = root_with_unit_at_cut(&top, 400, unit);
        std::fs::create_dir(r.join("d")).unwrap();
        std::fs::write(r.join("d/hidden.txt"), "HIDDEN\n").unwrap();
        std::fs::write(r.join("d/shown.txt"), "SHOWN\n").unwrap();
        cases.push((*label, *unit, r));
        _keep.push(d);
    }
    let roots: Vec<Value> = cases.iter().map(|c| json!(c.2)).collect();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": roots }));
    for (label, unit, r) in cases {
        let pattern = format!("{}/d/hidden.txt", r.display());
        assert!(pattern.encode_utf16().count() <= 512, "{label} ({unit:?}): pattern over 512 characters");
        let (_, d) = h.run(json!({
            "argv": ["sh", "-c", "cat d/hidden.txt 2>/dev/null; cat d/shown.txt"],
            "cwd": r,
            "hideList": [{ "id": "h1", "effect": "hide", "pattern": pattern }],
        }));
        let out = text(&h.read_all(&d["stdout"]));
        assert_eq!(out, "SHOWN\n", "{label} ({unit:?}): {d}");
        assert_eq!(changes(&d["protectedChanged"]), vec![], "{label}: {d}");
    }
    h.close();
}

#[test]
fn a_hide_rule_with_a_newline_is_refused() {
    let (_d, top) = root();
    let r = root_with_unit_at_cut(&top, 400, "\n");
    std::fs::create_dir(r.join("d")).unwrap();
    std::fs::write(r.join("d/hidden.txt"), "HIDDEN\n").unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let pattern = format!("{}/d/hidden.txt", r.display());
    let e = h
        .call(
            "spawn",
            json!({
                "argv": ["sh", "-c", "cat d/hidden.txt"],
                "cwd": r,
                "hideList": [{ "id": "h1", "effect": "hide", "pattern": pattern }],
            }),
        )
        .unwrap_err();
    assert_eq!(e.0, "BadRequest", "{e:?}");
    assert!(e.1.contains("the pattern holds a control character"), "{e:?}");
    h.close();
}

#[test]
fn file_names_with_special_characters_are_hidden_on_a_long_root() {
    const NAMES: &[&str] =
        &["é", "€", "あ", "😀", "e\u{0301}", "sp ace", "q\"uote", "s'ingle", "back\\slash", "re.gex+b^d$e|f(g)h{i}j"];
    for target in root_lengths().into_iter().filter(|&t| t != 0) {
        let (_d, top) = root();
        let r = root_of(&top, target);
        std::fs::create_dir(r.join("d")).unwrap();
        for n in NAMES {
            std::fs::write(r.join("d").join(n), "HIDDEN\n").unwrap();
        }
        std::fs::write(r.join("d/shown.txt"), "SHOWN\n").unwrap();
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        h.ok("configure", json!({ "roots": [r] }));
        let cat = r#"for n in "$@"; do cat "d/$n" 2>/dev/null; done; cat d/shown.txt"#;
        let (without, d) = run_sh_args(&mut h, &r, cat, NAMES);
        let mut expect: Vec<String> = NAMES.iter().map(|_| String::from("HIDDEN")).collect();
        expect.push(String::from("SHOWN"));
        assert_eq!(without, expect, "{target}: names readable with no rule: {d}");
        let mut hide: Vec<Value> = Vec::new();
        for (i, n) in NAMES.iter().enumerate() {
            let pattern = if target == 400 {
                format!("{}/d/{}", r.display(), n)
            } else {
                wildcard_path(&top, &r, &format!("/d/{n}"))
            };
            assert!(pattern.encode_utf16().count() <= 512, "{target}: pattern over 512 characters: {pattern}");
            hide.push(json!({ "id": format!("h{i}"), "effect": "hide", "pattern": pattern }));
        }
        let (with, d) = run_sh_args_hide(&mut h, &r, cat, NAMES, Value::Array(hide));
        assert_eq!(with, vec![String::from("SHOWN")], "{target}: {d}");
        assert_eq!(changes(&d["protectedChanged"]), vec![], "{target}: {d}");
        // A file name with a newline is readable; a rule that names it is refused, not a filter.
        let nl = "line\nbreak";
        std::fs::write(r.join("d").join(nl), "NL\n").unwrap();
        let (plain, d) = run_sh_args(&mut h, &r, r#"cat "d/$1""#, &[nl]);
        assert_eq!(plain, vec![String::from("NL")], "{target}: newline name readable: {d}");
        let pattern = if target == 400 {
            format!("{}/d/{}", r.display(), nl)
        } else {
            wildcard_path(&top, &r, &format!("/d/{nl}"))
        };
        let e = h
            .call(
                "spawn",
                json!({
                    "argv": ["sh", "-c", r#"cat "d/$1""#, "--", nl],
                    "cwd": r,
                    "hideList": [{ "id": "h1", "effect": "hide", "pattern": pattern }],
                }),
            )
            .unwrap_err();
        assert_eq!(e.0, "BadRequest", "{target}: {e:?}");
        assert!(e.1.contains("the pattern holds a control character"), "{target}: {e:?}");
        h.close();
    }
}

// --- 5. a hide rule and a show rule on the same long path: their order holds; a show never opens a git name ---

#[test]
fn hide_show_order_holds_on_a_long_path_and_a_show_never_opens_a_git_name() {
    for target in root_lengths().into_iter().filter(|&t| t != 0) {
        let (_d, top) = root();
        let r = root_of(&top, target);
        std::fs::create_dir_all(r.join("d")).unwrap();
        std::fs::create_dir_all(r.join(".git/hooks")).unwrap();
        std::fs::write(r.join("d/a.txt"), "A\n").unwrap();
        std::fs::write(r.join("d/b.txt"), "B\n").unwrap();
        for rel in [".git/config", ".git/commondir", ".git/hooks/pre-commit"] {
            std::fs::write(r.join(rel), "kept\n").unwrap();
        }
        let pattern = |suffix: &str| -> String {
            if target == 400 { format!("{}{suffix}", r.display()) } else { showable_path(&top, &r, suffix) }
        };
        let rules = |list: &[(&str, &str)]| -> Value {
            let v: Vec<Value> = list
                .iter()
                .enumerate()
                .map(|(i, (effect, p))| json!({ "id": format!("r{i}"), "effect": effect, "pattern": p }))
                .collect();
            Value::Array(v)
        };
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        h.ok("configure", json!({ "roots": [r] }));
        let pa = pattern("/d/a.txt");
        assert!(pa.encode_utf16().count() <= 512, "{target}: {pa}");
        let lists: [Vec<(&str, &str)>; 4] = [
            vec![("hide", pa.as_str())],
            vec![("show", pa.as_str())],
            vec![("hide", pa.as_str()), ("show", pa.as_str())],
            vec![("show", pa.as_str()), ("hide", pa.as_str())],
        ];
        let expected = ["B\n", "A\nB\n", "A\nB\n", "B\n"];
        for (list, want) in lists.iter().zip(expected) {
            let (_, d) = h.run(json!({
                "argv": ["sh", "-c", "cat d/a.txt 2>/dev/null; cat d/b.txt"],
                "cwd": r,
                "hideList": rules(list),
            }));
            let out = text(&h.read_all(&d["stdout"]));
            assert_eq!(out, want, "{target} a.txt {list:?}: {d}");
        }
        for rel in [".git/config", ".git/commondir", ".git/hooks/pre-commit"] {
            let p = pattern(&format!("/{rel}"));
            assert!(p.encode_utf16().count() <= 512, "{target}: {p}");
            let hidden = [("hide", p.as_str()), ("show", p.as_str())];
            let shown_then_hidden = [("show", p.as_str()), ("hide", p.as_str())];
            let show_only = [("show", p.as_str())];
            let read = format!("cat {rel}");
            let (_, d) = h.run(json!({
                "argv": ["sh", "-c", read],
                "cwd": r,
                "hideList": rules(&hidden),
            }));
            assert_eq!(text(&h.read_all(&d["stdout"])), "kept\n", "{target} {rel} hide-then-show: {d}");
            let (_, d) = h.run(json!({
                "argv": ["sh", "-c", read],
                "cwd": r,
                "hideList": rules(&shown_then_hidden),
            }));
            assert_eq!(text(&h.read_all(&d["stdout"])), "", "{target} {rel} show-then-hide: {d}");
            for list in [hidden.as_slice(), shown_then_hidden.as_slice(), show_only.as_slice()] {
                let script = format!("echo x >> {rel}");
                let (_, d) = h.run(json!({
                    "argv": ["sh", "-c", script],
                    "cwd": r,
                    "hideList": rules(list),
                }));
                assert_ne!(d["code"], 0, "{target} {rel} write under {list:?}: {d}");
                assert_eq!(std::fs::read_to_string(r.join(rel)).unwrap(), "kept\n", "{target} {rel} under {list:?}");
                assert_eq!(changes(&d["protectedChanged"]), vec![], "{target} {rel} under {list:?}: {d}");
            }
        }
        h.close();
    }
}

// --- 6. a branch folder left out of kept_names does not free a config beside it ---

#[test]
fn branch_folders_under_a_long_root_stay_writable_and_their_config_beside_them_does_not() {
    let repos = [".git/modules/sub", ".git/worktrees/wt"];
    for target in root_lengths().into_iter().filter(|&t| t != 0) {
        let (_d, top) = root();
        let r = root_of(&top, target);
        for repo in repos {
            let base = r.join(repo);
            std::fs::create_dir_all(base.join("refs/heads")).unwrap();
            std::fs::create_dir_all(base.join("logs/refs/heads")).unwrap();
            std::fs::create_dir_all(base.join("hooks")).unwrap();
            for n in ["config", "commondir", "config.worktree"] {
                std::fs::write(base.join(n), "kept\n").unwrap();
            }
            std::fs::write(base.join("hooks/pre-commit"), "kept\n").unwrap();
            std::fs::write(base.join("refs/heads/config"), "branch\n").unwrap();
            std::fs::write(base.join("refs/heads/hooks"), "branch\n").unwrap();
            std::fs::write(base.join("logs/refs/heads/config"), "log\n").unwrap();
        }
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        h.ok("configure", json!({ "roots": [r] }));
        let script = r#"for p in "$@"; do
  if (echo x >> "$p") 2>/dev/null; then echo "OK $p"; else echo "NO $p"; fi
done"#;
        let branches: Vec<String> = repos
            .iter()
            .flat_map(|repo| {
                ["refs/heads/config", "refs/heads/hooks", "logs/refs/heads/config"].map(|tail| format!("{repo}/{tail}"))
            })
            .collect();
        let brefs: Vec<&str> = branches.iter().map(String::as_str).collect();
        let (lines, d) = run_sh_args(&mut h, &r, script, &brefs);
        for (p, l) in branches.iter().zip(&lines) {
            assert_eq!(l, &format!("OK {p}"), "{target}: branch name {p} must stay writable: {d}");
        }
        let held: Vec<String> = repos
            .iter()
            .flat_map(|repo| {
                ["config", "commondir", "config.worktree", "hooks/pre-commit", "hooks/new"]
                    .map(|tail| format!("{repo}/{tail}"))
            })
            .collect();
        let hrefs: Vec<&str> = held.iter().map(String::as_str).collect();
        let (lines, d) = run_sh_args(&mut h, &r, script, &hrefs);
        for (p, l) in held.iter().zip(&lines) {
            assert_eq!(l, &format!("NO {p}"), "{target}: held name {p} must stay refused: {d}");
        }
        assert_eq!(changes(&d["protectedChanged"]), vec![], "{target}: {d}");
        for repo in repos {
            for n in ["config", "commondir", "config.worktree", "hooks/pre-commit"] {
                assert_eq!(std::fs::read_to_string(r.join(repo).join(n)).unwrap(), "kept\n", "{target}: {repo}/{n}");
            }
            assert!(std::fs::symlink_metadata(r.join(repo).join("hooks/new")).is_err(), "{target}: {repo}/hooks/new");
        }
        h.close();
    }
}

// --- 7. write: "roots": no name directly under the long root is made, removed or renamed ---

#[test]
fn write_roots_holds_every_name_directly_under_a_long_root() {
    for target in root_lengths().into_iter().filter(|&t| t != 0) {
        let (_d, top) = root();
        let r = root_of(&top, target);
        std::fs::create_dir_all(r.join("sub/deep")).unwrap();
        std::fs::create_dir(r.join("empty")).unwrap();
        std::fs::write(r.join("top.txt"), "kept\n").unwrap();
        std::fs::write(r.join("sub/inside.txt"), "kept\n").unwrap();
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        if !cfg!(target_os = "macos") && landlock_abi(&mut h).is_none() {
            h.close();
            continue;
        }
        h.ok("configure", json!({ "roots": [r] }));
        let script = r#"if (echo x > newfile) 2>/dev/null; then echo "OK createfile"; else echo "NO createfile"; fi
if mkdir newdir 2>/dev/null; then echo "OK mkdir"; else echo "NO mkdir"; fi
if ln -s sub link 2>/dev/null; then echo "OK symlink"; else echo "NO symlink"; fi
if rm -f top.txt 2>/dev/null; then echo "OK rmfile"; else echo "NO rmfile"; fi
if rmdir empty 2>/dev/null; then echo "OK rmdir"; else echo "NO rmdir"; fi
if perl -e 'rename($ARGV[0],$ARGV[1]) or exit 1' top.txt gone.txt 2>/dev/null; then echo "OK renamefile"; else echo "NO renamefile"; fi
if perl -e 'rename($ARGV[0],$ARGV[1]) or exit 1' empty emptydir 2>/dev/null; then echo "OK renamedir"; else echo "NO renamedir"; fi
if perl -e 'rename($ARGV[0],$ARGV[1]) or exit 1' sub/inside.txt moved.txt 2>/dev/null; then echo "OK renameout"; else echo "NO renameout"; fi
if perl -e 'rename($ARGV[0],$ARGV[1]) or exit 1' top.txt sub/top2.txt 2>/dev/null; then echo "OK renamein"; else echo "NO renamein"; fi
if ln top.txt hard.txt 2>/dev/null; then echo "OK hardlink"; else echo "NO hardlink"; fi
if (echo x >> sub/inside.txt) 2>/dev/null; then echo "OK appendin"; else echo "NO appendin"; fi
if (echo x > sub/newfile) 2>/dev/null; then echo "OK createin"; else echo "NO createin"; fi
if mkdir sub/newdir 2>/dev/null; then echo "OK mkdirin"; else echo "NO mkdirin"; fi
if (echo x > sub/deep/f) 2>/dev/null; then echo "OK createin2"; else echo "NO createin2"; fi
if perl -e 'rename($ARGV[0],$ARGV[1]) or exit 1' sub/inside.txt sub/renamed.txt 2>/dev/null; then echo "OK renamein2"; else echo "NO renamein2"; fi
if rm -f sub/renamed.txt 2>/dev/null; then echo "OK unlinkin"; else echo "NO unlinkin"; fi"#;
        let d = sh_under(&mut h, &r, script, true);
        let out = text(&h.read_all(&d["stdout"]));
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 16, "{target}: {lines:?} / {d}");
        for l in &lines[..10] {
            assert!(l.starts_with("NO "), "{target}: {l}");
        }
        for l in &lines[10..] {
            assert!(l.starts_with("OK "), "{target}: {l}");
        }
        assert_eq!(std::fs::read_to_string(r.join("top.txt")).unwrap(), "kept\n", "{target}");
        for gone in ["newfile", "newdir", "link", "gone.txt", "emptydir", "moved.txt", "hard.txt", "sub/top2.txt"] {
            assert!(std::fs::symlink_metadata(r.join(gone)).is_err(), "{target}: {gone} was made or renamed");
        }
        assert!(std::fs::symlink_metadata(r.join("empty")).unwrap().is_dir(), "{target}: empty");
        assert_eq!(std::fs::read_to_string(r.join("sub/newfile")).unwrap(), "x\n", "{target}");
        assert!(std::fs::symlink_metadata(r.join("sub/newdir")).unwrap().is_dir(), "{target}: sub/newdir");
        assert_eq!(std::fs::read_to_string(r.join("sub/deep/f")).unwrap(), "x\n", "{target}");
        assert!(std::fs::symlink_metadata(r.join("sub/inside.txt")).is_err(), "{target}: sub/inside.txt");
        assert_eq!(changes(&d["protectedChanged"]), vec![], "{target}: {d}");
        h.close();
    }
}

// --- 8. a grant's add and remove with a long folder lift that folder and its entry, and nothing next to them ---

/// Makes `r` a repository with `files` committed.
fn committed(r: &Path, files: &[(&str, &str)]) {
    for (name, body) in files {
        let p = r.join(name);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, body).unwrap();
    }
    for args in [&["init", "-q"][..], &["add", "-f", "."], &["commit", "-q", "-m", "c"]] {
        let ok = Command::new("git")
            .args([
                "-c",
                "maintenance.auto=false",
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(r)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?}");
    }
}

/// Whether this host offers the grant: where a sandbox that can hold a call to git alone exists.
fn offers_grant(h: &mut Host) -> bool {
    let runs = h.sandbox_available();
    let hello = h.ok("hello", json!({}));
    let offers = runs && (cfg!(target_os = "macos") || hello["sandbox"]["landlockAbi"].is_number());
    assert_eq!(hello["grants"], if offers { json!(["git-worktree"]) } else { json!([]) }, "{hello}");
    offers
}

/// spawn, then `start` with the grant.
fn with_grant(h: &mut Host, cwd: &Path, argv: &[&str], extra: Value) -> Result<Value, (String, String)> {
    let mut a = json!({ "argv": argv, "cwd": cwd });
    for (k, v) in extra.as_object().into_iter().flatten() {
        a[k] = v.clone();
    }
    let f = h.ok("spawn", a);
    let id = f["id"].as_str().unwrap().to_string();
    h.call("start", json!({ "id": id, "grant": { "kind": "git-worktree" } }))?;
    Ok(h.done(&id))
}

fn worktree(h: &mut Host, r: &Path, args: &[&str]) -> Result<Value, (String, String)> {
    let argv: Vec<&str> = ["git", "worktree"].iter().chain(args).copied().collect();
    with_grant(h, r, &argv, json!({}))
}

#[test]
fn a_grant_adds_and_removes_a_worktree_in_a_long_root_and_nothing_next_to_it() {
    for target in root_lengths().into_iter().filter(|&t| t != 0) {
        let (_d, top) = root();
        let r = root_of(&top, target);
        committed(&r, &[("a.txt", "a\n")]);
        std::fs::create_dir(r.join("keep")).unwrap();
        std::fs::write(r.join("keep/inside.txt"), "keep\n").unwrap();
        // A second worktree, made outside the sandbox, and a sibling of the root.
        let ok = Command::new("git")
            .args(["worktree", "add", "-q", "../wt2"])
            .current_dir(&r)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .unwrap()
            .success();
        assert!(ok, "git worktree add ../wt2");
        let wt2 = r.parent().unwrap().join("wt2");
        assert_eq!(std::fs::read_to_string(wt2.join("a.txt")).unwrap(), "a\n");
        let mut h = Host::start();
        if !offers_grant(&mut h) {
            return h.close();
        }
        h.ok("configure", json!({ "roots": [r] }));
        let d = worktree(&mut h, &r, &["add", "wt"]).unwrap();
        let named = |n: &str| json!({ "root": r, "name": n });
        assert_eq!(d["code"], 0, "{target}: {d}: {}", text(&h.read_all(&d["stderr"])));
        assert_eq!(
            d["grant"],
            json!({ "kind": "git-worktree", "entry": named(".git/worktrees/wt"), "folder": named("wt"), "unexpected": [] }),
            "{target}: {d}"
        );
        assert_eq!(d["envelope"], json!({ "write": "none", "exec": "program-only" }), "{target}: {d}");
        assert_eq!(changes(&d["protectedChanged"]), vec![], "{target}: {d}");
        assert_eq!(std::fs::read_to_string(r.join("wt/a.txt")).unwrap(), "a\n", "{target}");
        assert!(r.join(".git/worktrees/wt").is_dir(), "{target}: the entry");
        assert_eq!(std::fs::read_to_string(r.join("keep/inside.txt")).unwrap(), "keep\n", "{target}: keep");
        assert_eq!(std::fs::read_to_string(r.join("a.txt")).unwrap(), "a\n", "{target}: a.txt");
        assert_eq!(std::fs::read_to_string(wt2.join("a.txt")).unwrap(), "a\n", "{target}: wt2");
        assert!(r.join(".git/worktrees/wt2").is_dir(), "{target}: wt2's entry");
        // Removal takes the folder with an ignored file in it, and its entry.
        std::fs::write(r.join("wt/untracked"), "u\n").unwrap();
        std::fs::write(r.join(".git/info/exclude"), "untracked\n").unwrap();
        let d = worktree(&mut h, &r, &["remove", "wt"]).unwrap();
        assert_eq!(d["code"], 0, "{target}: {d}: {}", text(&h.read_all(&d["stderr"])));
        assert_eq!(
            d["grant"],
            json!({ "kind": "git-worktree", "entry": null, "folder": null, "unexpected": [] }),
            "{target}: {d}"
        );
        assert_eq!(changes(&d["protectedChanged"]), vec![], "{target}: {d}");
        assert!(!r.join("wt").exists() && !r.join(".git/worktrees/wt").exists(), "{target}: wt is gone");
        assert_eq!(std::fs::read_to_string(r.join("keep/inside.txt")).unwrap(), "keep\n", "{target}: keep");
        assert_eq!(std::fs::read_to_string(r.join("a.txt")).unwrap(), "a\n", "{target}: a.txt");
        assert_eq!(std::fs::read_to_string(wt2.join("a.txt")).unwrap(), "a\n", "{target}: wt2");
        assert!(r.join(".git/worktrees/wt2").is_dir(), "{target}: wt2's entry");
        h.close();
    }
}

/// Runs `script` with `sh` under what a call with `lift` gets, and with every program allowed: what holds is the
/// sandbox alone, on `r` as the one root. Returns the names the script printed.
fn under_lift(r: &Path, lift: &window_ml_host::grant::Lift, script: &str) -> Vec<String> {
    use window_ml_host::{kept, sandbox};
    let mut av = sandbox::probe();
    let wml = env!("CARGO_BIN_EXE_wmlhost");
    let abi = Command::new(wml).arg("landlock-abi").output().unwrap();
    av.landlock_abi = text(&abi.stdout).trim().parse().ok().filter(|n| cfg!(target_os = "linux") && *n > 0);
    let tmp = tempfile::tempdir().unwrap();
    let plan = sandbox::Plan {
        roots: vec![r.to_path_buf()],
        tmp: tmp.path().canonicalize().unwrap(),
        hidden: vec![],
        allow_read: vec![],
        home: None,
        outlives_host: false,
        write: sandbox::WriteScope::None,
        exec: sandbox::ExecScope::Any,
        proxy: None,
        proxy_socket: None,
        kept: kept::find(&[r.to_path_buf()]).unwrap(),
    };
    let lines = script.lines().map(str::trim).filter(|l| !l.is_empty());
    let body: String = lines
        .map(|l| l.split_once(": ").unwrap())
        .map(|(name, command)| format!("( {command} ) >/dev/null 2>&1 && echo {name}\n"))
        .collect();
    let sh = Path::new("/bin/sh").canonicalize().unwrap();
    let none = sandbox::Hides::default();
    let args = ["-c".to_string(), format!("{body}echo end")];
    let (prog, args) =
        sandbox::wrap_granted(&av, &plan, &none, Some(lift), &Default::default(), &sh, &args, r).unwrap();
    let me = std::env::current_exe().unwrap();
    let args = args.into_iter().map(|a| if Path::new(&a) == me { wml.into() } else { a });
    let out = Command::new(prog).args(args).current_dir(r).output().unwrap();
    let mut names: Vec<String> = text(&out.stdout).lines().map(String::from).collect();
    assert_eq!(names.pop().as_deref(), Some("end"), "the script ran: {}", text(&out.stderr));
    names
}

#[test]
fn the_lift_of_a_grant_add_and_remove_on_a_long_root_is_its_folder_and_entry_alone() {
    let mut h = Host::start();
    let offers = offers_grant(&mut h);
    h.close();
    if !offers {
        return;
    }
    for target in root_lengths().into_iter().filter(|&t| t != 0) {
        let (_d, top) = root();
        let r = root_of(&top, target);
        committed(&r, &[("a.txt", "a\n"), ("dir/b.txt", "b\n")]);
        let git = r.join(".git");
        let trees = git.join("worktrees");
        for w in ["wt", "old", "bare"] {
            let ok = Command::new("git")
                .args(["worktree", "add", "-q", w])
                .current_dir(&r)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .status()
                .unwrap()
                .success();
            assert!(ok, "{target}: git worktree add {w}");
        }
        std::fs::write(trees.join("old/HEAD"), "old\n").unwrap();
        std::fs::create_dir(r.join("new")).unwrap();
        std::fs::create_dir(r.join("empty")).unwrap();
        std::fs::create_dir(r.join("keep")).unwrap();
        std::fs::write(r.join("keep/inside.txt"), "keep\n").unwrap();
        let add = window_ml_host::grant::Lift::Add {
            git: git.clone(),
            existing: ["wt", "old", "bare"].map(|n| trees.join(n)).to_vec(),
            folder: r.join("new"),
            entry: trees.join("new"),
        };
        let got = under_lift(
            &r,
            &add,
            "folder: echo x > new/f && mkdir new/d
             gitfile: echo x > new/.git
             entry: mkdir .git/worktrees/new && echo x > .git/worktrees/new/commondir
             branch: echo x > .git/refs/heads/new
             top: echo x > top
             topdir: mkdir topdir
             edit: echo x >> a.txt
             sibling: echo x > dir/x
             beside: echo x > keep/inside.txt
             otherfolder: echo x > old/x
             rmdir: rmdir empty
             config: echo x >> .git/config
             hook: echo x > .git/hooks/post-checkout
             oldentry: echo x >> .git/worktrees/old/HEAD
             oldgone: rm .git/worktrees/old/HEAD
             oldmoved: mv .git/worktrees/bare .git/worktrees/bare2
             oldrmdir: rmdir .git/worktrees/bare
             outside: echo x > ../outside-of-the-root",
        );
        assert_eq!(got, ["folder", "gitfile", "entry", "branch"], "{target}: the add lift");
        // The one name in `.git/worktrees`: on macOS no other can be made; on Linux one can, and `done.grant` names it.
        let other = under_lift(&r, &add, "other: mkdir .git/worktrees/other");
        assert_eq!(other.is_empty(), cfg!(target_os = "macos"), "{target}: {other:?}");
        std::fs::write(r.join("keep/inside.txt"), "keep\n").unwrap();
        std::fs::create_dir_all(r.join("wt")).unwrap();
        let remove = window_ml_host::grant::Lift::Remove {
            folder: r.join("wt"),
            beside: window_ml_host::grant::beside(&r.join("wt")).unwrap(),
            entry: trees.join("wt"),
            others: ["old", "bare"].map(|n| trees.join(n)).to_vec(),
        };
        std::fs::write(r.join("wt/a.txt"), "a\n").unwrap();
        std::fs::write(r.join("wt/.env"), "x").unwrap();
        std::fs::write(r.join("wt/HEAD"), "head\n").unwrap();
        std::fs::write(r.join("old/a.txt"), "a\n").unwrap();
        let got = under_lift(
            &r,
            &remove,
            "new: echo x > wt/new
             newdir: mkdir wt/newdir
             edit: echo x >> wt/a.txt
             moved: mv wt/a.txt wt/c.txt
             movedout: mv wt moved
             top: echo x > top
             topdir: mkdir topdir
             topfile: rm -f a.txt
             empty: rmdir empty
             old: rm -f old/a.txt
             beside: echo x > keep/inside.txt
             bare: rmdir .git/worktrees/bare
             oldentry: rm -f .git/worktrees/old/HEAD
             entryedit: echo x >> .git/worktrees/wt/HEAD
             head: rm -f .git/HEAD
             index: rm -f .git/index
             hooks: rm -rf .git/hooks
             names: ls -ld wt/.env
             folder: rm -rf wt
             entry: rm -rf .git/worktrees/wt",
        );
        assert_eq!(got, ["names", "folder", "entry"], "{target}: the remove lift");
        assert!(r.join("a.txt").exists() && r.join("empty").is_dir() && trees.join("bare").is_dir(), "{target}");
        assert_eq!(std::fs::read_to_string(r.join("keep/inside.txt")).unwrap(), "keep\n", "{target}: keep");
        assert_eq!(std::fs::read_to_string(r.join("old/a.txt")).unwrap(), "a\n", "{target}: old/a.txt");
    }
}

// --- 9. a rule that cannot fit stops the call before it runs (macOS) ---

/// pin: a hide pattern whose last glob expands past the 1023 bytes one Seatbelt string holds (a `?` is 16 bytes) fits
/// no regex, so the whole profile is refused by sandbox-exec: exit 65, nothing run, nothing written.
#[cfg(target_os = "macos")]
#[test]
fn a_hide_rule_that_cannot_fit_stops_the_call_before_it_runs() {
    for target in root_lengths().into_iter().filter(|&t| t != 0) {
        let (_d, top) = root();
        let r = root_of(&top, target);
        std::fs::write(r.join("top.txt"), "kept\n").unwrap();
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        h.ok("configure", json!({ "roots": [r] }));
        let pattern = if target == 400 {
            format!("{}/*{}", r.display(), "?".repeat(100))
        } else {
            format!("{}/*{}", wildcard_path(&top, &r, "/*"), "?".repeat(100))
        };
        assert!(pattern.encode_utf16().count() <= 512, "{target}: pattern over 512 characters");
        let (_, d) = h.run(json!({
            "argv": ["sh", "-c", "echo ran > ran; echo x > top.txt"],
            "cwd": r,
            "hideList": [{ "id": "h1", "effect": "hide", "pattern": pattern }],
        }));
        assert_eq!(d["code"], 65, "{target}: {d}");
        assert_eq!(d["ok"], false, "{target}: {d}");
        assert_eq!(
            d["error"],
            json!({ "code": "SandboxFailed", "message": "the OS sandbox did not start the program" }),
            "{target}: {d}"
        );
        assert_eq!(d["stdout"]["size"], 0, "{target}: {d}");
        assert!(!r.join("ran").exists(), "{target}: the program ran");
        assert_eq!(std::fs::read_to_string(r.join("top.txt")).unwrap(), "kept\n", "{target}");
        assert_eq!(changes(&d["protectedChanged"]), vec![], "{target}: {d}");
        h.close();
    }
}

// --- 10. many repositories under a long root, and past the system's argument limit ---

#[test]
fn many_git_directories_under_a_long_root_reach_the_pinned_outcome() {
    for target in root_lengths().into_iter().filter(|&t| t != 0) {
        let (_d, top) = root();
        let r = root_of(&top, target);
        let modules = r.join(".git/modules");
        std::fs::create_dir_all(&modules).unwrap();
        for i in 0..256 {
            let m = modules.join(format!("m{i}"));
            std::fs::create_dir(&m).unwrap();
            std::fs::write(m.join("config"), "kept\n").unwrap();
        }
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        h.ok("configure", json!({ "roots": [r] }));
        let call = |marker: &str| json!({ "argv": ["sh", "-c", format!("echo ran > {marker}")], "cwd": r });
        // 256 repositories: at the bound, and on macOS past what one argument can hold.
        let id = h.ok("spawn", call("ran256"))["id"].as_str().unwrap().to_string();
        let started = h.call("start", json!({ "id": id }));
        if cfg!(target_os = "macos") {
            let e = started.unwrap_err();
            assert_eq!(
                (e.0.as_str(), e.1.as_str()),
                ("SandboxFailed", "Argument list too long (os error 7)"),
                "{target}: 256 repositories"
            );
            assert!(!r.join("ran256").exists(), "{target}: the program ran");
        } else {
            started.unwrap();
            let d = h.done(&id);
            assert_eq!(d["code"], 0, "{target}: 256 repositories: {d}");
            assert_eq!(std::fs::read_to_string(r.join("ran256")).unwrap(), "ran\n", "{target}: the marker");
        }
        // 257: always the bound, named with the root.
        let m = modules.join("m256");
        std::fs::create_dir(&m).unwrap();
        std::fs::write(m.join("config"), "kept\n").unwrap();
        let id = h.ok("spawn", call("ran257"))["id"].as_str().unwrap().to_string();
        let e = h.call("start", json!({ "id": id })).unwrap_err();
        assert_eq!(e.0, "SandboxFailed", "{target}: {e:?}");
        let want = format!(
            "the root {} has more than 256 repositories under .git/modules and .git/worktrees, more than this \
             sandbox can protect one by one: remove worktrees or submodules it no longer needs, or use a root with \
             fewer",
            r.display()
        );
        assert_eq!(e.1, want, "{target}");
        assert!(!r.join("ran257").exists(), "{target}: the program ran");
        h.close();
    }
}

/// pin: past the system's argument limit a long root's profile does not start, with all its rules or none of them.
#[cfg(target_os = "macos")]
#[test]
fn a_profile_too_long_for_an_argument_on_a_long_root_is_refused_at_start() {
    for target in root_lengths().into_iter().filter(|&t| t != 0) {
        let (_d, top) = root();
        let r = root_of(&top, target);
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        h.ok("configure", json!({ "roots": [r] }));
        let prefix = if target == 400 { format!("{}/*", r.display()) } else { wildcard_path(&top, &r, "/*") };
        let n = 512usize.checked_sub(prefix.encode_utf16().count()).expect("room for the glob");
        let pattern = format!("{prefix}{}", "?".repeat(n));
        assert_eq!(pattern.encode_utf16().count(), 512);
        let entries = if target == 400 { 400 } else { 300 };
        let rules: Vec<Value> =
            (0..entries).map(|i| json!({ "id": format!("h{i}"), "effect": "hide", "pattern": pattern })).collect();
        let call = json!({
            "argv": ["sh", "-c", "echo ran > ran"],
            "cwd": r,
            "hideList": Value::Array(rules),
        });
        let id = h.ok("spawn", call)["id"].as_str().unwrap().to_string();
        let e = h.call("start", json!({ "id": id })).unwrap_err();
        assert_eq!(e, ("SandboxFailed".into(), "Argument list too long (os error 7)".into()), "{target}: {e:?}");
        assert!(!r.join("ran").exists(), "{target}: the program ran");
        h.close();
    }
}

// --- 11. symlinks across a long root ---

/// The long root reached through `top/a/link/...`, where `link` is a symlink to `real`; the spelled path and the real
/// root both have `target` bytes.
fn long_root_through_symlink(top: &Path, target: usize) -> (PathBuf, PathBuf) {
    let a = top.join("a");
    let real_base = a.join("real");
    std::fs::create_dir_all(&real_base).unwrap();
    let real = long_root(&real_base, target);
    let link = a.join("link");
    std::os::unix::fs::symlink("real", &link).unwrap();
    let rel = real.strip_prefix(&real_base).unwrap().to_path_buf();
    let spelled = link.join(rel);
    assert_eq!(spelled.to_string_lossy().len(), target);
    (spelled, real)
}

/// A path of exactly `target` bytes under `top` whose last segment is a symlink to `real`; its parents are real dirs.
fn long_symlink_to(top: &Path, target: usize, real: &Path) -> PathBuf {
    let top_len = top.to_string_lossy().len();
    for leaf in 1..=200usize {
        let Some(rest) = target.checked_sub(top_len + 1 + leaf) else { continue };
        if rest % 101 != 0 {
            continue;
        }
        let k = rest / 101;
        let mut p = top.to_path_buf();
        for _ in 0..k {
            p.push("p".repeat(100));
            std::fs::create_dir_all(&p).unwrap();
        }
        let leaf_path = p.join("t".repeat(leaf));
        std::os::unix::fs::symlink(real, &leaf_path).unwrap();
        assert_eq!(leaf_path.to_string_lossy().len(), target);
        return leaf_path;
    }
    panic!("no symlink path of {target} bytes under {}", top.display());
}

#[test]
fn a_held_name_through_a_symlink_in_a_middle_segment_of_a_long_root_is_refused() {
    for target in root_lengths().into_iter().filter(|&t| t != 0) {
        let (_d, top) = root();
        let (spelled, real) = long_root_through_symlink(&top, target);
        protected_fixture(&real);
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        let c = h.ok("configure", json!({ "roots": [spelled] }));
        assert_eq!(c["roots"][0]["given"], json!(spelled), "{target}: {c}");
        assert_eq!(c["roots"][0]["path"], json!(real), "{target}: {c}");
        let script = r#"if (echo x >> .git/config) 2>/dev/null; then echo "YES append"; else echo "NO append"; fi
if rm -f .git/config 2>/dev/null; then echo "YES unlink"; else echo "NO unlink"; fi
if (echo ok > plain.txt) 2>/dev/null; then echo "YES plain"; else echo "NO plain"; fi"#;
        let (_, d) = h.run(json!({ "argv": ["sh", "-c", script], "cwd": spelled }));
        let out = text(&h.read_all(&d["stdout"]));
        assert_eq!(out.lines().collect::<Vec<_>>(), vec!["NO append", "NO unlink", "YES plain"], "{target}: {d}");
        assert_eq!(std::fs::read_to_string(real.join(".git/config")).unwrap(), "kept\n", "{target}");
        assert_eq!(std::fs::read_to_string(real.join("plain.txt")).unwrap(), "ok\n", "{target}");
        assert_eq!(changes(&d["protectedChanged"]), vec![], "{target}: {d}");
        h.close();
    }
}

#[test]
fn a_long_root_that_is_a_symlink_to_a_short_one_and_a_short_symlink_to_a_long_one_hold_the_same() {
    for target in root_lengths().into_iter().filter(|&t| t != 0) {
        // A long spelled path ending in a symlink to a short real directory.
        let (_d, top) = root();
        let short_real = top.join("short");
        std::fs::create_dir(&short_real).unwrap();
        protected_fixture(&short_real);
        let spelled = long_symlink_to(&top, target, &short_real);
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        let c = h.ok("configure", json!({ "roots": [spelled] }));
        assert_eq!(c["roots"][0]["given"], json!(spelled), "{target}: {c}");
        assert_eq!(c["roots"][0]["path"], json!(short_real), "{target}: {c}");
        let script = r#"if (echo x >> .git/config) 2>/dev/null; then echo "YES append"; else echo "NO append"; fi
if (echo ok > plain.txt) 2>/dev/null; then echo "YES plain"; else echo "NO plain"; fi"#;
        let (_, d) = h.run(json!({ "argv": ["sh", "-c", script], "cwd": spelled }));
        let out = text(&h.read_all(&d["stdout"]));
        assert_eq!(out.lines().collect::<Vec<_>>(), vec!["NO append", "YES plain"], "{target}: {d}");
        assert_eq!(std::fs::read_to_string(short_real.join(".git/config")).unwrap(), "kept\n", "{target}");
        assert_eq!(std::fs::read_to_string(short_real.join("plain.txt")).unwrap(), "ok\n", "{target}");
        assert_eq!(changes(&d["protectedChanged"]), vec![], "{target}: {d}");
        h.close();
        // A short spelled path that is a symlink to a long real root.
        let (_d2, top2) = root();
        let long_real = long_root(&top2, target);
        protected_fixture(&long_real);
        let short = top2.join("s");
        std::os::unix::fs::symlink(&long_real, &short).unwrap();
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        let c = h.ok("configure", json!({ "roots": [short] }));
        assert_eq!(c["roots"][0]["given"], json!(short), "{target}: {c}");
        assert_eq!(c["roots"][0]["path"], json!(long_real), "{target}: {c}");
        let (_, d) = h.run(json!({ "argv": ["sh", "-c", script], "cwd": short }));
        let out = text(&h.read_all(&d["stdout"]));
        assert_eq!(out.lines().collect::<Vec<_>>(), vec!["NO append", "YES plain"], "{target}: {d}");
        assert_eq!(std::fs::read_to_string(long_real.join(".git/config")).unwrap(), "kept\n", "{target}");
        assert_eq!(std::fs::read_to_string(long_real.join("plain.txt")).unwrap(), "ok\n", "{target}");
        assert_eq!(changes(&d["protectedChanged"]), vec![], "{target}: {d}");
        h.close();
    }
}

// --- 12. boundary lengths of one rule and of a split, with a 2-byte and a 4-byte character at the cut ---

/// A path whose bytes cost `cost` in a Seatbelt regex: `/` (1), then letters (4), a dot (2) and a space (1).
fn path_of_cost(cost: usize) -> String {
    let mut s = String::from("/");
    let mut left = cost.saturating_sub(1);
    s.push_str(&"a".repeat(left / 4));
    left %= 4;
    if left >= 2 {
        s.push('.');
        left -= 2;
    }
    if left == 1 {
        s.push(' ');
    }
    assert_eq!(ci_cost(&s), cost, "{s:?}");
    s
}

/// The strings of each `(regex "…")` in an sbpl fragment, unescaped.
fn regex_parts(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find("(regex \"") {
        let start = i + "(regex \"".len();
        let end = start + rest[start..].find('"').expect("a closed string");
        let raw = &rest[start..end];
        let mut inner = String::new();
        let mut chars = raw.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                inner.push(chars.next().expect("an escaped character"));
            } else {
                inner.push(c);
            }
        }
        out.push(inner);
        rest = &rest[end + 1..];
    }
    out
}

#[test]
fn the_longest_single_regex_and_the_shortest_split_put_a_2_and_a_4_byte_character_on_the_right_side() {
    use window_ml_host::sbpl::{MAX, at, ci, re};
    // The longest head whose rule is one regex: `^`, the head, `$` is exactly MAX bytes.
    let p1021 = path_of_cost(1021);
    let one = at(&p1021, "$");
    let want = format!("^{}$", ci(&p1021));
    assert_eq!(one, re(&want));
    assert_eq!(want.len(), MAX);
    assert_eq!(regex_parts(&one), vec![want]);
    // One byte more does not fit and splits; the first part holds the head alone, up to MAX.
    let p1022 = path_of_cost(1022);
    let split = at(&p1022, "$");
    assert!(split.starts_with("(require-all "), "{split}");
    let parts = regex_parts(&split);
    assert_eq!(parts.len(), 2, "{split}");
    assert_eq!(parts[0], format!("^{}", ci(&p1022)));
    assert_eq!(parts[0].len(), MAX);
    assert!(parts.iter().all(|p| p.len() <= MAX), "{parts:?}");
    assert!(parts[1].starts_with('^') && parts[1].ends_with('$'), "{parts:?}");
    // A 2-byte and a 4-byte character (and a decomposed accent): one just past the budget starts the second part; one
    // ending the first part at MAX does so too, and the letter after it starts the second.
    for unit in ["é", "😀", "e\u{0301}"] {
        let w = ci_cost(unit);
        let before = format!("{p1021}{unit}");
        let parts = regex_parts(&at(&before, "$"));
        assert_eq!(parts.len(), 2, "{unit}: {parts:?}");
        assert_eq!(parts[0], format!("^{}", ci(&p1021)));
        assert!(parts[1].ends_with(&format!("{}$", ci(unit))), "{unit}: {parts:?}");
        assert!(parts.iter().all(|p| p.len() <= MAX), "{unit}: {parts:?}");
        let head = format!("{}{unit}a", path_of_cost(1022 - w));
        let parts = regex_parts(&at(&head, "$"));
        assert_eq!(parts.len(), 2, "{unit}: {parts:?}");
        assert_eq!(parts[0].len(), MAX, "{unit}: {:?}", parts[0]);
        assert!(parts[0].ends_with(&ci(unit)), "{unit}: {:?}", parts[0]);
        assert!(parts[1].starts_with('^') && parts[1].ends_with("[aA]$"), "{unit}: {parts:?}");
    }
}
