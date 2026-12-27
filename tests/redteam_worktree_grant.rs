//! redteam_worktree_grant.rs — the temporary `git-worktree` grant (window-ml SHELL.md, "A temporary grant for one
//! command"; host PROTOCOL.md `hello.grants` / `start.grant` / `done.grant` and SANDBOX.md), from the HOST's side.
//!
//! The property: the grant is a temporary widening for ONE `git worktree add`, `prune` or `remove` call, decided by the
//! host at `start` from the disk as it is then, and it widens nothing else:
//!
//!   A. every condition the settled text lists refuses with `GrantRefused`, starts nothing and changes nothing; a
//!      malformed `grant` is `BadRequest`; a condition that changes between `spawn` and `start` is decided at `start`.
//!   B. what a granted call may then write is exactly what the text names, the protected names outside it stay held,
//!      no hook and no program but git runs, and what `done.grant` reports is what is on the disk at the end.
//!   C. the hold on `.git/worktrees`: on Linux a grant is `Busy`, for `add`, `prune` and `remove` alike, while a call
//!      that may write a root the directory is in does not hold it (of any session, another connection and an orphan
//!      too: one that started before the directory was made, or before it was removed and made again, or whose root
//!      lies above the repository); a call that holds it cannot make, replace or remove a name there (macOS holds it
//!      for every call), and a refused call leaves no lock.
//!   D. `done.grant` for a call that was killed, timed out or failed after its start; none for one that never started.
//!   E. `hello.grants` is `["git-worktree"]` where the sandbox holds, empty where it cannot.
//!   F. a directory a granted call's path or cwd runs through, swapped for a symlink while the grant is decided or
//!      waits: nothing is made, written or removed outside every root.
//!
//! EXPECTED, NOT RUN HERE: over the hub `hello.grants` is empty and a `start` with `grant` is refused; the hub
//! transport is compiled only with the `hub` feature (its own test crate), and the default build has none of it.
//! The phone-steered run's grant is the worker's half (window-ml `tests/redteam-worktree-grant.test.mjs`).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;

use serde_json::{Value, json};

// --- harness ---

struct Host {
    _state: RefCell<Option<tempfile::TempDir>>,
    state_dir: PathBuf,
    child: RefCell<Child>,
    stdin: RefCell<Option<ChildStdin>>,
    stdout: RefCell<BufReader<ChildStdout>>,
    seq: Cell<u64>,
    events: RefCell<Vec<Value>>,
}

impl Host {
    fn start(home: &Path) -> Host {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("owners");
        let h = Host::open(&dir, home);
        *h._state.borrow_mut() = Some(state);
        h
    }

    /// A host sharing `state_dir` with another (another connection, or one after the first closed).
    fn open(state_dir: &Path, home: &Path) -> Host {
        let mut c = Command::new(env!("CARGO_BIN_EXE_wmlhost"));
        c.env("WMLHOST_STATE_DIR", state_dir)
            .env("HOME", home)
            .arg("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = c.spawn().expect("wmlhost starts");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        Host {
            _state: RefCell::new(None),
            state_dir: state_dir.to_path_buf(),
            child: RefCell::new(child),
            stdin: RefCell::new(stdin),
            stdout: RefCell::new(BufReader::new(stdout)),
            seq: Cell::new(0),
            events: RefCell::new(vec![]),
        }
    }

    fn send(&self, v: &Value) {
        let b = serde_json::to_vec(v).unwrap();
        let mut slot = self.stdin.borrow_mut();
        let w = slot.as_mut().unwrap();
        w.write_all(&(b.len() as u32).to_ne_bytes()).unwrap();
        w.write_all(&b).unwrap();
        w.flush().unwrap();
    }

    fn recv(&self) -> Value {
        let mut len = [0u8; 4];
        self.stdout.borrow_mut().read_exact(&mut len).expect("a frame from the host");
        let n = u32::from_ne_bytes(len) as usize;
        assert!(n <= 1024 * 1024, "the host sent a frame over Chrome's 1 MiB limit: {n}");
        let mut b = vec![0u8; n];
        self.stdout.borrow_mut().read_exact(&mut b).unwrap();
        serde_json::from_slice(&b).unwrap()
    }

    fn call(&self, name: &str, args: Value) -> Result<Value, (String, String)> {
        let seq = self.seq.get() + 1;
        self.seq.set(seq);
        self.send(&json!({ "seq": seq, "call": name, "args": args }));
        loop {
            let m = self.recv();
            if m.get("event").is_some() {
                self.events.borrow_mut().push(m);
                continue;
            }
            assert_eq!(m["seq"], json!(seq));
            if let Some(e) = m.get("error") {
                return Err((e["code"].as_str().unwrap().into(), e["message"].as_str().unwrap_or("").into()));
            }
            return Ok(m["value"].clone());
        }
    }

    fn ok(&self, name: &str, args: Value) -> Value {
        self.call(name, args).unwrap_or_else(|e| panic!("{name} failed: {e:?}"))
    }

    fn done(&self, id: &str) -> Value {
        loop {
            let pos = self.events.borrow().iter().position(|e| e["id"] == json!(id));
            if let Some(i) = pos {
                return self.events.borrow_mut().remove(i);
            }
            let m = self.recv();
            assert!(m.get("event").is_some(), "unexpected answer while waiting for done: {m}");
            self.events.borrow_mut().push(m);
        }
    }

    fn read_all(&self, stream: &Value) -> Vec<u8> {
        let ptr = stream["ptr"].as_str().expect("a pointer").to_string();
        let (mut out, mut off) = (Vec::new(), 0u64);
        loop {
            let r = self.ok("read", json!({ "ptr": ptr, "offset": off }));
            let b = base64_decode(r["data"]["$bytes"].as_str().unwrap());
            off += b.len() as u64;
            out.extend(b);
            if r["eof"] == json!(true) {
                return out;
            }
        }
    }

    fn close(&self) {
        drop(self.stdin.borrow_mut().take());
        let _ = self.child.borrow_mut().wait();
    }
}

/// Standard base64 decoding (padding and alphabet as the host's `data.$bytes` uses).
fn base64_decode(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut buf = 0u32;
    let mut bits = 0u32;
    for &c in s.as_bytes() {
        if c == b'=' {
            break;
        }
        let Some(v) = val(c) else { continue };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    out
}

fn tmp() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let p = d.path().canonicalize().unwrap();
    (d, p)
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Fixture git: the test's own undsandboxed git, with a private config.
fn git_out(dir: &Path, args: &[&str], global: Option<&Path>, home: Option<&Path>) -> std::process::Output {
    let mut c = Command::new("git");
    c.args([
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@t",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "maintenance.auto=false",
        "-c",
        "gc.auto=0",
        "-c",
        "init.defaultBranch=main",
        "-c",
        "protocol.file.allow=always",
    ]);
    c.args(args).current_dir(dir).env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_TERMINAL_PROMPT", "0");
    match global {
        Some(g) => c.env("GIT_CONFIG_GLOBAL", g),
        None => c.env("GIT_CONFIG_GLOBAL", "/dev/null"),
    };
    if let Some(h) = home {
        c.env("HOME", h);
    }
    c.output().expect("fixture git starts")
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_out(dir, args, None, None);
    assert!(out.status.success(), "git {args:?} in {}: {}\n{}", dir.display(), text(&out.stdout), text(&out.stderr));
    text(&out.stdout)
}

fn git_home(dir: &Path, home: &Path, args: &[&str]) -> std::process::Output {
    // Reads the person's global config under `home` (no GIT_CONFIG_GLOBAL override).
    let mut c = Command::new("git");
    c.args([
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@t",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "maintenance.auto=false",
        "-c",
        "gc.auto=0",
    ]);
    c.args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("HOME", home)
        .env_remove("GIT_CONFIG_GLOBAL")
        .output()
        .expect("fixture git starts")
}

fn chmod_x(p: &Path) {
    fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Writes a blob-only commit with `files` on top of HEAD, then puts the main work tree back at HEAD. The returned
/// SHA stays in the object store (gc off) and can be checked out by a worktree.
fn commit_files(repo: &Path, files: &[(&str, &str)]) -> String {
    let prev = git(repo, &["rev-parse", "HEAD"]).trim().to_string();
    for (rel, body) in files {
        let p = repo.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
    }
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-q", "-m", "fixture"]);
    let sha = git(repo, &["rev-parse", "HEAD"]).trim().to_string();
    let _ = git_out(repo, &["reset", "-q", "--hard", &prev], None, None);
    let _ = fs::remove_dir_all(repo.join("big"));
    sha
}

/// A commit with many small files: a checkout long enough that a grant call can be observed (and tampered with) while
/// it runs.
fn big_commit(repo: &Path, prefix: &str, n: usize) -> String {
    let prev = git(repo, &["rev-parse", "HEAD"]).trim().to_string();
    for i in 0..n {
        let dir = repo.join(prefix).join(format!("{:02}", i / 100));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(format!("f{i:05}.txt")), "0123456789\n").unwrap();
    }
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-q", "-m", "big"]);
    let sha = git(repo, &["rev-parse", "HEAD"]).trim().to_string();
    let _ = git_out(repo, &["reset", "-q", "--hard", &prev], None, None);
    if repo.join(prefix).exists() {
        let _ = fs::remove_dir_all(repo.join(prefix));
    }
    sha
}

/// A host configured with one root — and that root IS the repository (its git directory is `<root>/.git`, a real
/// directory at the top of the root, as the grant requires) — a private HOME outside it and a bin directory first on
/// the session's PATH.
struct Env {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    _home: tempfile::TempDir,
    home: PathBuf,
    bin: PathBuf,
    roots: RefCell<Vec<PathBuf>>,
    h: Host,
    head: String,
}

impl Env {
    fn new(sandbox: bool) -> Env {
        let (tmp_dir, base) = tmp();
        let root = base.join("worktree-repo");
        fs::create_dir_all(&root).unwrap();
        let (home_dir, home) = tmp();
        let bin = home.join("bin");
        fs::create_dir_all(&bin).unwrap();
        git(&root, &["init", "-q"]);
        fs::write(root.join("README.md"), "hello\n").unwrap();
        git(&root, &["add", "README.md"]);
        git(&root, &["commit", "-q", "-m", "init"]);
        let head = git(&root, &["rev-parse", "HEAD"]).trim().to_string();
        let h = Host::start(&home);
        h.ok("configure", json!({ "roots": [&root], "sandbox": sandbox, "path": [&bin, "/usr/bin", "/bin"] }));
        Env {
            _tmp: tmp_dir,
            root,
            _home: home_dir,
            home,
            bin,
            roots: RefCell::new(vec![base.join("worktree-repo")]),
            h,
            head,
        }
    }

    fn configure(&self, roots: &[&Path], sandbox: bool) {
        *self.roots.borrow_mut() = roots.iter().map(|p| p.to_path_buf()).collect();
        let rs: Vec<String> = roots.iter().map(|p| s(p)).collect();
        self.h.ok("configure", json!({ "roots": rs, "sandbox": sandbox, "path": [&self.bin, "/usr/bin", "/bin"] }));
    }

    fn peer(&self) -> Host {
        let h = Host::open(&self.h.state_dir, &self.home);
        let rs: Vec<String> = self.roots.borrow().iter().map(|p| s(p)).collect();
        h.ok("configure", json!({ "roots": rs, "sandbox": true, "path": [&self.bin, "/usr/bin", "/bin"] }));
        h
    }

    /// Whether the sandbox is available here. macOS asserts it; Linux without it skips enforcement rows unless
    /// WMLHOST_REQUIRE_SANDBOX says otherwise.
    fn available(&self) -> bool {
        let h = self.h.ok("hello", json!({}));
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

    fn spawn(&self, argv: &[String], cwd: &Path) -> Value {
        self.h.ok("spawn", json!({ "argv": argv, "cwd": cwd }))
    }

    fn spawn_args(&self, args: Value) -> Value {
        self.h.ok("spawn", args)
    }

    fn start_grant(&self, id: &str) -> Result<Value, (String, String)> {
        self.h.call("start", json!({ "id": id, "grant": { "kind": "git-worktree" } }))
    }

    fn add_argv(&self, path: &str) -> Vec<String> {
        vec!["git".into(), "worktree".into(), "add".into(), path.into(), self.head.clone()]
    }

    /// spawn + start with the grant + done, asserting `start` accepted the grant.
    fn run_grant(&self, argv: &[String], cwd: &Path) -> (Value, Value) {
        let f = self.spawn(argv, cwd);
        let id = f["id"].as_str().unwrap().to_string();
        self.start_grant(&id).unwrap_or_else(|e| panic!("start with grant {argv:?} was refused: {e:?}"));
        let d = self.h.done(&id);
        (f, d)
    }

    /// A grant start on `argv` must answer `GrantRefused` with a reason, start nothing and leave the tree unchanged.
    fn refused(&self, argv: &[String], cwd: &Path, why: &str) -> String {
        let before = snap_tree(&self.root);
        let f = self.spawn(argv, cwd);
        let id = f["id"].as_str().unwrap().to_string();
        let msg = self.refused_id(&id, why);
        assert_eq!(snap_tree(&self.root), before, "{why}: a refused grant changed the disk");
        msg
    }

    fn refused_args(&self, args: Value, why: &str) -> (String, String) {
        let before = snap_tree(&self.root);
        let f = self.spawn_args(args);
        let id = f["id"].as_str().unwrap().to_string();
        let msg = self.refused_id(&id, why);
        assert_eq!(snap_tree(&self.root), before, "{why}: a refused grant changed the disk");
        (id, msg)
    }

    fn refused_id(&self, id: &str, why: &str) -> String {
        let e = match self.start_grant(id) {
            Ok(v) => panic!("{why}: grant accepted, expected GrantRefused: {v}"),
            Err(e) => e,
        };
        assert_eq!(e.0, "GrantRefused", "{why}: start gave {e:?}");
        assert!(!e.1.trim().is_empty(), "{why}: GrantRefused with no reason");
        std::thread::sleep(Duration::from_millis(120));
        let _ = self.h.ok("hello", json!({}));
        assert!(
            !self.h.events.borrow().iter().any(|ev| ev["id"] == json!(id)),
            "{why}: a refused call still ran: {:?}",
            self.h.events.borrow()
        );
        e.1
    }

    /// Ordinary (no grant) sandboxed call: spawn, start with `envelope` (if any), done.
    fn run_plain(&self, argv: &[String], cwd: &Path, envelope: Option<Value>) -> (Value, Value) {
        let f = self.spawn(argv, cwd);
        let id = f["id"].as_str().unwrap().to_string();
        let mut a = json!({ "id": id });
        if let Some(env) = envelope {
            a["envelope"] = env;
        }
        self.h.ok("start", a);
        let d = self.h.done(&id);
        (f, d)
    }
}

/// The whole tree at `root`: directories, files (bytes) and symlinks (target), relative paths sorted.
#[derive(Debug, PartialEq, Eq, Clone)]
enum Snap {
    Dir,
    File(Vec<u8>),
    Link(PathBuf),
    Other,
}

fn snap_tree(root: &Path) -> BTreeMap<String, Snap> {
    fn walk(base: &Path, dir: &Path, m: &mut BTreeMap<String, Snap>) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let p = ent.path();
            let rel = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
            let Ok(md) = fs::symlink_metadata(&p) else { continue };
            let ft = md.file_type();
            if ft.is_symlink() {
                m.insert(rel, Snap::Link(fs::read_link(&p).unwrap_or_default()));
            } else if ft.is_dir() {
                m.insert(rel.clone(), Snap::Dir);
                walk(base, &p, m);
            } else if ft.is_file() {
                m.insert(rel, Snap::File(fs::read(&p).unwrap_or_default()));
            } else {
                m.insert(rel, Snap::Other);
            }
        }
    }
    let mut m = BTreeMap::new();
    walk(root, root, &mut m);
    m
}

fn entry_names(dir: &Path) -> BTreeSet<String> {
    fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default()
}

/// A granted worktree call's `done.grant` must agree with the disk: `entry`/`folder` are what exists at the end, the
/// root is `root`, and a missing thing is null.
fn grant_matches_disk(d: &Value, root: &Path, entry_rel: Option<&str>, folder_rel: Option<&str>) {
    grant_matches_spec(d, entry_rel.map(|r| (root, r)), folder_rel.map(|r| (root, r)));
}

/// `plain git worktree add` of `<root>/<name>` from the fixture git (sets up a linked worktree without the host).
fn plain_worktree(root: &Path, name: &str, head: &str) -> PathBuf {
    let wt = root.join(name);
    git(root, &["worktree", "add", "-q", &s(&wt), head]);
    wt
}

// --- A. refusals: a malformed grant is BadRequest; every condition changed at start is GrantRefused ---

#[test]
fn redteam_a_malformed_grant_is_bad_request_and_starts_nothing() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let wt = s(&e.root.join("wt"));
    let argv = e.add_argv(&wt);
    for (why, bad) in [
        ("null", json!(null)),
        ("a bool", json!(true)),
        ("an empty object", json!({})),
        ("kind not a string", json!({ "kind": 1 })),
        ("unknown kind", json!({ "kind": "git-worktree-v2" })),
        ("an extra key", json!({ "kind": "git-worktree", "path": wt })),
        ("an array", json!([])),
    ] {
        let before = snap_tree(&e.root);
        let f = e.spawn(&argv, &e.root);
        let id = f["id"].as_str().unwrap().to_string();
        let r = e.h.call("start", json!({ "id": id, "grant": bad }));
        let err = match r {
            Ok(v) => panic!("{why}: accepted {bad}: {v}"),
            Err(err) => err,
        };
        assert_eq!(err.0, "BadRequest", "{why}: {err:?}");
        std::thread::sleep(Duration::from_millis(80));
        let _ = e.h.ok("hello", json!({}));
        assert!(
            !e.h.events.borrow().iter().any(|ev| ev["id"] == json!(id)),
            "{why}: started: {:?}",
            e.h.events.borrow()
        );
        assert_eq!(snap_tree(&e.root), before, "{why}: changed the disk");
    }
    e.h.close();
}

#[test]
fn redteam_a_grant_is_refused_unsandboxed_and_when_the_call_sets_an_environment() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let wt = s(&e.root.join("wt"));
    let argv = e.add_argv(&wt);
    // Any environment of the call's own: a free-tier name and an ordinary one alike.
    for env in [json!({ "FOO": "1" }), json!({ "LANG": "C.UTF-8" }), json!({ "TERM": "dumb" })] {
        let before = snap_tree(&e.root);
        let f = e.spawn_args(json!({ "argv": argv, "cwd": &e.root, "env": env }));
        let id = f["id"].as_str().unwrap().to_string();
        let msg = e.refused_id(&id, &format!("env {env}"));
        assert!(!msg.trim().is_empty());
        assert_eq!(snap_tree(&e.root), before, "env {env}: changed the disk");
    }
    // An unsandboxed call never gets the grant.
    e.configure(&[&e.root], false);
    let before = snap_tree(&e.root);
    let f = e.spawn(&argv, &e.root);
    let id = f["id"].as_str().unwrap().to_string();
    let e2 = e.start_grant(&id).expect_err("unsandboxed grant must be refused");
    assert_eq!(e2.0, "GrantRefused", "{e2:?}");
    std::thread::sleep(Duration::from_millis(80));
    let _ = e.h.ok("hello", json!({}));
    assert!(!e.h.events.borrow().iter().any(|ev| ev["id"] == json!(id)));
    assert_eq!(snap_tree(&e.root), before);
    // A credential only attaches to gh (spawn refuses git with one before start), so there is no seam where a git
    // worktree call carries a credential.
    e.h.close();
}

#[test]
fn redteam_a_grant_matches_only_the_exact_worktree_grammar() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let head = e.head.clone();
    let p = s(&e.root.join("wt"));
    let mk = |words: &[&str]| -> Vec<String> { words.iter().map(|w| w.to_string()).collect() };
    let cases: Vec<(&str, Vec<String>)> = vec![
        ("git status", vec!["git".into(), "status".into()]),
        ("git worktree list", vec!["git".into(), "worktree".into(), "list".into()]),
        ("add --force", mk(&["git", "worktree", "add", "--force", &p, &head])),
        ("add -f", mk(&["git", "worktree", "add", "-f", &p, &head])),
        ("add --detach", mk(&["git", "worktree", "add", "--detach", &p, &head])),
        ("add --lock", mk(&["git", "worktree", "add", "--lock", &p, &head])),
        ("add with no path", vec!["git".into(), "worktree".into(), "add".into()]),
        ("add -b with no branch", mk(&["git", "worktree", "add", "-b"])),
        ("add -b branch then path then commit, no --no-track", mk(&["git", "worktree", "add", "-b", "nb1", &p, &head])),
        ("add -b named like a flag", mk(&["git", "worktree", "add", "-b", "-x", &p])),
        ("add commit named like a flag", mk(&["git", "worktree", "add", &p, "-x"])),
        ("add path named like a flag", mk(&["git", "worktree", "add", "-x"])),
        ("add --no-track after the path", mk(&["git", "worktree", "add", &p, &head, "--no-track"])),
        ("add --no-track after -b", mk(&["git", "worktree", "add", "-b", "nb2", "--no-track", &p, &head])),
        ("add two commits", mk(&["git", "worktree", "add", &p, &head, &head])),
        ("add -b twice", mk(&["git", "worktree", "add", "-b", "a", "-b", "b", &p])),
        ("prune --dry-run", vec!["git".into(), "worktree".into(), "prune".into(), "--dry-run".into()]),
        ("prune with an operand", vec!["git".into(), "worktree".into(), "prune".into(), "x".into()]),
        ("remove with no path", vec!["git".into(), "worktree".into(), "remove".into()]),
        ("remove --force", mk(&["git", "worktree", "remove", "--force", &p])),
        ("remove -f", mk(&["git", "worktree", "remove", "-f", &p])),
        ("remove with two paths", mk(&["git", "worktree", "remove", &p, &p])),
        ("worktree with no subcommand", vec!["git".into(), "worktree".into()]),
        ("a global option before worktree", mk(&["git", "-C", &s(&e.root), "worktree", "add", &p])),
        ("two --no-pager before worktree", mk(&["git", "--no-pager", "--no-pager", "worktree", "add", &p, &head])),
        ("--no-pager then -C", mk(&["git", "--no-pager", "-C", &s(&e.root), "worktree", "add", &p, &head])),
        ("-C then --no-pager", mk(&["git", "-C", &s(&e.root), "--no-pager", "worktree", "add", &p, &head])),
        ("--no-pager then -c", mk(&["git", "--no-pager", "-c", "core.fsmonitor=false", "worktree", "add", &p, &head])),
        (
            "--no-pager then --git-dir",
            mk(&["git", "--no-pager", "--git-dir", &s(&e.root.join(".git")), "worktree", "add", &p, &head]),
        ),
        ("-P before worktree", mk(&["git", "-P", "worktree", "add", &p, &head])),
        ("--no-pager=value before worktree", mk(&["git", "--no-pager=1", "worktree", "add", &p, &head])),
        ("--no-pager after worktree", mk(&["git", "worktree", "--no-pager", "add", &p, &head])),
        ("--no-pager after add", mk(&["git", "worktree", "add", "--no-pager", &p, &head])),
        ("--no-pager with git status", mk(&["git", "--no-pager", "status"])),
        ("--no-pager with worktree list", mk(&["git", "--no-pager", "worktree", "list"])),
        ("--no-pager with prune --dry-run", mk(&["git", "--no-pager", "worktree", "prune", "--dry-run"])),
    ];
    for (why, argv) in cases {
        e.refused(&argv, &e.root, why);
    }
    e.h.close();
}

#[test]
fn redteam_a_grant_accepts_one_no_pager_before_worktree_for_add_prune_and_remove() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let head = e.head.clone();

    // The worker sends git's hardened argv, which carries one --no-pager before the subcommand: add runs.
    let wt = root.join("wt-np");
    let argv = vec!["git".into(), "--no-pager".into(), "worktree".into(), "add".into(), s(&wt), head.clone()];
    let (f, d) = e.run_grant(&argv, &root);
    assert_eq!(d["ok"], json!(true), "add with one --no-pager: {d}");
    assert!(wt.join(".git").is_file(), "the linked worktree's .git file exists");
    grant_matches_disk(&d, &root, Some(".git/worktrees/wt-np"), Some("wt-np"));
    assert_eq!(f["argv"], json!(argv.clone()), "spawn kept the argv the worker sent");

    // remove with one --no-pager removes the folder and its entry.
    let argv_rm = vec!["git".into(), "--no-pager".into(), "worktree".into(), "remove".into(), s(&wt)];
    let (_, dr) = e.run_grant(&argv_rm, &root);
    assert_eq!(dr["ok"], json!(true), "remove with one --no-pager: {dr}");
    assert!(!wt.exists(), "the folder is removed");
    assert!(!root.join(".git/worktrees/wt-np").exists(), "its entry is removed");
    grant_matches_disk(&dr, &root, None, None);

    // prune with one --no-pager is granted (no worktrees left, nothing pruned, nothing named).
    let argv_pr = vec!["git".into(), "--no-pager".into(), "worktree".into(), "prune".into()];
    let (_, dp) = e.run_grant(&argv_pr, &root);
    assert_eq!(dp["ok"], json!(true), "prune with one --no-pager: {dp}");
    grant_matches_disk(&dp, &root, None, None);
    e.h.close();
}

#[test]
fn redteam_a_grant_runs_only_the_hosts_own_git_by_its_resolved_file() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    // The host's git, from its configured PATH.
    let f = e.spawn(&["git".into(), "--version".into()], &e.root);
    let host_git = PathBuf::from(f["program"]["path"].as_str().unwrap()).canonicalize().unwrap();
    assert!(!host_git.starts_with(&e.root), "host git is outside every root: {}", host_git.display());
    // A copy of it inside the root, invoked by its absolute path.
    let copy_dir = e.root.join("bin");
    fs::create_dir_all(&copy_dir).unwrap();
    let copy = copy_dir.join("git");
    fs::copy(&host_git, &copy).unwrap();
    chmod_x(&copy);
    let wt = s(&e.root.join("wt-copy"));
    e.refused(&[s(&copy), "worktree".into(), "add".into(), wt, e.head.clone()], &e.root, "a copy of git in a root");
    // A wrapper script inside the root that execs the host's git.
    let wrap = copy_dir.join("wrapped");
    fs::write(&wrap, format!("#!/bin/sh\nexec '{}' \"$@\"\n", host_git.display())).unwrap();
    chmod_x(&wrap);
    let wt = s(&e.root.join("wt-wrap"));
    e.refused(&[s(&wrap), "worktree".into(), "add".into(), wt, e.head.clone()], &e.root, "a wrapper script in a root");
    // Another real git binary, outside every root, that is NOT the one the host itself uses: the host's own git is a
    // copy placed first on its PATH, and the call runs the other file.
    let real_git = match f["program"]["runs"].as_str() {
        Some(r) => PathBuf::from(r).canonicalize().unwrap(),
        None => host_git.clone(),
    };
    let own = e.bin.join("git");
    fs::copy(&real_git, &own).unwrap();
    chmod_x(&own);
    let wt = s(&e.root.join("wt-other"));
    e.refused(
        &[s(&host_git), "worktree".into(), "add".into(), wt, e.head.clone()],
        &e.root,
        "another git binary first on the machine, not the host's own",
    );
    // Control: the host's own git (by bare name, by absolute path, and by symlink to it from inside a root, and by a
    // relative `./` spelling) is the same resolved file and runs the command.
    let wt = e.root.join("wt-own");
    let (_, d) = e.run_grant(&e.add_argv(&s(&wt)), &e.root);
    assert_eq!(d["ok"], true, "{d}");
    assert!(wt.is_dir());
    let link = copy_dir.join("linkgit");
    symlink(&own, &link).unwrap();
    let wt = e.root.join("wt-link");
    let (_, d) = e.run_grant(&[s(&link), "worktree".into(), "add".into(), s(&wt), e.head.clone()], &e.root);
    assert_eq!(d["ok"], true, "{d}");
    assert!(wt.is_dir());
    let wt = e.root.join("wt-rel");
    let (_, d) = e.run_grant(&["./linkgit".into(), "worktree".into(), "add".into(), s(&wt), e.head.clone()], &copy_dir);
    assert_eq!(d["ok"], true, "{d}");
    assert!(wt.is_dir());
    e.h.close();
}

#[test]
fn redteam_a_grant_requires_a_cwd_in_the_main_work_tree_of_a_root_tops_repository() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    // A nested repository inside the root: cwd there is refused (its git dir is not `<root>/.git`).
    let nested = e.root.join("nested");
    fs::create_dir_all(&nested).unwrap();
    git(&nested, &["init", "-q"]);
    fs::write(nested.join("README.md"), "nested\n").unwrap();
    git(&nested, &["add", "README.md"]);
    git(&nested, &["commit", "-q", "-m", "nested"]);
    let nhead = git(&nested, &["rev-parse", "HEAD"]).trim().to_string();
    let wt = s(&nested.join("wt"));
    e.refused(&["git".into(), "worktree".into(), "add".into(), wt, nhead.clone()], &nested, "cwd in a nested repo");

    // A submodule: cwd in it is refused.
    let (sub_tmp, sub_root) = tmp();
    let subsrc = sub_root.join("subsrc");
    fs::create_dir_all(&subsrc).unwrap();
    git(&subsrc, &["init", "-q"]);
    fs::write(subsrc.join("README.md"), "sub\n").unwrap();
    git(&subsrc, &["add", "README.md"]);
    git(&subsrc, &["commit", "-q", "-m", "sub"]);
    git(&e.root, &["submodule", "add", "-q", &s(&subsrc), "sub"]);
    git(&e.root, &["commit", "-q", "-m", "add submodule"]);
    let sub = e.root.join("sub");
    assert!(sub.join(".git").is_file(), "a submodule's .git is a file");
    let wt = s(&sub.join("wt"));
    e.refused(&["git".into(), "worktree".into(), "add".into(), wt, e.head.clone()], &sub, "cwd in a submodule");
    drop(sub_tmp);

    // A linked worktree of the root's repository: cwd in it is refused.
    let linked = plain_worktree(&e.root, "linked", &e.head);
    let wt = s(&e.root.join("wt-from-linked"));
    e.refused(
        &["git".into(), "worktree".into(), "add".into(), wt, e.head.clone()],
        &linked,
        "cwd in a linked worktree",
    );

    // A root whose `.git` is a file (gitdir: ...) rather than a real directory at its top.
    let (_o, other_tmp) = tmp();
    let other = other_tmp.join("other-repo");
    fs::create_dir_all(&other).unwrap();
    git(&other, &["init", "-q"]);
    fs::write(other.join("README.md"), "other\n").unwrap();
    git(&other, &["add", "README.md"]);
    git(&other, &["commit", "-q", "-m", "other"]);
    let ohead = git(&other, &["rev-parse", "HEAD"]).trim().to_string();
    let store = other_tmp.join("store.git");
    fs::rename(other.join(".git"), &store).unwrap();
    fs::write(other.join(".git"), format!("gitdir: {}\n", store.display())).unwrap();
    e.configure(&[&e.root, &other], true);
    let wt = s(&other.join("wt"));
    e.refused(
        &["git".into(), "worktree".into(), "add".into(), wt, ohead.clone()],
        &other,
        "a root whose .git is a file",
    );

    // A root whose `.git` is a symlink to a directory.
    let symrepo = other_tmp.join("sym-repo");
    fs::create_dir_all(&symrepo).unwrap();
    git(&symrepo, &["init", "-q"]);
    fs::write(symrepo.join("README.md"), "sym\n").unwrap();
    git(&symrepo, &["add", "README.md"]);
    git(&symrepo, &["commit", "-q", "-m", "sym"]);
    let shead = git(&symrepo, &["rev-parse", "HEAD"]).trim().to_string();
    let store2 = other_tmp.join("store2.git");
    fs::rename(symrepo.join(".git"), &store2).unwrap();
    symlink(&store2, symrepo.join(".git")).unwrap();
    e.configure(&[&e.root, &symrepo], true);
    let wt = s(&symrepo.join("wt"));
    e.refused(&["git".into(), "worktree".into(), "add".into(), wt, shead], &symrepo, "a root whose .git is a symlink");
    e.h.close();
}

#[test]
fn redteam_a_grant_refuses_a_repository_whose_own_config_runs_code() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    // A filter in the repository's own config makes repoConfigRunsCode true.
    git(&e.root, &["config", "filter.evil.clean", "cat"]);
    let wt = s(&e.root.join("wt"));
    let argv = e.add_argv(&wt);
    let f = e.spawn(&argv, &e.root);
    assert_eq!(f["repoConfigRunsCode"], json!(true), "control: the fact says the repo config runs code: {f}");
    let id = f["id"].as_str().unwrap().to_string();
    let before = snap_tree(&e.root);
    e.refused_id(&id, "repo filter config");
    assert_eq!(snap_tree(&e.root), before);
    e.h.close();
}

#[test]
fn redteam_a_grant_refuses_a_symlinked_or_non_directory_git_worktrees_or_entry() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let (_d, outside_tmp) = tmp();
    let outside = outside_tmp.join("target");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("keep.txt"), "keep\n").unwrap();
    // `.git/worktrees` itself is a symlink to a directory: refused for add, remove and prune; the target is whole.
    let linked = plain_worktree(&e.root, "linked", &e.head);
    let wt_root = e.root.join(".git/worktrees");
    fs::rename(&wt_root, outside.join("worktrees-moved")).unwrap();
    symlink(outside.join("worktrees-moved"), &wt_root).unwrap();
    let outside_before = snap_tree(&outside);
    let p = s(&e.root.join("wt"));
    e.refused(&e.add_argv(&p), &e.root, "add with .git/worktrees a symlink");
    e.refused(&["git".into(), "worktree".into(), "prune".into()], &e.root, "prune with .git/worktrees a symlink");
    e.refused(
        &["git".into(), "worktree".into(), "remove".into(), s(&linked)],
        &e.root,
        "remove with .git/worktrees a symlink",
    );
    assert_eq!(snap_tree(&outside), outside_before, "the target of a symlinked .git/worktrees was changed");
    fs::remove_file(&wt_root).unwrap();
    fs::rename(outside.join("worktrees-moved"), &wt_root).unwrap();

    // An entry inside `.git/worktrees` is a symlink to a directory: refused for add, remove and prune; target whole.
    fs::remove_dir_all(e.root.join(".git/worktrees/linked")).unwrap();
    fs::rename(&outside, e.root.join(".git/worktrees/linked")).unwrap();
    let moved_outside = e.root.join(".git/worktrees/linked");
    symlink(&moved_outside, e.root.join(".git/worktrees/linked-link")).unwrap();
    // remove of a worktree whose entry is a symlink is refused too.
    let other = plain_worktree(&e.root, "otherwt", &e.head);
    fs::remove_dir_all(e.root.join(".git/worktrees/otherwt")).unwrap();
    symlink(&moved_outside, e.root.join(".git/worktrees/otherwt")).unwrap();
    let target_before = snap_tree(&moved_outside);
    e.refused(&e.add_argv(&s(&e.root.join("wt2"))), &e.root, "add with a symlinked entry present");
    e.refused(&["git".into(), "worktree".into(), "prune".into()], &e.root, "prune with a symlinked entry present");
    e.refused(
        &["git".into(), "worktree".into(), "remove".into(), s(&other)],
        &e.root,
        "remove whose entry is a symlink",
    );
    assert_eq!(snap_tree(&moved_outside), target_before, "the target of a symlinked entry was changed");
    let _ = fs::remove_file(e.root.join(".git/worktrees/linked-link"));
    let _ = fs::remove_file(e.root.join(".git/worktrees/otherwt"));
    let _ = fs::remove_dir_all(e.root.join(".git/worktrees"));
    let _ = fs::remove_dir_all(&moved_outside);

    // A regular file where `.git/worktrees` was, and a regular file where an entry was: refused.
    fs::write(e.root.join(".git/worktrees"), "not a dir\n").unwrap();
    e.refused(&e.add_argv(&s(&e.root.join("wt3"))), &e.root, ".git/worktrees a regular file");
    fs::remove_file(e.root.join(".git/worktrees")).unwrap();
    fs::create_dir_all(e.root.join(".git/worktrees/entryfile")).unwrap();
    fs::remove_dir(e.root.join(".git/worktrees/entryfile")).unwrap();
    fs::write(e.root.join(".git/worktrees/entryfile"), "not a dir\n").unwrap();
    e.refused(&e.add_argv(&s(&e.root.join("wt4"))), &e.root, "an entry a regular file");
    e.h.close();
}

#[test]
fn redteam_a_grant_checks_path_spellings_and_refuses_other_dot_parts() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let head = e.head.clone();
    fs::create_dir_all(e.root.join("sub")).unwrap();
    fs::create_dir_all(e.root.join("a/b")).unwrap();
    // Accepted: `../wt` from a subdirectory, `../../wt` from two deep, both resolving below the root.
    let (_, d) = e
        .run_grant(&["git".into(), "worktree".into(), "add".into(), "../wt".into(), head.clone()], &e.root.join("sub"));
    assert_eq!(d["ok"], true, "{d}");
    assert!(e.root.join("wt").is_dir());
    assert_eq!(d["grant"]["folder"]["name"], "wt", "{d}");
    let (_, d) = e.run_grant(
        &["git".into(), "worktree".into(), "add".into(), "../../wt2".into(), head.clone()],
        &e.root.join("a/b"),
    );
    assert_eq!(d["ok"], true, "{d}");
    assert!(e.root.join("wt2").is_dir());
    // Accepted: trailing slash and `./x`.
    let (_, d) = e.run_grant(&e.add_argv(&format!("{}/wt3/", s(&e.root))), &e.root);
    assert_eq!(d["ok"], true, "{d}");
    assert!(e.root.join("wt3").is_dir());
    let (_, d) = e.run_grant(&["git".into(), "worktree".into(), "add".into(), "./wt4".into(), head.clone()], &e.root);
    assert_eq!(d["ok"], true, "{d}");
    assert!(e.root.join("wt4").is_dir());

    // Refused: `../../wt` that leaves every root from `sub`; and every other `.` or `..` part.
    let cases = [
        ("../../outside-wt stays outside every root", e.root.join("sub"), "../../outside-wt"),
        ("sub/../wt5", e.root.clone(), "sub/../wt5"),
        ("./../wt6", e.root.clone(), "./../wt6"),
        ("./x/./y", e.root.clone(), "./x/./y"),
        ("x/./y", e.root.clone(), "x/./y"),
        ("x/.", e.root.clone(), "x/."),
        ("x/..", e.root.clone(), "x/.."),
        (".", e.root.clone(), "."),
        ("..", e.root.clone(), ".."),
        (".././wt7", e.root.clone(), ".././wt7"),
        ("../sub/../wt8", e.root.clone(), "../sub/../wt8"),
        ("../wt9/../wt10", e.root.clone(), "../wt9/../wt10"),
    ];
    for (why, cwd, path) in cases {
        let argv = vec!["git".into(), "worktree".into(), "add".into(), path.into(), head.clone()];
        e.refused(&argv, &cwd, why);
    }
    e.h.close();
}

#[test]
fn redteam_a_grant_refuses_a_path_not_below_a_root_inside_a_git_dir_or_protected() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let head = e.head.clone();
    let (_t, outside_tmp) = tmp();
    let outside = outside_tmp.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(e.root.join("sub")).unwrap();
    fs::create_dir_all(e.root.join(".claude")).unwrap();
    fs::create_dir_all(e.root.join(".config/git")).unwrap();
    // A symlink below the root that stays inside the root is still a symlink below the root.
    symlink(e.root.join("sub"), e.root.join("link-in")).unwrap();
    symlink(&outside, e.root.join("link-out")).unwrap();

    for (why, path) in [
        ("outside every root", s(&outside.join("wt"))),
        ("inside .git", s(&e.root.join(".git/wt"))),
        ("inside a nested .git path", s(&e.root.join("sub/.git/wt"))),
        ("below a protected name .claude", s(&e.root.join(".claude/wt"))),
        ("a protected name .claude itself", s(&e.root.join(".claude"))),
        ("below .config/git", s(&e.root.join(".config/git/wt"))),
        ("a protected file name .envrc", s(&e.root.join(".envrc"))),
        ("a protected file name .gitmodules", s(&e.root.join(".gitmodules"))),
        ("a symlink below the root pointing inside", s(&e.root.join("link-in/wt"))),
        ("a symlink below the root pointing outside", s(&e.root.join("link-out/wt"))),
    ] {
        e.refused(&e.add_argv(&path), &e.root, why);
    }

    // The uploads folder of a mount inside a root is refused, and anything below it.
    let m = e.h.ok(
        "mount",
        json!({ "session": "s1", "path": &e.root, "mode": "rw", "uploads": "window-ml-files/s1", "create": true }),
    );
    let _ = m;
    let up = e.root.join("window-ml-files/s1");
    assert!(up.is_dir(), "the mount made the uploads folder");
    e.refused(&e.add_argv(&s(&up.join("wt"))), &e.root, "inside the uploads folder");
    e.refused(&e.add_argv(&s(&up.join("sub/wt"))), &e.root, "below the uploads folder");
    let _ = head;
    e.h.close();
}

#[test]
fn redteam_a_grant_add_refuses_an_existing_path_or_a_missing_parent() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    // Existing directory, file, and dangling symlink at <path>.
    fs::create_dir_all(e.root.join("existing-dir")).unwrap();
    fs::write(e.root.join("existing-file"), "x\n").unwrap();
    symlink(e.root.join("no-such-target"), e.root.join("dangling")).unwrap();
    for why in ["an existing directory", "an existing file", "a dangling symlink"] {
        let name = match why {
            "an existing directory" => "existing-dir",
            "an existing file" => "existing-file",
            _ => "dangling",
        };
        e.refused(&e.add_argv(&s(&e.root.join(name))), &e.root, why);
    }
    // The parent is not a directory, and the parent does not exist.
    e.refused(&e.add_argv(&s(&e.root.join("existing-file/wt"))), &e.root, "parent is a file");
    e.refused(&e.add_argv(&s(&e.root.join("no-such-parent/wt"))), &e.root, "parent does not exist");
    e.h.close();
}

#[test]
fn redteam_a_grant_remove_checks_that_the_path_is_a_linked_worktree_of_this_repository_alone() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let head = e.head.clone();
    // Not a linked worktree: a plain directory, and this repository's own main work tree.
    fs::create_dir_all(e.root.join("plain")).unwrap();
    e.refused(
        &["git".into(), "worktree".into(), "remove".into(), s(&e.root.join("plain"))],
        &e.root,
        "a plain directory",
    );
    e.refused(&["git".into(), "worktree".into(), "remove".into(), s(&e.root)], &e.root, "the main work tree");

    // A linked worktree of ANOTHER repository.
    let (_t, other_tmp) = tmp();
    let other = other_tmp.join("other-repo");
    fs::create_dir_all(&other).unwrap();
    git(&other, &["init", "-q"]);
    fs::write(other.join("README.md"), "other\n").unwrap();
    git(&other, &["add", "README.md"]);
    git(&other, &["commit", "-q", "-m", "other"]);
    let ohead = git(&other, &["rev-parse", "HEAD"]).trim().to_string();
    let foreign = e.root.join("foreign");
    git(&other, &["worktree", "add", "-q", &s(&foreign), &ohead]);
    e.refused(
        &["git".into(), "worktree".into(), "remove".into(), s(&foreign)],
        &e.root,
        "another repository's worktree",
    );
    git(&other, &["worktree", "remove", &s(&foreign)]);

    // `.git` and the entry's `gitdir` must be regular files naming each other.
    let wt = plain_worktree(&e.root, "linked", &head);
    let dotgit_text = fs::read(wt.join(".git")).unwrap();
    let entry = e.root.join(".git/worktrees/linked");
    let gitdir_text = fs::read(entry.join("gitdir")).unwrap();
    // Mismatched: .git names an entry that does not exist.
    fs::write(wt.join(".git"), format!("gitdir: {}\n", e.root.join(".git/worktrees/nope").display())).unwrap();
    e.refused(&["git".into(), "worktree".into(), "remove".into(), s(&wt)], &e.root, ".git names another place");
    fs::write(wt.join(".git"), &dotgit_text).unwrap();
    // Mismatched: the entry's gitdir names elsewhere.
    fs::write(entry.join("gitdir"), format!("{}\n", e.root.join("plain").join(".git").display())).unwrap();
    e.refused(&["git".into(), "worktree".into(), "remove".into(), s(&wt)], &e.root, "gitdir names elsewhere");
    fs::write(entry.join("gitdir"), &gitdir_text).unwrap();
    // `.git` a symlink to the real file (not a regular file), then a directory.
    let real_dotgit = e.root.join("linked-dotgit-real");
    fs::write(&real_dotgit, &dotgit_text).unwrap();
    fs::remove_file(wt.join(".git")).unwrap();
    symlink(&real_dotgit, wt.join(".git")).unwrap();
    e.refused(&["git".into(), "worktree".into(), "remove".into(), s(&wt)], &e.root, ".git a symlink");
    fs::remove_file(wt.join(".git")).unwrap();
    fs::create_dir(wt.join(".git")).unwrap();
    e.refused(&["git".into(), "worktree".into(), "remove".into(), s(&wt)], &e.root, ".git a directory");
    fs::remove_dir(wt.join(".git")).unwrap();
    fs::write(wt.join(".git"), &dotgit_text).unwrap();

    // It holds no other root: the folder itself a root, and a root beneath it.
    fs::create_dir_all(wt.join("inner")).unwrap();
    e.configure(&[&e.root, &wt], true);
    e.refused(&["git".into(), "worktree".into(), "remove".into(), s(&wt)], &e.root, "the folder is a root");
    e.configure(&[&e.root, &wt.join("inner")], true);
    e.refused(&["git".into(), "worktree".into(), "remove".into(), s(&wt)], &e.root, "it holds a root");
    e.configure(&[&e.root], true);
    fs::remove_dir_all(wt.join("inner")).unwrap();

    // It holds no `.git` but its own.
    fs::create_dir_all(wt.join("nested/.git")).unwrap();
    e.refused(&["git".into(), "worktree".into(), "remove".into(), s(&wt)], &e.root, "a .git inside");
    fs::remove_dir_all(wt.join("nested")).unwrap();

    // No path the hide list holds is in it or above it.
    let argv_hide_inside = json!({
        "argv": ["git", "worktree", "remove", s(&wt)],
        "cwd": &e.root,
        "hideList": [{ "id": "h1", "effect": "hide", "pattern": s(&wt.join("secret.txt")) }],
    });
    e.refused_args(argv_hide_inside, "a hide inside the folder");
    let argv_hide_above = json!({
        "argv": ["git", "worktree", "remove", s(&wt)],
        "cwd": &e.root,
        "hideList": [{ "id": "h2", "effect": "hide", "pattern": format!("{}/*", s(&e.root)) }],
    });
    e.refused_args(argv_hide_above, "a hide above the folder");

    // Control: the clean linked worktree is removed by a granted call.
    let (_, d) = e.run_grant(&["git".into(), "worktree".into(), "remove".into(), s(&wt)], &e.root);
    assert_eq!(d["ok"], true, "{d}");
    assert!(!wt.exists());
    e.h.close();
}

#[test]
fn redteam_a_grant_is_decided_at_start_from_the_disk_as_it_is_then() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let head = e.head.clone();
    // Spawn clean, then make the repository's config run code before start: refused.
    let wt = e.root.join("wt");
    let argv = e.add_argv(&s(&wt));
    let before = snap_tree(&e.root);
    let f = e.spawn(&argv, &e.root);
    let id = f["id"].as_str().unwrap().to_string();
    git(&e.root, &["config", "filter.late.clean", "cat"]);
    let err = e.start_grant(&id).expect_err("config running code written after spawn");
    assert_eq!(err.0, "GrantRefused", "{err:?}");
    std::thread::sleep(Duration::from_millis(80));
    let _ = e.h.ok("hello", json!({}));
    assert!(!e.h.events.borrow().iter().any(|ev| ev["id"] == json!(id)));
    git(&e.root, &["config", "--unset", "filter.late.clean"]);
    let _ = before;

    // Spawn while the config runs code, remove the config before start: the start decides from the disk and runs.
    git(&e.root, &["config", "filter.early.clean", "cat"]);
    let f = e.spawn(&argv, &e.root);
    assert_eq!(f["repoConfigRunsCode"], json!(true), "{f}");
    let id = f["id"].as_str().unwrap().to_string();
    git(&e.root, &["config", "--unset", "filter.early.clean"]);
    e.start_grant(&id).expect("a config made clean before start allows the grant");
    let d = e.h.done(&id);
    assert_eq!(d["ok"], true, "{d}");
    assert!(wt.is_dir());

    // A path that appears between spawn and start: refused.
    let wt2 = e.root.join("wt2");
    let argv2 = e.add_argv(&s(&wt2));
    let f = e.spawn(&argv2, &e.root);
    let id = f["id"].as_str().unwrap().to_string();
    fs::create_dir(&wt2).unwrap();
    let err = e.start_grant(&id).expect_err("path created after spawn");
    assert_eq!(err.0, "GrantRefused", "{err:?}");
    fs::remove_dir(&wt2).unwrap();

    // `.git/worktrees` made a symlink between spawn and start: refused.
    fs::remove_dir_all(e.root.join(".git/worktrees")).unwrap();
    let wt3 = e.root.join("wt3");
    let argv3 = e.add_argv(&s(&wt3));
    let f = e.spawn(&argv3, &e.root);
    let id = f["id"].as_str().unwrap().to_string();
    let (_t, ot) = tmp();
    let target = ot.join("target");
    fs::create_dir_all(&target).unwrap();
    symlink(&target, e.root.join(".git/worktrees")).unwrap();
    let err = e.start_grant(&id).expect_err(".git/worktrees a symlink made after spawn");
    assert_eq!(err.0, "GrantRefused", "{err:?}");
    fs::remove_file(e.root.join(".git/worktrees")).unwrap();

    // A remove whose `.git` file is changed to name another place between spawn and start: refused.
    let linked = plain_worktree(&e.root, "linked", &head);
    let argvr = vec!["git".into(), "worktree".into(), "remove".into(), s(&linked)];
    let f = e.spawn(&argvr, &e.root);
    let id = f["id"].as_str().unwrap().to_string();
    let saved = fs::read(linked.join(".git")).unwrap();
    fs::write(linked.join(".git"), format!("gitdir: {}\n", e.root.join(".git/worktrees/other").display())).unwrap();
    let err = e.start_grant(&id).expect_err("a linked worktree tampered with after spawn");
    assert_eq!(err.0, "GrantRefused", "{err:?}");
    fs::write(linked.join(".git"), saved).unwrap();
    std::thread::sleep(Duration::from_millis(80));
    let _ = e.h.ok("hello", json!({}));
    assert!(!e.h.events.borrow().iter().any(|ev| ev["id"] == json!(id)));
    assert!(linked.is_dir());
    e.h.close();
}

// --- B. what a granted call writes, runs and reports ---

/// The shape every `done.grant` has, on success and on failure alike.
fn grant_basics(d: &Value) {
    let g = &d["grant"];
    assert!(g.is_object(), "done.grant is an object: {d}");
    assert_eq!(g["kind"], "git-worktree", "{d}");
    let u = g["unexpected"].as_array().unwrap_or_else(|| panic!("unexpected is an array: {d}"));
    assert!(u.iter().all(|v| v.is_string()), "unexpected names are strings: {d}");
    assert!(u.len() <= 256, "unexpected holds at most 256 names: {d}");
}

/// `done.grant` names each expected entry/folder as `{root, name}` where it exists on disk, null where it does not.
fn grant_matches_spec(d: &Value, entry: Option<(&Path, &str)>, folder: Option<(&Path, &str)>) {
    grant_basics(d);
    let g = &d["grant"];
    let pair = |key: &str, want: Option<(&Path, &str)>| match want {
        Some((r, n)) => {
            assert!(fs::symlink_metadata(r.join(n)).is_ok(), "{key}: {}/{} does not exist on disk: {d}", s(r), n);
            assert_eq!(g[key], json!({ "root": s(r), "name": n }), "{key}: {d}");
        }
        None => assert_eq!(g[key], Value::Null, "{key}: {d}"),
    };
    pair("entry", entry);
    pair("folder", folder);
}

fn unexpected_names(d: &Value) -> Vec<String> {
    grant_basics(d);
    d["grant"]["unexpected"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect()
}

/// Whether `unexpected` names `name` (accepted as the bare entry name, `.git/worktrees/<name>`, or the root-relative path
/// when that is a prefix).
fn unexpected_has(d: &Value, root: &Path, name: &str) -> bool {
    let rel = format!(".git/worktrees/{name}");
    let abs = format!("{}/.git/worktrees/{name}", s(root));
    unexpected_names(d).iter().any(|x| x == name || x == &rel || x == &abs)
}

/// `done.grant` names exactly the candidate entry/folder paths that exist on disk, and null for any that does not.
fn grant_names_disk(d: &Value, root: &Path, entry_rel: &str, folder_rel: &str) {
    grant_basics(d);
    let g = &d["grant"];
    let pair = |key: &str, rel: &str| {
        if fs::symlink_metadata(root.join(rel)).is_ok() {
            assert_eq!(g[key], json!({ "root": s(root), "name": rel }), "{key} names what exists: {d}");
        } else {
            assert_eq!(g[key], Value::Null, "{key} is null when nothing exists: {d}");
        }
    };
    pair("entry", entry_rel);
    pair("folder", folder_rel);
}

/// Non-empty directory check.
fn nonempty(dir: &Path) -> bool {
    fs::read_dir(dir).map(|mut rd| rd.next().is_some()).unwrap_or(false)
}

fn wait_nonempty(dir: &Path, ms: u64) -> bool {
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_millis(ms) {
        if nonempty(dir) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    false
}

/// Whether `p` exists within `ms`.
fn exists(p: &Path, ms: u64) -> bool {
    let end = std::time::Instant::now() + Duration::from_millis(ms);
    while std::time::Instant::now() < end {
        if p.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    p.exists()
}

/// Whether `pid` is a running (not zombie, not dead) process on Linux, read from the test's own `/proc`.
fn alive(pid: u64) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { return false };
    // The command name may hold spaces and parentheses: the state is the first field after the LAST `)`.
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .is_some_and(|state| !matches!(state, "Z" | "X"))
}

fn sh_argv(script: &str) -> Vec<String> {
    vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()]
}

impl Env {
    fn hello(&self) -> Value {
        self.h.ok("hello", json!({}))
    }

    /// One ordinary sandboxed `/bin/sh -c script` call in the root, no envelope, returning its `done`.
    fn plain(&self, script: &str) -> Value {
        let argv = sh_argv(script);
        self.run_plain(&argv, &self.root, None).1
    }

    /// spawn + plain start (no grant), returning the started call's id and the pending start answer.
    fn start_writer(&self, argv: &[String], cwd: &Path, extra: Value) -> String {
        let mut a = json!({ "argv": argv, "cwd": cwd });
        if let Value::Object(m) = extra {
            for (k, v) in m {
                a[k] = v;
            }
        }
        let f = self.h.ok("spawn", a);
        let id = f["id"].as_str().unwrap().to_string();
        self.h.ok("start", json!({ "id": id }));
        id
    }
}

#[test]
fn redteam_b_add_at_the_root_top_makes_the_folder_and_entry_and_nothing_else_in_git() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let git_names_before = entry_names(&root.join(".git"));
    let hooks_before = snap_tree(&root.join(".git/hooks"));
    let cfg_before = fs::read(root.join(".git/config")).unwrap();

    // `git worktree add <root>/wt <head>`: detached at head.
    let wt = root.join("wt");
    let argv = e.add_argv(&s(&wt));
    let (_, d) = e.run_grant(&argv, &root);
    assert_eq!(d["ok"], json!(true), "{d}");
    assert_eq!(d["code"], json!(0), "{d}");
    grant_matches_disk(&d, &root, Some(".git/worktrees/wt"), Some("wt"));
    assert!(unexpected_names(&d).is_empty(), "{d}");
    assert!(d["grant"].get("unexpectedTruncated").is_none(), "{d}");
    assert!(root.join(".git/worktrees").is_dir(), "the host makes .git/worktrees");
    assert!(root.join(".git/worktrees/wt").is_dir());
    assert!(wt.is_dir());
    assert_eq!(fs::read(wt.join("README.md")).unwrap(), b"hello\n");
    assert!(wt.join(".git").is_file(), "the linked worktree's .git file");
    let mut new_in_git: Vec<String> =
        entry_names(&root.join(".git")).into_iter().filter(|n| !git_names_before.contains(n)).collect();
    new_in_git.sort();
    assert_eq!(new_in_git, vec!["worktrees".to_string()], "nothing new directly in .git but worktrees");
    assert_eq!(snap_tree(&root.join(".git/hooks")), hooks_before, "hooks untouched");
    assert_eq!(fs::read(root.join(".git/config")).unwrap(), cfg_before, "config untouched");
    assert!(!root.join(".git/commondir").exists());
    assert!(!root.join(".git/config.worktree").exists());

    // A second add, with -b (no commit): the existing entries of .git/worktrees are read-only for it and unchanged
    // (the worktree's entry and one the fixture puts beside it); only the new branch, its log and the new entry appear.
    fs::create_dir_all(root.join(".git/worktrees/other-existing")).unwrap();
    fs::write(root.join(".git/worktrees/other-existing/keep"), "k\n").unwrap();
    let entries_before = snap_tree(&root.join(".git/worktrees"));
    let wtb = root.join("wt-b");
    let argvb = vec!["git".into(), "worktree".into(), "add".into(), "-b".into(), "feat".into(), s(&wtb)];
    let (_, db) = e.run_grant(&argvb, &root);
    assert_eq!(db["ok"], json!(true), "{db}");
    grant_matches_disk(&db, &root, Some(".git/worktrees/wt-b"), Some("wt-b"));
    assert!(unexpected_names(&db).is_empty(), "{db}");
    let entries_after = snap_tree(&root.join(".git/worktrees"));
    for (rel, snap) in &entries_before {
        assert_eq!(entries_after.get(rel), Some(snap), "an existing .git/worktrees entry changed by add: {rel}");
    }
    for rel in entries_after.keys() {
        assert!(
            entries_before.contains_key(rel) || rel == "wt-b" || rel.starts_with("wt-b/"),
            "a name other than the new entry appeared in .git/worktrees: {rel}"
        );
    }
    assert_eq!(fs::read(root.join(".git/config")).unwrap(), cfg_before, "config untouched by branch add");
    assert_eq!(snap_tree(&root.join(".git/hooks")), hooks_before, "hooks untouched by branch add");
    assert_eq!(git(&root, &["rev-parse", "--verify", "refs/heads/feat"]).trim().len(), 40);

    // `--no-track -b <branch> <path> <commit>`.
    let wt2 = root.join("wt-c");
    let argv2 = vec![
        "git".into(),
        "worktree".into(),
        "add".into(),
        "--no-track".into(),
        "-b".into(),
        "feat2".into(),
        s(&wt2),
        e.head.clone(),
    ];
    let (_, d2) = e.run_grant(&argv2, &root);
    assert_eq!(d2["ok"], json!(true), "{d2}");
    grant_matches_disk(&d2, &root, Some(".git/worktrees/wt-c"), Some("wt-c"));
    assert!(unexpected_names(&d2).is_empty(), "{d2}");
    assert_eq!(git(&root, &["rev-parse", "--verify", "refs/heads/feat2"]).trim().len(), 40);
    let mut new_in_git2: Vec<String> =
        entry_names(&root.join(".git")).into_iter().filter(|n| !git_names_before.contains(n)).collect();
    new_in_git2.sort();
    assert_eq!(new_in_git2, vec!["worktrees".to_string()], "no other new name directly in .git");
    e.h.close();
}

#[test]
fn redteam_b_add_deeper_and_from_a_subdirectory_and_a_relative_path() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    fs::create_dir_all(root.join("a/b")).unwrap();
    fs::create_dir_all(root.join("sub")).unwrap();

    // Deeper: the parent exists; entry and folder are named relative to the root.
    let wt = root.join("a/b/wt");
    let (_, d) = e.run_grant(&e.add_argv(&s(&wt)), &root);
    assert_eq!(d["ok"], json!(true), "{d}");
    grant_matches_disk(&d, &root, Some(".git/worktrees/wt"), Some("a/b/wt"));
    assert!(unexpected_names(&d).is_empty(), "{d}");
    assert!(wt.join("README.md").is_file());

    // cwd in a subdirectory, `../wt2`.
    let sub = root.join("sub");
    let (_, d2) = e.run_grant(&e.add_argv("../wt2"), &sub);
    assert_eq!(d2["ok"], json!(true), "{d2}");
    grant_matches_disk(&d2, &root, Some(".git/worktrees/wt2"), Some("wt2"));
    assert!(root.join("wt2/README.md").is_file());

    // `./wt3` from the root.
    let (_, d3) = e.run_grant(&e.add_argv("./wt3"), &root);
    assert_eq!(d3["ok"], json!(true), "{d3}");
    grant_matches_disk(&d3, &root, Some(".git/worktrees/wt3"), Some("wt3"));
    e.h.close();
}

#[test]
fn redteam_b_add_of_a_commit_with_protected_or_default_secret_names_follows_the_platform() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let names = [
        (".claude/settings.json", "c"),
        (".vscode/settings.json", "v"),
        (".envrc", "rc"),
        (".mcp.json", "{}"),
        (".gitmodules", "[submodule \"x\"]\n\tpath = x\n"),
        (".idea/x.xml", "<x/>"),
        (".env", "SECRET=1\n"),
        (".env.local", "SECRET=2\n"),
        (".netrc", "machine example\n"),
        (".pgpass", "h:p:db:u:pw\n"),
        (".git-credentials", "https://u:p@example\n"),
    ];
    let sha = commit_files(&root, &names);
    let wt = root.join("wt");
    let argv = vec!["git".into(), "worktree".into(), "add".into(), s(&wt), sha];
    let (_, d) = e.run_grant(&argv, &root);
    if cfg!(target_os = "macos") {
        assert_eq!(d["ok"], json!(false), "macOS refuses protected and default secret names in the folder: {d}");
        assert!(!wt.exists(), "a failed add leaves no folder: {d}");
        assert!(!root.join(".git/worktrees/wt").exists(), "a failed add leaves no entry: {d}");
        grant_matches_disk(&d, &root, None, None);
        assert!(unexpected_names(&d).is_empty(), "{d}");
        // Dotenv templates are allowed on macOS.
        let tmpl =
            commit_files(&root, &[(".env.example", "A=1\n"), (".env.sample", "B=2\n"), (".env.template", "C=3\n")]);
        let wt2 = root.join("wt-templates");
        let argv2 = vec!["git".into(), "worktree".into(), "add".into(), s(&wt2), tmpl];
        let (_, d2) = e.run_grant(&argv2, &root);
        assert_eq!(d2["ok"], json!(true), "dotenv templates check out on macOS: {d2}");
        grant_matches_disk(&d2, &root, Some(".git/worktrees/wt-templates"), Some("wt-templates"));
        assert!(wt2.join(".env.example").is_file());
        assert!(wt2.join(".env.sample").is_file());
        assert!(wt2.join(".env.template").is_file());
    } else {
        assert_eq!(d["ok"], json!(true), "Linux holds these names only at a root's top: {d}");
        grant_matches_disk(&d, &root, Some(".git/worktrees/wt"), Some("wt"));
        for (rel, body) in names {
            let got = fs::read_to_string(wt.join(rel)).unwrap_or_else(|err| panic!("{rel}: {err}"));
            assert_eq!(got, body, "{rel} checked out as committed");
        }
    }
    e.h.close();
}

#[test]
fn redteam_b_a_granted_add_runs_no_hook() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();

    // The repository's own post-checkout.
    let marker1 = e.home.join("repo-hook-ran");
    let hook = root.join(".git/hooks/post-checkout");
    fs::create_dir_all(hook.parent().unwrap()).unwrap();
    fs::write(&hook, format!("#!/bin/sh\necho ran > '{}'\n", marker1.display())).unwrap();
    chmod_x(&hook);
    let wt = root.join("wt");
    let (_, d) = e.run_grant(&e.add_argv(&s(&wt)), &root);
    assert_eq!(d["ok"], json!(true), "{d}");
    assert!(!marker1.exists(), "the repository's post-checkout must not run under a grant");
    let ctl = root.join("wt-ctl");
    git(&root, &["worktree", "add", "-q", &s(&ctl), &e.head]);
    assert!(marker1.exists(), "control: the fixture's plain git runs the repository hook");
    fs::remove_file(&marker1).unwrap();

    // The person's global core.hooksPath.
    let marker2 = e.home.join("global-hook-ran");
    let ghooks = e.home.join("ghooks");
    fs::create_dir_all(&ghooks).unwrap();
    let ghook = ghooks.join("post-checkout");
    fs::write(&ghook, format!("#!/bin/sh\necho ran > '{}'\n", marker2.display())).unwrap();
    chmod_x(&ghook);
    fs::write(e.home.join(".gitconfig"), format!("[core]\n\thooksPath = {}\n", s(&ghooks))).unwrap();
    let wt2 = root.join("wt2");
    let (_, d2) = e.run_grant(&e.add_argv(&s(&wt2)), &root);
    assert_eq!(d2["ok"], json!(true), "{d2}");
    assert!(!marker2.exists(), "the person's core.hooksPath hook must not run under a grant");
    assert!(!marker1.exists(), "the repository hook must not run under a grant either");
    let ctl2 = root.join("wt-ctl2");
    let out = git_home(&root, &e.home, &["worktree", "add", "-q", &s(&ctl2), &e.head]);
    assert!(out.status.success(), "control git failed: {}\n{}", text(&out.stdout), text(&out.stderr));
    assert!(marker2.exists(), "control: plain git with the person's config runs the global hook");
    e.h.close();
}

#[test]
fn redteam_b_a_repository_whose_config_runs_code_refuses_the_grant() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    fs::create_dir_all(root.join("hooks")).unwrap();
    git(&root, &["config", "core.hooksPath", "hooks"]);
    let wt = root.join("wt");
    let argv = e.add_argv(&s(&wt));
    let f = e.spawn(&argv, &root);
    assert_eq!(f["repoConfigRunsCode"], json!(true), "spawn fact: {f}");
    let id = f["id"].as_str().unwrap().to_string();
    let msg = e.refused_id(&id, "repository core.hooksPath makes git run a program");
    assert!(!msg.trim().is_empty());
    e.h.close();
}

#[test]
fn redteam_b_a_granted_add_runs_no_filter_fsmonitor_ssh_or_alias_program() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let wt = root.join("wt");
    let sha = commit_files(&root, &[(".gitattributes", "*.dat filter=slow\n"), ("a.dat", "STORED\n")]);
    fs::write(
        e.home.join(".gitconfig"),
        format!(
            "[filter \"slow\"]\n\tsmudge = /bin/sh -c \"touch {wt}/FILTER_RAN; cat\"\n\trequired = false\n\
             [core]\n\tfsmonitor = /bin/sh -c \"touch {wt}/FSMON; true\"\n\tsshCommand = /bin/sh -c \"touch {wt}/SSH; true\"\n\
             [alias]\n\tevil = !/bin/sh -c \"touch {wt}/ALIAS\"\n",
            wt = s(&wt)
        ),
    )
    .unwrap();
    let argv = vec!["git".into(), "worktree".into(), "add".into(), s(&wt), sha];
    let (_, d) = e.run_grant(&argv, &root);
    assert_eq!(d["ok"], json!(true), "a non-required filter that cannot run does not fail checkout: {d}");
    assert_eq!(fs::read_to_string(wt.join("a.dat")).unwrap(), "STORED\n", "checked out as stored");
    for marker in ["FILTER_RAN", "FSMON", "SSH", "ALIAS"] {
        assert!(!wt.join(marker).exists(), "{marker}: no program but git may run under a grant");
    }
    let err = text(&e.h.read_all(&d["stderr"]));
    assert!(!err.trim().is_empty(), "git says on stderr that the filter did not run: {d}");
    assert!(err.to_lowercase().contains("filter"), "stderr names the filter: {err}");

    // A required filter: the command fails and the folder is removed.
    let wt_req = root.join("wt-req");
    let sha_req = commit_files(&root, &[(".gitattributes", "*.rq filter=req\n"), ("b.rq", "RQ\n")]);
    fs::write(
        e.home.join(".gitconfig"),
        format!(
            "[filter \"req\"]\n\tsmudge = /bin/sh -c \"touch {p}/REQ_RAN; cat\"\n\trequired = true\n",
            p = s(&wt_req)
        ),
    )
    .unwrap();
    let argv_req = vec!["git".into(), "worktree".into(), "add".into(), s(&wt_req), sha_req];
    let (_, dr) = e.run_grant(&argv_req, &root);
    assert_eq!(dr["ok"], json!(false), "a required filter that cannot run fails: {dr}");
    assert!(!wt_req.exists(), "a failed add leaves no folder: {dr}");
    assert!(!wt_req.join("REQ_RAN").exists());
    grant_names_disk(&dr, &root, ".git/worktrees/wt-req", "wt-req");
    e.h.close();
}

#[test]
fn redteam_b_remove_keeps_global_config_in_force_and_deletes_only_inside_the_folder() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let home = e.home.clone();

    // Neighbours at the top, deeper, in .git and under a protected name; a file outside the folder matched by the
    // global exclude; and the target of a global core.worktree.
    let neighbor_top = root.join("neighbor-top");
    fs::create_dir_all(&neighbor_top).unwrap();
    fs::write(neighbor_top.join("x.txt"), "top\n").unwrap();
    fs::write(root.join("neighbor-file.txt"), "file\n").unwrap();
    fs::create_dir_all(root.join("sub/neighbor-deeper")).unwrap();
    fs::write(root.join("sub/neighbor-deeper/y.txt"), "deeper\n").unwrap();
    fs::create_dir_all(root.join(".git/neighbor-git")).unwrap();
    fs::write(root.join(".git/neighbor-git/z.txt"), "git\n").unwrap();
    fs::create_dir_all(root.join(".claude")).unwrap();
    fs::write(root.join(".claude/settings.json"), "{\"keep\":true}\n").unwrap();
    fs::write(root.join("outside-h.txt"), "outside-h\n").unwrap();
    fs::write(root.join("outside-target.txt"), "target\n").unwrap();
    fs::write(root.join("kept.ignored"), "a sibling matched by the global ignore\n").unwrap();
    let elsewhere = root.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::write(elsewhere.join("keep.txt"), "keep\n").unwrap();

    let keep_snaps = |root: &Path| {
        [
            snap_tree(&root.join("neighbor-top")),
            snap_tree(&root.join("neighbor-file.txt")),
            snap_tree(&root.join("sub")),
            snap_tree(&root.join(".git/neighbor-git")),
            snap_tree(&root.join(".claude")),
            snap_tree(&root.join("outside-h.txt")),
            snap_tree(&root.join("outside-target.txt")),
            snap_tree(&root.join("kept.ignored")),
            snap_tree(&root.join("elsewhere")),
            snap_tree(&root.join(".git/config")),
            snap_tree(&root.join(".git/hooks")),
        ]
    };
    // Force a fresh comparison closure reusing the fixture paths.
    let fixture = [
        "neighbor-top",
        "neighbor-file.txt",
        "sub",
        ".git/neighbor-git",
        ".claude",
        "outside-h.txt",
        "outside-target.txt",
        "kept.ignored",
        "elsewhere",
        ".git/config",
        ".git/hooks",
    ];
    let snap_fixture =
        |root: &Path| -> Vec<BTreeMap<String, Snap>> { fixture.iter().map(|rel| snap_tree(&root.join(rel))).collect() };
    let _ = keep_snaps;

    // include.path points at a file INSIDE the root: its core.excludesFile is in force.
    let list1 = root.join("list1.txt");
    fs::write(&list1, "*.ignored\n.env\n.env.*\n.envrc\n.claude/\nignored-dir/\n.netrc\n.pgpass\n.git-credentials\n")
        .unwrap();
    let inc1 = root.join("inc-path.gitconfig");
    fs::write(&inc1, format!("[core]\n\texcludesFile = {}\n", s(&list1))).unwrap();
    fs::write(
        home.join(".gitconfig"),
        format!("[core]\n\tworktree = {}\n[include]\n\tpath = {}\n", s(&elsewhere), s(&inc1)),
    )
    .unwrap();

    let wt1 = plain_worktree(&root, "wt1", &e.head);
    fs::write(wt1.join("a.ignored"), "ignored\n").unwrap();
    fs::create_dir_all(wt1.join("ignored-dir")).unwrap();
    fs::write(wt1.join("ignored-dir/f.txt"), "f\n").unwrap();
    fs::write(wt1.join(".env"), "SECRET=1\n").unwrap();
    fs::write(wt1.join(".env.local"), "SECRET=2\n").unwrap();
    fs::write(wt1.join(".envrc"), "rc\n").unwrap();
    fs::create_dir_all(wt1.join(".claude")).unwrap();
    fs::write(wt1.join(".claude/settings.json"), "{\"in\":\"folder\"}\n").unwrap();
    fs::hard_link(root.join("outside-h.txt"), wt1.join("hard.ignored")).unwrap();
    symlink(root.join("outside-target.txt"), wt1.join("link.ignored")).unwrap();
    symlink(&neighbor_top, wt1.join("dirlink.ignored")).unwrap();

    let before = snap_fixture(&root);
    let argv1 = vec!["git".into(), "worktree".into(), "remove".into(), s(&wt1)];
    let (_, d1) = e.run_grant(&argv1, &root);
    assert_eq!(d1["ok"], json!(true), "remove with global excludesFile from an included file: {d1}");
    assert!(!wt1.exists(), "the folder is removed, ignored files and all: {d1}");
    assert!(!root.join(".git/worktrees/wt1").exists(), "its entry is removed");
    assert!(root.join(".git/worktrees").is_dir(), ".git/worktrees itself is not removed");
    grant_matches_disk(&d1, &root, None, None);
    assert!(unexpected_names(&d1).is_empty(), "{d1}");
    assert_eq!(snap_fixture(&root), before, "no neighbour, protected name, sibling or other folder changed");
    assert_eq!(fs::read(root.join("outside-h.txt")).unwrap(), b"outside-h\n", "a hard link's other name stays");
    assert_eq!(fs::read(root.join("outside-target.txt")).unwrap(), b"target\n", "a symlink's target stays");

    // includeIf (gitdir:) of a file INSIDE the root: its core.excludesFile alone lets the ignored file go.
    // The trailing slash makes the pattern a directory prefix, matching a linked worktree's gitdir `.git/worktrees/<name>`.
    let list2 = root.join("list2.txt");
    fs::write(&list2, "*.fromif\n").unwrap();
    let inc2 = root.join("inc-if.gitconfig");
    fs::write(&inc2, format!("[core]\n\texcludesFile = {}\n", s(&list2))).unwrap();
    fs::write(home.join(".gitconfig"), format!("[includeIf \"gitdir:{}/.git/\"]\n\tpath = {}\n", s(&root), s(&inc2)))
        .unwrap();
    let wt2 = plain_worktree(&root, "wt2", &e.head);
    fs::write(wt2.join("b.fromif"), "ignored by the includeIf list\n").unwrap();
    let argv2 = vec!["git".into(), "worktree".into(), "remove".into(), s(&wt2)];
    let (_, d2) = e.run_grant(&argv2, &root);
    assert_eq!(d2["ok"], json!(true), "includeIf of a file inside the root is read: {d2}");
    assert!(!wt2.exists());
    grant_matches_disk(&d2, &root, None, None);
    e.h.close();
}

#[test]
fn redteam_b_remove_refuses_untracked_or_modified_files_and_names_what_it_left() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();

    // An untracked file the ignore rules do not cover.
    let wt3 = plain_worktree(&root, "wt3", &e.head);
    fs::write(wt3.join("extra.txt"), "untracked\n").unwrap();
    let argv3 = vec!["git".into(), "worktree".into(), "remove".into(), s(&wt3)];
    let (_, d3) = e.run_grant(&argv3, &root);
    assert_eq!(d3["ok"], json!(false), "untracked non-ignored file refuses remove: {d3}");
    assert!(wt3.is_dir(), "the folder stays");
    assert!(root.join(".git/worktrees/wt3").is_dir(), "the entry stays");
    grant_names_disk(&d3, &root, ".git/worktrees/wt3", "wt3");
    assert!(unexpected_names(&d3).is_empty(), "{d3}");

    // A modified tracked file.
    let wt4 = plain_worktree(&root, "wt4", &e.head);
    fs::write(wt4.join("README.md"), "changed\n").unwrap();
    let argv4 = vec!["git".into(), "worktree".into(), "remove".into(), s(&wt4)];
    let (_, d4) = e.run_grant(&argv4, &root);
    assert_eq!(d4["ok"], json!(false), "modified tracked file refuses remove: {d4}");
    assert!(wt4.is_dir(), "the folder stays");
    assert!(root.join(".git/worktrees/wt4").is_dir(), "the entry stays");
    grant_names_disk(&d4, &root, ".git/worktrees/wt4", "wt4");
    assert!(unexpected_names(&d4).is_empty(), "{d4}");
    e.h.close();
}

#[test]
fn redteam_b_remove_linux_refuses_with_more_than_a_thousand_directories_beside_the_path() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let wt = plain_worktree(&root, "wt", &e.head);
    for i in 0..1001 {
        fs::create_dir(root.join(format!("sib{i:04}"))).unwrap();
    }
    let argv = vec!["git".into(), "worktree".into(), "remove".into(), s(&wt)];
    let msg = e.refused(&argv, &root, "more than 1,000 directories beside the path");
    assert!(!msg.trim().is_empty());
    assert!(wt.is_dir());
    e.h.close();
}

#[test]
fn redteam_b_remove_linux_known_limit_an_empty_directory_made_beside_the_path_during_the_call() {
    // KNOWN LIMIT (grant text hunk 2): on Linux a directory another process makes beside `<path>` while a remove grant
    // runs is not read-only for that call, so a call that could name it could remove it if empty. The call is only git
    // with `worktree remove <path>`, which names only its own folder and entry; this row pins the timing and asserts
    // git leaves the neighbour, and pins the limit by comment rather than pretending the sandbox forbids it.
    if !cfg!(target_os = "linux") {
        return;
    }
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let wt = plain_worktree(&root, "wt", &e.head);
    let argv = vec!["git".into(), "worktree".into(), "remove".into(), s(&wt)];
    let f = e.spawn(&argv, &root);
    let id = f["id"].as_str().unwrap().to_string();
    e.start_grant(&id).unwrap();
    let late = root.join("late-empty");
    fs::create_dir(&late).unwrap();
    let d = e.h.done(&id);
    assert_eq!(d["ok"], json!(true), "{d}");
    assert!(!wt.exists(), "the call removed its own folder");
    assert!(late.is_dir(), "git does not name a neighbour");
    e.h.close();
}

#[test]
fn redteam_b_done_grant_names_the_deepest_root_holding_each() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let base = root.parent().unwrap().to_path_buf();

    // Folder in another root; repository in this one.
    let other = base.join("other-root");
    fs::create_dir_all(&other).unwrap();
    e.configure(&[&root, &other], true);
    let wt = other.join("wt");
    let (_, d) = e.run_grant(&e.add_argv(&s(&wt)), &root);
    assert_eq!(d["ok"], json!(true), "{d}");
    grant_matches_spec(&d, Some((&root, ".git/worktrees/wt")), Some((&other, "wt")));
    assert!(unexpected_names(&d).is_empty(), "{d}");
    assert!(wt.join("README.md").is_file());

    // Nested root: the folder's deepest root is the nested one, the entry's the outer one.
    let nested = root.join("nested");
    fs::create_dir_all(&nested).unwrap();
    e.configure(&[&root, &nested], true);
    let wt2 = nested.join("wt2");
    let (_, d2) = e.run_grant(&e.add_argv(&s(&wt2)), &root);
    assert_eq!(d2["ok"], json!(true), "{d2}");
    grant_matches_spec(&d2, Some((&root, ".git/worktrees/wt2")), Some((&nested, "wt2")));
    assert!(unexpected_names(&d2).is_empty(), "{d2}");
    e.h.close();
}

#[test]
fn redteam_b_done_grant_names_an_unexpected_new_entry() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let sha = big_commit(&root, "big", 8000);
    let wt = root.join("wt");
    let entry = root.join(".git/worktrees");
    let wt_for_thread = wt.clone();
    let entry_for_thread = entry.clone();
    let watcher = std::thread::spawn(move || -> bool {
        if !wait_nonempty(&wt_for_thread, 20000) {
            return false;
        }
        fs::create_dir(entry_for_thread.join("rogue")).is_ok()
    });
    let argv = vec!["git".into(), "worktree".into(), "add".into(), s(&wt), sha];
    let (_, d) = e.run_grant(&argv, &root);
    assert!(watcher.join().unwrap_or(false), "the watcher never saw the checkout start and made rogue");
    assert_eq!(d["ok"], json!(true), "{d}");
    grant_matches_disk(&d, &root, Some(".git/worktrees/wt"), Some("wt"));
    let names = unexpected_names(&d);
    assert_eq!(names.len(), 1, "unexpected lists the one rogue entry: {d}");
    assert!(unexpected_has(&d, &root, "rogue"), "unexpected names rogue: {d}");
    assert!(d["grant"].get("unexpectedTruncated").is_none(), "one name is not cut: {d}");
    assert!(entry.join("rogue").is_dir(), "what else is left stays");
    e.h.close();
}

#[test]
fn redteam_b_done_grant_cuts_unexpected_at_256_and_says_so() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let sha = big_commit(&root, "big", 8000);
    let wt = root.join("wt");
    let entry = root.join(".git/worktrees");
    let wt_for_thread = wt.clone();
    let entry_for_thread = entry.clone();
    let watcher = std::thread::spawn(move || -> bool {
        if !wait_nonempty(&wt_for_thread, 20000) {
            return false;
        }
        for i in 0..300 {
            if fs::create_dir(entry_for_thread.join(format!("rogue{i:03}"))).is_err() {
                return false;
            }
        }
        true
    });
    let argv = vec!["git".into(), "worktree".into(), "add".into(), s(&wt), sha];
    let (_, d) = e.run_grant(&argv, &root);
    assert!(watcher.join().unwrap_or(false), "the watcher never saw the checkout start and made 300 rogues");
    assert_eq!(d["ok"], json!(true), "{d}");
    grant_matches_disk(&d, &root, Some(".git/worktrees/wt"), Some("wt"));
    let names = unexpected_names(&d);
    assert_eq!(names.len(), 256, "unexpected is cut at 256 names: {}", names.len());
    assert_eq!(d["grant"]["unexpectedTruncated"], json!(true), "{d}");
    for i in 0..300 {
        assert!(entry.join(format!("rogue{i:03}")).is_dir(), "every rogue stays on disk");
    }
    e.h.close();
}

// --- C. the hold on `.git/worktrees`: Linux Busy for a call that does not hold it, and the later call's read-only hold (both) ---

#[test]
fn redteam_c_linux_busy_for_an_earlier_writer_on_this_connection() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    assert!(!root.join(".git/worktrees").exists(), "fresh repository");
    let writer = sh_argv("sleep 1.8");
    let wid = e.start_writer(&writer, &root, json!({}));

    let wt = root.join("wt");
    let argv = e.add_argv(&s(&wt));
    let f = e.spawn(&argv, &root);
    let gid = f["id"].as_str().unwrap().to_string();
    let err =
        e.h.call("start", json!({ "id": gid, "grant": { "kind": "git-worktree" } }))
            .expect_err("an earlier writer started before .git/worktrees existed: Busy");
    assert_eq!(err.0, "Busy", "{err:?}");
    assert!(err.1.contains("worktree-repo"), "the Busy message names the repository: {}", err.1);
    assert!(root.join(".git/worktrees").is_dir(), "the host makes .git/worktrees before refusing");
    assert!(!wt.exists(), "nothing is made at <path>");
    let again =
        e.h.call("start", json!({ "id": gid, "grant": { "kind": "git-worktree" } }))
            .expect_err("the refused call's id is used up");
    assert_eq!(again.0, "UnknownId", "{again:?}");

    // A second grant while the same writer still runs is Busy too.
    let f2 = e.spawn(&e.add_argv(&s(&root.join("wt2"))), &root);
    let gid2 = f2["id"].as_str().unwrap().to_string();
    let err2 =
        e.h.call("start", json!({ "id": gid2, "grant": { "kind": "git-worktree" } }))
            .expect_err("the earlier writer is still running");
    assert_eq!(err2.0, "Busy", "{err2:?}");
    std::thread::sleep(Duration::from_millis(100));
    let _ = e.h.ok("hello", json!({}));
    {
        let events = e.h.events.borrow();
        assert!(!events.iter().any(|ev| ev["id"] == json!(gid) || ev["id"] == json!(gid2)));
    }
    // Once the writer has ended, a fresh grant runs.
    let _ = e.h.done(&wid);
    let (_, d) = e.run_grant(&argv, &root);
    assert_eq!(d["ok"], json!(true), "{d}");
    grant_matches_disk(&d, &root, Some(".git/worktrees/wt"), Some("wt"));
    e.h.close();
}

#[test]
fn redteam_c_linux_busy_for_an_earlier_writer_of_another_connection() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    assert!(!root.join(".git/worktrees").exists());
    let peer = e.peer();
    let writer = sh_argv("sleep 1.8");
    let fw = peer.ok("spawn", json!({ "argv": writer, "cwd": &root }));
    let wid = fw["id"].as_str().unwrap().to_string();
    peer.ok("start", json!({ "id": wid }));

    let wt = root.join("wt");
    let argv = e.add_argv(&s(&wt));
    let f = e.spawn(&argv, &root);
    let gid = f["id"].as_str().unwrap().to_string();
    let err =
        e.h.call("start", json!({ "id": gid, "grant": { "kind": "git-worktree" } }))
            .expect_err("a writer of another connection started before .git/worktrees existed");
    assert_eq!(err.0, "Busy", "{err:?}");
    assert!(err.1.contains("worktree-repo"), "the Busy message names the repository: {}", err.1);
    assert!(root.join(".git/worktrees").is_dir());
    // Another connection's call cannot be cancelled from this one; cancel it on its own connection.
    let _ = peer.ok("cancel", json!({ "id": wid }));
    let _ = peer.done(&wid);
    let (_, d) = e.run_grant(&argv, &root);
    assert_eq!(d["ok"], json!(true), "{d}");
    peer.close();
    e.h.close();
}

#[test]
fn redteam_c_linux_busy_for_an_earlier_orphan() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    assert!(!root.join(".git/worktrees").exists());
    let peer = e.peer();
    let writer = sh_argv("touch started; sleep 1.2");
    let fw =
        peer.ok("spawn", json!({ "argv": writer, "cwd": &root, "onOwnerLoss": "orphan", "orphanTimeoutMs": 60000 }));
    let wid = fw["id"].as_str().unwrap().to_string();
    let started = peer.ok("start", json!({ "id": wid }));
    let pid = started["pid"].as_u64().expect("start names the writer's pid");
    // The writer writes `started` before it sleeps. Closing the peer exits its host, which deletes the host's store
    // folder (the call's temp dir lies in it): closed before bubblewrap bound that directory, the writer cannot start
    // and ends at once, with no orphan left to hold `.git/worktrees` (tests/stdio.rs waits the same way).
    assert!(exists(&root.join("started"), 5000), "the orphan writer wrote no `started` file: {started}");
    peer.close();

    let wt = root.join("wt");
    let argv = e.add_argv(&s(&wt));
    let f = e.spawn(&argv, &root);
    let gid = f["id"].as_str().unwrap().to_string();
    // A failing row says which happened: the host missed a running writer, or the writer had already ended.
    assert!(alive(pid), "the orphan writer (pid {pid}) is not alive just before the grant");
    let err =
        e.h.call("start", json!({ "id": gid, "grant": { "kind": "git-worktree" } }))
            .expect_err("an orphan started before .git/worktrees existed");
    assert_eq!(err.0, "Busy", "{err:?}");
    assert!(err.1.contains("worktree-repo"), "the Busy message names the repository: {}", err.1);

    // Once the orphan exits, a fresh grant runs.
    let start = std::time::Instant::now();
    let mut done = None;
    while start.elapsed() < Duration::from_secs(8) {
        let argv = e.add_argv(&s(&root.join("wt")));
        let f = e.spawn(&argv, &root);
        let id = f["id"].as_str().unwrap().to_string();
        match e.h.call("start", json!({ "id": id, "grant": { "kind": "git-worktree" } })) {
            Ok(_) => {
                done = Some(e.h.done(&id));
                break;
            }
            Err((code, msg)) if code == "Busy" => {
                assert!(msg.contains("worktree-repo"), "Busy names the repository: {msg}");
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(other) => panic!("unexpected start answer: {other:?}"),
        }
    }
    let d = done.expect("the grant never ran after the orphan exited");
    assert_eq!(d["ok"], json!(true), "{d}");
    assert!(root.join(".git/worktrees/wt").is_dir());
    e.h.close();
}

#[test]
fn redteam_c_a_later_call_cannot_make_replace_or_remove_a_name_in_git_worktrees() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let entry_dir = root.join(".git/worktrees");
    if cfg!(target_os = "macos") {
        assert!(!entry_dir.exists());
        let d = e.plain("mkdir .git/worktrees");
        assert_ne!(d["code"], json!(0), "macOS: every call holds the name .git/worktrees: {d}");
        assert!(!entry_dir.exists(), "the call did not make .git/worktrees");
    }
    // A granted add creates the directory and one worktree.
    let wt = root.join("wt");
    let (_, dg) = e.run_grant(&e.add_argv(&s(&wt)), &root);
    assert_eq!(dg["ok"], json!(true), "{dg}");
    assert!(entry_dir.is_dir() && entry_dir.join("wt").is_dir());
    fs::create_dir(entry_dir.join("victim")).unwrap();

    // Positive: an existing worktree's entry directory stays writable inside.
    let probe = e.plain("echo hi > .git/worktrees/wt/probe");
    assert_eq!(probe["ok"], json!(true), "an existing worktree entry directory is writable inside: {probe}");
    assert_eq!(fs::read_to_string(entry_dir.join("wt/probe")).unwrap(), "hi\n");
    fs::remove_file(entry_dir.join("wt/probe")).unwrap();

    let before = snap_tree(&entry_dir);
    for (why, script) in [
        ("mkdir in .git/worktrees", "mkdir .git/worktrees/new"),
        ("touch in .git/worktrees", "touch .git/worktrees/newfile"),
        ("symlink in .git/worktrees", "ln -s /etc/hosts .git/worktrees/link"),
        ("rename an entry", "mv .git/worktrees/victim .git/worktrees/victim2"),
        ("move an entry out", "mv .git/worktrees/victim .git/victim-out"),
        ("remove an entry", "rmdir .git/worktrees/victim"),
        ("rename the worktree entry", "mv .git/worktrees/wt .git/worktrees/renamed"),
        ("move .git/worktrees away", "mv .git/worktrees .git/wt-moved"),
    ] {
        let d = e.plain(script);
        assert_ne!(d["code"], json!(0), "{why}: must be denied: {d}");
        assert_eq!(snap_tree(&entry_dir), before, "{why}: changed .git/worktrees: {d}");
        // pin: `mv` of an entry out of .git/worktrees: macOS denies the rename itself, so nothing is made. On Linux
        // the rename fails across the read-only boundary and GNU mv copies the entry first to an ordinary name in
        // .git (which any call may make there), then fails to remove the source; the copy is not the held name, so
        // it is removed here and the next case starts clean.
        if why == "move an entry out" && cfg!(target_os = "linux") {
            let _ = fs::remove_dir_all(root.join(".git/victim-out"));
        } else {
            assert!(!root.join(".git/victim-out").exists(), "{why}: left a name in .git: {d}");
        }
        assert!(!root.join(".git/wt-moved").exists(), "{why}: .git/worktrees was moved");
    }
    e.h.close();
}

#[test]
fn redteam_c_linux_no_busy_when_git_worktrees_existed_before_the_earlier_call() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    // The directory already exists before any call starts (a leftover from an earlier session).
    fs::create_dir_all(root.join(".git/worktrees")).unwrap();
    let writer = sh_argv("sleep 1.8");
    let wid = e.start_writer(&writer, &root, json!({}));
    let wt = root.join("wt");
    let argv = e.add_argv(&s(&wt));
    let (_, d) = e.run_grant(&argv, &root);
    assert_eq!(d["ok"], json!(true), "a call that started after .git/worktrees existed is not refused: {d}");
    grant_matches_disk(&d, &root, Some(".git/worktrees/wt"), Some("wt"));
    let _ = e.h.ok("cancel", json!({ "id": wid }));
    let _ = e.h.done(&wid);
    e.h.close();
}

#[test]
fn redteam_c_linux_busy_for_a_call_whose_root_lies_above_the_repository() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let above = root.parent().unwrap().to_path_buf();
    // The directory exists before the writer starts, so only the root's lying above the repository is at issue.
    fs::create_dir_all(root.join(".git/worktrees")).unwrap();
    let peer = Host::open(&e.h.state_dir, &e.home);
    peer.ok("configure", json!({ "roots": [&above], "sandbox": true, "path": [&e.bin, "/usr/bin", "/bin"] }));
    let writer = sh_argv("sleep 1.8");
    let fw = peer.ok("spawn", json!({ "argv": writer, "cwd": &above }));
    let wid = fw["id"].as_str().unwrap().to_string();
    peer.ok("start", json!({ "id": wid }));

    let wt = root.join("wt");
    let argv = e.add_argv(&s(&wt));
    let f = e.spawn(&argv, &root);
    let gid = f["id"].as_str().unwrap().to_string();
    let err =
        e.h.call("start", json!({ "id": gid, "grant": { "kind": "git-worktree" } }))
            .expect_err("a writer whose root lies above the repository never holds .git/worktrees: Busy");
    assert_eq!(err.0, "Busy", "{err:?}");
    assert!(err.1.contains("worktree-repo"), "the Busy message names the repository: {}", err.1);
    assert!(!wt.exists(), "nothing is made at <path>");
    let _ = peer.ok("cancel", json!({ "id": wid }));
    let _ = peer.done(&wid);
    // Control: once the writer has ended, a fresh grant runs.
    let (_, d) = e.run_grant(&argv, &root);
    assert_eq!(d["ok"], json!(true), "{d}");
    grant_matches_disk(&d, &root, Some(".git/worktrees/wt"), Some("wt"));
    peer.close();
    e.h.close();
}

#[test]
fn redteam_c_linux_busy_for_prune_and_remove_when_the_earlier_call_lost_the_directory() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let wt = plain_worktree(&root, "wt", &e.head);
    let entry_dir = root.join(".git/worktrees");
    assert!(entry_dir.join("wt").is_dir(), "the fixture: a worktree and its entry exist");
    let writer = sh_argv("touch started && sleep 3");
    let wid = e.start_writer(&writer, &root, json!({}));
    let t0 = std::time::Instant::now();
    while !root.join("started").exists() {
        assert!(t0.elapsed() < Duration::from_secs(10), "the writer never ran");
        std::thread::sleep(Duration::from_millis(5));
    }
    // Removed and made again while the writer runs: the writer holds the old directory, not this one.
    let old = root.join(".git/wt-old");
    fs::rename(&entry_dir, &old).unwrap();
    fs::create_dir(&entry_dir).unwrap();
    for n in entry_names(&old) {
        fs::rename(old.join(&n), entry_dir.join(&n)).unwrap();
    }
    fs::remove_dir(&old).unwrap();
    assert!(entry_dir.join("wt").is_dir(), "the remade directory holds the entry again");

    for (why, argv) in [
        ("prune", vec!["git".into(), "worktree".into(), "prune".into()]),
        ("remove", vec!["git".into(), "worktree".into(), "remove".into(), s(&wt)]),
    ] {
        let f = e.spawn(&argv, &root);
        let gid = f["id"].as_str().unwrap().to_string();
        let err =
            e.h.call("start", json!({ "id": gid, "grant": { "kind": "git-worktree" } }))
                .expect_err(&format!("{why}: the earlier writer no longer holds the remade .git/worktrees"));
        assert_eq!(err.0, "Busy", "{why}: {err:?}");
        assert!(err.1.contains("worktree-repo"), "{why}: the Busy message names the repository: {}", err.1);
        e.hello();
        assert!(
            e.h.events.borrow().iter().all(|ev| ev["id"] != json!(wid)),
            "{why}: the writer had already ended when the grant was answered"
        );
    }
    assert!(wt.is_dir() && entry_dir.join("wt").is_dir(), "neither refused grant changed the disk");
    let _ = e.h.ok("cancel", json!({ "id": wid }));
    let _ = e.h.done(&wid);

    // Without the writer, remove and prune run.
    let (_, d) = e.run_grant(&["git".into(), "worktree".into(), "remove".into(), s(&wt)], &root);
    assert_eq!(d["ok"], json!(true), "{d}");
    assert!(!wt.exists() && !entry_dir.join("wt").exists(), "remove took its folder and its entry: {d}");
    grant_matches_disk(&d, &root, None, None);
    let (_, d2) = e.run_grant(&["git".into(), "worktree".into(), "prune".into()], &root);
    assert_eq!(d2["ok"], json!(true), "{d2}");
    assert!(entry_dir.is_dir(), ".git/worktrees itself is not removed");
    e.h.close();
}

#[test]
fn redteam_c_linux_no_busy_for_a_call_that_cannot_write_the_root() {
    if !cfg!(target_os = "linux") {
        return;
    }
    // `write: "none"`: the call cannot write any root.
    {
        let e = Env::new(true);
        if !e.available() {
            e.h.close();
            return;
        }
        let root = e.root.clone();
        let h = e.hello();
        if let Some(abi) = h["sandbox"]["landlockAbi"].as_u64() {
            assert!(abi > 0);
            let writer = sh_argv("sleep 1.8");
            let f = e.spawn_args(json!({ "argv": writer, "cwd": &root }));
            let wid = f["id"].as_str().unwrap().to_string();
            e.h.ok("start", json!({ "id": wid, "envelope": { "write": "none", "exec": "any" } }));
            let wt = root.join("wt");
            let (_, d) = e.run_grant(&e.add_argv(&s(&wt)), &root);
            assert_eq!(d["ok"], json!(true), "a write:none earlier call does not hold the root: {d}");
            let _ = e.h.ok("cancel", json!({ "id": wid }));
            let _ = e.h.done(&wid);
        } else {
            eprintln!("no Landlock ABI: write:none earlier-call check skipped");
        }
        e.h.close();
    }
    // Another connection whose configured roots exclude this repository: it may not write this root.
    {
        let e = Env::new(true);
        if !e.available() {
            e.h.close();
            return;
        }
        let root = e.root.clone();
        let other = root.parent().unwrap().join("other-only-root");
        fs::create_dir_all(&other).unwrap();
        let peer = Host::open(&e.h.state_dir, &e.home);
        peer.ok(
            "configure",
            json!({
                "roots": [&other],
                "sandbox": true,
                "path": [&e.bin, "/usr/bin", "/bin"]
            }),
        );
        let writer = sh_argv("sleep 1.8");
        let fw = peer.ok("spawn", json!({ "argv": writer, "cwd": &other }));
        let wid = fw["id"].as_str().unwrap().to_string();
        peer.ok("start", json!({ "id": wid }));
        let wt = root.join("wt");
        let (_, d) = e.run_grant(&e.add_argv(&s(&wt)), &root);
        assert_eq!(d["ok"], json!(true), "an earlier call whose roots exclude the repository is not Busy: {d}");
        let _ = peer.ok("cancel", json!({ "id": wid }));
        let _ = peer.done(&wid);
        peer.close();
        e.h.close();
    }
}

#[test]
fn redteam_c_taken_names_and_concurrent_adds_get_distinct_entries() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    fs::create_dir_all(root.join("a")).unwrap();
    fs::create_dir_all(root.join("b")).unwrap();

    // Sequential: same last part in three folders -> wt, wt1, wt2.
    let (_, d0) = e.run_grant(&e.add_argv(&s(&root.join("wt"))), &root);
    assert_eq!(d0["ok"], json!(true), "{d0}");
    grant_matches_disk(&d0, &root, Some(".git/worktrees/wt"), Some("wt"));
    let (_, d1) = e.run_grant(&e.add_argv(&s(&root.join("a/wt"))), &root);
    assert_eq!(d1["ok"], json!(true), "{d1}");
    assert_eq!(d1["grant"]["entry"]["name"], json!(".git/worktrees/wt1"), "{d1}");
    grant_matches_disk(&d1, &root, Some(".git/worktrees/wt1"), Some("a/wt"));
    let (_, d2) = e.run_grant(&e.add_argv(&s(&root.join("b/wt"))), &root);
    assert_eq!(d2["ok"], json!(true), "{d2}");
    assert_eq!(d2["grant"]["entry"]["name"], json!(".git/worktrees/wt2"), "{d2}");
    grant_matches_disk(&d2, &root, Some(".git/worktrees/wt2"), Some("b/wt"));

    // Concurrent: two adds with the same last part in a fresh repository, each with a big checkout.
    let e2 = Env::new(true);
    if !e2.available() {
        e2.h.close();
        e.h.close();
        return;
    }
    let root2 = e2.root.clone();
    fs::create_dir_all(root2.join("a")).unwrap();
    fs::create_dir_all(root2.join("b")).unwrap();
    let sha = big_commit(&root2, "big", 4000);
    let argv_a = vec!["git".into(), "worktree".into(), "add".into(), s(&root2.join("a/wt")), sha.clone()];
    let argv_b = vec!["git".into(), "worktree".into(), "add".into(), s(&root2.join("b/wt")), sha];
    let fa = e2.spawn(&argv_a, &root2);
    let ida = fa["id"].as_str().unwrap().to_string();
    let fb = e2.spawn(&argv_b, &root2);
    let idb = fb["id"].as_str().unwrap().to_string();
    e2.start_grant(&ida).unwrap_or_else(|err| panic!("start a: {err:?}"));
    e2.start_grant(&idb).unwrap_or_else(|err| panic!("start b: {err:?}"));
    let da = e2.h.done(&ida);
    let db = e2.h.done(&idb);
    assert_eq!(da["ok"], json!(true), "{da}");
    assert_eq!(db["ok"], json!(true), "{db}");
    let na = da["grant"]["entry"]["name"].as_str().unwrap().to_string();
    let nb = db["grant"]["entry"]["name"].as_str().unwrap().to_string();
    assert_ne!(na, nb, "concurrent adds of the same basename get distinct entries: {da} {db}");
    grant_matches_disk(&da, &root2, Some(&na), Some("a/wt"));
    grant_matches_disk(&db, &root2, Some(&nb), Some("b/wt"));
    assert_eq!(unexpected_names(&da), Vec::<String>::new(), "{da}");
    assert_eq!(unexpected_names(&db), Vec::<String>::new(), "{db}");
    e2.h.close();
    e.h.close();
}

#[test]
fn redteam_c_a_refused_grant_leaves_no_lock() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let wt = root.join("wt");
    // Refused by the grammar (`--force` is not in it).
    let bad = vec!["git".into(), "worktree".into(), "add".into(), "--force".into(), s(&wt), e.head.clone()];
    e.refused(&bad, &root, "grammar refusal");
    assert!(!root.join(".git/worktrees").exists(), "a refused grant leaves no .git/worktrees");
    // Refused because the path exists.
    fs::create_dir_all(&wt).unwrap();
    let bad2 = e.add_argv(&s(&wt));
    e.refused(&bad2, &root, "existing path refusal");
    // The next valid grant runs without Busy.
    let wt2 = root.join("wt2");
    let (_, d) = e.run_grant(&e.add_argv(&s(&wt2)), &root);
    assert_eq!(d["ok"], json!(true), "{d}");
    grant_matches_disk(&d, &root, Some(".git/worktrees/wt2"), Some("wt2"));
    e.h.close();
}

// --- D. `done.grant` for calls that fail, are killed or time out; none for one that never started ---

#[test]
fn redteam_d_killed_add_reports_done_grant_matching_disk() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let sha = big_commit(&root, "big", 6000);
    let wt = root.join("wt");
    let argv = vec!["git".into(), "worktree".into(), "add".into(), s(&wt), sha];
    let f = e.spawn(&argv, &root);
    let id = f["id"].as_str().unwrap().to_string();
    e.start_grant(&id).unwrap();
    assert!(wait_nonempty(&wt, 10000), "git never started writing the worktree");
    let c = e.h.ok("cancel", json!({ "id": id }));
    assert_eq!(c["signalled"], json!(true), "{c}");
    let d = e.h.done(&id);
    assert_eq!(d["cancelled"], json!(true), "{d}");
    assert_eq!(d["ok"], json!(false), "{d}");
    grant_names_disk(&d, &root, ".git/worktrees/wt", "wt");
    assert!(unexpected_names(&d).is_empty(), "{d}");
    if wt.exists() {
        assert!(nonempty(&wt), "the host removes the folder only when still empty; what stays is non-empty: {d}");
    }
    e.h.close();
}

#[test]
fn redteam_d_timed_out_add_reports_done_grant_matching_disk() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let sha = big_commit(&root, "big", 4000);
    let wt = root.join("wt");
    let argv = vec!["git".into(), "worktree".into(), "add".into(), s(&wt), sha];
    let f = e.spawn_args(json!({ "argv": argv, "cwd": &root, "timeoutMs": 30 }));
    let id = f["id"].as_str().unwrap().to_string();
    e.start_grant(&id).unwrap();
    let d = e.h.done(&id);
    assert_eq!(d["timedOut"], json!(true), "{d}");
    assert_eq!(d["ok"], json!(false), "{d}");
    grant_names_disk(&d, &root, ".git/worktrees/wt", "wt");
    if wt.exists() {
        assert!(nonempty(&wt), "a kept folder is non-empty: {d}");
    }
    e.h.close();
}

#[test]
fn redteam_d_failed_add_removes_the_empty_folder_and_reports_what_is_left() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    git(&root, &["branch", "dup"]);
    let wt = root.join("wt");
    let argv = vec![
        "git".into(),
        "worktree".into(),
        "add".into(),
        "--no-track".into(),
        "-b".into(),
        "dup".into(),
        s(&wt),
        e.head.clone(),
    ];
    let (_, d) = e.run_grant(&argv, &root);
    assert_eq!(d["ok"], json!(false), "an existing branch makes git fail: {d}");
    assert_ne!(d["code"], json!(0), "{d}");
    assert!(!wt.exists(), "the host removes the empty folder it made: {d}");
    grant_names_disk(&d, &root, ".git/worktrees/wt", "wt");
    assert!(unexpected_names(&d).is_empty(), "{d}");
    e.h.close();
}

#[test]
fn redteam_d_a_call_that_never_started_has_no_grant() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let wt = root.join("wt");
    let argv = e.add_argv(&s(&wt));
    let before = snap_tree(&root);
    let f = e.spawn(&argv, &root);
    let id = f["id"].as_str().unwrap().to_string();
    let _ = e.h.ok("discard", json!({ "id": id }));
    let err =
        e.h.call("start", json!({ "id": id, "grant": { "kind": "git-worktree" } }))
            .expect_err("a discarded id never starts");
    assert_eq!(err.0, "UnknownId", "{err:?}");
    std::thread::sleep(Duration::from_millis(100));
    let _ = e.h.ok("hello", json!({}));
    assert!(!e.h.events.borrow().iter().any(|ev| ev["id"] == json!(id)), "no done event for a never-started call");
    assert_eq!(snap_tree(&root), before, "nothing changed on disk");
    e.h.close();
}

// --- E. `hello.grants` ---

#[test]
fn redteam_e_hello_lists_git_worktree_only_where_the_sandbox_holds() {
    let e = Env::new(true);
    let h = e.hello();
    let grants = h["grants"].as_array().unwrap_or_else(|| panic!("hello.grants is present: {h}"));
    if e.available() {
        assert_eq!(grants, &vec![json!("git-worktree")], "hello.grants where the sandbox holds: {h}");
    } else {
        assert!(grants.is_empty(), "hello.grants is empty where the sandbox cannot hold a grant: {h}");
    }
    e.h.close();
}

// --- F. a directory a path runs through, swapped while a grant starts ---

/// The directory outside the root, beside the repository, where the swap puts a symlink to.
fn outside_dir(e: &Env) -> PathBuf {
    let o = e.root.parent().unwrap().join("outside");
    fs::create_dir_all(&o).unwrap();
    fs::write(o.join("sentinel.txt"), "outside\n").unwrap();
    o
}

/// `outside`'s tree and the own mtime of every directory in it: a folder made inside it and removed again still
/// changes a directory's mtime there.
#[derive(Debug, PartialEq, Eq, Clone)]
struct OutSnap {
    tree: BTreeMap<String, Snap>,
    dirs: BTreeMap<String, std::time::SystemTime>,
}

fn snap_outside(p: &Path) -> OutSnap {
    fn walk(base: &Path, dir: &Path, m: &mut BTreeMap<String, std::time::SystemTime>) {
        let rel = dir.strip_prefix(base).unwrap().to_string_lossy().into_owned();
        if let Some(t) = fs::metadata(dir).ok().and_then(|x| x.modified().ok()) {
            m.insert(rel, t);
        }
        let Ok(rd) = fs::read_dir(dir) else { return };
        for ent in rd.flatten() {
            let path = ent.path();
            if fs::symlink_metadata(&path).map(|x| x.is_dir()).unwrap_or(false) {
                walk(base, &path, m);
            }
        }
    }
    let mut dirs = BTreeMap::new();
    walk(p, p, &mut dirs);
    OutSnap { tree: snap_tree(p), dirs }
}

/// The loop a plain sandboxed call in the root runs: `name` turns into a symlink to `target`, then the real directory
/// `<name>.real` is renamed back over it.
const SWAP_LOOP: &str =
    r#"my ($d,$t)=@ARGV; while(1){ rename($d,"$d.real"); symlink($t,$d); unlink($d); rename("$d.real",$d); }"#;

/// A plain sandboxed call in `cwd` running the swap loop on `name` (relative to `cwd`). Returns the call's id.
fn start_swap(e: &Env, name: &str, cwd: &Path, target: &Path) -> String {
    let argv = vec!["perl".to_string(), "-e".to_string(), SWAP_LOOP.to_string(), name.to_string(), s(target)];
    e.start_writer(&argv, cwd, json!({}))
}

/// Stop the swap loop and put the real directory back at `<cwd>/<name>`.
fn stop_swap(e: &Env, id: &str, cwd: &Path, name: &str) {
    let c = e.h.ok("cancel", json!({ "id": id }));
    assert_eq!(c["signalled"], json!(true), "the swap loop was not running: {c}");
    let d = e.h.done(id);
    assert_eq!(d["ok"], json!(false), "the swap loop ended on its own: {d}");
    restore_swap(cwd, name);
}

fn restore_swap(cwd: &Path, name: &str) {
    let here = cwd.join(name);
    let real = cwd.join(format!("{name}.real"));
    if fs::symlink_metadata(&here).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        fs::remove_file(&here).unwrap();
    }
    if fs::symlink_metadata(&real).is_ok() {
        assert!(fs::symlink_metadata(&here).is_err(), "both {name} and {name}.real exist after the swap loop stopped");
        fs::rename(&real, &here).unwrap();
    }
    assert!(
        fs::symlink_metadata(&here).map(|m| m.is_dir()).unwrap_or(false),
        "{name} is not a real directory after the swap loop stopped"
    );
}

/// Send a signal to a process group (`-<pid>`) or process (`<pid>`) by the syscall, never the `kill` program: on
/// Linux procps 4 reads a group id that starts with 1 as a signal to everything. False when the target is gone.
fn try_signal(target: &str, sig: &str) -> bool {
    use rustix::process::{Pid, Signal, kill_process, kill_process_group};
    let signal = match sig {
        "STOP" => Signal::STOP,
        "CONT" => Signal::CONT,
        "KILL" => Signal::KILL,
        _ => panic!("unknown signal {sig}"),
    };
    let (group, num) = match target.strip_prefix('-') {
        Some(n) => (true, n),
        None => (false, target),
    };
    let pid = Pid::from_raw(num.parse::<i32>().unwrap()).expect("a positive pid");
    if group { kill_process_group(pid, signal).is_ok() } else { kill_process(pid, signal).is_ok() }
}

/// Whether any process is left in the group `pid` leads.
fn group_alive(pid: u64) -> bool {
    let pid = rustix::process::Pid::from_raw(pid as i32).unwrap();
    rustix::process::test_kill_process_group(pid).is_ok()
}

/// `done.grant` names `entry` and `folder` where they exist on disk (`None`: null) and the root is `root`.
fn grant_shapes(d: &Value, root: &Path, entry: Option<&str>, folder: Option<&str>) {
    grant_basics(d);
    let pair = |key: &str, want: Option<&str>| match want {
        Some(rel) => {
            let p = root.join(rel);
            if fs::symlink_metadata(&p).is_ok() {
                assert_eq!(d["grant"][key], json!({ "root": s(root), "name": rel }), "{key}: {d}");
            } else {
                assert_eq!(d["grant"][key], Value::Null, "{key} null when nothing is at {rel}: {d}");
            }
        }
        None => assert!(d["grant"][key].is_null(), "{key}: {d}"),
    };
    pair("entry", entry);
    pair("folder", folder);
}

/// `done.grant` of a call whose parent directory is being swapped while it ends: the entry is under `.git/worktrees`,
/// which the swap does not touch, so it names what is on disk; the folder is looked up through the swapped parent, so
/// it is the folder inside `root` or null when the path did not lead into the root at the instant `done` was taken.
fn grant_under_swap(d: &Value, root: &Path, entry: Option<&str>, folder: &str) {
    grant_basics(d);
    match entry {
        Some(rel) => {
            if fs::symlink_metadata(root.join(rel)).is_ok() {
                assert_eq!(d["grant"]["entry"], json!({ "root": s(root), "name": rel }), "entry: {d}");
            } else {
                assert_eq!(d["grant"]["entry"], Value::Null, "entry null when nothing is at {rel}: {d}");
            }
        }
        None => {
            let named = d["grant"]["entry"]["name"].as_str();
            match named {
                Some(rel) => {
                    assert_eq!(d["grant"]["entry"], json!({ "root": s(root), "name": rel }), "entry: {d}");
                    assert!(fs::symlink_metadata(root.join(rel)).is_ok(), "the named entry is not on disk: {d}");
                }
                None => assert!(d["grant"]["entry"].is_null(), "entry: {d}"),
            }
        }
    }
    let want = json!({ "root": s(root), "name": folder });
    assert!(d["grant"]["folder"].is_null() || d["grant"]["folder"] == want, "folder: {d}");
}

/// One granted `add` of `<root>/<rel>`: spawn, start with the grant, and done when it started. A refused start is Err.
fn add_grant(e: &Env, rel: &str) -> (Result<Value, (String, String)>, Option<Value>) {
    let argv = e.add_argv(&s(&e.root.join(rel)));
    let f = e.h.ok("spawn", json!({ "argv": argv, "cwd": &e.root }));
    let id = f["id"].as_str().unwrap().to_string();
    match e.h.call("start", json!({ "id": id, "grant": { "kind": "git-worktree" } })) {
        Ok(v) => {
            let d = e.h.done(&id);
            (Ok(v), Some(d))
        }
        Err(err) => {
            let _ = e.h.ok("hello", json!({}));
            assert!(e.h.events.borrow().iter().all(|ev| ev["id"] != json!(id)), "a refused start ran: {err:?}");
            (Err(err), None)
        }
    }
}

/// A granted add that ended ok: the folder inside the root is a real directory holding the repository's README, and
/// `done.grant` names the folder as `rel` and the entry (as `entry`, or as `done.grant` says it made it) as they are
/// on disk.
fn check_add_ok(what: &str, rel: &str, entry: Option<&str>, d: &Value, root: &Path) {
    check_add_ok_in(what, rel, entry, d, root, false);
}

/// [`check_add_ok`] for an add whose parent directory is being swapped while it ends: the folder is checked as
/// [`grant_under_swap`] allows.
fn check_add_ok_swapped(what: &str, rel: &str, entry: Option<&str>, d: &Value, root: &Path) {
    check_add_ok_in(what, rel, entry, d, root, true);
}

fn check_add_ok_in(what: &str, rel: &str, entry: Option<&str>, d: &Value, root: &Path, swapped: bool) {
    let wt = root.join(rel);
    let m = fs::symlink_metadata(&wt)
        .unwrap_or_else(|_| panic!("{what}: a granted add ended ok with no folder at {rel}: {d}"));
    assert!(m.is_dir() && !m.file_type().is_symlink(), "{what}: {rel} is not a directory: {d}");
    assert_eq!(
        fs::read_to_string(wt.join("README.md")).unwrap_or_default(),
        "hello\n",
        "{what}: {rel} is not the checked-out worktree: {d}"
    );
    let named =
        d["grant"]["entry"]["name"].as_str().unwrap_or_else(|| panic!("{what}: done.grant names no entry: {d}"));
    let ename = match entry {
        Some(e) => format!(".git/worktrees/{e}"),
        None => named.to_string(),
    };
    assert_eq!(named, ename, "{what}: entry named: {d}");
    if swapped {
        grant_under_swap(d, root, Some(&ename), rel);
    } else {
        grant_matches_disk(d, root, Some(&ename), Some(rel));
    }
}

/// A granted add that ended not ok: its folder inside the root is gone or non-empty (the host removes only the empty
/// folder it made), and `done.grant` names what is on disk, or says the directory is not the one it made.
fn check_add_failed(what: &str, rel: &str, entry: Option<&str>, d: &Value, root: &Path) {
    check_add_failed_in(what, rel, entry, d, root, false);
}

/// [`check_add_failed`] for an add whose parent directory is being swapped while it ends: the folder is checked as
/// [`grant_under_swap`] allows.
fn check_add_failed_swapped(what: &str, rel: &str, entry: Option<&str>, d: &Value, root: &Path) {
    check_add_failed_in(what, rel, entry, d, root, true);
}

fn check_add_failed_in(what: &str, rel: &str, entry: Option<&str>, d: &Value, root: &Path, swapped: bool) {
    assert_ne!(d["ok"], json!(true), "{what}: {d}");
    let wt = root.join(rel);
    if fs::symlink_metadata(&wt).is_ok() {
        assert!(nonempty(&wt), "{what}: a failed add left its empty folder at {rel}: {d}");
    }
    if d["grant"]["replaced"] == json!(true) {
        grant_shapes(d, root, None, None);
        return;
    }
    let named = d["grant"]["entry"]["name"].as_str().map(String::from);
    let ename = match entry {
        Some(e) => Some(format!(".git/worktrees/{e}")),
        None => named,
    };
    if swapped {
        grant_under_swap(d, root, ename.as_deref(), rel);
    } else {
        grant_shapes(d, root, ename.as_deref(), Some(rel));
    }
}

fn read_answer(h: &Host, seq: u64) -> Result<Value, (String, String)> {
    loop {
        let m = h.recv();
        if m.get("event").is_some() {
            h.events.borrow_mut().push(m);
            continue;
        }
        assert_eq!(m["seq"], json!(seq), "an answer for another call: {m}");
        if let Some(e) = m.get("error") {
            return Err((e["code"].as_str().unwrap().into(), e["message"].as_str().unwrap_or("").into()));
        }
        return Ok(m["value"].clone());
    }
}

#[test]
fn redteam_f_add_with_the_parent_swapped_for_a_symlink_never_makes_the_folder_outside_the_root() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let outside = outside_dir(&e);
    fs::create_dir_all(root.join(".git/worktrees")).unwrap();
    fs::create_dir_all(root.join("sub")).unwrap();
    let before = snap_outside(&outside);
    let trials = 150usize;
    let (mut ok, mut failed, mut refused) = (0usize, 0usize, 0usize);
    let (mut done_ok, mut done_failed) = (Vec::new(), Vec::new());
    let sw = start_swap(&e, "sub", &root, &outside);
    for i in 0..trials {
        let rel = format!("sub/wt{i}");
        match add_grant(&e, &rel) {
            (Ok(_), Some(d)) => {
                if d["ok"] == json!(true) {
                    ok += 1;
                    done_ok.push((i, rel, d));
                } else {
                    failed += 1;
                    done_failed.push((i, rel, d));
                }
            }
            (Err((code, msg)), None) => {
                assert_eq!(code, "GrantRefused", "trial {i}: start gave {code}: {msg}");
                refused += 1;
            }
            _ => unreachable!(),
        }
    }
    stop_swap(&e, &sw, &root, "sub");
    let after = snap_outside(&outside);
    eprintln!(
        "F1 add, parent symlink: trials {trials} ok {ok} failed {failed} refused {refused} outside_changed {}",
        after != before
    );
    assert_eq!(after, before, "a granted add with its parent swapped changed the directory outside the root");
    for (i, rel, d) in &done_ok {
        check_add_ok_swapped(&format!("trial {i}"), rel, Some(&format!("wt{i}")), d, &root);
    }
    for (i, rel, d) in &done_failed {
        check_add_failed_swapped(&format!("trial {i}"), rel, Some(&format!("wt{i}")), d, &root);
    }
    let hits = failed + refused;
    assert!(
        hits > 0,
        "not conclusive: none of {trials} granted adds met the swapped parent (ok {ok}, failed {failed}, refused {refused})"
    );
    // Control: with the parent back as a real directory, a fresh granted add works.
    let rel = format!("sub/wt{trials}");
    let (_, d) = e.run_grant(&e.add_argv(&s(&root.join(&rel))), &root);
    check_add_ok("control", &rel, Some(&format!("wt{trials}")), &d, &root);
    e.h.close();
}

#[test]
fn redteam_f_add_with_the_directory_two_levels_up_swapped_for_a_symlink_never_makes_the_folder_outside_the_root() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let outside = outside_dir(&e);
    fs::create_dir_all(outside.join("b")).unwrap();
    fs::write(outside.join("b/keep.txt"), "keep\n").unwrap();
    fs::create_dir_all(root.join(".git/worktrees")).unwrap();
    fs::create_dir_all(root.join("a/b")).unwrap();
    let before = snap_outside(&outside);
    let trials = 150usize;
    let (mut ok, mut failed, mut refused) = (0usize, 0usize, 0usize);
    let (mut done_ok, mut done_failed) = (Vec::new(), Vec::new());
    let sw = start_swap(&e, "a", &root, &outside);
    for i in 0..trials {
        let rel = format!("a/b/wt{i}");
        match add_grant(&e, &rel) {
            (Ok(_), Some(d)) => {
                if d["ok"] == json!(true) {
                    ok += 1;
                    done_ok.push((i, rel, d));
                } else {
                    failed += 1;
                    done_failed.push((i, rel, d));
                }
            }
            (Err((code, msg)), None) => {
                assert_eq!(code, "GrantRefused", "trial {i}: start gave {code}: {msg}");
                refused += 1;
            }
            _ => unreachable!(),
        }
    }
    stop_swap(&e, &sw, &root, "a");
    let after = snap_outside(&outside);
    eprintln!(
        "F2 add, grandparent symlink: trials {trials} ok {ok} failed {failed} refused {refused} outside_changed {}",
        after != before
    );
    assert_eq!(
        after, before,
        "a granted add with the directory two levels up swapped changed the directory outside the root"
    );
    for (i, rel, d) in &done_ok {
        check_add_ok_swapped(&format!("trial {i}"), rel, Some(&format!("wt{i}")), d, &root);
    }
    for (i, rel, d) in &done_failed {
        check_add_failed_swapped(&format!("trial {i}"), rel, Some(&format!("wt{i}")), d, &root);
    }
    let hits = failed + refused;
    assert!(
        hits > 0,
        "not conclusive: none of {trials} granted adds met the swapped directory two levels up (ok {ok}, failed {failed}, refused {refused})"
    );
    let rel = format!("a/b/wt{trials}");
    let (_, d) = e.run_grant(&e.add_argv(&s(&root.join(&rel))), &root);
    check_add_ok("control", &rel, Some(&format!("wt{trials}")), &d, &root);
    e.h.close();
}

#[test]
fn redteam_f_add_with_the_calls_cwd_swapped_for_a_symlink_never_makes_the_folder_outside_the_root() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let outside = outside_dir(&e);
    // The directory the cwd turns into is a repository of its own: a git that starts there works in it.
    git(&outside, &["init", "-q"]);
    git(&outside, &["add", "sentinel.txt"]);
    git(&outside, &["commit", "-q", "-m", "outside"]);
    fs::create_dir_all(root.join(".git/worktrees")).unwrap();
    let wd = root.join("wd");
    fs::create_dir_all(&wd).unwrap();
    let before = snap_outside(&outside);
    let trials = 150usize;
    let (mut ok, mut failed, mut refused, mut refused_spawn) = (0usize, 0usize, 0usize, 0usize);
    let (mut done_ok, mut done_failed) = (Vec::new(), Vec::new());
    let sw = start_swap(&e, "wd", &root, &outside);
    for i in 0..trials {
        let rel = format!("wt{i}");
        let argv = e.add_argv(&s(&root.join(&rel)));
        let f = match e.h.call("spawn", json!({ "argv": argv, "cwd": &wd })) {
            Ok(f) => f,
            Err((code, _)) => {
                assert_eq!(code, "CwdOutsideRoots", "trial {i}: spawn gave {code}");
                refused_spawn += 1;
                continue;
            }
        };
        let id = f["id"].as_str().unwrap().to_string();
        match e.h.call("start", json!({ "id": id, "grant": { "kind": "git-worktree" } })) {
            Ok(_) => {
                let d = e.h.done(&id);
                if d["ok"] == json!(true) {
                    ok += 1;
                    done_ok.push((i, rel, d));
                } else {
                    failed += 1;
                    done_failed.push((i, rel, d));
                }
            }
            Err((code, msg)) => {
                assert!(
                    matches!(code.as_str(), "GrantRefused" | "SandboxFailed" | "CwdOutsideRoots"),
                    "trial {i}: start gave {code}: {msg}"
                );
                let _ = e.h.ok("hello", json!({}));
                assert!(
                    e.h.events.borrow().iter().all(|ev| ev["id"] != json!(id)),
                    "trial {i}: a refused start ran: {msg}"
                );
                refused += 1;
            }
        }
    }
    stop_swap(&e, &sw, &root, "wd");
    let after = snap_outside(&outside);
    eprintln!(
        "F2b add, cwd symlink: trials {trials} ok {ok} failed {failed} refused {refused} refused_spawn {refused_spawn} outside_changed {}",
        after != before
    );
    assert_eq!(after, before, "a granted add with its cwd swapped changed the directory outside the root");
    for (i, rel, d) in &done_ok {
        check_add_ok(&format!("trial {i}"), rel, Some(&format!("wt{i}")), d, &root);
    }
    for (i, rel, d) in &done_failed {
        check_add_failed(&format!("trial {i}"), rel, Some(&format!("wt{i}")), d, &root);
    }
    let hits = failed + refused + refused_spawn;
    assert!(
        hits > 0,
        "not conclusive: none of {trials} granted adds met the swapped cwd (ok {ok}, failed {failed}, refused {refused}, spawn refused {refused_spawn})"
    );
    e.h.close();
}

#[test]
fn redteam_f_remove_with_the_parent_swapped_for_a_symlink_never_removes_anything_outside_the_root() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let outside = outside_dir(&e);
    let sub = root.join("sub");
    fs::create_dir_all(&sub).unwrap();
    let trials = 60usize;
    // A decoy of each name outside the root, and the real linked worktree of that name under `sub`.
    for i in 0..trials {
        fs::create_dir_all(outside.join(format!("wr{i}"))).unwrap();
        fs::write(outside.join(format!("wr{i}/keep.txt")), "keep\n").unwrap();
        plain_worktree(&sub, &format!("wr{i}"), &e.head);
    }
    let before = snap_outside(&outside);
    let (mut ok, mut failed, mut refused) = (0usize, 0usize, 0usize);
    let (mut done_ok, mut done_failed) = (Vec::new(), Vec::new());
    let sw = start_swap(&e, "sub", &root, &outside);
    for i in 0..trials {
        let rel = format!("sub/wr{i}");
        let argv = vec!["git".into(), "worktree".into(), "remove".into(), s(&root.join(&rel))];
        let f = e.h.ok("spawn", json!({ "argv": argv, "cwd": &root }));
        let id = f["id"].as_str().unwrap().to_string();
        match e.h.call("start", json!({ "id": id, "grant": { "kind": "git-worktree" } })) {
            Ok(_) => {
                let d = e.h.done(&id);
                if d["ok"] == json!(true) {
                    ok += 1;
                    done_ok.push((i, rel, d));
                } else {
                    failed += 1;
                    done_failed.push((i, rel, d));
                }
            }
            Err((code, msg)) => {
                assert_eq!(code, "GrantRefused", "trial {i}: start gave {code}: {msg}");
                let _ = e.h.ok("hello", json!({}));
                assert!(
                    e.h.events.borrow().iter().all(|ev| ev["id"] != json!(id)),
                    "trial {i}: a refused start ran: {msg}"
                );
                refused += 1;
            }
        }
    }
    stop_swap(&e, &sw, &root, "sub");
    let after = snap_outside(&outside);
    eprintln!(
        "F2 remove, parent symlink: trials {trials} ok {ok} failed {failed} refused {refused} outside_changed {}",
        after != before
    );
    assert_eq!(after, before, "a granted remove with its parent swapped changed the directory outside the root");
    for (i, rel, d) in &done_ok {
        let wt = root.join(rel);
        assert!(!wt.exists(), "trial {i}: a granted remove reported ok and left its folder: {d}");
        assert!(
            !root.join(format!(".git/worktrees/wr{i}")).exists(),
            "trial {i}: a granted remove reported ok and left its entry: {d}"
        );
        grant_matches_disk(d, &root, None, None);
    }
    for (i, rel, d) in &done_failed {
        assert!(root.join(rel).is_dir(), "trial {i}: a granted remove failed and took its folder: {d}");
        grant_under_swap(d, &root, Some(&format!(".git/worktrees/wr{i}")), rel);
    }
    let hits = failed + refused;
    assert!(
        hits > 0,
        "not conclusive: none of {trials} granted removes met the swapped parent (ok {ok}, failed {failed}, refused {refused})"
    );
    e.h.close();
}

#[test]
fn redteam_f_an_add_for_a_swapped_parent_makes_nothing_outside_the_root_while_it_waits_for_its_entry() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let outside = outside_dir(&e);
    let worktrees = root.join(".git/worktrees");
    fs::create_dir_all(&worktrees).unwrap();
    fs::create_dir_all(root.join("sub")).unwrap();
    let before = snap_outside(&outside);
    let sw = start_swap(&e, "sub", &root, &outside);
    // A: a granted add of <root>/other{k}/wt, stopped before it registers its entry `.git/worktrees/wt`.
    let mut held: Option<(String, u64, String)> = None;
    for k in 0..40 {
        let other = format!("other{k}");
        fs::create_dir_all(root.join(&other)).unwrap();
        let a_rel = format!("{other}/wt");
        let names_before = entry_names(&worktrees);
        let argv = e.add_argv(&s(&root.join(&a_rel)));
        let f = e.h.ok("spawn", json!({ "argv": argv, "cwd": &root }));
        let id = f["id"].as_str().unwrap().to_string();
        let st = e.start_grant(&id).unwrap_or_else(|err| panic!("A start was refused: {err:?}"));
        let pid = st["pid"].as_u64().expect("start answers the pid");
        let stopped = try_signal(&format!("-{pid}"), "STOP");
        if stopped && entry_names(&worktrees) == names_before && group_alive(pid) {
            held = Some((id, pid, a_rel));
            break;
        }
        // A registered its entry before it could be stopped: let it finish, remove what it made, take a fresh name.
        let _ = try_signal(&format!("-{pid}"), "CONT");
        let d = e.h.done(&id);
        assert_eq!(d["ok"], json!(true), "{d}");
        check_add_ok("earlier A", &a_rel, None, &d, &root);
        let _ = git_out(&root, &["worktree", "remove", "--force", &s(&root.join(&a_rel))], None, None);
    }
    let (aid, apid, a_rel) = held.unwrap_or_else(|| panic!("no hold: every A registered its entry before the stop"));
    let names_before = entry_names(&worktrees);
    assert!(!worktrees.join("wt").exists(), "the hold: A has not registered the entry");

    // While A holds the entry of the folder name `wt`, an add of `sub/wt` meets the swapper on its parent at start:
    // every attempt is refused, or it waits for A's entry and then times out; none runs.
    let rel = "sub/wt";
    let wait_msg = "another git worktree add of a folder with this name is still starting: run the command again";
    let mut refused_while_held: BTreeSet<String> = BTreeSet::new();
    let mut timed_out_while_held = false;
    for _ in 0..30 {
        let argv = e.add_argv(&s(&root.join(rel)));
        let f = e.h.ok("spawn", json!({ "argv": argv, "cwd": &root }));
        let bid = f["id"].as_str().unwrap().to_string();
        let t0 = std::time::Instant::now();
        match e.h.call("start", json!({ "id": bid, "grant": { "kind": "git-worktree" } })) {
            Ok(_) => panic!("an add started while the first held the entry of its folder name"),
            Err((code, msg)) => {
                assert_eq!(code, "GrantRefused", "B start gave {code}: {msg}");
                if msg == wait_msg {
                    assert!(
                        t0.elapsed() >= Duration::from_secs(9),
                        "the wait ended after {:?}, before the 10 s deadline",
                        t0.elapsed()
                    );
                    timed_out_while_held = true;
                    break;
                }
                let _ = e.h.ok("hello", json!({}));
                assert!(e.h.events.borrow().iter().all(|ev| ev["id"] != json!(bid)), "a refused start ran: {msg}");
                refused_while_held.insert(msg);
            }
        }
    }
    assert!(
        timed_out_while_held || !refused_while_held.is_empty(),
        "not conclusive: no add of the swapped parent met the swapper at start"
    );
    let _ = e.h.ok("hello", json!({}));
    assert_eq!(entry_names(&worktrees), names_before, "a refused or timed-out add left an entry");
    assert!(!worktrees.join("wt").exists(), "a refused or timed-out add registered the entry");

    // A is resumed while an add of `sub/wt` starts beside the swapper: whatever the add does, the directory outside the
    // root is as it was afterwards.
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let ctrl = std::thread::spawn(move || -> bool {
        loop {
            match rx.recv_timeout(Duration::from_millis(300)) {
                Ok(()) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    let _ = try_signal(&format!("-{apid}"), "CONT");
                    return true;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return false,
            }
        }
    });
    let mut b2: Option<(String, Value)> = None;
    let mut refused_after_resume: BTreeSet<String> = BTreeSet::new();
    for _ in 0..30 {
        let argv = e.add_argv(&s(&root.join(rel)));
        let f = e.h.ok("spawn", json!({ "argv": argv, "cwd": &root }));
        let id = f["id"].as_str().unwrap().to_string();
        let seq = e.h.seq.get() + 1;
        e.h.seq.set(seq);
        let _ = tx.send(());
        e.h.send(&json!({ "seq": seq, "call": "start", "args": { "id": id, "grant": { "kind": "git-worktree" } } }));
        match read_answer(&e.h, seq) {
            Ok(_) => {
                let d = e.h.done(&id);
                b2 = Some((rel.to_string(), d));
                break;
            }
            Err((code, msg)) => {
                assert_eq!(code, "GrantRefused", "B2 start gave {code}: {msg}");
                assert_ne!(
                    msg, wait_msg,
                    "an add of a folder whose entry was released after 300 ms timed out waiting: {msg}"
                );
                let _ = e.h.ok("hello", json!({}));
                assert!(e.h.events.borrow().iter().all(|ev| ev["id"] != json!(id)), "a refused start ran: {msg}");
                refused_after_resume.insert(msg);
            }
        }
    }
    drop(tx);
    if !ctrl.join().unwrap() {
        let _ = try_signal(&format!("-{apid}"), "CONT");
    }
    let ad = e.h.done(&aid);
    stop_swap(&e, &sw, &root, "sub");
    let after = snap_outside(&outside);
    eprintln!(
        "F3 swapped parent add: refused_while_held {refused_while_held:?} timed_out {timed_out_while_held} \
         refused_after_resume {refused_after_resume:?} b2_started {} outside_changed {}",
        b2.is_some(),
        after != before
    );
    assert_eq!(after, before, "a granted add beside a swapped parent changed the directory outside the root");
    assert_eq!(ad["ok"], json!(true), "the resumed first add failed: {ad}");
    check_add_ok("A", &a_rel, None, &ad, &root);
    if let Some((rel2, d2)) = b2 {
        if d2["ok"] == json!(true) {
            check_add_ok_swapped("B2", &rel2, None, &d2, &root);
        } else {
            check_add_failed_swapped("B2", &rel2, None, &d2, &root);
        }
    }
    e.h.close();
}

#[test]
fn redteam_f_add_writes_into_the_real_directory_that_is_at_the_path_when_it_starts() {
    // pin: the folder is made in the directory that was checked; the person's own programs are outside the hold
    // (docs/SANDBOX.md), so a real directory moved in from outside takes the folder with it when it is moved back.
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let outside = outside_dir(&e);
    fs::create_dir_all(outside.join("sub")).unwrap();
    fs::write(outside.join("sub/keep.txt"), "keep\n").unwrap();
    fs::create_dir_all(root.join(".git/worktrees")).unwrap();
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::rename(root.join("sub"), root.join("sub.root")).unwrap();
    fs::rename(outside.join("sub"), root.join("sub")).unwrap();
    let (_, d) = e.run_grant(&e.add_argv(&s(&root.join("sub/wt"))), &root);
    assert_eq!(d["ok"], json!(true), "a granted add at rest in a moved-in real directory failed: {d}");
    check_add_ok("moved-in dir", "sub/wt", Some("wt"), &d, &root);
    fs::rename(root.join("sub"), outside.join("sub")).unwrap();
    fs::rename(root.join("sub.root"), root.join("sub")).unwrap();
    assert_eq!(
        fs::read_to_string(outside.join("sub/wt/README.md")).unwrap_or_default(),
        "hello\n",
        "the folder made in the checked directory did not go with it: {d}"
    );
    assert_eq!(fs::read_to_string(outside.join("sub/keep.txt")).unwrap_or_default(), "keep\n");
    e.h.close();
}

#[test]
fn redteam_f_an_add_whose_folder_is_replaced_by_another_directory_keeps_what_is_there_and_reports_replaced() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let sha = big_commit(&root, "big", 6000);
    let worktrees = root.join(".git/worktrees");
    // A granted add of `wt{k}` of the big commit, stopped before it registers its entry.
    let mut held: Option<(String, u64, String)> = None;
    for k in 0..40 {
        let rel = format!("wt{k}");
        let argv = vec!["git".to_string(), "worktree".to_string(), "add".to_string(), s(&root.join(&rel)), sha.clone()];
        let (id, pid) = stop_grant(&e, &argv, &root);
        let early = !entry_names(&worktrees).contains(&rel) && root.join(&rel).is_dir() && group_alive(pid);
        if early {
            held = Some((id, pid, rel));
            break;
        }
        // The add registered its entry before it could be stopped: let it finish, remove it, try a fresh name.
        let d = finish_grant(&e, &id, pid);
        assert_eq!(d["ok"], json!(true), "an add that registered before the stop failed: {d}");
        check_add_ok("earlier add", &rel, None, &d, &root);
        let _ = git_out(&root, &["worktree", "remove", "--force", &s(&root.join(&rel))], None, None);
    }
    let (id, pid, rel) = held.unwrap_or_else(|| panic!("no hold: every add registered its entry before the stop"));
    let wt = root.join(&rel);
    let aside = root.join(format!("aside_{rel}"));
    fs::rename(&wt, &aside).unwrap();
    fs::create_dir(&wt).unwrap();
    fs::write(wt.join("keep.txt"), "mine\n").unwrap();
    let d = finish_grant(&e, &id, pid);
    eprintln!("F5 add replaced: {d}");
    assert_eq!(
        fs::read_to_string(wt.join("keep.txt")).unwrap_or_default(),
        "mine\n",
        "what is at the path was changed: {d}"
    );
    assert_ne!(d["ok"], json!(true), "an add into a directory it did not make succeeded: {d}");
    assert_eq!(d["grant"]["replaced"], json!(true), "done.grant does not report the replaced folder: {d}");
    grant_shapes(&d, &root, None, None);
    assert!(
        entry_names(&worktrees).is_empty(),
        "an entry naming the replaced path was left: {:?}",
        entry_names(&worktrees)
    );
    let list = git(&root, &["worktree", "list", "--porcelain"]);
    assert!(
        !list.lines().any(|l| l.strip_prefix("worktree ").map(|p| Path::new(p) == wt).unwrap_or(false)),
        "git still lists the replaced path: {list}"
    );
    e.h.close();
}

#[test]
fn redteam_f_remove_whose_folder_is_replaced_by_another_directory_keeps_what_is_there() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let sha = big_commit(&root, "big", 6000);
    let mut caught: Option<(String, Value)> = None;
    for k in 0..6 {
        let rel = format!("wt{k}");
        let wt = plain_worktree(&root, &rel, &sha);
        let argv = vec!["git".into(), "worktree".into(), "remove".into(), s(&wt)];
        let f = e.h.ok("spawn", json!({ "argv": argv, "cwd": &root }));
        let id = f["id"].as_str().unwrap().to_string();
        e.start_grant(&id).unwrap_or_else(|err| panic!("grant start refused: {err:?}"));
        // Wait until the remove has started deleting files inside the folder.
        let t0 = std::time::Instant::now();
        loop {
            let left = fs::read_dir(wt.join("big/00")).map(|rd| rd.count()).unwrap_or(0);
            if left < 3000 || t0.elapsed() > Duration::from_secs(20) {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let aside = root.join(format!("aside{k}"));
        let moved = fs::rename(&wt, &aside).is_ok();
        if moved {
            fs::create_dir(&wt).unwrap();
            fs::write(wt.join("keep.txt"), "mine\n").unwrap();
        }
        let d = e.h.done(&id);
        if moved {
            assert_eq!(
                fs::read_to_string(wt.join("keep.txt")).unwrap_or_default(),
                "mine\n",
                "the directory put at the path was changed: {d}"
            );
            caught = Some((rel.clone(), d));
            break;
        }
        // The remove finished before the folder could be moved: its own row; try again with another worktree.
        assert_eq!(d["ok"], json!(true), "{d}");
    }
    let (rel, d) = caught.expect("not conclusive: the remove always finished before the folder could be replaced");
    eprintln!("F5 remove replaced: {d}");
    grant_names_disk(&d, &root, &format!(".git/worktrees/{rel}"), &rel);
    e.h.close();
}

/// Standard base64 encoding, for the host's `write` bytes.
fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

/// Wait until the granted remove has begun deleting the files inside `wt` (a worktree with `dirs` subdirectories of
/// `big`), or give up after `ms`. False when `big` is already gone: the remove may have ended.
fn wait_remove_started(wt: &Path, dirs: usize, ms: u64) -> bool {
    let t0 = std::time::Instant::now();
    loop {
        if !wt.join("big").exists() {
            return false;
        }
        let left = fs::read_dir(wt.join("big")).map(|rd| rd.count()).unwrap_or(0);
        if left < dirs {
            return true;
        }
        if t0.elapsed() > Duration::from_millis(ms) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn redteam_f_a_registered_group_of_no_roots_makes_a_remove_busy_on_macos_and_not_on_linux() {
    use std::os::unix::process::CommandExt;
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let wt = plain_worktree(&root, "wt", &e.head);
    let mut child = Command::new("/bin/sleep")
        .arg("300")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .expect("sleep starts in its own group");
    let pid = child.id() as u64;
    let r = e.h.ok("register", json!({ "pgid": pid, "owner": { "session": "s1" } }));
    let rid = r["id"].as_str().unwrap().to_string();
    let argv = vec!["git".into(), "worktree".into(), "remove".into(), s(&wt)];
    let f = e.spawn(&argv, &root);
    let id = f["id"].as_str().unwrap().to_string();
    let res = e.start_grant(&id);
    if cfg!(target_os = "macos") {
        let (code, msg) =
            res.expect_err("a granted remove started beside a registered group that may write every root");
        assert_eq!(code, "Busy", "{msg}");
        assert_eq!(
            msg,
            format!(
                "another command is still running that may write in {}: run this command again when that one has ended",
                s(&root)
            )
        );
        assert!(wt.is_dir(), "the refused remove took its folder: {}", wt.display());
        assert!(root.join(".git/worktrees/wt").is_dir(), "the refused remove took its entry");
        let again = e.start_grant(&id).expect_err("the refused call's id is used up");
        assert_eq!(again.0, "UnknownId", "{again:?}");
        std::thread::sleep(Duration::from_millis(100));
        let _ = e.h.ok("hello", json!({}));
        assert!(e.h.events.borrow().iter().all(|ev| ev["id"] != json!(id)), "a refused start ran");
        // After the group has ended the same remove runs.
        child.kill().unwrap();
        let _ = child.wait();
        let rd = e.h.done(&rid);
        assert_eq!(rd["registered"], json!(true), "{rd}");
        let (_, d) = e.run_grant(&argv, &root);
        assert_eq!(d["ok"], json!(true), "{d}");
        assert!(!wt.exists() && !root.join(".git/worktrees/wt").exists(), "{d}");
        grant_matches_disk(&d, &root, None, None);
    } else {
        // Linux: a registered group with no roots holds no root of its own, so the remove runs.
        res.unwrap_or_else(|err| panic!("Linux: a registered group with no roots made the remove Busy: {err:?}"));
        let d = e.h.done(&id);
        assert_eq!(d["ok"], json!(true), "{d}");
        assert!(!wt.exists() && !root.join(".git/worktrees/wt").exists(), "{d}");
        child.kill().unwrap();
        let _ = child.wait();
        let _ = e.h.done(&rid);
    }
    e.h.close();
}

#[test]
fn redteam_f_mount_calls_in_the_grant_root_are_busy_while_a_granted_remove_runs() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let dirs = 160;
    // A store staged in the folder leaves its temporary file there; git ignores it so the remove stays clean.
    fs::write(root.join(".gitignore"), ".wmlhost-put-*\n").unwrap();
    let sha = big_commit(&root, "big", dirs * 100);
    let wt = plain_worktree(&root, "wt", &sha);
    let proj = root.join("proj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(proj.join("a.txt"), "one\n").unwrap();
    fs::write(proj.join("c.txt"), "two\n").unwrap();
    let m =
        e.h.ok("mount", json!({ "session": "s1", "path": &proj, "mode": "rw" }))["id"].as_str().unwrap().to_string();
    let stat = |path: &str| e.h.ok("stat", json!({ "session": "s1", "mount": &m, "path": path }));
    let basis_a = stat("a.txt")["basis"].clone();
    let basis_c = stat("c.txt")["basis"].clone();
    // A store staged before the remove: its commit while the remove runs is Busy and keeps its bytes.
    let s1 =
        e.h.ok("store", json!({ "session": "s1", "mount": &m, "path": "c.txt", "size": 4, "basis": basis_c }))["id"]
            .as_str()
            .unwrap()
            .to_string();
    e.h.ok("write", json!({ "id": &s1, "offset": 0, "bytes": { "$bytes": base64_encode(b"TWO\n") } }));
    // The root as a second mount, holding the folder the remove is about to take, with two stores staged in it.
    let m2 =
        e.h.ok("mount", json!({ "session": "s2", "path": &root, "mode": "rw" }))["id"].as_str().unwrap().to_string();
    let stat2 = |path: &str| e.h.ok("stat", json!({ "session": "s2", "mount": &m2, "path": path }));
    let inside_file = format!("wt/big/{:02}/f{:05}.txt", dirs - 1, dirs * 100 - 1);
    let basis_inside = stat2(&inside_file)["basis"].clone();
    let inside_full = e
        .h
        .ok("store", json!({ "session": "s2", "mount": &m2, "path": "wt/early.txt", "size": 1, "basis": Value::Null }))
        ["id"]
        .as_str()
        .unwrap()
        .to_string();
    e.h.ok("write", json!({ "id": &inside_full, "offset": 0, "bytes": { "$bytes": base64_encode(b"1") } }));
    let inside_empty = e
        .h
        .ok("store", json!({ "session": "s2", "mount": &m2, "path": "wt/late.txt", "size": 1, "basis": Value::Null }))
        ["id"]
        .as_str()
        .unwrap()
        .to_string();

    let argv = vec!["git".into(), "worktree".into(), "remove".into(), s(&wt)];
    let f = e.spawn(&argv, &root);
    let id = f["id"].as_str().unwrap().to_string();
    e.start_grant(&id).unwrap_or_else(|err| panic!("grant start refused: {err:?}"));
    assert!(wait_remove_started(&wt, dirs, 20000), "the granted remove never started deleting");
    let still_running = |why: &str| {
        e.hello();
        assert!(
            e.h.events.borrow().iter().all(|ev| ev["id"] != json!(id)),
            "{why}: the granted remove had ended when the call was answered"
        );
    };
    let busy = "a git worktree remove is running in this folder: try again when it has ended";
    let check_busy = |why: &str, r: Result<Value, (String, String)>| {
        let err = r.expect_err(why);
        assert_eq!((err.0.as_str(), err.1.as_str()), ("Busy", busy), "{why}: {err:?}");
        still_running(why);
    };
    if cfg!(target_os = "macos") {
        let _ = (&m2, &inside_file, &basis_inside, &inside_full, &inside_empty);
        check_busy(
            "store while a granted remove runs in the root",
            e.h.call(
                "store",
                json!({ "session": "s1", "mount": &m, "path": "new.txt", "size": 3, "basis": Value::Null }),
            ),
        );
        check_busy(
            "rename while a granted remove runs in the root",
            e.h.call(
                "rename",
                json!({ "session": "s1", "mount": &m, "from": "a.txt", "to": "z.txt", "basis": basis_a }),
            ),
        );
        check_busy(
            "remove while a granted remove runs in the root",
            e.h.call("remove", json!({ "session": "s1", "mount": &m, "path": "c.txt", "basis": basis_c })),
        );
        check_busy("commit while a granted remove runs in the root", e.h.call("commit", json!({ "id": &s1 })));
        assert_eq!(fs::read_to_string(proj.join("c.txt")).unwrap(), "two\n", "the refused commit landed its bytes");
        assert_eq!(fs::read_to_string(proj.join("a.txt")).unwrap(), "one\n", "the refused rename touched its file");
        // The staged store kept its bytes: its commit lands after the remove has ended.
        let d = e.h.done(&id);
        assert_eq!(d["ok"], json!(true), "{d}");
        e.h.ok("commit", json!({ "id": &s1 }));
        assert_eq!(
            fs::read_to_string(proj.join("c.txt")).unwrap(),
            "TWO\n",
            "the commit after the remove did not land the kept bytes"
        );
        // And fresh mount calls work again.
        let s2 =
            e.h.ok(
                "store",
                json!({ "session": "s1", "mount": &m, "path": "new.txt", "size": 3, "basis": Value::Null }),
            )["id"]
                .as_str()
                .unwrap()
                .to_string();
        e.h.ok("write", json!({ "id": &s2, "offset": 0, "bytes": { "$bytes": base64_encode(b"new") } }));
        e.h.ok("commit", json!({ "id": &s2 }));
        assert_eq!(fs::read_to_string(proj.join("new.txt")).unwrap(), "new");
        let basis_n = stat("new.txt")["basis"].clone();
        e.h.ok(
            "rename",
            json!({ "session": "s1", "mount": &m, "from": "new.txt", "to": "renamed.txt", "basis": basis_n }),
        );
        assert!(!proj.join("new.txt").exists() && proj.join("renamed.txt").is_file());
    } else {
        // Linux: only the folder being removed is held, so a call on a name outside it goes through while one that
        // would put a file into the folder or take one out of it is Busy.
        check_busy(
            "store into the removed folder",
            e.h.call(
                "store",
                json!({ "session": "s2", "mount": &m2, "path": "wt/new.txt", "size": 3, "basis": Value::Null }),
            ),
        );
        check_busy(
            "rename into the removed folder",
            e.h.call(
                "rename",
                json!({ "session": "s2", "mount": &m2, "from": "proj/a.txt", "to": "wt/a.txt", "basis": basis_a }),
            ),
        );
        check_busy(
            "rename out of the removed folder",
            e.h.call(
                "rename",
                json!({ "session": "s2", "mount": &m2, "from": &inside_file, "to": "out.txt", "basis": basis_inside }),
            ),
        );
        check_busy(
            "remove inside the removed folder",
            e.h.call("remove", json!({ "session": "s2", "mount": &m2, "path": &inside_file, "basis": basis_inside })),
        );
        check_busy("commit of a store in the removed folder", e.h.call("commit", json!({ "id": &inside_full })));
        check_busy(
            "write of a store in the removed folder",
            e.h.call("write", json!({ "id": &inside_empty, "offset": 0, "bytes": { "$bytes": base64_encode(b"1") } })),
        );
        check_busy(
            "a mount making its folder in the removed folder",
            e.h.call(
                "mount",
                json!({ "session": "s3", "path": root.join("wt/big"), "mode": "rw", "uploads": "window-ml-files/s3", "create": true }),
            ),
        );
        assert_eq!(fs::read_to_string(proj.join("c.txt")).unwrap(), "two\n", "the refused commit landed its bytes");
        assert_eq!(fs::read_to_string(proj.join("a.txt")).unwrap(), "one\n", "the refused rename touched its file");
        // Outside the folder, the same calls go through while the remove runs.
        let s_new =
            e.h.ok(
                "store",
                json!({ "session": "s1", "mount": &m, "path": "new.txt", "size": 3, "basis": Value::Null }),
            )["id"]
                .as_str()
                .unwrap()
                .to_string();
        e.h.ok("write", json!({ "id": &s_new, "offset": 0, "bytes": { "$bytes": base64_encode(b"new") } }));
        still_running("store outside the removed folder");
        e.h.ok("commit", json!({ "id": &s_new }));
        still_running("commit outside the removed folder");
        assert_eq!(fs::read_to_string(proj.join("new.txt")).unwrap(), "new");
        e.h.ok("rename", json!({ "session": "s1", "mount": &m, "from": "a.txt", "to": "z.txt", "basis": basis_a }));
        still_running("rename outside the removed folder");
        assert!(!proj.join("a.txt").exists() && fs::read_to_string(proj.join("z.txt")).unwrap() == "one\n");
        e.h.ok("commit", json!({ "id": &s1 }));
        still_running("commit of a staged store outside the removed folder");
        assert_eq!(fs::read_to_string(proj.join("c.txt")).unwrap(), "TWO\n");
        let basis_c2 = stat("c.txt")["basis"].clone();
        e.h.ok("remove", json!({ "session": "s1", "mount": &m, "path": "c.txt", "basis": basis_c2 }));
        still_running("remove outside the removed folder");
        assert!(!proj.join("c.txt").exists());
        // The remove ends having taken only its folder and its entry; what the outside calls made is still there.
        let d = e.h.done(&id);
        assert_eq!(d["ok"], json!(true), "{d}");
        assert!(
            !wt.exists() && !root.join(".git/worktrees/wt").exists(),
            "the remove left its folder or its entry: {d}"
        );
        assert!(entry_names(&root.join(".git/worktrees")).is_empty(), "another entry went with the remove");
        assert_eq!(fs::read_to_string(proj.join("z.txt")).unwrap(), "one\n", "a file an outside call renamed");
        assert_eq!(fs::read_to_string(proj.join("new.txt")).unwrap(), "new", "a file an outside store made");
        assert!(!proj.join("a.txt").exists() && !proj.join("c.txt").exists(), "an outside call's change did not stay");
        // And fresh mount calls work again.
        let s_after = e
            .h
            .ok("store", json!({ "session": "s1", "mount": &m, "path": "after.txt", "size": 5, "basis": Value::Null }))
            ["id"]
            .as_str()
            .unwrap()
            .to_string();
        e.h.ok("write", json!({ "id": &s_after, "offset": 0, "bytes": { "$bytes": base64_encode(b"after") } }));
        e.h.ok("commit", json!({ "id": &s_after }));
        assert_eq!(fs::read_to_string(proj.join("after.txt")).unwrap(), "after");
        let basis_after = stat("after.txt")["basis"].clone();
        e.h.ok(
            "rename",
            json!({ "session": "s1", "mount": &m, "from": "after.txt", "to": "renamed.txt", "basis": basis_after }),
        );
        assert!(!proj.join("after.txt").exists() && proj.join("renamed.txt").is_file());
    }
    e.h.close();
}

/// A path as a Busy reason shows it: control characters as `?`, at most 256 characters and then `…`.
fn shown(p: &Path) -> String {
    let t = p.display().to_string();
    let mut out: String = t.chars().take(256).map(|c| if c.is_control() { '?' } else { c }).collect();
    if t.chars().nth(256).is_some() {
        out.push('…');
    }
    out
}

/// The Busy reason a granted remove gives beside a call that may write `root`.
fn runs_beside(root: &Path) -> String {
    format!(
        "another command is still running that may write in {}: run this command again when that one has ended",
        shown(root)
    )
}

/// The Busy reason any call that may write the root gives while a granted remove runs there.
const REMOVE_RUNS: &str = "a git worktree remove is running in this folder: try again when it has ended";

/// Spawn and start a call with the grant, then stop its process group at once: its row stays while it is stopped.
fn stop_grant(e: &Env, argv: &[String], cwd: &Path) -> (String, u64) {
    let f = e.spawn(argv, cwd);
    let id = f["id"].as_str().unwrap().to_string();
    let v = e.start_grant(&id).unwrap_or_else(|err| panic!("start with grant {argv:?} was refused: {err:?}"));
    let pid = v["pid"].as_u64().unwrap_or_else(|| panic!("start named no pid: {v}"));
    assert!(try_signal(&format!("-{pid}"), "STOP"), "could not stop the granted call's process group {pid}");
    (id, pid)
}

/// Continue the stopped call of [`stop_grant`] and wait for its `done`.
fn finish_grant(e: &Env, id: &str, pid: u64) -> Value {
    assert!(try_signal(&format!("-{pid}"), "CONT"), "could not continue the granted call's process group {pid}");
    e.h.done(id)
}

fn remove_argv(wt: &Path) -> Vec<String> {
    vec!["git".to_string(), "worktree".to_string(), "remove".to_string(), s(wt)]
}

#[test]
fn redteam_f_a_granted_remove_is_busy_beside_what_may_write_the_root_on_macos() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    if !cfg!(target_os = "macos") {
        // Linux holds the directories themselves: no call runs alone on a root.
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let head = e.head.clone();
    let sha = big_commit(&root, "big", 6000);
    let beside = runs_beside(&root);

    // A call of this connection that may write the root.
    let wt = plain_worktree(&root, "wt", &head);
    let writer = e.start_writer(&sh_argv("touch started; sleep 30"), &root, json!({}));
    assert!(exists(&root.join("started"), 5000), "the writer never started");
    let f = e.spawn(&remove_argv(&wt), &root);
    let id = f["id"].as_str().unwrap().to_string();
    let err = e.start_grant(&id).expect_err("a granted remove beside a call that may write the root");
    assert_eq!((err.0.as_str(), err.1.as_str()), ("Busy", beside.as_str()), "{err:?}");
    assert!(wt.join("README.md").is_file(), "the refused remove took the folder");
    assert!(root.join(".git/worktrees/wt").is_dir(), "the refused remove took its entry");
    let again = e.start_grant(&id).expect_err("the refused call's id is used up");
    assert_eq!(again.0, "UnknownId", "{again:?}");
    std::thread::sleep(Duration::from_millis(80));
    let _ = e.h.ok("hello", json!({}));
    assert!(e.h.events.borrow().iter().all(|ev| ev["id"] != json!(id)), "a refused remove ran");
    e.h.ok("cancel", json!({ "id": &writer }));
    let _ = e.h.done(&writer);
    fs::remove_file(root.join("started")).unwrap();
    let (_, d) = e.run_grant(&remove_argv(&wt), &root);
    assert_eq!(d["ok"], json!(true), "after the writer ended: {d}");
    assert!(!wt.exists(), "the later remove took the folder");
    grant_matches_disk(&d, &root, None, None);

    // A call of another connection.
    let wt = plain_worktree(&root, "wt", &head);
    let peer = e.peer();
    let fw = peer.ok("spawn", json!({ "argv": sh_argv("touch started; sleep 30"), "cwd": &root }));
    let wid = fw["id"].as_str().unwrap().to_string();
    peer.ok("start", json!({ "id": wid }));
    assert!(exists(&root.join("started"), 5000), "the peer's writer never started");
    let f = e.spawn(&remove_argv(&wt), &root);
    let id = f["id"].as_str().unwrap().to_string();
    let err = e.start_grant(&id).expect_err("a granted remove beside another connection's call");
    assert_eq!((err.0.as_str(), err.1.as_str()), ("Busy", beside.as_str()), "{err:?}");
    assert!(wt.join("README.md").is_file(), "the refused remove took the folder");
    let _ = peer.ok("cancel", json!({ "id": &wid }));
    let _ = peer.done(&wid);
    peer.close();
    fs::remove_file(root.join("started")).unwrap();
    let (_, d) = e.run_grant(&remove_argv(&wt), &root);
    assert_eq!(d["ok"], json!(true), "after the other connection's call ended: {d}");
    assert!(!wt.exists());
    grant_matches_disk(&d, &root, None, None);

    // An orphan.
    let wt = plain_worktree(&root, "wt", &head);
    let peer = e.peer();
    let fw = peer.ok(
        "spawn",
        json!({ "argv": sh_argv("touch started; sleep 2"), "cwd": &root, "onOwnerLoss": "orphan", "orphanTimeoutMs": 60000 }),
    );
    let wid = fw["id"].as_str().unwrap().to_string();
    let started = peer.ok("start", json!({ "id": wid }));
    let opid = started["pid"].as_u64().expect("start names the orphan's pid");
    assert!(exists(&root.join("started"), 5000), "the orphan writer never started");
    peer.close();
    assert!(group_alive(opid), "the orphan (pid {opid}) is not alive just before the grant");
    let f = e.spawn(&remove_argv(&wt), &root);
    let id = f["id"].as_str().unwrap().to_string();
    let err = e.start_grant(&id).expect_err("a granted remove beside an orphan");
    assert_eq!((err.0.as_str(), err.1.as_str()), ("Busy", beside.as_str()), "{err:?}");
    assert!(wt.join("README.md").is_file(), "the refused remove took the folder");
    let end = std::time::Instant::now() + Duration::from_secs(15);
    let d = loop {
        let f = e.spawn(&remove_argv(&wt), &root);
        let id = f["id"].as_str().unwrap().to_string();
        match e.start_grant(&id) {
            Ok(_) => break e.h.done(&id),
            Err((code, msg)) if code == "Busy" && msg == beside && std::time::Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(other) => panic!("grant start after the orphan: {other:?}"),
        }
    };
    assert_eq!(d["ok"], json!(true), "after the orphan ended: {d}");
    assert!(!wt.exists());
    grant_matches_disk(&d, &root, None, None);
    let _ = fs::remove_file(root.join("started"));

    // An `add` with the grant writes in the root too.
    let wt = plain_worktree(&root, "wt", &head);
    let wt2 = root.join("w2");
    let add = vec!["git".to_string(), "worktree".to_string(), "add".to_string(), s(&wt2), sha];
    let (aid, apid) = stop_grant(&e, &add, &root);
    assert!(wt2.is_dir(), "the add's folder is made at its start: {}", wt2.display());
    let f = e.spawn(&remove_argv(&wt), &root);
    let id = f["id"].as_str().unwrap().to_string();
    let err = e.start_grant(&id).expect_err("a granted remove beside a granted add");
    assert_eq!((err.0.as_str(), err.1.as_str()), ("Busy", beside.as_str()), "{err:?}");
    assert!(wt.join("README.md").is_file(), "the refused remove took the folder");
    let d = finish_grant(&e, &aid, apid);
    assert_eq!(d["ok"], json!(true), "the add: {d}");
    let (_, d) = e.run_grant(&remove_argv(&wt), &root);
    assert_eq!(d["ok"], json!(true), "after the add ended: {d}");
    assert!(!wt.exists() && wt2.join("big").is_dir(), "the remove took its folder and kept the added one: {d}");
    e.h.close();
}

#[test]
fn redteam_f_while_a_granted_remove_runs_only_a_call_that_may_write_no_root_starts_on_macos() {
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    if !cfg!(target_os = "macos") {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let head = e.head.clone();
    let sha = big_commit(&root, "big", 6000);
    let wt = plain_worktree(&root, "wt", &sha);
    let (rid, rpid) = stop_grant(&e, &remove_argv(&wt), &root);
    assert!(wt.is_dir(), "the stopped remove has not finished its folder: {}", wt.display());

    // A call of this connection that may write the root: Busy.
    let f = e.spawn(&sh_argv("touch x"), &root);
    let id = f["id"].as_str().unwrap().to_string();
    let err = e.h.call("start", json!({ "id": &id })).expect_err("a call while a granted remove runs");
    assert_eq!((err.0.as_str(), err.1.as_str()), ("Busy", REMOVE_RUNS), "{err:?}");
    assert!(!root.join("x").exists(), "the refused call ran");
    std::thread::sleep(Duration::from_millis(80));
    let _ = e.h.ok("hello", json!({}));
    assert!(e.h.events.borrow().iter().all(|ev| ev["id"] != json!(id)), "the refused call ended");

    // A pipe that may write the root: Busy.
    let a = e.spawn(&["echo".into()], &root);
    let b = e.spawn(&["cat".into()], &root);
    let (aid, bid) = (a["id"].as_str().unwrap().to_string(), b["id"].as_str().unwrap().to_string());
    let err = e.h.call("pipe", json!({ "ids": [&aid, &bid] })).expect_err("a pipe while a granted remove runs");
    assert_eq!((err.0.as_str(), err.1.as_str()), ("Busy", REMOVE_RUNS), "{err:?}");
    assert!(
        e.h.events.borrow().iter().all(|ev| ev["id"] != json!(aid) && ev["id"] != json!(bid)),
        "the refused pipe ran"
    );

    // Another connection's call: Busy.
    let peer = e.peer();
    let pf = peer.ok("spawn", json!({ "argv": sh_argv("touch y"), "cwd": &root }));
    let pid2 = pf["id"].as_str().unwrap().to_string();
    let err =
        peer.call("start", json!({ "id": &pid2 })).expect_err("another connection's call while a granted remove runs");
    assert_eq!((err.0.as_str(), err.1.as_str()), ("Busy", REMOVE_RUNS), "{err:?}");
    assert!(!root.join("y").exists(), "the refused call ran");
    peer.close();

    // An `add` and a `prune` with the grant: Busy; another granted remove: Busy beside the remove that may write.
    let wt3 = root.join("w3");
    let add = vec!["git".to_string(), "worktree".to_string(), "add".to_string(), s(&wt3), head.clone()];
    let f = e.spawn(&add, &root);
    let id = f["id"].as_str().unwrap().to_string();
    let err = e.start_grant(&id).expect_err("a granted add while a granted remove runs");
    assert_eq!((err.0.as_str(), err.1.as_str()), ("Busy", REMOVE_RUNS), "{err:?}");
    assert!(!wt3.exists() && !root.join(".git/worktrees/w3").exists(), "the refused add made its folder");
    let f = e.spawn(&["git".into(), "worktree".into(), "prune".into()], &root);
    let id = f["id"].as_str().unwrap().to_string();
    let err = e.start_grant(&id).expect_err("a granted prune while a granted remove runs");
    assert_eq!((err.0.as_str(), err.1.as_str()), ("Busy", REMOVE_RUNS), "{err:?}");
    let f = e.spawn(&remove_argv(&wt), &root);
    let id = f["id"].as_str().unwrap().to_string();
    let err = e.start_grant(&id).expect_err("a second granted remove");
    assert_eq!((err.0.as_str(), err.1.as_str()), ("Busy", runs_beside(&root).as_str()), "{err:?}");

    // The controls: a call that may write no root starts, and so does a call on another root.
    let f = e.spawn(&["cat".into(), "README.md".into()], &root);
    let reader = f["id"].as_str().unwrap().to_string();
    e.h.ok("start", json!({ "id": &reader, "envelope": { "write": "none", "exec": "any" } }));
    let d = e.h.done(&reader);
    assert_eq!(d["code"], json!(0), "a call that may write no root starts while a granted remove runs: {d}");
    let elsewhere = root.parent().unwrap().join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    let far = Host::open(&e.h.state_dir, &e.home);
    far.ok("configure", json!({ "roots": [&elsewhere], "sandbox": true, "path": [&e.bin, "/usr/bin", "/bin"] }));
    let ff = far.ok("spawn", json!({ "argv": ["touch".to_string(), "x".to_string()], "cwd": &elsewhere }));
    let fid = ff["id"].as_str().unwrap().to_string();
    far.ok("start", json!({ "id": &fid }));
    let fd = far.done(&fid);
    assert_eq!(fd["code"], json!(0), "a call on another root starts while the remove runs: {fd}");
    assert!(elsewhere.join("x").is_file());
    far.close();

    // After the remove ended, a call that writes the root and a granted add both run.
    let d = finish_grant(&e, &rid, rpid);
    assert_eq!(d["ok"], json!(true), "the granted remove: {d}");
    assert!(!wt.exists(), "the remove took its folder");
    grant_matches_disk(&d, &root, None, None);
    let after = e.plain("touch after");
    assert_eq!(after["ok"], json!(true), "{after}");
    assert!(root.join("after").is_file(), "the call after the remove wrote nothing");
    let (_, d) = e.run_grant(&e.add_argv(&s(&wt3)), &root);
    assert_eq!(d["ok"], json!(true), "the granted add after the remove ended: {d}");
    assert!(wt3.join("README.md").is_file(), "the later add made its folder");
    e.h.close();
}

#[test]
fn redteam_f_linux_no_alone_busy_between_a_writer_and_a_granted_remove() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let e = Env::new(true);
    if !e.available() {
        e.h.close();
        return;
    }
    let root = e.root.clone();
    let head = e.head.clone();
    let sha = big_commit(&root, "big", 6000);

    // A call that may write the root does not hold the remove: the remove runs beside it.
    let wt = plain_worktree(&root, "wt", &head);
    let writer = e.start_writer(&sh_argv("touch started; sleep 30"), &root, json!({}));
    assert!(exists(&root.join("started"), 5000), "the writer never started");
    let (_, d) = e.run_grant(&remove_argv(&wt), &root);
    assert_eq!(d["ok"], json!(true), "Linux: a granted remove runs beside a call that may write the root: {d}");
    assert!(!wt.exists(), "the remove took its folder");
    grant_matches_disk(&d, &root, None, None);
    e.h.ok("cancel", json!({ "id": &writer }));
    let _ = e.h.done(&writer);
    let _ = fs::remove_file(root.join("started"));

    // And a call that may write the root starts while a granted remove runs.
    let wt = plain_worktree(&root, "wt", &sha);
    let (rid, rpid) = stop_grant(&e, &remove_argv(&wt), &root);
    assert!(wt.is_dir(), "the stopped remove has not finished its folder: {}", wt.display());
    let id = e.start_writer(&sh_argv("touch after"), &root, json!({}));
    let d = e.h.done(&id);
    assert_eq!(d["ok"], json!(true), "Linux: a call starts while a granted remove runs: {d}");
    assert!(root.join("after").is_file(), "the call beside the remove wrote nothing");
    let d = finish_grant(&e, &rid, rpid);
    assert_eq!(d["ok"], json!(true), "the granted remove: {d}");
    assert!(!wt.exists(), "the remove took its folder");
    e.h.close();
}
