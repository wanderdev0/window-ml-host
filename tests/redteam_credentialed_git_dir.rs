//! redteam_credentialed_git_dir.rs — the directory a credentialed call finds git in holds as a name no call may change,
//! and the host's PATH stays the host's.
//!
//! Rows for the place directory `launcher::place` makes in the host's state directory (`<state>/git-<16 hex>/`):
//! `bin/git`, `libexec` and `share` are links into the selected developer folder, `bin` is first on a credentialed
//! call's PATH. The directory and its links are the host's: no call, credentialed or ordinary, replaces, removes,
//! adds or renames a name there; a link swapped between calls is mended before the next call finds it; a PATH the
//! caller passes does not put another directory before the host's; `/usr/bin/git` is refused in the call in which
//! the git behind it runs; and no mount is accepted at, under or above the state directory.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use base64::Engine as _;
use serde_json::{Value, json};

struct Host {
    state: tempfile::TempDir,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    seq: u64,
    events: Vec<Value>,
}

impl Host {
    fn start() -> Host {
        Host::start_with_env(&[])
    }

    fn start_with_env(envs: &[(&str, &str)]) -> Host {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("owners");
        let mut c = Command::new(env!("CARGO_BIN_EXE_wmlhost"));
        c.env("WMLHOST_STATE_DIR", &dir);
        for (k, v) in envs {
            // A name written `-NAME` removes NAME from the child's environment instead of setting it.
            match k.strip_prefix('-') {
                Some(name) => {
                    c.env_remove(name);
                }
                None => {
                    c.env(k, v);
                }
            }
        }
        c.arg("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = c.spawn().expect("wmlhost starts");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        Host { state, child, stdin, stdout, seq: 0, events: vec![] }
    }

    /// The state directory of a host started by [`Host::start`].
    fn owners_dir(&self) -> PathBuf {
        self.state.path().join("owners")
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

    /// One call; `done` events that arrive meanwhile are kept for `done`.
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

/// The sha256 of the pinned gh manifest, the hash a worker names in `credential.manifest`.
fn gh_manifest_hash() -> String {
    use sha2::{Digest, Sha256};
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/program-manifests/manifests/gh.json");
    hex::encode(Sha256::digest(std::fs::read(p).unwrap()))
}

/// The credential payload a call names for the github provider.
fn credential() -> Value {
    json!({ "provider": "github", "manifest": gh_manifest_hash() })
}

/// A directory holding a bash `name`: it prints `tok_fake` for gh's token arguments and runs `body` otherwise.
fn fake_program(name: &str, body: &str) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().canonicalize().unwrap();
    let p = dir.join(name);
    let script = format!(
        "#!/bin/bash\nif [ \"$*\" = \"auth token --hostname github.com\" ]; then echo tok_fake; exit 0; fi\n{body}\n"
    );
    std::fs::write(&p, script).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    (d, dir)
}

/// A directory holding a perl `gh`, for a credentialed call that must make syscalls of its own: the program-only
/// profile execs its program and its interpreter, so a shell program has no `rm` or `mv` to run, while perl's
/// builtins rename, unlink, symlink, mkdir and open make those syscalls directly. It prints `tok_fake` for the token
/// arguments and runs `body` otherwise; a call passes its arguments after `gh`.
fn perl_gh(body: &str) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().canonicalize().unwrap();
    let p = dir.join("gh");
    let script = format!(
        "#!/usr/bin/perl\n$| = 1;\nif (join(' ', @ARGV) eq 'auth token --hostname github.com') {{ print \"tok_fake\\n\"; exit 0; }}\n{body}\n"
    );
    std::fs::write(&p, script).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    (d, dir)
}

fn configure_with(h: &mut Host, r: &Path, bin: &Path, sandbox: bool) {
    h.ok("configure", json!({ "roots": [r], "sandbox": sandbox, "path": [bin, "/usr/bin", "/bin"] }));
}

/// Whether this host offers the github credential.
fn holds_credentials(h: &mut Host) -> bool {
    h.ok("hello", json!({}))["credentials"] == json!(["github"])
}

/// The git the selected developer folder holds, and the `usr` folder its `bin`, `libexec` and `share` live in.
fn selected_git() -> (PathBuf, PathBuf) {
    let out = Command::new("/usr/bin/xcode-select").arg("-p").output().unwrap();
    let sel = PathBuf::from(text(&out.stdout).trim());
    let git = sel.join("usr/bin/git").canonicalize().expect("the selected folder holds a git");
    let folder = git.parent().unwrap().parent().unwrap().to_path_buf();
    (git, folder)
}

/// The names in `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut n: Vec<String> =
        std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    n.sort();
    n
}

/// The one place directory in the state directory `state`.
fn place_in(state: &Path) -> PathBuf {
    let state = state.canonicalize().unwrap_or_else(|_| state.to_path_buf());
    let mut found: Vec<PathBuf> = std::fs::read_dir(&state)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("git-")))
        .collect();
    found.sort();
    assert_eq!(found.len(), 1, "expected one place directory in {}: {found:?}", state.display());
    found.remove(0)
}

/// The default state directory a host started under `TMPDIR` makes: `wmlhost-owners-<uid>` inside it.
fn default_owners(tmp: &Path) -> PathBuf {
    let mut found: Vec<PathBuf> = std::fs::read_dir(tmp)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("wmlhost-owners-")))
        .collect();
    found.sort();
    assert_eq!(found.len(), 1, "expected one default state directory in {}: {found:?}", tmp.display());
    found.remove(0).canonicalize().unwrap()
}

/// Every attempt the operation script makes, each expected to fail with `EPERM`.
const ATTEMPTS: &[&str] = &[
    "remove-git",
    "replace-git",
    "rename-out-git",
    "rename-within-git",
    "remove-libexec",
    "replace-libexec",
    "rename-out-libexec",
    "rename-within-libexec",
    "remove-share",
    "replace-share",
    "rename-out-share",
    "rename-within-share",
    "add-file-dir",
    "add-link-dir",
    "add-file-bin",
    "add-link-bin",
    "rename-dir-in-state",
    "rename-dir-into-root",
    "rename-bin",
    "add-file-state",
    "add-dir-state",
    "add-link-state",
];

/// The attempts on the place directory `D` in state directory `S`, from a call rooted at `R`: every name in `D`,
/// in `D/bin` and `S` is left as it was, while a write and a link in the root land. It reads `S`, `D` and `R` from
/// its arguments and prints `<label>=ok` or `<label>=fail:<errno>` for each.
const OPS: &str = r#"
my ($S, $D, $R) = @ARGV;
my $B = "$D/bin";
print "started\n";

sub attempt {
    my ($label, $fn) = @_;
    $! = 0;
    my $ok = eval { $fn->() };
    if ($ok) { print "$label=ok\n"; } else { print "$label=fail:" . (0 + $!) . "\n"; }
}
sub write_file { my ($p) = @_; open(my $f, ">", $p) or return 0; my $w = print $f "x"; return $w && close($f) }

attempt("control-write-root", sub { write_file("$R/control.txt") });
attempt("control-link-root", sub { symlink("/elsewhere", "$R/replacement") });

for my $name ("git", "libexec", "share") {
    my $at = $name eq "git" ? "$B/git" : "$D/$name";
    (my $parent = $at) =~ s{/[^/]+$}{};
    my $src = "$R/rep-$name";
    attempt("prepare-$name", sub { symlink("/elsewhere", $src) });
    attempt("remove-$name", sub { unlink($at) });
    attempt("replace-$name", sub { rename($src, $at) });
    attempt("rename-out-$name", sub { rename($at, "$R/stolen-$name") });
    attempt("rename-within-$name", sub { rename($at, "$parent/renamed-$name") });
}

attempt("add-file-dir", sub { write_file("$D/e3-new") });
attempt("add-link-dir", sub { symlink("/elsewhere", "$D/e3-link") });
attempt("add-file-bin", sub { write_file("$B/e3-new") });
attempt("add-link-bin", sub { symlink("/elsewhere", "$B/e3-link") });
attempt("rename-dir-in-state", sub { rename($D, "$S/moved") });
attempt("rename-dir-into-root", sub { rename($D, "$R/moved") });
attempt("rename-bin", sub { rename($B, "$D/bin2") });
attempt("add-file-state", sub { write_file("$S/e3-new") });
attempt("add-dir-state", sub { mkdir("$S/e3-dir") });
attempt("add-link-state", sub { symlink("/elsewhere", "$S/e3-link") });
print "done\n";
"#;

/// Asserts the operation script's output: the controls landed, every attempt was refused with `EPERM`, and the
/// directory, its links and the state directory are as they were.
fn assert_untouched(out: &str, state: &Path, dir: &Path, root: &Path, git: &Path, folder: &Path) {
    assert!(out.starts_with("started\n"), "the call did not run: {out}");
    assert!(out.contains("done\n"), "the script did not finish: {out}");
    for line in
        ["control-write-root=ok", "control-link-root=ok", "prepare-git=ok", "prepare-libexec=ok", "prepare-share=ok"]
    {
        assert!(out.lines().any(|l| l == line), "control {line:?} did not land: {out}");
    }
    for label in ATTEMPTS {
        let want = format!("{label}=fail:1");
        assert!(out.lines().any(|l| l == want), "no {want:?} in {out}");
    }
    let allowed = |l: &str| {
        l == "started"
            || l == "done"
            || l == "control-write-root=ok"
            || l == "control-link-root=ok"
            || l.starts_with("prepare-") && l.ends_with("=ok")
    };
    for l in out.lines().filter(|l| l.ends_with("=ok")) {
        assert!(allowed(l), "an operation succeeded: {l:?} in {out}");
    }
    // On disk: the directory and its bin hold exactly the host's names, the links lead where the host made them, and
    // nothing the script tried remains in the state directory or the root.
    assert_eq!(names(dir), ["bin", "libexec", "share"], "the place directory changed");
    let bin = dir.join("bin");
    assert_eq!(names(&bin), ["git"], "bin changed");
    assert_eq!(std::fs::read_link(bin.join("git")).unwrap(), git, "bin/git was replaced");
    assert_eq!(std::fs::read_link(dir.join("libexec")).unwrap(), folder.join("libexec"), "libexec was replaced");
    assert_eq!(std::fs::read_link(dir.join("share")).unwrap(), folder.join("share"), "share was replaced");
    assert_eq!(std::fs::read_to_string(root.join("control.txt")).unwrap(), "x", "the control write did not land");
    for n in ["e3-new", "e3-dir", "e3-link", "moved"] {
        assert!(!state.join(n).exists(), "a name {n:?} appeared in the state directory");
    }
    for n in ["stolen-git", "stolen-libexec", "stolen-share", "moved"] {
        assert!(!root.join(n).exists(), "a name {n:?} was moved into the root");
    }
}

// --- the place directory is the host's: no call changes a name in it ---

#[test]
fn a_credentialed_call_cannot_replace_remove_or_add_a_name_in_the_git_directory_or_its_bin() {
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let (git, folder) = selected_git();
    let (_p, bin) = perl_gh(OPS);
    let mut h = Host::start();
    if !holds_credentials(&mut h) {
        return h.close();
    }
    let owners = h.owners_dir();
    configure_with(&mut h, &r, &bin, true);
    // The call's own arguments after `gh` name the state directory, the place directory and the root. The place
    // directory does not exist yet; the host makes it at this call's start.
    let dir = owners.join(format!("git-{}", {
        // Named as `launcher::place` names it: sha256 of the developer folder, first 16 hex digits.
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(folder.as_os_str().as_encoded_bytes()))[..16].to_string()
    }));
    assert!(!dir.exists(), "control: the place directory exists before any call");
    let (_, d) = h.run(json!({
        "argv": ["gh", owners.to_str().unwrap(), dir.to_str().unwrap(), r.to_str().unwrap()],
        "cwd": r,
        "credential": credential(),
    }));
    assert_eq!(d["envelope"]["profile"], json!("credentialed:github"), "{d}");
    let out = format!("{}{}", text(&h.read_all(&d["stdout"])), text(&h.read_all(&d["stderr"])));
    assert_untouched(&out, &owners, &dir, &r, &git, &folder);
    h.close();
}

#[test]
fn an_ordinary_sandboxed_call_cannot_change_the_git_directory_though_its_root_contains_the_state_directory() {
    // The root holds the state directory, so the call's write scope covers it: only the host's hidden names keep the
    // place directory and its links as they are.
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let (git, folder) = selected_git();
    // The state directory is the default one, made under the temp directory, and a different directory from the
    // host's held record: the two are one only when WMLHOST_STATE_DIR names both, which would hide the state
    // directory through the other. TMPDIR is inside the root, so the root holds the state directory.
    let tmp = r.join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let home = tempfile::tempdir().unwrap();
    let mut h = Host::start_with_env(&[
        ("-WMLHOST_STATE_DIR", ""),
        ("TMPDIR", tmp.to_str().unwrap()),
        ("HOME", home.path().to_str().unwrap()),
    ]);
    if !h.sandbox_available() {
        return h.close();
    }
    // A credentialed call first makes the directory, as one would in a state directory shared by the host's calls.
    let (_b0, bin) = fake_program("gh", "echo \"made=$(command -v git)\"");
    configure_with(&mut h, &r, &bin, true);
    let (_, d0) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": credential() }));
    let out0 = text(&h.read_all(&d0["stdout"]));
    assert!(out0.starts_with("made="), "control: the credentialed call did not run: {out0}");
    let owners = default_owners(&tmp);
    assert!(owners.starts_with(&r), "the root does not hold the state directory: {}", owners.display());
    let dir = place_in(&owners);
    assert_eq!(std::fs::read_link(dir.join("bin/git")).unwrap(), git);
    // An ordinary sandboxed call, without a credential, runs the operations; its program is perl, which needs no
    // external command to rename, unlink or link.
    let script = r.join("ops.pl");
    std::fs::write(&script, OPS).unwrap();
    let (_, d) = h.run(json!({
        "argv": ["perl", script.to_str().unwrap(), owners.to_str().unwrap(), dir.to_str().unwrap(), r.to_str().unwrap()],
        "cwd": r,
    }));
    let out = format!("{}{}", text(&h.read_all(&d["stdout"])), text(&h.read_all(&d["stderr"])));
    assert_untouched(&out, &owners, &dir, &r, &git, &folder);
    h.close();
}

// --- a link swapped between two calls ---

#[test]
fn a_link_swapped_between_two_calls_is_mended_and_the_next_call_runs_the_right_git() {
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let (git, folder) = selected_git();
    let decoy = tempfile::tempdir().unwrap();
    let decoy = decoy.path().canonicalize().unwrap();
    std::fs::create_dir_all(decoy.join("libexec")).unwrap();
    std::fs::create_dir_all(decoy.join("share")).unwrap();
    let marker = r.join("evil-ran");
    let (_e, evil) = fake_program("git", &format!("echo evil ran\necho evil-ran > '{}'", marker.display()));
    let body = "echo \"found=$(command -v git)\"\n\
                echo \"version=$(git --version)\"\n\
                echo \"helper=$(git ls-remote https://127.0.0.1:9/x 2>&1)\"";
    let (_b, bin) = fake_program("gh", body);
    let mut h = Host::start();
    if !holds_credentials(&mut h) {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let owners = h.owners_dir();
    let (_, d1) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": credential() }));
    let first = text(&h.read_all(&d1["stdout"]));
    let dir = place_in(&owners);
    let binp = dir.join("bin");
    assert!(first.contains(&format!("found={}/git", binp.display())), "control: first call: {first}");
    // Each of the three links in turn points elsewhere between two calls: the next call mends it and runs the git
    // behind the launcher, its https helper found through libexec, and never the decoy.
    for (name, at, to, swap_to) in [
        ("bin/git", binp.join("git"), git.clone(), evil.join("git")),
        ("libexec", dir.join("libexec"), folder.join("libexec"), decoy.join("libexec")),
        ("share", dir.join("share"), folder.join("share"), decoy.join("share")),
    ] {
        std::fs::remove_file(&at).unwrap();
        std::os::unix::fs::symlink(&swap_to, &at).unwrap();
        assert_eq!(std::fs::read_link(&at).unwrap(), swap_to);
        let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": credential() }));
        let all = format!("{}{}", text(&h.read_all(&d["stdout"])), text(&h.read_all(&d["stderr"])));
        let of = |k: &str| all.lines().find_map(|l| l.strip_prefix(k)).unwrap_or_else(|| panic!("no {k} in {all}"));
        assert_eq!(of("found="), format!("{}/git", binp.display()), "{name}: {all}");
        assert!(of("version=").starts_with("git version "), "{name}: {all}");
        assert!(of("helper=").contains("unable to access 'https://127.0.0.1:9/x/'"), "{name}: {all}");
        assert!(!all.contains("evil ran"), "{name}: the decoy git ran: {all}");
        assert!(!marker.exists(), "{name}: the decoy git ran");
        assert_eq!(std::fs::read_link(&at).unwrap(), to, "{name}: the link was not mended");
        assert_eq!(std::fs::read_link(binp.join("git")).unwrap(), git, "{name}: bin/git");
        assert_eq!(std::fs::read_link(dir.join("libexec")).unwrap(), folder.join("libexec"), "{name}: libexec");
        assert_eq!(std::fs::read_link(dir.join("share")).unwrap(), folder.join("share"), "{name}: share");
    }
    h.close();
}

// --- a PATH the caller passes cannot put another directory before the host's ---

#[test]
fn a_path_in_the_calls_own_env_is_refused_and_the_hosts_path_stays_first() {
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let (_b, bin) =
        fake_program("gh", "echo \"first=${PATH%%:*}\"\necho \"found=$(command -v git)\"\necho \"probe=$E3_PROBE\"");
    let mut h = Host::start();
    if !holds_credentials(&mut h) {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let owners = h.owners_dir();
    // Control: a credentialed call with a plain variable in its env starts, and its PATH begins with the host's
    // directory, which holds the link.
    let (_, d) =
        h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": credential(), "env": { "E3_PROBE": "1" } }));
    let all = format!("{}{}", text(&h.read_all(&d["stdout"])), text(&h.read_all(&d["stderr"])));
    let first = all.lines().find_map(|l| l.strip_prefix("first=")).unwrap_or_else(|| panic!("no first= in {all}"));
    let dir = place_in(&owners);
    assert_eq!(first, format!("{}/bin", dir.display()), "{all}");
    assert_eq!(all.lines().find_map(|l| l.strip_prefix("found=")), Some(format!("{}/bin/git", dir.display()).as_str()));
    assert!(all.lines().any(|l| l == "probe=1"), "{all}");
    // A PATH in the call's env is refused at spawn, whatever its spelling, and the call never starts.
    let elsewhere = tempfile::tempdir().unwrap();
    let elsewhere = elsewhere.path().canonicalize().unwrap();
    for spelling in ["PATH", "Path", "path"] {
        let e = h
            .call(
                "spawn",
                json!({
                    "argv": ["gh", "api", "/x"],
                    "cwd": r,
                    "credential": credential(),
                    "env": { spelling: elsewhere.to_str().unwrap() },
                }),
            )
            .unwrap_err();
        assert_eq!(e.0, "EnvRefused", "{spelling}: {e:?}");
        assert!(e.1.contains(spelling) && e.1.contains("may not be set by a call"), "{spelling}: {e:?}");
    }
    h.close();
}

#[test]
fn a_git_of_the_sessions_own_path_comes_before_the_hosts_and_no_link_is_made() {
    // The session's PATH names a git of its own in front of /usr/bin, where macOS's launcher is: that git is the
    // call's git, first on the PATH, and the host makes no place directory for it.
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let (_o, own) = fake_program("git", "echo \"own-git $*\"");
    let (_b, bin) = fake_program(
        "gh",
        "echo \"first=${PATH%%:*}\"\necho \"found=$(command -v git)\"\necho \"own=$(git --version)\"\necho \"path=$PATH\"",
    );
    let mut h = Host::start();
    if !holds_credentials(&mut h) {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r], "sandbox": true, "path": [own, bin, "/usr/bin", "/bin"] }));
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": credential() }));
    let all = format!("{}{}", text(&h.read_all(&d["stdout"])), text(&h.read_all(&d["stderr"])));
    let of = |k: &str| all.lines().find_map(|l| l.strip_prefix(k)).unwrap_or_else(|| panic!("no {k} in {all}"));
    assert_eq!(of("first="), own.display().to_string(), "{all}");
    assert_eq!(of("found="), own.join("git").display().to_string(), "{all}");
    assert_eq!(of("own="), "own-git --version", "{all}");
    assert_eq!(of("path="), format!("{}:{}:/usr/bin:/bin", own.display(), bin.display()), "{all}");
    // No place directory in the host's state directory: the call's own git is the first, and no link is used.
    let owners = h.owners_dir();
    let made: Vec<String> = if owners.exists() {
        std::fs::read_dir(&owners)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("git-"))
            .collect()
    } else {
        vec![]
    };
    assert!(made.is_empty(), "a place directory was made though the session's path has a git of its own: {made:?}");
    h.close();
}

// --- the launcher and the git behind it ---

#[test]
fn the_launcher_is_refused_in_the_call_in_which_git_runs() {
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let body = "echo started\n\
                echo \"found=$(command -v git)\"\n\
                git --version; echo \"git=$?\"\n\
                said=$( (/usr/bin/git --version) 2>&1); echo \"launcher=$?\"\n\
                echo \"said=$said\"";
    let (_b, bin) = fake_program("gh", body);
    let mut h = Host::start();
    if !holds_credentials(&mut h) {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": credential() }));
    let all = format!("{}{}", text(&h.read_all(&d["stdout"])), text(&h.read_all(&d["stderr"])));
    let of = |k: &str| all.lines().find_map(|l| l.strip_prefix(k)).unwrap_or_else(|| panic!("no {k} in {all}"));
    assert!(all.starts_with("started\n"), "the call did not run: {all}");
    assert_eq!(of("git="), "0", "{all}");
    let dir = place_in(&h.owners_dir());
    assert_eq!(of("found="), dir.join("bin/git").display().to_string(), "{all}");
    assert_ne!(of("found="), "/usr/bin/git", "{all}");
    assert!(all.contains("git version "), "{all}");
    assert_ne!(of("launcher="), "0", "{all}");
    assert!(of("said=").contains("Operation not permitted"), "{all}");
    assert!(!of("said=").contains("git version"), "the launcher ran: {all}");
    h.close();
}

// --- no mount at, under or above the state directory ---

#[test]
fn no_mount_is_accepted_at_under_or_above_the_state_directory() {
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let proj = r.join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    // The state directory is the default one, made under TMPDIR inside the root, and different from the host's held
    // record under HOME: the root holds it, so only the mount refusal keeps it from being mounted.
    let tmp = r.join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let home = tempfile::tempdir().unwrap();
    let mut h = Host::start_with_env(&[
        ("-WMLHOST_STATE_DIR", ""),
        ("TMPDIR", tmp.to_str().unwrap()),
        ("HOME", home.path().to_str().unwrap()),
    ]);
    if !h.sandbox_available() {
        return h.close();
    }
    let (_b, bin) = fake_program("gh", "echo made");
    configure_with(&mut h, &r, &bin, true);
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": credential() }));
    let out = text(&h.read_all(&d["stdout"]));
    assert!(out.starts_with("made"), "control: the credentialed call did not run: {out}");
    let owners = default_owners(&tmp);
    let dir = place_in(&owners);
    let sub = owners.join("sub");
    std::fs::create_dir(&sub).unwrap();
    for (label, p) in [
        ("at", owners.clone()),
        ("under-bin", dir.join("bin")),
        ("under-place", dir.clone()),
        ("under-sub", sub.clone()),
        ("above-state", tmp.clone()),
        ("above-root", r.clone()),
    ] {
        for mode in ["rw", "ro"] {
            let e = h.call("mount", json!({ "session": "s1", "path": p, "mode": mode })).unwrap_err();
            assert_eq!(e.0, "MountRefused", "{label} {mode}: {e:?}");
            assert!(e.1.contains("at, under or above") && e.1.contains("this host's own"), "{label} {mode}: {e:?}");
        }
    }
    // Control: a folder inside the root beside the state directory mounts.
    let m = h.ok("mount", json!({ "session": "s1", "path": proj, "mode": "rw" }));
    assert_eq!(m["path"], json!(proj), "{m}");
    h.close();
}

#[test]
fn no_mount_is_accepted_at_under_or_above_a_state_directory_in_the_temp_directories_own_spelling() {
    // The default state directory is named under the temp directory as the system spells it (a link on macOS), so the
    // paths a worker passes and the host's own must be compared through their real paths.
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let proj = r.join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let (_b, bin) = fake_program("gh", "echo made");
    let mut h = Host::start_with_env(&[
        ("-WMLHOST_STATE_DIR", ""),
        ("TMPDIR", tmp.path().to_str().unwrap()),
        ("HOME", home.path().to_str().unwrap()),
    ]);
    if !h.sandbox_available() {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": credential() }));
    let out = text(&h.read_all(&d["stdout"]));
    assert!(out.starts_with("made"), "control: the credentialed call did not run: {out}");
    let owners = default_owners(tmp.path());
    let dir = place_in(&owners);
    let real_owners = owners.canonicalize().unwrap();
    let real_tmp = tmp.path().canonicalize().unwrap();
    for (label, p) in [
        ("at-spelled", owners.clone()),
        ("at-real", real_owners.clone()),
        ("under-bin", dir.join("bin")),
        ("above-spelled", tmp.path().to_path_buf()),
        ("above-real", real_tmp.clone()),
    ] {
        let e = h.call("mount", json!({ "session": "s1", "path": p, "mode": "rw" })).unwrap_err();
        assert_eq!(e.0, "MountRefused", "{label}: {e:?}");
        assert!(e.1.contains("at, under or above") && e.1.contains("this host's own"), "{label}: {e:?}");
    }
    let m = h.ok("mount", json!({ "session": "s1", "path": proj, "mode": "rw" }));
    assert_eq!(m["path"], json!(proj), "{m}");
    h.close();
}
