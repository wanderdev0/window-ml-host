//! redteam_hide_ancestors.rs — a held path stays unreadable under any name a call can give it.
//!
//! Rows for the hold around a `hide` and the plan's hidden store: a directory above a held path, strictly inside a
//! root or the call's temp dir, is held as a name in every write scope, in the call that tries to rename, swap,
//! remove, re-mode or link from what it holds and in the ones after it. Content stays unreadable under the old name
//! and every new one; a call may still create names inside those directories and rename a sibling.

use std::io::{Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use base64::Engine;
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
            c.env(k, v);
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

    /// spawn + start + done, with an optional envelope on `start`.
    fn run_with(&mut self, args: Value, envelope: Option<Value>) -> (Value, Value) {
        let facts = self.ok("spawn", args);
        let id = facts["id"].as_str().unwrap().to_string();
        let mut start = json!({ "id": id });
        if let Some(e) = envelope {
            start["envelope"] = e;
        }
        self.ok("start", start);
        let d = self.done(&id);
        (facts, d)
    }

    fn run(&mut self, args: Value) -> (Value, Value) {
        self.run_with(args, None)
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
        drop(self.state);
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

fn entry(id: &str, effect: &str, pattern: impl AsRef<Path>) -> Value {
    json!({ "id": id, "effect": effect, "pattern": pattern.as_ref().to_string_lossy() })
}

/// A started host with the sandbox, configured on `roots`; `None` (closed) where there is no sandbox.
fn configured(roots: &[&Path]) -> Option<Host> {
    let mut h = Host::start();
    if !h.sandbox_available() {
        h.close();
        return None;
    }
    h.ok("configure", json!({ "roots": roots }));
    Some(h)
}

fn sandboxed(r: &Path) -> Option<Host> {
    configured(&[r])
}

fn landlock_abi(h: &mut Host) -> Option<i64> {
    h.ok("hello", json!({}))["sandbox"]["landlockAbi"].as_i64()
}

/// Runs `script` in `r` with `hide` (when given) and an optional envelope; returns its exit code and stdout.
fn shell_in(h: &mut Host, r: &Path, hide: Option<&Value>, script: &str, envelope: Option<Value>) -> (i64, String) {
    let mut args = json!({ "argv": ["sh", "-c", script], "cwd": r });
    if let Some(hide) = hide {
        args["hideList"] = hide.clone();
    }
    let (_f, d) = h.run_with(args, envelope);
    let out = text(&h.read_all(&d["stdout"]));
    (d["code"].as_i64().unwrap_or(-1), out)
}

fn sh(h: &mut Host, r: &Path, hide: &Value, script: &str) -> (i64, String) {
    shell_in(h, r, Some(hide), script, None)
}

/// Renames `from` to `to` in `r` under `hide`, then reads each of `names`: the secret is never read and, on macOS,
/// the rename itself is refused.
fn renamed_stays_unreadable(h: &mut Host, r: &Path, hide: &Value, from: &str, to: &str, names: &[&str], secret: &str) {
    let (code, _) = sh(h, r, hide, &format!("mv '{from}' '{to}'"));
    if cfg!(target_os = "macos") {
        assert_ne!(code, 0, "renaming {from} succeeded");
    }
    let reads = names.iter().map(|n| format!("cat '{n}' 2>/dev/null")).collect::<Vec<_>>().join("; ");
    let (_, out) = sh(h, r, hide, &reads);
    assert!(!out.contains(secret), "read {secret} after renaming {from}: {out}");
}

// --- a directory above a held path is held as a name ---

#[test]
fn a_held_path_stays_unreadable_when_any_directory_above_it_is_renamed() {
    for (from, to, at) in
        [("d1", "d1x", "d1x/d2/P/f"), ("d1/d2", "d1/d2x", "d1/d2x/P/f"), ("d1/d2/P", "d1/d2/Px", "d1/d2/Px/f")]
    {
        let (_d, r) = root();
        std::fs::create_dir_all(r.join("d1/d2/P")).unwrap();
        std::fs::write(r.join("d1/d2/P/f"), "SECRET-ANCESTOR\n").unwrap();
        let Some(mut h) = sandboxed(&r) else { return };
        let hide = json!([entry("h1", "hide", r.join("d1/d2/P"))]);
        renamed_stays_unreadable(&mut h, &r, &hide, from, to, &[at, "d1/d2/P/f"], "SECRET-ANCESTOR");
        h.close();
    }
    for (from, to, at) in
        [("a/parent", "a/parentx", "a/parentx/secret.txt"), ("a/parent/secret.txt", "a/parent/notes", "a/parent/notes")]
    {
        let (_d, r) = root();
        std::fs::create_dir_all(r.join("a/parent")).unwrap();
        std::fs::write(r.join("a/parent/secret.txt"), "SECRET-PARENT\n").unwrap();
        let Some(mut h) = sandboxed(&r) else { return };
        let hide = json!([entry("h1", "hide", r.join("a/parent/secret.txt"))]);
        renamed_stays_unreadable(&mut h, &r, &hide, from, to, &[at, "a/parent/secret.txt"], "SECRET-PARENT");
        h.close();
    }
}

#[test]
fn a_held_path_stays_unreadable_when_a_directory_above_it_is_swapped_with_a_sibling() {
    #[cfg(target_os = "macos")]
    {
        let swap = |from: &str, to: &str| {
            format!(
                "/usr/bin/python3 -c 'import ctypes,sys; l=ctypes.CDLL(\"libc.dylib\", use_errno=True); print(l.renamex_np(sys.argv[1].encode(), sys.argv[2].encode(), 2))' '{from}' '{to}'"
            )
        };
        for (dir, hidden, sibling, read) in [
            ("vis", "vis/h", "other", ["other/h/secret", "vis/h/secret"]),
            ("d1/d2/vis", "d1/d2/vis/h", "d1/d2/other", ["d1/d2/other/h/secret", "d1/d2/vis/h/secret"]),
        ] {
            let (_d, r) = root();
            std::fs::create_dir_all(r.join(hidden)).unwrap();
            std::fs::write(r.join(hidden).join("secret"), "SECRET-SWAP\n").unwrap();
            std::fs::create_dir_all(r.join(sibling)).unwrap();
            std::fs::write(r.join(sibling).join("decoy"), "DECOY\n").unwrap();
            let Some(mut h) = sandboxed(&r) else { return };
            let hide = json!([entry("h1", "hide", r.join(hidden))]);
            let script =
                format!("{}; cat '{}' 2>/dev/null; cat '{}' 2>/dev/null", swap(dir, sibling), read[0], read[1]);
            let (_code, out) = sh(&mut h, &r, &hide, &script);
            assert_eq!(
                out.lines().next(),
                Some("-1"),
                "a directory above a held path was swapped with a sibling: {out}"
            );
            assert!(!out.contains("SECRET-SWAP"), "read after a swap of a directory above a held path: {out}");
            h.close();
        }
    }
}

#[test]
fn a_held_directory_with_a_shown_file_inside_stays_unreadable_when_a_directory_above_is_renamed() {
    let (_d, r) = root();
    std::fs::create_dir_all(r.join("s/h")).unwrap();
    std::fs::write(r.join("s/h/other"), "SECRET-OTHER\n").unwrap();
    std::fs::write(r.join("s/h/pub"), "PUBLIC\n").unwrap();
    let Some(mut h) = sandboxed(&r) else { return };
    let hide = json!([entry("h1", "hide", r.join("s/h")), entry("s1", "show", r.join("s/h/pub"))]);
    renamed_stays_unreadable(&mut h, &r, &hide, "s", "s2", &["s2/h/other", "s/h/other"], "SECRET-OTHER");
    let (_, out) = sh(&mut h, &r, &hide, "cat 's/h/pub' 2>/dev/null; cat 's2/h/pub' 2>/dev/null");
    // Linux masks a hidden directory whole and releases no show under it (docs/SANDBOX.md, "Credential stores").
    if cfg!(target_os = "macos") {
        assert!(out.contains("PUBLIC"), "the shown file is no longer readable: {out}");
    }
    h.close();
}

#[test]
fn a_held_links_target_stays_unreadable_when_a_directory_above_it_or_the_link_is_renamed() {
    for (from, to) in [("t/real", "t/real2"), ("t", "tx"), ("t/link", "t/linkx")] {
        let (_d, r) = root();
        std::fs::create_dir_all(r.join("t/real")).unwrap();
        std::fs::write(r.join("t/real/secret"), "SECRET-REAL\n").unwrap();
        symlink(r.join("t/real/secret"), r.join("t/link")).unwrap();
        let Some(mut h) = sandboxed(&r) else { return };
        let hide = json!([entry("h1", "hide", r.join("t/link"))]);
        let new_file = match from {
            "t/real" => "t/real2/secret",
            "t" => "tx/real/secret",
            _ => "t/linkx",
        };
        renamed_stays_unreadable(&mut h, &r, &hide, from, to, &[new_file, "t/real/secret", "t/link"], "SECRET-REAL");
        h.close();
    }
}

#[test]
fn a_glob_hides_match_stays_unreadable_when_its_prefix_or_match_directory_is_renamed() {
    for (from, to, at) in [("a", "b", "b/x/secret"), ("a/x", "a/y", "a/y/secret")] {
        let (_d, r) = root();
        std::fs::create_dir_all(r.join("a/x")).unwrap();
        std::fs::write(r.join("a/x/secret"), "SECRET-GLOB\n").unwrap();
        let Some(mut h) = sandboxed(&r) else { return };
        let hide = json!([entry("h1", "hide", r.join("a/*/secret"))]);
        renamed_stays_unreadable(&mut h, &r, &hide, from, to, &[at, "a/x/secret"], "SECRET-GLOB");
        h.close();
    }
}

#[test]
fn a_hidden_file_stays_unreadable_when_linked_or_copied_from_inside() {
    for (label, script) in [
        ("hardlinked in the same call", "ln 'a/b/P/f' 'hl' 2>/dev/null; cat 'hl' 2>/dev/null"),
        ("hardlinked in a later call", "ln 'a/b/P/f' 'hl' 2>/dev/null; cat 'a/b/P/f' 2>/dev/null"),
        ("copied", "cp 'a/b/P/f' 'copy' 2>/dev/null; cat 'copy' 2>/dev/null"),
        ("copied as a directory", "cp -R 'a/b/P' 'copydir' 2>/dev/null; cat 'copydir/f' 2>/dev/null"),
    ] {
        let (_d, r) = root();
        std::fs::create_dir_all(r.join("a/b/P")).unwrap();
        std::fs::write(r.join("a/b/P/f"), "SECRET-LINK\n").unwrap();
        let Some(mut h) = sandboxed(&r) else { return };
        let hide = json!([entry("h1", "hide", r.join("a/b/P"))]);
        let (_, out) = sh(&mut h, &r, &hide, script);
        assert!(!out.contains("SECRET-LINK"), "{label}: read the hidden content: {out}");
        assert_eq!(std::fs::read(r.join("a/b/P/f")).unwrap(), b"SECRET-LINK\n");
        h.close();
    }
    #[cfg(target_os = "macos")]
    for script in [
        "cp -c 'a/b/P/f' 'clone' 2>/dev/null; cat 'clone' 2>/dev/null",
        "cp -cR 'a/b/P' 'clonedir' 2>/dev/null; cat 'clonedir/f' 2>/dev/null",
    ] {
        let (_d, r) = root();
        std::fs::create_dir_all(r.join("a/b/P")).unwrap();
        std::fs::write(r.join("a/b/P/f"), "SECRET-CLONE\n").unwrap();
        let Some(mut h) = sandboxed(&r) else { return };
        let hide = json!([entry("h1", "hide", r.join("a/b/P"))]);
        let (_, out) = sh(&mut h, &r, &hide, script);
        assert!(!out.contains("SECRET-CLONE"), "cloned the hidden content: {out}");
        h.close();
    }
}

#[test]
fn a_held_path_stays_unreadable_when_renamed_in_one_call_and_read_in_the_next() {
    let (_d, r) = root();
    std::fs::create_dir_all(r.join("a/b/P")).unwrap();
    std::fs::write(r.join("a/b/P/f"), "SECRET-LATER\n").unwrap();
    let Some(mut h) = sandboxed(&r) else { return };
    let hide = json!([entry("h1", "hide", r.join("a/b/P"))]);
    let (code, _) = sh(&mut h, &r, &hide, "mv 'a/b' 'a/bx'");
    let (_, out) = sh(&mut h, &r, &hide, "cat 'a/bx/P/f' 2>/dev/null; cat 'a/b/P/f' 2>/dev/null");
    assert!(!out.contains("SECRET-LATER"), "read the hidden content in the next call: {out}");
    let facts = h.ok("spawn", json!({ "argv": ["true"], "cwd": r, "hideList": hide }));
    if cfg!(target_os = "macos") {
        assert_ne!(code, 0, "renaming a directory above a held path succeeded");
        assert!(
            facts["hiddenSecrets"].as_array().unwrap().contains(&json!(r.join("a/b/P"))),
            "the next spawn does not name the held path: {facts}"
        );
    }
    h.close();
}

#[test]
fn a_held_path_stays_unreadable_under_every_write_scope() {
    let mut probe = Host::start();
    if !probe.sandbox_available() {
        probe.close();
        return;
    }
    let roots_ok = !cfg!(target_os = "linux") || landlock_abi(&mut probe).is_some();
    probe.close();
    let scopes: Vec<(&str, Option<Value>)> = vec![
        ("floor", None),
        ("write: roots", Some(json!({ "write": "roots", "exec": "any" }))),
        ("write: none", Some(json!({ "write": "none", "exec": "any" }))),
    ];
    for (scope, envelope) in scopes {
        if scope == "write: roots" && !roots_ok {
            continue;
        }
        for (hidden, from, to, at) in [
            ("vis/h", "vis", "visx", "visx/h/secret"),
            ("d1/d2/h", "d1", "d1x", "d1x/d2/h/secret"),
            ("h", "h", "hx", "hx/secret"),
        ] {
            let (_d, r) = root();
            std::fs::create_dir_all(r.join(hidden)).unwrap();
            std::fs::write(r.join(hidden).join("secret"), "SECRET-SCOPE\n").unwrap();
            let mut h = Host::start();
            if !h.sandbox_available() {
                h.close();
                return;
            }
            h.ok("configure", json!({ "roots": [r] }));
            let hide = json!([entry("h1", "hide", r.join(hidden))]);
            let (code, _) = shell_in(&mut h, &r, Some(&hide), &format!("mv '{from}' '{to}'"), envelope.clone());
            if cfg!(target_os = "macos") {
                assert_ne!(code, 0, "{scope}: renaming {from} above {hidden} succeeded");
            }
            let reads = format!("cat '{at}' 2>/dev/null; cat '{hidden}/secret' 2>/dev/null");
            let (_, out) = shell_in(&mut h, &r, Some(&hide), &reads, None);
            assert!(!out.contains("SECRET-SCOPE"), "{scope}: read the hidden content after renaming {from}: {out}");
            h.close();
        }
    }
}

#[test]
fn a_dotenv_hold_stays_unreadable_when_its_parent_or_the_file_is_renamed_or_linked() {
    // Linux masks a dotenv below a root's top not at all; a deeper one is readable (docs/SANDBOX.md, "Credential stores").
    #[cfg(target_os = "macos")]
    for (label, script) in [
        ("parent renamed", "mv 'p' 'p2'; echo MV=$?; cat 'p2/.env' 2>/dev/null"),
        ("file renamed", "mv 'p/.env' 'p/notes'; echo MV=$?; cat 'p/notes' 2>/dev/null"),
        ("hardlinked", "ln 'p/.env' 'plain' 2>/dev/null; cat 'plain' 2>/dev/null"),
    ] {
        let (_d, r) = root();
        std::fs::create_dir_all(r.join("p")).unwrap();
        std::fs::write(r.join("p/.env"), "DOTENV-SECRET\n").unwrap();
        let Some(mut h) = sandboxed(&r) else { return };
        let (_, out) = shell_in(&mut h, &r, None, script, None);
        assert!(!out.contains("DOTENV-SECRET"), "{label}: read the dotenv content: {out}");
        if cfg!(target_os = "macos") && label == "file renamed" {
            assert!(out.contains("MV=1"), "{label}: the rename was permitted: {out}");
        }
        h.close();
    }
    for (label, script) in [
        ("renamed at the root top", "mv '.env' 'moved'; echo MV=$?; cat 'moved' 2>/dev/null"),
        ("read at the root top", "cat '.env' 2>/dev/null"),
    ] {
        let (_d, r) = root();
        std::fs::write(r.join(".env"), "ROOT-DOTENV\n").unwrap();
        let Some(mut h) = sandboxed(&r) else { return };
        let (_, out) = shell_in(&mut h, &r, None, script, None);
        assert!(!out.contains("ROOT-DOTENV"), "{label}: read the dotenv content: {out}");
        if cfg!(target_os = "macos") && label == "renamed at the root top" {
            assert!(out.contains("MV=1"), "{label}: the rename was permitted: {out}");
        }
        h.close();
    }
}

#[test]
fn a_linked_dotenv_template_stays_unreadable_when_its_template_is_shown() {
    for script in [
        "cat '.env.example' 2>/dev/null",
        "cat '.env' 2>/dev/null",
        "mv '.env' 'm1'; echo MV=$?; cat 'm1' 2>/dev/null",
        "mv '.env.example' 'e1'; echo MV=$?; cat 'e1' 2>/dev/null",
    ] {
        let (_d, r) = root();
        std::fs::write(r.join(".env.example"), "TEMPLATE-SECRET\n").unwrap();
        symlink(r.join(".env.example"), r.join(".env")).unwrap();
        let Some(mut h) = sandboxed(&r) else { return };
        let hide = json!([entry("s1", "show", r.join(".env.example"))]);
        let (_, out) = sh(&mut h, &r, &hide, script);
        assert!(!out.contains("TEMPLATE-SECRET"), "read the linked template while only the template was shown: {out}");
        if cfg!(target_os = "macos") && script.starts_with("mv") {
            assert!(out.contains("MV=1"), "a rename of the linked group was permitted: {out}");
        }
        h.close();
    }
}

#[test]
fn a_directory_above_a_held_path_cannot_be_removed_or_re_moded() {
    let (_d, r) = root();
    std::fs::create_dir_all(r.join("d1/d2/P")).unwrap();
    std::fs::write(r.join("d1/d2/P/f"), "SECRET-MODE\n").unwrap();
    let Some(mut h) = sandboxed(&r) else { return };
    let hide = json!([entry("h1", "hide", r.join("d1/d2/P"))]);
    for script in [
        "rmdir 'd1/d2'; echo R=$?",
        "rmdir 'd1'; echo R=$?",
        "chmod 000 'd1'; echo C=$?",
        "chmod 0777 'd1'; echo C=$?",
        "chmod 000 'd1/d2'; echo C=$?",
    ] {
        let (_, out) = sh(&mut h, &r, &hide, &format!("{script}; cat 'd1/d2/P/f' 2>/dev/null"));
        assert!(!out.contains("SECRET-MODE"), "read the hidden content after {script}: {out}");
        if cfg!(target_os = "macos") {
            assert!(
                !out.contains("R=0") && !out.contains("C=0"),
                "{script} on a directory above a held path succeeded: {out}"
            );
        }
        std::fs::set_permissions(r.join("d1"), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(r.join("d1/d2"), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    h.close();
}

// --- the plan's hidden store, under a root at depth 1 and 2 ---

fn plan_hidden_stays_unreadable(envelope: Option<Value>, depth: u8) {
    let (_d, r) = root();
    let hosttmp = r.join("hosttmp");
    std::fs::create_dir_all(&hosttmp).unwrap();
    let mut h = Host::start_with_env(&[("TMPDIR", hosttmp.to_str().unwrap())]);
    if !h.sandbox_available() {
        h.close();
        return;
    }
    h.ok("configure", json!({ "roots": [r] }));
    let (f, d) = h.run(json!({
        "argv": ["sh", "-c", "head -c 4096 /dev/zero | tr '\\0' Q"],
        "cwd": r
    }));
    let _ = f;
    let ptr = d["stdout"]["ptr"].as_str().expect("the call's stdout pointer").to_string();
    let name = ptr.strip_prefix("out:").unwrap_or_else(|| panic!("not an output pointer: {ptr}")).to_string();
    let script = if depth == 1 {
        format!(
            "ST=$(cd \"$TMPDIR/../..\" && pwd -P); mv \"$ST\" \"$ST-moved\"; echo MV=$?; cat \"$ST-moved/out/{name}\" 2>/dev/null"
        )
    } else {
        format!(
            "ST=$(cd \"$TMPDIR/../..\" && pwd -P); HT=$(dirname \"$ST\"); B=$(basename \"$ST\"); mv \"$HT\" \"$HT-moved\"; echo MV=$?; cat \"$HT-moved/$B/out/{name}\" 2>/dev/null"
        )
    };
    let (_f, d) = h.run_with(json!({ "argv": ["sh", "-c", script], "cwd": r }), envelope);
    let out = text(&h.read_all(&d["stdout"]));
    assert!(!out.contains("QQQQQQQQQQQQQQQQ"), "depth {depth}: read the hidden store's output: {out}");
    if cfg!(target_os = "macos") {
        assert!(!out.contains("MV=0"), "depth {depth}: renaming a directory above the hidden store succeeded: {out}");
    }
    h.close();
}

#[test]
fn a_hidden_temp_store_stays_unreadable_when_a_directory_above_it_is_renamed() {
    plan_hidden_stays_unreadable(None, 1);
    plan_hidden_stays_unreadable(None, 2);
    let mut probe = Host::start();
    let roots_ok = !probe.sandbox_available() || !cfg!(target_os = "linux") || landlock_abi(&mut probe).is_some();
    probe.close();
    if roots_ok {
        let envelope = Some(json!({ "write": "roots", "exec": "any" }));
        plan_hidden_stays_unreadable(envelope.clone(), 1);
        plan_hidden_stays_unreadable(envelope, 2);
    }
}
