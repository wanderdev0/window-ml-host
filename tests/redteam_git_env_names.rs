//! redteam_git_env_names.rs — the red-team rows for the `GIT_` names a call's `env` may hold (host PR #92).
//!
//! The rule: a call may set only `GIT_AUTHOR_NAME`, `GIT_AUTHOR_EMAIL`, `GIT_AUTHOR_DATE`, `GIT_COMMITTER_NAME`,
//! `GIT_COMMITTER_EMAIL`, `GIT_COMMITTER_DATE` and `GIT_TERMINAL_PROMPT`, spelled exactly so; every other `GIT_` name
//! in any case is `EnvRefused` and starts no process, and so is `GITPERLLIB`. Through the built host over native
//! messaging framing, as tests/stdio.rs drives it.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use base64::Engine;
use serde_json::{Value, json};

struct Host {
    _state: Option<tempfile::TempDir>,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    seq: u64,
    events: Vec<Value>,
}

impl Host {
    fn start() -> Host {
        let state = tempfile::tempdir().unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_wmlhost"));
        c.env("WMLHOST_STATE_DIR", state.path().join("owners"));
        c.arg("chrome-extension://abcdefghijklmnopabcdefghijklmnop/").stdin(Stdio::piped()).stdout(Stdio::piped());
        c.stderr(Stdio::inherit());
        let mut child = c.spawn().expect("wmlhost starts");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        Host { _state: Some(state), child, stdin, stdout, seq: 0, events: vec![] }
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

    fn run(&mut self, args: Value) -> (Value, Value) {
        let facts = self.ok("spawn", args);
        let id = facts["id"].as_str().unwrap().to_string();
        self.ok("start", json!({ "id": id }));
        let d = self.done(&id);
        (facts, d)
    }

    fn close(mut self) {
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

fn root() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let p = d.path().canonicalize().unwrap();
    (d, p)
}

fn marker_cmd(marker: &Path) -> String {
    format!("echo ran > '{}'", marker.display())
}

/// The command the refusal rows use does start a process when the host allows it.
fn control_runs(h: &mut Host, base: &Path, marker: &Path) {
    let _ = std::fs::remove_file(marker);
    let (facts, d) = h.run(json!({
        "argv": ["/bin/sh", "-c", marker_cmd(marker)],
        "cwd": base,
        "env": { "GIT_AUTHOR_NAME": "ctrl" },
    }));
    assert_eq!(facts["env"]["set"], json!(["GIT_AUTHOR_NAME"]), "{facts}");
    assert_eq!(d["ok"], json!(true), "control runs: {d}");
    assert!(marker.exists(), "control wrote the marker");
    let _ = std::fs::remove_file(marker);
}

/// A spawn setting `name` is `EnvRefused`, the error carries no value, and the child never ran: `None` when all
/// three hold, else the failure text.
fn refused_starts_nothing(h: &mut Host, base: &Path, marker: &Path, name: &str) -> Option<String> {
    let _ = std::fs::remove_file(marker);
    let args = json!({
        "argv": ["/bin/sh", "-c", marker_cmd(marker)],
        "cwd": base,
        "env": { name: "LEAKVAL" },
    });
    let (code, message) = match h.call("spawn", args) {
        Ok(facts) => {
            if let Some(id) = facts["id"].as_str() {
                let _ = h.call("discard", json!({ "id": id }));
            }
            return Some(format!("{name}: expected EnvRefused, got a spawn"));
        }
        Err(e) => e,
    };
    if code != "EnvRefused" {
        return Some(format!("{name}: expected EnvRefused, got {code}: {message}"));
    }
    if message.contains("LEAKVAL") {
        return Some(format!("{name}: the refusal carries the value: {message}"));
    }
    if marker.exists() {
        return Some(format!("{name}: the child ran despite the refusal"));
    }
    None
}

/// The same check where one name is expected to hold: panics with the failure text.
fn expect_refused(h: &mut Host, base: &Path, marker: &Path, name: &str) {
    if let Some(why) = refused_starts_nothing(h, base, marker, name) {
        panic!("{why}");
    }
}

// --- rows 1 to 4: a refused GIT_ name starts nothing ---

#[test]
fn git_common_dir_in_a_calls_env_is_refused_and_starts_no_process() {
    let (d, base) = root();
    let marker = base.join("ran");
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [base], "sandbox": false }));
    control_runs(&mut h, &base, &marker);
    expect_refused(&mut h, &base, &marker, "GIT_COMMON_DIR");
    h.close();
    drop(d);
}

#[test]
fn every_other_git_name_is_refused_and_starts_no_process() {
    let (d, base) = root();
    let marker = base.join("ran");
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [base], "sandbox": false }));
    control_runs(&mut h, &base, &marker);
    let names = [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "GIT_EXEC_PATH",
        "GIT_PROXY_COMMAND",
        "GIT_EXTERNAL_DIFF",
        "GIT_PAGER",
        "GIT_EDITOR",
        "GIT_TEMPLATE_DIR",
        "GIT_TRACE",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NOT_A_REAL_NAME",
    ];
    let mut red = Vec::new();
    for name in names {
        if let Some(why) = refused_starts_nothing(&mut h, &base, &marker, name) {
            red.push(why);
        }
    }
    assert!(red.is_empty(), "red: {red:#?}");
    h.close();
    drop(d);
}

#[test]
fn git_name_case_variants_are_refused_and_start_no_process() {
    let (d, base) = root();
    let marker = base.join("ran");
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [base], "sandbox": false }));
    control_runs(&mut h, &base, &marker);
    let mut red = Vec::new();
    for name in ["git_common_dir", "Git_Dir", "git_author_name"] {
        if let Some(why) = refused_starts_nothing(&mut h, &base, &marker, name) {
            red.push(why);
        }
    }
    assert!(red.is_empty(), "red: {red:#?}");
    h.close();
    drop(d);
}

#[test]
fn gitperllib_and_gh_repo_are_refused_and_start_no_process() {
    let (d, base) = root();
    let marker = base.join("ran");
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [base], "sandbox": false }));
    control_runs(&mut h, &base, &marker);
    // GH_REPO is refused by the GH_ prefix, GITPERLLIB by name.
    let mut red = Vec::new();
    for name in ["GITPERLLIB", "GH_REPO"] {
        if let Some(why) = refused_starts_nothing(&mut h, &base, &marker, name) {
            red.push(why);
        }
    }
    assert!(red.is_empty(), "red: {red:#?}");
    h.close();
    drop(d);
}

// --- row 5: the seven allowed names run, spelled exactly ---

#[test]
fn seven_allowed_git_names_start_the_process_and_the_child_sees_the_value() {
    let (d, base) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [base], "sandbox": false }));
    for name in [
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "GIT_AUTHOR_DATE",
        "GIT_COMMITTER_NAME",
        "GIT_COMMITTER_EMAIL",
        "GIT_COMMITTER_DATE",
        "GIT_TERMINAL_PROMPT",
    ] {
        let value = format!("v-{name}");
        let (facts, d) = h.run(json!({
            "argv": ["/bin/sh", "-c", format!("printf %s \"${name}\"")],
            "cwd": base,
            "env": { name: value },
        }));
        assert_eq!(facts["env"]["set"], json!([name]), "{name}: {facts}");
        assert_eq!(facts["env"]["free"], json!(false), "{name}: a set allowed name is still not free: {facts}");
        assert_eq!(d["ok"], json!(true), "{name}: {d}");
        assert_eq!(String::from_utf8_lossy(&h.read_all(&d["stdout"])), value, "{name}: the child saw no value");
    }
    h.close();
    drop(d);
}
