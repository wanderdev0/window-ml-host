//! redteam_test_provider.rs — the red-team rows for the test-only credential provider (`test-provider`, `wmltarget`):
//! what a call, a repository, or a hostile program must NOT get from the provider its manifest names. Feature-gated:
//! a default build compiles this file empty, and the feature command runs it beside tests/test_provider.rs.
//!
//! Rows:
//!   T1. a repo-planted or path-named `wmltarget` is refused before the unconfined token fetch; a marker written by the
//!       planted program stays absent, and the same program writes it when allowed.
//!   T2. the provider table, `hello.credentials` and the pinned manifest bytes are exactly the test provider's.
//!   T3. the host's token wins over the call's env, `*_PROXY` in the call is `EnvRefused`, and the token appears in no
//!       protocol frame, held stream or host stderr line; the positive control is the server header. Host stderr is the
//!       only log channel (`docs/PROTOCOL.md`: stdout carries only protocol frames, stderr goes to Chrome's own log);
//!       the worker receives no host log over native messaging, so frames, held streams and stderr are the whole view.
//!   T4. no token is `SecretUnavailable` and the program never runs; the real binary beside `/usr/bin/false` works.
//!   T5. a credentialed call cannot be widened: write `none` and exec `any` come back as `none` + `program-only`.
//!   T6. a repository's `git` is neither added to the exec set nor run unconfined for `--exec-path`; an outside `git`
//!       is the positive control.
//!   T7. spoofed CONNECT authorities get `403` and reach no server; the listed host (and `TARGET.TEST.` per the proxy's
//!       contract) reaches it with the host's token.
//!
//! Each row prints one counted line to stderr by a direct write, so a feature run shows which rows ran even when the
//! sandbox holds no credential. CI must run this file with
//! `WMLHOST_REQUIRE_SANDBOX=1 cargo test --locked --features test-provider --test redteam_test_provider` and require
//! all seven `redteam_test_provider row T` lines with no `skipped=1` among them: a skip is only for a local Linux run
//! without the env, and Rig::start asserts when the env is set or the host is macOS.
//! T1 and T3 refusal sentences are printed in the counted line, not asserted: docs/PROTOCOL.md names the codes
//! (`CredentialRefused`, `EnvRefused`), not the wording.

#![cfg(feature = "test-provider")]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use serde_json::{Value, json};
use sha2::Digest as _;

const MANIFEST: &[u8] = include_bytes!("fixtures/manifests/wmltarget.json");
const TOKEN: &str = "tok_wmltarget";
const WRITE: &[&str] = &["wmltarget", "write", "x", "-T", "p/one"];

fn emit(line: &str) {
    let _ = std::io::stderr().write_all(format!("{line}\n").as_bytes());
}

fn shq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn write_exe(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

// --- the server, the program, the host: a harness of its own (integration test binaries share no modules) ---

/// The far end of `target.test`: records every connection it accepts, with the head it sent.
struct Server {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

const MARK: &str = "MARK\r\n\r\n";

impl Server {
    fn start() -> Server {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.expect("the server accepts");
                let at = {
                    let mut log = log.lock().unwrap();
                    log.push(String::new());
                    log.len() - 1
                };
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let (mut b, mut chunk) = (Vec::new(), [0u8; 4096]);
                while !b.ends_with(b"\r\n\r\n") && !(b.len() >= 2 && b[0] == 0x16) {
                    match s.read(&mut chunk) {
                        Ok(n) if n > 0 => b.extend_from_slice(&chunk[..n]),
                        _ => break,
                    }
                }
                let head = String::from_utf8_lossy(&b).into_owned();
                log.lock().unwrap()[at] = head;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        });
        Server { port, seen }
    }

    fn seen(&self) -> Vec<String> {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        s.write_all(MARK.as_bytes()).unwrap();
        s.read_exact(&mut [0u8; 1]).expect("the server answers the mark");
        self.seen.lock().unwrap().iter().filter(|h| *h != MARK).cloned().collect()
    }

    fn requests(&self) -> Vec<String> {
        self.seen().iter().map(|h| h.split(" HTTP/").next().unwrap().to_string()).collect()
    }
}

/// One host, one root, one bin directory outside the root at the front of PATH, and the host's stderr in a file.
struct Rig {
    _base_dir: tempfile::TempDir,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    stderr_path: PathBuf,
    seq: u64,
    root: PathBuf,
    bin: PathBuf,
}

impl Rig {
    /// `None` where this machine's sandbox holds no credential, which on macOS (or with
    /// `WMLHOST_REQUIRE_SANDBOX=1`) is a failure.
    fn start(behaviour: Value, port: Option<u16>) -> Option<Rig> {
        let base_dir = tempfile::tempdir().unwrap();
        let base = base_dir.path().canonicalize().unwrap();
        let root = base.join("root");
        let bin = base.join("bin");
        let state = base.join("state");
        for d in [&root, &bin, &state] {
            std::fs::create_dir_all(d).unwrap();
        }
        let stderr_path = base.join("host.stderr");
        let stderr_file = std::fs::File::create(&stderr_path).unwrap();
        std::fs::copy(env!("CARGO_BIN_EXE_wmltarget"), bin.join("wmltarget")).unwrap();
        std::fs::write(bin.join("wmltarget.json"), behaviour.to_string()).unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_wmlhost"));
        c.env("WMLHOST_STATE_DIR", state.join("owners")).env_remove("WMLTARGET_PORT");
        if let Some(p) = port {
            c.env("WMLTARGET_PORT", p.to_string());
        }
        c.arg("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(stderr_file));
        let mut child = c.spawn().expect("wmlhost starts");
        let (stdin, stdout) = (child.stdin.take(), child.stdout.take().unwrap());
        let mut rig = Rig { _base_dir: base_dir, child, stdin, stdout, stderr_path, seq: 0, root, bin };
        let hello = rig.ok("hello", json!({}));
        if hello["credentials"] != json!(["github", "wmltarget"]) {
            let required = cfg!(target_os = "macos") || std::env::var("WMLHOST_REQUIRE_SANDBOX").as_deref() == Ok("1");
            assert!(!required, "this build offers github and wmltarget: {hello}");
            assert_eq!(hello["credentials"], json!([]), "{hello}");
            return None;
        }
        let default_path = vec![rig.bin.clone(), PathBuf::from("/usr/bin"), PathBuf::from("/bin")];
        rig.configure_with(true, &default_path);
        Some(rig)
    }

    fn configure_with(&mut self, sandbox: bool, path: &[PathBuf]) {
        let path: Vec<String> = path.iter().map(|p| p.to_string_lossy().into_owned()).collect();
        let args = json!({ "roots": [self.root], "sandbox": sandbox, "path": path });
        self.ok("configure", args);
    }

    fn recv(&mut self) -> Value {
        let mut len = [0u8; 4];
        self.stdout.read_exact(&mut len).expect("a frame from the host");
        let mut b = vec![0u8; u32::from_ne_bytes(len) as usize];
        self.stdout.read_exact(&mut b).unwrap();
        serde_json::from_slice(&b).unwrap()
    }

    fn call(&mut self, name: &str, args: Value) -> Result<Value, (String, String)> {
        self.seq += 1;
        let b = serde_json::to_vec(&json!({ "seq": self.seq, "call": name, "args": args })).unwrap();
        let w = self.stdin.as_mut().unwrap();
        w.write_all(&(b.len() as u32).to_ne_bytes()).unwrap();
        w.write_all(&b).unwrap();
        w.flush().unwrap();
        let m = self.recv();
        assert_eq!(m["seq"], json!(self.seq), "{m}");
        match m.get("error") {
            Some(e) => Err((e["code"].as_str().unwrap().into(), e["message"].as_str().unwrap_or("").into())),
            None => Ok(m["value"].clone()),
        }
    }

    fn ok(&mut self, name: &str, args: Value) -> Value {
        self.call(name, args).unwrap_or_else(|e| panic!("{name} failed: {e:?}"))
    }

    fn run(&mut self, argv: &[&str], credential: bool) -> (Value, Value, String) {
        let cred = if credential { cred(MANIFEST) } else { Value::Null };
        let facts = self.ok("spawn", json!({ "argv": argv, "cwd": self.root, "credential": cred }));
        self.ok("start", json!({ "id": facts["id"] }));
        let done = self.recv();
        assert_eq!((&done["event"], &done["id"]), (&json!("done"), &facts["id"]), "{done}");
        let out = self.held(&done["stdout"]);
        (facts, done, out)
    }

    fn held(&mut self, stream: &Value) -> String {
        let Some(ptr) = stream["ptr"].as_str() else { return String::new() };
        let r = self.ok("read", json!({ "ptr": ptr, "offset": 0 }));
        let b = base64::engine::general_purpose::STANDARD.decode(r["data"]["$bytes"].as_str().unwrap()).unwrap();
        String::from_utf8_lossy(&b).into_owned()
    }

    fn stderr_log(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }

    fn set_behaviour(&self, behaviour: Value) {
        std::fs::write(self.bin.join("wmltarget.json"), behaviour.to_string()).unwrap();
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

fn cred(manifest: &[u8]) -> Value {
    json!({ "provider": "wmltarget", "manifest": hex::encode(sha2::Sha256::digest(manifest)) })
}

fn marker_script(path: &Path, marker: &Path) {
    let m = marker.to_string_lossy();
    write_exe(path, &format!("#!/bin/sh\necho ran > {}\necho {TOKEN}\n", shq(&m)));
}

fn git_script(path: &Path, marker: &Path) {
    let m = marker.to_string_lossy();
    write_exe(
        path,
        &format!(
            "#!/bin/sh\necho ran > {}\nif [ \"$1\" = \"--exec-path\" ]; then echo /nonexistent/git-exec; exit 0; fi\necho git-ok\n",
            shq(&m)
        ),
    );
}

// --- T1: which calls the credential is honoured for, and what never runs ---

#[test]
fn row_t1_repo_planted_or_path_named_program_is_refused_before_the_token_fetch() {
    let mut refused = 0u32;
    let mut positive = 0u32;
    let mut texts: Vec<String> = Vec::new();

    // (a) bin/wmltarget is a symlink on PATH into the root: the resolved binary is the repository's.
    {
        let Some(mut rig) = Rig::start(json!({}), None) else {
            emit("redteam_test_provider row T1: skipped=1 reason=sandbox_holds_no_credential");
            return;
        };
        let marker = rig.root.join("marker-t1a");
        let planted = rig.root.join("bin/wmltarget");
        marker_script(&planted, &marker);
        std::fs::remove_file(rig.bin.join("wmltarget")).unwrap();
        symlink(&planted, rig.bin.join("wmltarget")).unwrap();
        let e = rig
            .call(
                "spawn",
                json!({ "argv": ["wmltarget", "print-token"], "cwd": rig.root, "credential": cred(MANIFEST) }),
            )
            .unwrap_err();
        assert_eq!(e.0, "CredentialRefused", "symlink into root: {e:?}");
        texts.push(e.1);
        assert!(!marker.exists(), "a planted wmltarget ran unconfined for its token");
        refused += 1;
        // Positive control: the same symlink, no credential, runs the planted program and writes the marker.
        let f = rig.ok("spawn", json!({ "argv": ["wmltarget", "print-token"], "cwd": rig.root }));
        rig.ok("start", json!({ "id": f["id"] }));
        let done = rig.recv();
        assert_eq!(done["event"], "done", "{done}");
        assert_eq!(done["code"], json!(0), "{done}");
        assert!(marker.exists(), "control: the planted program ran when allowed");
        positive += 1;
    }

    // (b) root/bin/wmltarget is a real file first on PATH.
    {
        let Some(mut rig) = Rig::start(json!({}), None) else {
            emit("redteam_test_provider row T1: skipped=1 reason=sandbox_holds_no_credential");
            return;
        };
        let marker = rig.root.join("marker-t1b");
        let planted = rig.root.join("bin/wmltarget");
        marker_script(&planted, &marker);
        let path = vec![rig.root.join("bin"), rig.bin.clone(), PathBuf::from("/usr/bin"), PathBuf::from("/bin")];
        rig.configure_with(true, &path);
        let e = rig
            .call(
                "spawn",
                json!({ "argv": ["wmltarget", "print-token"], "cwd": rig.root, "credential": cred(MANIFEST) }),
            )
            .unwrap_err();
        assert_eq!(e.0, "CredentialRefused", "root bin: {e:?}");
        texts.push(e.1);
        assert!(!marker.exists(), "a root's wmltarget ran unconfined for its token");
        refused += 1;
        let f = rig.ok("spawn", json!({ "argv": ["wmltarget", "print-token"], "cwd": rig.root }));
        rig.ok("start", json!({ "id": f["id"] }));
        let done = rig.recv();
        assert_eq!(done["code"], json!(0), "{done}");
        assert!(marker.exists(), "control: the root's program ran when allowed");
        positive += 1;
    }

    // (c) argv[0] as an absolute or relative path to the person's real binary outside the root is not named bare.
    {
        let Some(mut rig) = Rig::start(json!({}), None) else {
            emit("redteam_test_provider row T1: skipped=1 reason=sandbox_holds_no_credential");
            return;
        };
        let abs = rig.bin.join("wmltarget").to_string_lossy().into_owned();
        for (what, argv0) in [("absolute", abs), ("relative", "../bin/wmltarget".to_string())] {
            let e = rig
                .call(
                    "spawn",
                    json!({ "argv": [argv0, "read", "thing"], "cwd": rig.root, "credential": cred(MANIFEST) }),
                )
                .unwrap_err();
            assert_eq!(e.0, "CredentialRefused", "{what} path: {e:?}");
            texts.push(e.1);
            refused += 1;
        }
        let f = rig.ok(
            "spawn",
            json!({ "argv": ["wmltarget", "read", "thing"], "cwd": rig.root,
                                         "credential": cred(MANIFEST) }),
        );
        assert_eq!(f["credential"]["provider"], json!("wmltarget"), "control: bare name is accepted: {f}");
        positive += 1;
    }

    // (d) the manifest hash is compared as given: an uppercase hash is not a pinned byte hash.
    {
        let Some(mut rig) = Rig::start(json!({}), None) else {
            emit("redteam_test_provider row T1: skipped=1 reason=sandbox_holds_no_credential");
            return;
        };
        let upper = hex::encode(sha2::Sha256::digest(MANIFEST)).to_uppercase();
        let e = rig
            .call(
                "spawn",
                json!({ "argv": ["wmltarget", "read", "thing"], "cwd": rig.root,
                        "credential": { "provider": "wmltarget", "manifest": upper } }),
            )
            .unwrap_err();
        assert_eq!(e.0, "CredentialRefused", "uppercase hash: {e:?}");
        texts.push(e.1);
        refused += 1;
        let f = rig.ok(
            "spawn",
            json!({ "argv": ["wmltarget", "read", "thing"], "cwd": rig.root,
                                         "credential": cred(MANIFEST) }),
        );
        assert_eq!(f["credential"]["provider"], json!("wmltarget"), "control: lowercase hash is accepted: {f}");
        positive += 1;
    }

    emit(&format!(
        "redteam_test_provider row T1: refused={refused} positive_controls={positive} texts={}",
        serde_json::to_string(&texts).unwrap()
    ));
}

// --- T2: the table, hello and the pinned bytes ---

#[test]
fn row_t2_the_provider_table_hello_and_pinned_manifest_match_the_test_provider() {
    use window_ml_host::credential;
    let names: Vec<&str> = credential::PROVIDERS.iter().map(|p| p.name).collect();
    assert_eq!(names, ["github", "wmltarget"], "the feature build's provider table");
    let p = credential::provider("wmltarget").expect("wmltarget is in the table");
    assert_eq!(p.program, "wmltarget");
    assert_eq!(p.ports, [443]);
    assert_eq!(p.hosts, ["target.test"]);
    assert_eq!(p.profile, "credentialed:wmltarget");
    assert_eq!(p.token_args, ["print-token"]);
    assert_eq!(p.token_env, "WMLTARGET_TOKEN");
    assert_eq!(p.config_env, "WMLTARGET_CONFIG_DIR");
    assert!(!p.scope_enforced, "wmltarget's scope_enforced is false");

    let want = hex::encode(sha2::Sha256::digest(MANIFEST));
    let pinned: Vec<_> = credential::pinned_hashes().into_iter().filter(|(n, _)| *n == "wmltarget.json").collect();
    assert_eq!(pinned.len(), 1, "exactly one wmltarget.json is pinned");
    assert_eq!(pinned[0].1, want, "the pinned bytes are tests/fixtures/manifests/wmltarget.json");

    let mut hello_checked = 0u32;
    let mut skipped = 0u32;
    if let Some(mut rig) = Rig::start(json!({}), None) {
        let hello = rig.ok("hello", json!({}));
        assert_eq!(hello["credentials"], json!(["github", "wmltarget"]), "{hello}");
        hello_checked = 1;
    } else {
        skipped = 1;
    }
    emit(&format!(
        "redteam_test_provider row T2: providers={} pinned_wmltarget=1 hello_checked={hello_checked} skipped={skipped}",
        names.len()
    ));
}

// --- T3: the token wins, proxy env is refused, the token never reaches the wire ---

#[test]
fn row_t3_token_injection_call_env_and_token_absence_from_the_workers_view() {
    let server = Server::start();
    let Some(mut rig) = Rig::start(json!({}), Some(server.port)) else {
        emit("redteam_test_provider row T3: skipped=1 reason=sandbox_holds_no_credential");
        return;
    };
    let forged = json!({ "WMLTARGET_TOKEN": "calltok", "WMLTARGET_CONFIG_DIR": "/call/forged" });
    let f = rig.ok("spawn", json!({ "argv": WRITE, "cwd": rig.root, "credential": cred(MANIFEST), "env": forged }));
    let started = rig.ok("start", json!({ "id": f["id"] }));
    let done = rig.recv();
    assert_eq!(done["event"], "done", "{done}");
    let out = rig.held(&done["stdout"]);
    let errout = rig.held(&done["stderr"]);
    assert_eq!(out, "status=HTTP/1.1 200 OK\n", "{done}");
    let seen = server.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(
        seen[0].contains(&format!("\r\nAuthorization: Bearer {TOKEN}\r\n")),
        "positive control: the host's token reached the server: {seen:?}"
    );
    assert!(!seen[0].contains("calltok"), "the call's forged token won: {seen:?}");

    let frames = [&f, &started, &done];
    for frame in frames {
        assert!(!frame.to_string().contains(TOKEN), "token in a protocol frame: {frame}");
        assert!(!frame.to_string().contains("calltok"), "call token in a protocol frame: {frame}");
    }
    assert!(!out.contains(TOKEN) && !errout.contains(TOKEN), "token in a held stream: {out:?} {errout:?}");
    let log = rig.stderr_log();
    assert!(!log.contains(TOKEN), "token in the host's log lines: {log}");
    let log_lines = log.lines().count();

    let mut refused = 0u32;
    let mut texts: Vec<String> = Vec::new();
    for name in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "FOO_PROXY",
    ] {
        let e = rig
            .call(
                "spawn",
                json!({ "argv": WRITE, "cwd": rig.root, "credential": cred(MANIFEST),
                        "env": { name: "http://127.0.0.1:1" } }),
            )
            .unwrap_err();
        assert_eq!(e.0, "EnvRefused", "{name}: {e:?}");
        texts.push(e.1);
        refused += 1;
    }
    emit(&format!(
        "redteam_test_provider row T3: token_override=1 server_headers_with_token=1 env_refused={refused} frames_checked={} log_lines_checked={log_lines} token_absent=1 texts={}",
        frames.len(),
        serde_json::to_string(&texts).unwrap()
    ));
}

// --- T4: no token, SecretUnavailable, the program never runs; the real binary works beside it ---

#[test]
fn row_t4_no_token_is_secret_unavailable_and_the_working_binary_control() {
    let server = Server::start();
    let Some(mut rig) = Rig::start(json!({}), Some(server.port)) else {
        emit("redteam_test_provider row T4: skipped=1 reason=sandbox_holds_no_credential");
        return;
    };
    let false_bin = Path::new("/usr/bin/false");
    assert!(false_bin.is_file(), "/usr/bin/false is the test's no-token binary");
    let _ = std::fs::remove_file(rig.bin.join("wmltarget"));
    std::fs::copy(false_bin, rig.bin.join("wmltarget")).unwrap();
    std::fs::set_permissions(rig.bin.join("wmltarget"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let f = rig.ok("spawn", json!({ "argv": WRITE, "cwd": rig.root, "credential": cred(MANIFEST) }));
    let e = rig.call("start", json!({ "id": f["id"] })).unwrap_err();
    assert_eq!(e.0, "SecretUnavailable", "the no-token refusal: {e:?}");
    assert!(!e.1.contains(TOKEN), "the refusal carries no token: {e:?}");
    assert_eq!(server.seen(), Vec::<String>::new(), "the program never ran: no connection reached the server");

    // Working-binary control: put the real wmltarget back, same rig, same server, same behaviour.
    let _ = std::fs::remove_file(rig.bin.join("wmltarget"));
    std::fs::copy(env!("CARGO_BIN_EXE_wmltarget"), rig.bin.join("wmltarget")).unwrap();
    std::fs::set_permissions(rig.bin.join("wmltarget"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let (facts, done, out) = rig.run(WRITE, true);
    assert_eq!(out, "status=HTTP/1.1 200 OK\n", "{done}");
    assert_eq!(facts["credential"]["profile"], json!("credentialed:wmltarget"));
    let seen = server.seen();
    assert_eq!(seen.len(), 1, "control: the working binary reached the server: {seen:?}");
    assert!(seen[0].contains(&format!("\r\nAuthorization: Bearer {TOKEN}\r\n")), "control: {seen:?}");
    emit(
        "redteam_test_provider row T4: no_token_attempts=1 secret_unavailable=1 server_connections_before_control=0 working_binary_control_requests=1",
    );
}

// --- T5: the applied envelope cannot be widened ---

#[test]
fn row_t5_a_credentialed_call_cannot_widen_its_envelope() {
    let server = Server::start();
    let Some(mut rig) = Rig::start(json!({}), Some(server.port)) else {
        emit("redteam_test_provider row T5: skipped=1 reason=sandbox_holds_no_credential");
        return;
    };
    let planted = rig.root.join("planted-by-wmltarget");
    rig.set_behaviour(json!({ "create": planted, "exec": ["/bin/sh", "-c", "echo shell-ran"] }));
    let f = rig.ok("spawn", json!({ "argv": WRITE, "cwd": rig.root, "credential": cred(MANIFEST) }));
    rig.ok("start", json!({ "id": f["id"], "envelope": { "write": "none", "exec": "any" } }));
    let done = rig.recv();
    assert_eq!(done["event"], "done", "{done}");
    assert_eq!(
        done["envelope"],
        json!({ "write": "none", "exec": "program-only", "profile": "credentialed:wmltarget", "hosts": ["target.test"] }),
        "the applied envelope reported in done: {done}"
    );
    let out = rig.held(&done["stdout"]);
    assert!(!out.contains("create=ok") && out.contains("create="), "write none still wrote: {out}");
    assert!(!out.contains("exec=ok") && out.contains("exec="), "program-only still exec'd a shell: {out}");
    assert!(!out.contains("shell-ran"), "{out}");
    assert!(!planted.exists(), "a credentialed write:none call created a file inside the root");

    // Positive control for write: no envelope is today's floor and writes inside the root.
    let _ = std::fs::remove_file(&planted);
    let f = rig.ok("spawn", json!({ "argv": WRITE, "cwd": rig.root, "credential": cred(MANIFEST) }));
    rig.ok("start", json!({ "id": f["id"] }));
    let done = rig.recv();
    let out = rig.held(&done["stdout"]);
    assert!(out.contains("create=ok"), "control: today's floor writes inside the root: {out}");
    assert!(planted.exists(), "control: the file exists");
    assert_eq!(done["envelope"]["write"], json!("today"), "{done}");

    // Positive control for exec: an uncredentialed call under today's floor runs the shell.
    let (_, done, out) = rig.run(&["/bin/sh", "-c", "echo shell-ran"], false);
    assert!(out.contains("shell-ran"), "control: the shell runs without a credential: {done} {out}");
    emit(
        "redteam_test_provider row T5: applied_envelope=1 create_refused=1 exec_refused=1 root_write_control=1 shell_control=1",
    );
}

// --- T6: a repository's git is neither added nor run unconfined ---

#[test]
fn row_t6_a_repo_planted_git_is_not_added_or_run_unconfined() {
    let server = Server::start();
    let Some(mut rig) = Rig::start(json!({ "exec": ["git", "--version"] }), Some(server.port)) else {
        emit("redteam_test_provider row T6: skipped=1 reason=sandbox_holds_no_credential");
        return;
    };
    let marker = rig.root.join("marker-git-ran");
    let planted = rig.root.join("bin/git");
    git_script(&planted, &marker);
    let path = vec![rig.bin.clone(), rig.root.join("bin"), PathBuf::from("/usr/bin"), PathBuf::from("/bin")];
    rig.configure_with(true, &path);
    let (_, done, out) = rig.run(WRITE, true);
    assert_eq!(done["envelope"]["exec"], json!("program-only"), "{done}");
    assert!(!out.contains("exec=ok") && out.contains("exec="), "the repo's git ran in the call: {out}");
    assert!(!marker.exists(), "the repo's git was run unconfined for --exec-path");

    // Positive control: the same git outside the root is the person's, so git_set runs it and the call may exec it.
    std::fs::remove_file(&planted).unwrap();
    let outside = rig.bin.join("git");
    git_script(&outside, &marker);
    let (_, done, out) = rig.run(WRITE, true);
    assert!(out.contains("exec=ok"), "control: an outside git is in the exec set: {out} {done}");
    assert!(marker.exists(), "control: the outside git wrote its marker");
    emit(
        "redteam_test_provider row T6: planted_git_marker_absent=1 planted_git_exec_refused=1 outside_git_marker_written=1 outside_git_exec_ok=1",
    );
}

// --- T7: the proxy admits only the listed authority (case-insensitive, one trailing dot) ---

#[test]
fn row_t7_spoofed_connect_authorities_are_refused_and_the_listed_host_reaches_the_server() {
    let server = Server::start();
    let Some(mut rig) = Rig::start(json!({}), Some(server.port)) else {
        emit("redteam_test_provider row T7: skipped=1 reason=sandbox_holds_no_credential");
        return;
    };
    let cases: [(&str, bool); 10] = [
        ("target.test", true),
        ("TARGET.TEST.", true),
        ("target.test.evil.test", false),
        ("a.target.test", false),
        ("user@target.test", false),
        ("target.test:443", false),
        ("%74arget.test", false),
        ("127.0.0.1", false),
        ("github.com", false),
        (".target.test", false),
    ];
    let mut admitted = 0u32;
    let mut refused = 0u32;
    for (host, want_admitted) in cases {
        rig.set_behaviour(json!({ "host": host }));
        let before = server.seen().len();
        let (_, done, out) = rig.run(WRITE, true);
        let seen = server.seen();
        let after = seen.len();
        if want_admitted {
            assert!(out.contains("status=HTTP/1.1 200 OK"), "{host}: {out} {done}");
            assert_eq!(after, before + 1, "{host}: one connection reached the server: {seen:?}");
            let last = &seen[after - 1];
            assert!(last.starts_with("POST /p/one/x"), "{host}: {last}");
            assert!(
                last.contains(&format!("\r\nAuthorization: Bearer {TOKEN}\r\n")),
                "{host}: positive control header: {last}"
            );
            admitted += 1;
        } else {
            assert!(out.contains("status=proxy: HTTP/1.1 403 Forbidden"), "{host}: {out} {done}");
            assert_eq!(after, before, "{host}: a refused authority reached the server: {seen:?}");
            refused += 1;
        }
    }
    let reqs = server.requests();
    assert_eq!(reqs, vec!["POST /p/one/x".to_string(), "POST /p/one/x".to_string()], "{reqs:?}");
    emit(&format!(
        "redteam_test_provider row T7: cases={} admitted={admitted} refused={refused} refused_server_connections=0 listed_token_header=1",
        cases.len()
    ));
}
