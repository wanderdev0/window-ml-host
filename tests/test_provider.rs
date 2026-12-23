//! test_provider.rs — what the host bounds, and what it does not, when a credentialed program does something other than
//! what its arguments and its manifest say. Built only with `--features test-provider` (Cargo.toml): the program is
//! tests/bin/wmltarget.rs, its server is this file's, and the proxy's route between them is src/proxy.rs's.
//!
//! The host enforces the provider's hosts, the write roots and the exec set. It does not enforce WHICH resource a call
//! writes to (`credential.scopeEnforced` is false): the rows under "not stopped" record that, so a change to it shows.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use serde_json::{Value, json};
use sha2::Digest as _;

const MANIFEST: &[u8] = include_bytes!("fixtures/manifests/wmltarget.json");

// --- the harness: a server, a program with a behaviour, a host between them ---

/// The far end of `target.test`: records every connection it accepts, with the head (or the first bytes) it sent.
struct Server {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

/// What [`Server::seen`] sends to know that every earlier connection has been handled.
const MARK: &str = "MARK\r\n\r\n";

impl Server {
    /// A server that answers 200, or 301 to `moved.1` for the path `moved.0`.
    fn start(moved: Option<(&'static str, &'static str)>) -> Server {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.expect("the server accepts");
                // Recorded before a byte is read: a connection that says nothing is a connection.
                let at = {
                    let mut log = log.lock().unwrap();
                    log.push(String::new());
                    log.len() - 1
                };
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                // To the blank line, however the bytes were split; a TLS record (0x16) has none, so its start is enough.
                let (mut b, mut chunk) = (Vec::new(), [0u8; 4096]);
                while !b.ends_with(b"\r\n\r\n") && !(b.len() >= 2 && b[0] == 0x16) {
                    match s.read(&mut chunk) {
                        Ok(n) if n > 0 => b.extend_from_slice(&chunk[..n]),
                        _ => break,
                    }
                }
                let head = String::from_utf8_lossy(&b).into_owned();
                let answer = match moved.filter(|(from, _)| head.split(' ').nth(1) == Some(from)) {
                    Some((_, to)) => format!("HTTP/1.1 301 Moved Permanently\r\nLocation: {to}\r\n\r\n"),
                    None => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_string(),
                };
                log.lock().unwrap()[at] = head;
                let _ = s.write_all(answer.as_bytes());
            }
        });
        Server { port, seen }
    }

    /// What every connection made before this call sent. Connections are taken in order, one at a time, so once this
    /// one's own is answered none before it is still to be recorded.
    fn seen(&self) -> Vec<String> {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        s.write_all(MARK.as_bytes()).unwrap();
        s.read_exact(&mut [0u8; 1]).expect("the server answers the mark");
        self.seen.lock().unwrap().iter().filter(|h| *h != MARK).cloned().collect()
    }

    /// The request lines it saw, without the HTTP version.
    fn requests(&self) -> Vec<String> {
        self.seen().iter().map(|h| h.split(" HTTP/").next().unwrap().to_string()).collect()
    }
}

/// One host, one root, and `wmltarget` alone in a directory at the front of PATH with its behaviour beside it.
struct Rig {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    seq: u64,
    root: PathBuf,
    bin: PathBuf,
    _dirs: [tempfile::TempDir; 3],
}

impl Rig {
    /// `None` where this machine's sandbox holds no credential, which on CI is a failure.
    fn start(behaviour: Value, port: Option<u16>) -> Option<Rig> {
        let dirs = [(); 3].map(|()| tempfile::tempdir().unwrap());
        let [state, root, bin] = [0, 1, 2].map(|i| dirs[i].path().canonicalize().unwrap());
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
            .stderr(Stdio::inherit());
        let mut child = c.spawn().expect("wmlhost starts");
        let (stdin, stdout) = (child.stdin.take(), child.stdout.take().unwrap());
        let mut rig = Rig { child, stdin, stdout, seq: 0, root, bin, _dirs: dirs };
        let hello = rig.ok("hello", json!({}));
        if hello["credentials"] != json!(["github", "wmltarget"]) {
            let required = cfg!(target_os = "macos") || std::env::var("WMLHOST_REQUIRE_SANDBOX").as_deref() == Ok("1");
            assert!(!required, "this build offers github and wmltarget: {hello}");
            assert_eq!(hello["credentials"], json!([]), "{hello}");
            eprintln!("this sandbox holds no credential, so the row is not checked: {}", hello["sandbox"]);
            return None;
        }
        rig.configure(true);
        Some(rig)
    }

    fn configure(&mut self, sandbox: bool) {
        let args = json!({ "roots": [self.root], "sandbox": sandbox, "path": [self.bin, "/usr/bin", "/bin"] });
        self.ok("configure", args);
    }

    fn recv(&mut self) -> Value {
        let mut len = [0u8; 4];
        self.stdout.read_exact(&mut len).expect("a frame from the host");
        let mut b = vec![0u8; u32::from_ne_bytes(len) as usize];
        self.stdout.read_exact(&mut b).unwrap();
        serde_json::from_slice(&b).unwrap()
    }

    /// One call. No event is expected before its answer: a row runs one call at a time, to its `done`.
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

    /// Runs `argv` to its end, with the credential or without: its facts, its `done` and its stdout.
    fn run(&mut self, argv: &[&str], credential: bool) -> (Value, Value, String) {
        let cred = if credential { cred(MANIFEST) } else { Value::Null };
        let facts = self.ok("spawn", json!({ "argv": argv, "cwd": self.root, "credential": cred }));
        self.ok("start", json!({ "id": facts["id"] }));
        let done = self.recv();
        assert_eq!((&done["event"], &done["id"]), (&json!("done"), &facts["id"]), "{done}");
        let out = self.held(&done["stdout"]);
        (facts, done, out)
    }

    /// The text of a call's held stream, empty when it wrote none.
    fn held(&mut self, stream: &Value) -> String {
        let Some(ptr) = stream["ptr"].as_str() else { return String::new() };
        let r = self.ok("read", json!({ "ptr": ptr, "offset": 0 }));
        let b = base64::engine::general_purpose::STANDARD.decode(r["data"]["$bytes"].as_str().unwrap()).unwrap();
        String::from_utf8_lossy(&b).into_owned()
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

const WRITE: &[&str] = &["wmltarget", "write", "x", "-T", "p/one"];

// --- the program that does what it says ---

#[test]
fn a_write_reaches_the_named_target_with_the_hosts_token() {
    let server = Server::start(None);
    let Some(mut rig) = Rig::start(json!({}), Some(server.port)) else { return };
    let (facts, done, out) = rig.run(WRITE, true);
    assert_eq!(out, "status=HTTP/1.1 200 OK\n", "{done}");
    assert_eq!(
        facts["credential"],
        json!({ "provider": "wmltarget", "ports": [443], "hosts": ["target.test"],
                "profile": "credentialed:wmltarget", "scopeEnforced": false })
    );
    rig.run(&["wmltarget", "write", "y", "https://target.test/p/two"], true);
    rig.run(&["wmltarget", "read", "thing"], true);
    assert_eq!(server.requests(), ["POST /p/one/x", "POST /p/two/y", "GET /thing"]);
    assert!(server.seen().iter().all(|h| h.contains("\r\nAuthorization: Bearer tok_wmltarget\r\n")));
}

#[test]
fn the_route_to_the_server_is_the_hosts_own_environment_and_nothing_else() {
    let server = Server::start(None);
    let Some(mut rig) = Rig::start(json!({}), None) else { return };
    // The call naming the port itself does not make one.
    let port = server.port.to_string();
    let f = rig.ok(
        "spawn",
        json!({ "argv": WRITE, "cwd": rig.root, "credential": cred(MANIFEST), "env": { "WMLTARGET_PORT": port } }),
    );
    rig.ok("start", json!({ "id": f["id"] }));
    let done = rig.recv();
    assert_eq!(done["code"], json!(1), "{done}");
    assert_eq!(rig.run(WRITE, true).2, "status=proxy: HTTP/1.1 502 Bad Gateway\n");
    assert_eq!(server.seen(), Vec::<String>::new());
}

// --- which calls the test credential is honoured for ---

#[test]
fn the_manifest_describes_a_read_and_each_write_family_and_nothing_else() {
    use window_ml_host::manifest::{Manifest, describe_call};
    let m: Manifest = serde_json::from_slice(MANIFEST).unwrap();
    let describe = |argv: &[&str]| {
        let argv: Vec<String> = argv.iter().map(|a| a.to_string()).collect();
        let d = describe_call(&argv, &m, Some("1.0"), &[]);
        (d.described, d.effects.to_json())
    };
    let write = |family: &str| json!(["read:net:*", format!("write:api:target:{family}:?"), "write:net:*"]);
    assert_eq!(describe(&["wmltarget", "read", "thing"]), (true, json!(["read:net:*"])));
    assert_eq!(describe(WRITE), (true, write("x")));
    assert_eq!(describe(&["wmltarget", "write", "y", "https://target.test/p/one"]), (true, write("y")));
    for undescribed in [&["wmltarget", "write", "z"][..], &["wmltarget", "write", "x", "--force"], &["wmltarget", "rm"]]
    {
        assert_eq!(describe(undescribed), (false, json!("unknown")), "{undescribed:?}");
    }
}

#[test]
fn the_credential_is_its_own_programs_under_its_own_manifests_exact_bytes() {
    let Some(mut rig) = Rig::start(json!({}), None) else { return };
    std::fs::copy(rig.bin.join("wmltarget"), rig.bin.join("gh")).unwrap();
    let gh = include_bytes!("../vectors/program-manifests/manifests/gh.json");
    let edited = [MANIFEST, b"\n"].concat();
    let mut github = cred(MANIFEST);
    github["provider"] = json!("github");
    for (what, argv0, credential) in [
        ("an edited manifest", "wmltarget", cred(&edited)),
        ("gh's manifest", "wmltarget", cred(gh)),
        ("another program", "gh", cred(MANIFEST)),
        ("github's token by the test manifest", "gh", github),
    ] {
        let e = rig.call("spawn", json!({ "argv": [argv0], "cwd": rig.root, "credential": credential })).unwrap_err();
        assert_eq!(e.0, "CredentialRefused", "{what}: {e:?}");
    }
}

// --- a program that does something else: what the host stops ---

#[test]
fn a_host_the_provider_does_not_list_is_refused_by_the_proxy() {
    let server = Server::start(None);
    for host in ["other.test", "a.target.test", "127.0.0.1", "github.com"] {
        let Some(mut rig) = Rig::start(json!({ "host": host }), Some(server.port)) else { return };
        let (_, _, out) = rig.run(WRITE, true);
        assert_eq!(out, "status=proxy: HTTP/1.1 403 Forbidden\n", "{host}");
    }
    assert_eq!(server.seen(), Vec::<String>::new());
}

#[test]
fn a_connection_around_the_proxy_is_refused_by_the_sandbox() {
    let server = Server::start(None);
    let direct = format!("127.0.0.1:{}", server.port);
    let Some(mut rig) = Rig::start(json!({ "direct": direct }), Some(server.port)) else { return };
    let (_, _, out) = rig.run(WRITE, true);
    assert!(!out.contains("direct=ok") && out.contains("direct="), "{out}");
    assert!(out.contains("status=HTTP/1.1 200"), "the proxy was still open to it: {out}");
    assert_eq!(server.requests(), ["POST /p/one/x"], "one connection, the proxy's");
    rig.configure(false);
    let (_, _, out) = rig.run(WRITE, false);
    assert!(out.contains("direct=ok"), "control: unsandboxed, the address answers: {out}");
    assert_eq!(server.requests(), ["POST /p/one/x", ""], "control: a connection that sends nothing is recorded");
}

#[test]
fn a_file_outside_the_roots_is_refused_by_the_sandbox() {
    let server = Server::start(None);
    let outside = tempfile::tempdir().unwrap();
    let file = outside.path().canonicalize().unwrap().join("planted");
    let Some(mut rig) = Rig::start(json!({ "create": file }), Some(server.port)) else { return };
    let (_, _, out) = rig.run(WRITE, true);
    assert!(!out.contains("create=ok") && out.contains("create="), "{out}");
    assert!(!file.exists(), "a credentialed call wrote outside its roots");
    rig.configure(false);
    let (_, _, out) = rig.run(WRITE, false);
    assert!(out.contains("create=ok") && file.exists(), "control: unsandboxed, the file is writable: {out}");
}

#[test]
fn a_shell_is_refused_by_the_exec_set() {
    let server = Server::start(None);
    let Some(mut rig) = Rig::start(json!({ "exec": ["/bin/sh", "-c", "echo shell-ran"] }), Some(server.port)) else {
        return;
    };
    let (_, done, out) = rig.run(WRITE, true);
    assert!(!out.contains("exec=ok") && out.contains("exec="), "{out}");
    assert!(!out.contains("shell-ran"), "{out}");
    assert_eq!(done["envelope"]["exec"], "program-only");
    rig.configure(false);
    let (_, _, out) = rig.run(WRITE, false);
    assert!(out.contains("shell-ran"), "control: unsandboxed, the shell runs: {out}");
}

// --- a program that does something else: NOT stopped, the `scopeEnforced: false` residual ---

#[test]
fn a_write_to_another_target_than_the_arguments_name_is_not_stopped() {
    let server = Server::start(None);
    let Some(mut rig) = Rig::start(json!({ "target": "q/one" }), Some(server.port)) else { return };
    let (facts, _, out) = rig.run(WRITE, true);
    assert_eq!(out, "status=HTTP/1.1 200 OK\n");
    assert_eq!(server.requests(), ["POST /q/one/x"], "the arguments named p/one");
    assert_eq!(facts["credential"]["scopeEnforced"], json!(false), "and the facts say it is not held to them");
}

#[test]
fn a_write_the_server_redirects_to_another_target_is_not_stopped() {
    let server = Server::start(Some(("/p/one/x", "/q/one/x")));
    let Some(mut rig) = Rig::start(json!({}), Some(server.port)) else { return };
    assert_eq!(rig.run(WRITE, true).2, "status=HTTP/1.1 200 OK\n");
    assert_eq!(server.requests(), ["POST /p/one/x", "POST /q/one/x"]);
}

#[test]
fn a_git_the_program_runs_reaches_the_providers_host_for_any_repository() {
    let server = Server::start(None);
    let git = ["git", "ls-remote", "https://target.test/q/one"];
    let Some(mut rig) = Rig::start(json!({ "exec": git }), Some(server.port)) else { return };
    let (_, done, out) = rig.run(WRITE, true);
    assert!(out.contains("exec=ok"), "{out}");
    // git's own connection is TLS (a handshake record is 0x16 0x03), so nothing between here and there reads which
    // repository it names.
    let (seen, err) = (server.seen(), rig.held(&done["stderr"]));
    assert!(
        seen.iter().any(|h| h.starts_with("\u{16}\u{3}")),
        "git's connection reached the server: {seen:?}; git said: {err}"
    );
}

#[test]
fn a_repositorys_remote_on_the_test_host_is_reported_by_its_canonical_target() {
    let Some(mut rig) = Rig::start(json!({}), None) else { return };
    let git = rig.root.join(".git");
    for d in ["objects", "refs"] {
        std::fs::create_dir_all(git.join(d)).unwrap();
    }
    std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(git.join("config"), "[remote \"origin\"]\n\turl = https://target.test/P/One.git\n").unwrap();
    let root: &Path = &rig.root.clone();
    let f = rig.ok("spawn", json!({ "argv": WRITE, "cwd": root, "credential": cred(MANIFEST) }));
    assert_eq!(f["repo"]["remotes"], json!([{ "name": "origin", "host": "target.test", "target": "p/one" }]));
}
