//! mounts.rs — drives the built `wmlhost` binary over native messaging framing through the mount calls (`mount`,
//! `stat`, `list`, `fetch`, `store`, `remove`, `rename`): what a mount refuses, the path rule, the basis a read and a
//! write compare, the uploads folder's `attached/`, and the git facts.

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use base64::Engine;
use serde_json::{Value, json};

/// A refusal as the host sent it, `size` and `cap` of an `EFBIG` included.
type Refused = Value;

struct Host {
    _state: Option<tempfile::TempDir>,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    seq: u64,
}

impl Host {
    fn start(home: &Path) -> Host {
        let state = tempfile::tempdir().unwrap();
        let h = Host::start_in(&state.path().join("owners"), home);
        Host { _state: Some(state), ..h }
    }

    fn start_in(owners: &Path, home: &Path) -> Host {
        let mut child = Command::new(env!("CARGO_BIN_EXE_wmlhost"))
            .env("WMLHOST_STATE_DIR", owners)
            .env("HOME", home)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .arg("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("wmlhost starts");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        Host { _state: None, child, stdin, stdout, seq: 0 }
    }

    fn recv(&mut self) -> Value {
        let mut len = [0u8; 4];
        self.stdout.read_exact(&mut len).expect("a frame from the host");
        let mut b = vec![0u8; u32::from_ne_bytes(len) as usize];
        self.stdout.read_exact(&mut b).unwrap();
        serde_json::from_slice(&b).unwrap()
    }

    /// One call: the value, or the whole error object.
    fn raw(&mut self, name: &str, args: Value) -> Result<Value, Refused> {
        self.seq += 1;
        let seq = self.seq;
        let b = serde_json::to_vec(&json!({ "seq": seq, "call": name, "args": args })).unwrap();
        let w = self.stdin.as_mut().unwrap();
        w.write_all(&(b.len() as u32).to_ne_bytes()).unwrap();
        w.write_all(&b).unwrap();
        w.flush().unwrap();
        loop {
            let m = self.recv();
            if m.get("event").is_some() {
                continue;
            }
            assert_eq!(m["seq"], json!(seq));
            return match m.get("error") {
                Some(e) => Err(e.clone()),
                None => Ok(m["value"].clone()),
            };
        }
    }

    fn ok(&mut self, name: &str, args: Value) -> Value {
        self.raw(name, args).unwrap_or_else(|e| panic!("{name} failed: {e}"))
    }

    /// The error code of a call that must be refused.
    fn code(&mut self, name: &str, args: Value) -> String {
        match self.raw(name, args) {
            Ok(v) => panic!("{name} should have been refused, got {v}"),
            Err(e) => e["code"].as_str().unwrap().to_string(),
        }
    }

    /// The `done` event of call `id`, which comes after `start`'s answer.
    fn done(&mut self, id: &str) -> Value {
        loop {
            let m = self.recv();
            if m["event"] == "done" && m["id"] == id {
                return m;
            }
        }
    }

    fn close(mut self) {
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

/// A host configured with one root, and a project directory inside it (the root's real path, mounts being compared by
/// realpath). The mounts live under the build's own temp directory: `tempdir()` is `/tmp` on Linux, which `mount`
/// refuses as reserved.
struct Env {
    _tmp: tempfile::TempDir,
    _home: tempfile::TempDir,
    root: PathBuf,
    proj: PathBuf,
    h: Host,
}

fn tmp() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let p = d.path().canonicalize().unwrap();
    (d, p)
}

impl Env {
    fn new() -> Env {
        let (tmp, root) = tmp();
        let (home, home_p) = tmp_home();
        let proj = root.join("proj");
        std::fs::create_dir(&proj).unwrap();
        let mut h = Host::start(&home_p);
        h.ok("configure", json!({ "roots": [root], "sandbox": false }));
        Env { _tmp: tmp, _home: home, root, proj, h }
    }

    /// Mounts the project read-write for session `s`; the mount's id.
    fn mount(&mut self, s: &str) -> String {
        let p = self.proj.clone();
        self.mount_at(s, &p, "rw", None)
    }

    fn mount_at(&mut self, s: &str, p: &Path, mode: &str, uploads: Option<&str>) -> String {
        let mut a = json!({ "session": s, "path": p, "mode": mode });
        if let Some(u) = uploads {
            a["uploads"] = json!(u);
        }
        self.h.ok("mount", a)["id"].as_str().unwrap().to_string()
    }

    fn stat(&mut self, m: &str, path: &str) -> Value {
        self.h.ok("stat", json!({ "mount": m, "session": "s1", "path": path }))
    }

    fn basis(&mut self, m: &str, path: &str) -> Value {
        self.stat(m, path)["basis"].clone()
    }

    fn fetch(&mut self, m: &str, path: &str, basis: &Value, extra: Value) -> Result<Value, Refused> {
        let mut a = json!({ "mount": m, "session": "s1", "path": path, "basis": basis });
        merge(&mut a, extra);
        self.h.raw("fetch", a)
    }

    /// store + write + commit; the commit's outcome. `basis` is `Value::Null` for a new file.
    fn put(&mut self, m: &str, path: &str, basis: &Value, data: &[u8]) -> Result<Value, Refused> {
        let id = self.begin(m, path, basis, data)?;
        self.h.raw("commit", json!({ "id": id }))
    }

    /// store + write, up to the commit.
    fn begin(&mut self, m: &str, path: &str, basis: &Value, data: &[u8]) -> Result<String, Refused> {
        let f = self
            .h
            .raw("store", json!({ "mount": m, "session": "s1", "path": path, "size": data.len(), "basis": basis }))?;
        let id = f["id"].as_str().unwrap().to_string();
        assert!(id.starts_with('s'), "{f}");
        self.h.ok("write", json!({ "id": id, "offset": 0, "bytes": b64(data) }));
        Ok(id)
    }

    fn code(&mut self, name: &str, args: Value) -> String {
        self.h.code(name, args)
    }
}

fn tmp_home() -> (tempfile::TempDir, PathBuf) {
    tmp()
}

fn merge(a: &mut Value, b: Value) {
    if let (Some(a), Value::Object(b)) = (a.as_object_mut(), b) {
        a.extend(b);
    }
}

fn b64(b: &[u8]) -> Value {
    json!({ "$bytes": base64::engine::general_purpose::STANDARD.encode(b) })
}

fn unb64(v: &Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD.decode(v["$bytes"].as_str().unwrap()).unwrap()
}

fn code_of(e: &Refused) -> &str {
    e["code"].as_str().unwrap()
}

/// The `.wmlhost-put-*` files directly in `dir`.
fn leftovers(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .filter(|n| n.starts_with(".wmlhost-put-"))
        .collect()
}

fn st(m: &str, path: &str) -> Value {
    json!({ "mount": m, "session": "s1", "path": path })
}

// --- hello ---

#[test]
fn hello_says_the_host_offers_mounts() {
    let e = Env::new();
    let mut h = e.h;
    assert_eq!(h.ok("hello", json!({}))["mounts"], json!(true));
    h.close();
}

// --- mounting ---

#[test]
fn a_project_directory_under_a_root_is_mounted_with_its_facts() {
    let mut e = Env::new();
    let f = e.h.ok("mount", json!({ "session": "s1", "path": e.proj, "mode": "rw" }));
    assert!(f["id"].as_str().unwrap().starts_with('m'), "{f}");
    assert_eq!(f["path"], json!(e.proj));
    assert_eq!(f["root"], json!(e.root));
    assert_eq!(f["mode"], json!("rw"));
    assert_eq!(f["uploads"], Value::Null);
    e.h.close();
}

#[test]
fn a_directory_outside_every_root_is_refused() {
    let mut e = Env::new();
    let (_d, outside) = tmp();
    let c = e.code("mount", json!({ "session": "s1", "path": outside, "mode": "rw" }));
    assert_eq!(c, "MountRefused");
    e.h.close();
}

#[test]
fn the_home_directory_a_missing_path_a_relative_path_and_a_reserved_prefix_are_refused() {
    let mut e = Env::new();
    // The home directory is refused even when a root holds it.
    let home = e._home.path().canonicalize().unwrap();
    e.h.ok("configure", json!({ "roots": [e.root, home], "sandbox": false }));
    let why = e.h.raw("mount", json!({ "session": "s1", "path": home, "mode": "rw" })).unwrap_err();
    assert_eq!(code_of(&why), "MountRefused");
    assert!(why["message"].as_str().unwrap().contains("home directory"), "{why}");
    let missing = e.root.join("nope");
    assert_eq!(e.code("mount", json!({ "session": "s1", "path": missing, "mode": "rw" })), "MountRefused");
    assert_eq!(e.code("mount", json!({ "session": "s1", "path": "proj", "mode": "rw" })), "BadRequest");
    assert_eq!(e.code("mount", json!({ "session": "s1", "path": "/tmp", "mode": "rw" })), "MountRefused");
    assert_eq!(e.code("mount", json!({ "session": "s1", "path": e.proj, "mode": "rwx" })), "BadRequest");
    e.h.close();
}

#[test]
fn a_directory_inside_a_mount_of_the_same_session_is_refused_and_allowed_in_another() {
    let mut e = Env::new();
    let nested = e.proj.join("sub");
    std::fs::create_dir(&nested).unwrap();
    e.mount("s1");
    assert_eq!(e.code("mount", json!({ "session": "s1", "path": nested, "mode": "rw" })), "MountRefused");
    assert_eq!(
        e.code("mount", json!({ "session": "s1", "path": e.root, "mode": "rw" })),
        "MountRefused",
        "above a mount of the session"
    );
    let other = e.mount_at("s2", &nested, "rw", None);
    assert!(other.starts_with('m'));
    e.h.close();
}

#[test]
fn an_uploads_folder_is_window_ml_files_and_one_name_and_a_remount_needs_it_there() {
    let mut e = Env::new();
    std::fs::create_dir(e.proj.join("window-ml-files")).unwrap();
    let c = e.code("mount", json!({ "session": "s1", "path": e.proj, "mode": "rw", "uploads": "window-ml-files" }));
    assert_eq!(c, "BadRequest");
    let c = e.code("mount", json!({ "session": "s1", "path": e.proj, "mode": "rw", "uploads": "absent" }));
    assert_eq!(c, "BadRequest");
    let c = e.code("mount", json!({ "session": "s1", "path": e.proj, "mode": "rw", "uploads": "window-ml-files/s1" }));
    assert_eq!(c, "FolderGone");
    std::fs::create_dir_all(e.proj.join("window-ml-files/s1/attached")).unwrap();
    let id = e.mount_at("s1", &e.proj.clone(), "rw", Some("window-ml-files/s1"));
    assert!(id.starts_with('m'));
    assert!(e.proj.join("window-ml-files/s1/agent").is_dir(), "a remount remakes a missing agent/");
    e.h.close();
}

#[test]
fn an_unmounted_id_is_gone_and_another_sessions_unmount_is_refused() {
    let mut e = Env::new();
    let m = e.mount("s1");
    assert_eq!(e.code("unmount", json!({ "mount": m, "session": "s2" })), "UnknownMount");
    e.h.ok("unmount", json!({ "mount": m, "session": "s1" }));
    assert_eq!(e.code("stat", st(&m, "")), "UnknownMount");
    assert_eq!(e.code("unmount", json!({ "mount": m, "session": "s1" })), "UnknownMount");
    e.h.close();
}

// --- the session check ---

#[test]
fn another_sessions_mount_id_reads_exactly_as_one_that_does_not_exist() {
    let mut e = Env::new();
    let m = e.mount("s1");
    let wrong = e.h.raw("stat", json!({ "mount": m, "session": "s2", "path": "" })).unwrap_err();
    let ghost = e.h.raw("stat", json!({ "mount": "m999", "session": "s2", "path": "" })).unwrap_err();
    assert_eq!(code_of(&wrong), "UnknownMount");
    assert_eq!(code_of(&ghost), "UnknownMount");
    let shape = |e: &Refused| e["message"].as_str().unwrap().replace(&m, "M").replace("m999", "M");
    assert_eq!(shape(&wrong), shape(&ghost), "the message does not tell the two apart");
    e.h.close();
}

// --- a replaced mount (H3) ---

#[test]
fn a_mount_whose_folder_was_moved_away_and_replaced_refuses_the_next_call() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "a").unwrap();
    let m = e.mount("s1");
    assert_eq!(e.stat(&m, "a.txt")["exists"], json!(true));
    std::fs::rename(&e.proj, e.root.join("proj-moved")).unwrap();
    std::fs::create_dir(&e.proj).unwrap();
    std::fs::write(e.proj.join("a.txt"), "impostor").unwrap();
    assert_eq!(e.code("stat", st(&m, "a.txt")), "MountReplaced");
    assert_eq!(e.code("list", st(&m, "")), "MountReplaced");
    e.h.close();
}

// --- the path rule ---

#[test]
fn a_path_that_could_leave_or_alias_the_mount_is_a_bad_request() {
    let mut e = Env::new();
    let m = e.mount("s1");
    for bad in ["../x", "/etc/passwd", "a\\b", "C:x", "a//b", "a/../b", "./a", "a/"] {
        assert_eq!(e.code("stat", st(&m, bad)), "BadRequest", "{bad:?}");
    }
    e.h.close();
}

#[test]
fn a_symlink_component_is_refused_and_a_final_symlink_is_reported_and_not_fetched() {
    let mut e = Env::new();
    std::fs::create_dir(e.proj.join("real")).unwrap();
    std::fs::write(e.proj.join("real/f.txt"), "hi").unwrap();
    symlink("real", e.proj.join("link")).unwrap();
    symlink("real/f.txt", e.proj.join("flink")).unwrap();
    let m = e.mount("s1");
    assert_eq!(e.code("stat", st(&m, "link/f.txt")), "IsSymlink");
    assert_eq!(e.code("list", st(&m, "link")), "IsSymlink");
    let f = e.stat(&m, "flink");
    assert_eq!((f["kind"].clone(), f["exists"].clone()), (json!("symlink"), json!(true)));
    let real = e.basis(&m, "real/f.txt");
    let r = e.fetch(&m, "flink", &real, json!({})).unwrap_err();
    assert!(r["code"].is_string(), "{r}");
    assert_ne!(code_of(&r), "EFBIG");
    // The listing shows it as a symlink too.
    let l = e.h.ok("list", st(&m, ""));
    let kinds: Vec<(String, String)> = l["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x["name"].as_str().unwrap().into(), x["kind"].as_str().unwrap().into()))
        .collect();
    assert!(kinds.contains(&("flink".into(), "symlink".into())), "{kinds:?}");
    assert!(kinds.contains(&("real".into(), "dir".into())), "{kinds:?}");
    e.h.close();
}

#[test]
fn a_listing_is_paged_and_sorted() {
    let mut e = Env::new();
    for n in ["c", "a", "b"] {
        std::fs::write(e.proj.join(n), n).unwrap();
    }
    let m = e.mount("s1");
    let l = e.h.ok("list", json!({ "mount": m, "session": "s1", "path": "", "offset": 1, "limit": 1 }));
    assert_eq!((l["total"].clone(), l["more"].clone()), (json!(3), json!(true)));
    assert_eq!(l["entries"][0]["name"], json!("b"));
    assert_eq!(l["entries"][0]["size"], json!(1));
    let l = e.h.ok("list", json!({ "mount": m, "session": "s1", "path": "", "offset": 2 }));
    assert_eq!((l["entries"].as_array().unwrap().len(), l["more"].clone()), (1, json!(false)));
    e.h.close();
}

// --- reading ---

#[test]
fn a_file_is_read_with_the_basis_stat_gave() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "hello").unwrap();
    let m = e.mount("s1");
    let s = e.stat(&m, "a.txt");
    assert_eq!(
        (s["kind"].clone(), s["exists"].clone(), s["inMount"].clone()),
        (json!("file"), json!(true), json!(true))
    );
    assert_eq!(s["basis"]["size"], json!(5));
    assert!(s["basis"]["sha256"].is_string(), "a small file carries its hash: {s}");
    let r = e.fetch(&m, "a.txt", &s["basis"], json!({})).unwrap();
    assert_eq!(
        (unb64(&r["data"]), r["offset"].clone(), r["size"].clone(), r["eof"].clone()),
        (b"hello".to_vec(), json!(0), json!(5), json!(true))
    );
    e.h.close();
}

#[test]
fn a_file_over_the_diff_cap_has_a_basis_without_a_hash() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("big"), vec![1u8; (1 << 20) + 1]).unwrap();
    let m = e.mount("s1");
    let s = e.stat(&m, "big");
    assert_eq!(s["basis"]["size"], json!((1 << 20) + 1));
    assert!(s["basis"].get("sha256").is_none(), "{s}");
    e.h.close();
}

#[test]
fn a_fetch_without_the_basis_or_after_the_file_changed_is_changed_since_judged() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "hello").unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "a.txt");
    let none = e.h.raw("fetch", st(&m, "a.txt")).unwrap_err();
    assert_eq!(code_of(&none), "ChangedSinceJudged");
    // Same size, different bytes: the hash (or the mtime) tells.
    std::fs::write(e.proj.join("a.txt"), "HELLO").unwrap();
    let r = e.fetch(&m, "a.txt", &b, json!({})).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged");
    // A basis for a different file is not this file's.
    std::fs::write(e.proj.join("b.txt"), "HELLO").unwrap();
    let other = e.basis(&m, "b.txt");
    let r = e.fetch(&m, "a.txt", &other, json!({})).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged");
    // A deleted file is changed too.
    std::fs::remove_file(e.proj.join("a.txt")).unwrap();
    let r = e.fetch(&m, "a.txt", &b, json!({})).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged");
    e.h.close();
}

#[test]
fn a_fetch_over_the_cap_is_efbig_with_the_size_and_the_cap() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "0123456789").unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "a.txt");
    let r = e.fetch(&m, "a.txt", &b, json!({ "cap": 4 })).unwrap_err();
    assert_eq!(code_of(&r), "EFBIG");
    assert_eq!((r["size"].clone(), r["cap"].clone()), (json!(10), json!(4)));
    e.h.close();
}

#[test]
fn a_large_file_is_read_in_two_chunks_that_reassemble() {
    let mut e = Env::new();
    let data: Vec<u8> = (0..600 * 1024u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(e.proj.join("big.bin"), &data).unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "big.bin");
    let first = e.fetch(&m, "big.bin", &b, json!({})).unwrap();
    assert_eq!(first["eof"], json!(false));
    let got = unb64(&first["data"]);
    assert_eq!(got.len(), 512 * 1024, "one chunk is at most 512 KiB");
    let second = e.fetch(&m, "big.bin", &b, json!({ "offset": got.len() })).unwrap();
    assert_eq!(second["eof"], json!(true));
    let mut all = got;
    all.extend(unb64(&second["data"]));
    assert_eq!(all, data);
    e.h.close();
}

// --- the basis on the wire: its 64-bit fields are decimal strings ---

/// Writes `f` and gives it the modification time `ns`, in nanoseconds since 1970.
fn write_at(f: &Path, text: &str, ns: u64) {
    std::fs::write(f, text).unwrap();
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_nanos(ns);
    std::fs::File::options().write(true).open(f).unwrap().set_modified(at).unwrap();
}

/// The number a JavaScript client writes for `n` after reading it as one: the nearest double, in its shortest digits.
fn js_number(n: u64) -> Value {
    serde_json::from_str(&format!("{}", n as f64)).unwrap()
}

#[test]
fn hello_says_a_basis_carries_strings() {
    let mut h = Host::start(&tmp_home().1);
    assert_eq!(h.ok("hello", json!({}))["basisStrings"], json!(true));
    h.close();
}

#[test]
fn a_basis_with_a_part_of_a_second_comes_back_as_it_was_sent() {
    let mut e = Env::new();
    let (f, ns) = (e.proj.join("a.txt"), 1_798_238_739_200_389_893);
    write_at(&f, "hello", ns);
    let m = e.mount("s1");
    let b = e.basis(&m, "a.txt");
    let md = std::fs::metadata(&f).unwrap();
    assert_eq!(b["mtimeNs"], json!(ns.to_string()));
    assert_eq!((&b["dev"], &b["ino"]), (&json!(md.dev().to_string()), &json!(md.ino().to_string())));
    assert_eq!(b["size"], json!(5), "the size stays a number");
    assert_eq!(unb64(&e.fetch(&m, "a.txt", &b, json!({})).unwrap()["data"]), b"hello");
    e.put(&m, "a.txt", &b, b"newer").unwrap();
    assert_eq!(std::fs::read(&f).unwrap(), b"newer");
    e.h.close();
}

#[test]
fn a_basis_sent_as_numbers_is_compared_exactly() {
    let mut e = Env::new();
    let (whole, part) = (1_798_238_739_000_000_000, 1_798_238_739_200_389_893);
    write_at(&e.proj.join("whole.txt"), "hello", whole);
    write_at(&e.proj.join("part.txt"), "hello", part);
    let m = e.mount("s1");
    let numbers = |b: &Value, mtime: Value| {
        let n = |k: &str| json!(b[k].as_str().unwrap().parse::<u64>().unwrap());
        json!({ "dev": n("dev"), "ino": n("ino"), "size": b["size"], "mtimeNs": mtime, "sha256": b["sha256"] })
    };
    // A whole second survives a double, so an extension that reads numbers keeps such a file.
    let b = e.basis(&m, "whole.txt");
    assert_eq!(js_number(whole), json!(whole));
    e.fetch(&m, "whole.txt", &numbers(&b, js_number(whole)), json!({})).unwrap();
    let b = e.basis(&m, "part.txt");
    assert_eq!(js_number(part), json!(1_798_238_739_200_390_000u64));
    let r = e.fetch(&m, "part.txt", &numbers(&b, js_number(part)), json!({})).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged", "a rounded number is another time");
    e.fetch(&m, "part.txt", &numbers(&b, json!(part)), json!({})).unwrap();
    e.h.close();
}

/// Past the cap a basis has no hash, so its time alone tells a change that keeps the size.
#[test]
fn a_change_within_the_width_a_double_rounds_to_is_seen_in_a_file_past_the_hash_cap() {
    let mut e = Env::new();
    let (f, ns) = (e.proj.join("big"), 1_798_238_739_200_389_800);
    let big = "x".repeat((1 << 20) + 1);
    write_at(&f, &big, ns);
    let m = e.mount("s1");
    let b = e.basis(&m, "big");
    assert!(b.get("sha256").is_none(), "{b}");
    assert_eq!(js_number(ns), js_number(ns + 1), "one double for both");
    write_at(&f, &big, ns + 1);
    if e.basis(&m, "big")["mtimeNs"] == b["mtimeNs"] {
        eprintln!("skipped: this file system keeps no single nanosecond");
        return e.h.close();
    }
    let r = e.fetch(&m, "big", &b, json!({})).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged");
    e.h.close();
}

#[test]
fn a_malformed_integer_string_in_a_basis_is_a_bad_request() {
    let mut e = Env::new();
    write_at(&e.proj.join("a.txt"), "hello", 1_798_238_739_200_389_893);
    let m = e.mount("s1");
    let b = e.basis(&m, "a.txt");
    let both = [
        ("empty", json!("")),
        ("a blank before", json!(" 1")),
        ("a blank after", json!("1 ")),
        ("a line end", json!("1\n")),
        ("a plus", json!("+1")),
        ("a minus alone", json!("-")),
        ("two minuses", json!("--1")),
        ("a minus after", json!("1-")),
        ("an exponent", json!("1e3")),
        ("a fraction", json!("1.0")),
        ("hexadecimal", json!("0x10")),
        ("a separator", json!("1_000")),
        ("a word", json!("NaN")),
        ("digits of another script", json!("\u{0661}")),
        ("past 64 bits", json!("18446744073709551616")),
        ("21 digits", json!("100000000000000000000")),
        ("a zero before a digit", json!("01")),
        ("two zeros", json!("00")),
        ("a minus and zero", json!("-0")),
        ("a number with an exponent", serde_json::from_str("1.8e18").unwrap()),
        ("a number with a zero fraction", serde_json::from_str("1798238739200389893.0").unwrap()),
        ("a fractional number", json!(1.5)),
        ("a boolean", json!(true)),
        ("a list", json!(["1"])),
        ("null", Value::Null),
    ];
    let of = |k: &'static str| both.iter().map(move |(what, v)| (k, *what, v.clone()));
    let mut cases: Vec<_> = ["dev", "ino", "mtimeNs"].into_iter().flat_map(of).collect();
    cases.extend([
        ("dev", "negative", json!("-1")),
        ("ino", "negative", json!("-1")),
        ("mtimeNs", "past a signed 64 bits", json!("9223372036854775808")),
        ("mtimeNs", "a zero after the minus", json!("-01")),
        ("size", "a string", json!("5")),
    ]);
    for (k, what, v) in cases {
        let mut bad = b.clone();
        bad[k] = v;
        let r = e.fetch(&m, "a.txt", &bad, json!({})).unwrap_err();
        assert_eq!(code_of(&r), "BadRequest", "{k}, {what}: {r}");
        let text = "dev, ino and mtimeNs are whole decimal numbers in strings";
        assert!(r["message"].as_str().unwrap().contains(text), "{k}, {what}: {r}");
    }
    // Well formed, and another file's: the time before 1970 is one a file can have.
    for (k, v) in [("mtimeNs", "-1"), ("mtimeNs", "0"), ("dev", "0"), ("ino", "18446744073709551615")] {
        let mut other = b.clone();
        other[k] = json!(v);
        assert_eq!(code_of(&e.fetch(&m, "a.txt", &other, json!({})).unwrap_err()), "ChangedSinceJudged", "{k} {v}");
    }
    e.h.close();
}

#[test]
fn a_page_of_entries_carries_the_time_as_the_basis_does() {
    let mut e = Env::new();
    write_at(&e.proj.join("a.txt"), "hello", 1_798_238_739_200_389_893);
    let m = e.mount("s1");
    let v = e.h.ok("list", json!({ "mount": m, "session": "s1", "path": "" }));
    let a = v["entries"].as_array().unwrap().iter().find(|x| x["name"] == "a.txt").unwrap();
    assert_eq!(a["mtimeNs"], json!("1798238739200389893"), "{v}");
    assert_eq!(a["size"], json!(5));
    e.h.close();
}

// --- writing ---

#[test]
fn a_new_file_is_stored_written_and_committed() {
    let mut e = Env::new();
    std::fs::create_dir(e.proj.join("d")).unwrap();
    let m = e.mount("s1");
    let c = e.put(&m, "d/new.txt", &Value::Null, b"fresh").unwrap();
    assert_eq!(c["size"], json!(5));
    assert!(c["sha256"].is_string(), "{c}");
    assert_eq!(std::fs::read(e.proj.join("d/new.txt")).unwrap(), b"fresh");
    assert!(leftovers(&e.proj.join("d")).is_empty());
    assert_eq!(e.code("store", json!({ "mount": m, "session": "s1", "path": "nodir/x", "size": 1 })), "NoParent");
    e.h.close();
}

#[test]
fn a_file_replaced_with_its_basis_keeps_its_permission_bits() {
    let mut e = Env::new();
    let f = e.proj.join("a.txt");
    std::fs::write(&f, "old").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "a.txt");
    e.put(&m, "a.txt", &b, b"newer bytes").unwrap();
    assert_eq!(std::fs::read(&f).unwrap(), b"newer bytes");
    assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o640);
    assert!(leftovers(&e.proj).is_empty());
    e.h.close();
}

#[test]
fn a_store_over_an_existing_file_without_its_basis_is_changed_since_judged() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "old").unwrap();
    let m = e.mount("s1");
    let r = e.h.raw("store", json!({ "mount": m, "session": "s1", "path": "a.txt", "size": 1 })).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged");
    // A basis for a file that is not there is just as stale.
    let r = e.put(&m, "gone.txt", &json!({ "dev": 1, "ino": 2, "size": 3, "mtimeNs": 4 }), b"x").unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged");
    assert_eq!(std::fs::read(e.proj.join("a.txt")).unwrap(), b"old");
    e.h.close();
}

#[test]
fn a_file_changed_between_the_store_and_the_commit_is_left_alone_and_leaves_no_temp_file() {
    let mut e = Env::new();
    let f = e.proj.join("a.txt");
    std::fs::write(&f, "old").unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "a.txt");
    let id = e.begin(&m, "a.txt", &b, b"mine").unwrap();
    std::fs::write(&f, "someone else's longer edit").unwrap();
    let r = e.h.raw("commit", json!({ "id": id })).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged");
    assert_eq!(std::fs::read(&f).unwrap(), b"someone else's longer edit");
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
    e.h.close();
}

#[test]
fn a_file_that_appears_between_the_store_and_the_commit_is_not_overwritten() {
    let mut e = Env::new();
    let m = e.mount("s1");
    let id = e.begin(&m, "new.txt", &Value::Null, b"mine").unwrap();
    std::fs::write(e.proj.join("new.txt"), "theirs").unwrap();
    let r = e.h.raw("commit", json!({ "id": id })).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged");
    assert_eq!(std::fs::read(e.proj.join("new.txt")).unwrap(), b"theirs");
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
    e.h.close();
}

#[test]
fn a_read_only_mount_refuses_every_write_and_creates_nothing() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "old").unwrap();
    let p = e.proj.clone();
    let m = e.mount_at("s1", &p, "ro", None);
    let b = e.basis(&m, "a.txt");
    assert_eq!(e.code("store", json!({ "mount": m, "session": "s1", "path": "new.txt", "size": 1 })), "EROFS");
    assert_eq!(
        e.code("store", json!({ "mount": m, "session": "s1", "path": "a.txt", "size": 1, "basis": b })),
        "EROFS"
    );
    assert_eq!(e.code("remove", json!({ "mount": m, "session": "s1", "path": "a.txt", "basis": b })), "EROFS");
    let ren = json!({ "mount": m, "session": "s1", "from": "a.txt", "to": "b.txt", "basis": b });
    assert_eq!(e.code("rename", ren), "EROFS");
    assert!(!e.proj.join("new.txt").exists());
    assert!(leftovers(&e.proj).is_empty());
    assert_eq!(std::fs::read(e.proj.join("a.txt")).unwrap(), b"old");
    e.h.close();
}

#[test]
fn a_hard_linked_target_is_refused() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "old").unwrap();
    std::fs::hard_link(e.proj.join("a.txt"), e.proj.join("alias.txt")).unwrap();
    let m = e.mount("s1");
    let s = e.stat(&m, "a.txt");
    assert_eq!(s["hardLinked"], json!(true));
    let r = e.put(&m, "a.txt", &s["basis"], b"new").unwrap_err();
    assert_eq!(code_of(&r), "HardLinked");
    assert_eq!(std::fs::read(e.proj.join("alias.txt")).unwrap(), b"old");
    assert_eq!(std::fs::metadata(e.proj.join("a.txt")).unwrap().nlink(), 2);
    e.h.close();
}

#[test]
fn a_git_directory_and_a_roots_protected_name_are_protected() {
    let mut e = Env::new();
    std::fs::create_dir_all(e.proj.join(".git/hooks")).unwrap();
    std::fs::create_dir_all(e.proj.join("sub/.GIT")).unwrap();
    let m = e.mount("s1");
    for p in [".git/hooks/pre-commit", "sub/.GIT/x", ".git/config"] {
        assert_eq!(e.stat(&m, p)["protected"], json!(true), "{p}");
        let c = e.code("store", json!({ "mount": m, "session": "s1", "path": p, "size": 1 }));
        assert_eq!(c, "Protected", "{p}");
    }
    assert!(!e.proj.join(".git/hooks/pre-commit").exists());
    assert_eq!(e.stat(&m, "sub")["protected"], json!(false));
    e.h.close();
}

#[test]
fn a_directory_that_a_roots_git_file_points_at_has_its_names_protected_from_the_next_configure_on() {
    let mut e = Env::new();
    for d in ["store/hooks", "tree"] {
        std::fs::create_dir_all(e.proj.join(d)).unwrap();
    }
    std::fs::write(e.proj.join("store/config"), "kept").unwrap();
    std::fs::write(e.proj.join("tree/.git"), "gitdir: ../store\n").unwrap();
    e.h.ok("configure", json!({ "roots": [e.proj], "sandbox": false }));
    let m = e.mount("s1");
    assert_eq!(e.stat(&m, "store/config")["protected"], json!(false), "no root has the .git file at its top");
    e.h.ok("configure", json!({ "roots": [e.proj, e.proj.join("tree")], "sandbox": false }));
    assert_eq!(e.stat(&m, "store/config")["protected"], json!(true));
    let b = e.basis(&m, "store/config");
    let rm = json!({ "mount": m, "session": "s1", "path": "store/config", "basis": b });
    let mv = json!({ "mount": m, "session": "s1", "from": "store/config", "to": "moved", "basis": b });
    let new = json!({ "mount": m, "session": "s1", "path": "store/hooks/pre-commit", "size": 1 });
    for (member, args) in [("remove", rm), ("rename", mv), ("store", new)] {
        assert_eq!(e.code(member, args), "Protected", "{member}");
    }
    assert_eq!(std::fs::read_to_string(e.proj.join("store/config")).unwrap(), "kept");
    e.h.ok("store", json!({ "mount": m, "session": "s1", "path": "store/HEAD", "size": 1 }));
    e.h.close();
}

#[test]
fn no_write_member_reaches_the_git_directory_of_config_and_each_reaches_its_sibling() {
    let mut e = Env::new();
    for d in [".config/git", ".config/other"] {
        std::fs::create_dir_all(e.proj.join(d)).unwrap();
        std::fs::write(e.proj.join(d).join("config"), "kept").unwrap();
        std::fs::write(e.proj.join(d).join("spare"), "kept").unwrap();
    }
    // The names are held at the top of a root, so the project is one here.
    e.h.ok("configure", json!({ "roots": [e.proj], "sandbox": false }));
    let m = e.mount("s1");
    let sum = |e: &Env| {
        let mut v: Vec<_> = std::fs::read_dir(e.proj.join(".config/git")).unwrap().map(|x| x.unwrap().path()).collect();
        v.sort();
        v.into_iter().map(|p| (p.clone(), std::fs::read_to_string(p).unwrap())).collect::<Vec<_>>()
    };
    let before = sum(&e);
    assert_eq!(before.len(), 2);
    for (dir, held) in [(".config/git", true), (".config/other", false)] {
        let (cfg, spare) = (format!("{dir}/config"), format!("{dir}/spare"));
        assert_eq!(e.stat(&m, &cfg)["protected"], json!(held), "{cfg}");
        let new = json!({ "mount": m, "session": "s1", "path": format!("{dir}/new"), "size": 1 });
        let (b, bs) = (e.basis(&m, &cfg), e.basis(&m, &spare));
        let over = json!({ "mount": m, "session": "s1", "path": cfg, "size": 1, "basis": b });
        let to = format!("moved-{held}");
        let mv = json!({ "mount": m, "session": "s1", "from": cfg, "to": to, "basis": b });
        let rm = json!({ "mount": m, "session": "s1", "path": spare, "basis": bs });
        for (member, args) in [("store", new), ("store", over), ("rename", mv), ("remove", rm)] {
            if held {
                assert_eq!(e.code(member, args.clone()), "Protected", "{member} {args}");
            } else {
                e.h.ok(member, args);
            }
        }
    }
    assert_eq!(sum(&e), before, "a refused member changed something");
    e.h.close();
}

// --- the uploads folder ---

fn uploads_env() -> (Env, String) {
    let mut e = Env::new();
    std::fs::create_dir_all(e.proj.join("window-ml-files/s1/attached")).unwrap();
    std::fs::write(e.proj.join("window-ml-files/s1/attached/in.txt"), "given").unwrap();
    std::fs::write(e.proj.join("window-ml-files/s1/out.txt"), "mine").unwrap();
    let p = e.proj.clone();
    let m = e.mount_at("s1", &p, "rw", Some("window-ml-files/s1"));
    (e, m)
}

#[test]
fn a_file_in_attached_is_marked_as_in_the_uploads_and_in_attached() {
    let (mut e, m) = uploads_env();
    let s = e.stat(&m, "window-ml-files/s1/attached/in.txt");
    assert_eq!((s["inAttached"].clone(), s["inUploads"].clone()), (json!(true), json!(true)));
    let s = e.stat(&m, "window-ml-files/s1/out.txt");
    assert_eq!((s["inAttached"].clone(), s["inUploads"].clone()), (json!(false), json!(true)));
    let s = e.stat(&m, "window-ml-files/s1/attached");
    assert_eq!(s["inAttached"], json!(true), "the folder itself");
    e.h.close();
}

#[test]
fn a_store_into_attached_is_refused_whatever_the_case_of_its_name() {
    let (mut e, m) = uploads_env();
    let r =
        e.h.raw("store", json!({ "mount": m, "session": "s1", "path": "window-ml-files/s1/attached/x", "size": 1 }));
    assert_eq!(code_of(&r.unwrap_err()), "InAttached");
    let b = e.basis(&m, "window-ml-files/s1/attached/in.txt");
    let r = e.put(&m, "window-ml-files/s1/attached/in.txt", &b, b"x").unwrap_err();
    assert_eq!(code_of(&r), "InAttached");
    assert_eq!(std::fs::read(e.proj.join("window-ml-files/s1/attached/in.txt")).unwrap(), b"given");
    if e.proj.join("window-ml-files/s1/Attached").exists() {
        let c =
            e.code("store", json!({ "mount": m, "session": "s1", "path": "window-ml-files/s1/Attached/x", "size": 1 }));
        assert_eq!(c, "InAttached", "a case-insensitive filesystem reaches attached/ by another spelling");
    }
    e.h.close();
}

#[test]
fn a_rename_into_or_out_of_attached_is_refused() {
    let (mut e, m) = uploads_env();
    let b = e.basis(&m, "window-ml-files/s1/attached/in.txt");
    let out = json!({ "mount": m, "session": "s1", "from": "window-ml-files/s1/attached/in.txt", "to": "window-ml-files/s1/moved.txt", "basis": b });
    assert_eq!(e.code("rename", out), "InAttached");
    let b = e.basis(&m, "window-ml-files/s1/out.txt");
    let into = json!({ "mount": m, "session": "s1", "from": "window-ml-files/s1/out.txt", "to": "window-ml-files/s1/attached/out.txt", "basis": b });
    assert_eq!(e.code("rename", into), "InAttached");
    assert!(e.proj.join("window-ml-files/s1/attached/in.txt").exists());
    assert!(e.proj.join("window-ml-files/s1/out.txt").exists());
    e.h.close();
}

#[test]
fn a_remove_in_attached_with_the_basis_is_allowed() {
    let (mut e, m) = uploads_env();
    let b = e.basis(&m, "window-ml-files/s1/attached/in.txt");
    let args = json!({ "mount": m, "session": "s1", "path": "window-ml-files/s1/attached/in.txt", "basis": b });
    e.h.ok("remove", args);
    assert!(!e.proj.join("window-ml-files/s1/attached/in.txt").exists());
    e.h.close();
}

// --- remove and rename ---

#[test]
fn a_remove_with_a_stale_basis_is_changed_since_judged_and_keeps_the_file() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "old").unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "a.txt");
    std::fs::write(e.proj.join("a.txt"), "different").unwrap();
    let c = e.code("remove", json!({ "mount": m, "session": "s1", "path": "a.txt", "basis": b }));
    assert_eq!(c, "ChangedSinceJudged");
    assert_eq!(e.code("remove", json!({ "mount": m, "session": "s1", "path": "a.txt" })), "ChangedSinceJudged");
    let b = e.basis(&m, "a.txt");
    e.h.ok("remove", json!({ "mount": m, "session": "s1", "path": "a.txt", "basis": b }));
    assert!(!e.proj.join("a.txt").exists());
    e.h.close();
}

#[test]
fn a_rename_onto_an_existing_name_is_exists_and_both_files_stay() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "A").unwrap();
    std::fs::write(e.proj.join("b.txt"), "B").unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "a.txt");
    let c = e.code("rename", json!({ "mount": m, "session": "s1", "from": "a.txt", "to": "b.txt", "basis": b }));
    assert_eq!(c, "Exists");
    assert_eq!(std::fs::read(e.proj.join("a.txt")).unwrap(), b"A");
    assert_eq!(std::fs::read(e.proj.join("b.txt")).unwrap(), b"B");
    e.h.close();
}

#[test]
fn a_rename_across_subdirectories_moves_the_file() {
    let mut e = Env::new();
    std::fs::create_dir_all(e.proj.join("x")).unwrap();
    std::fs::create_dir_all(e.proj.join("y")).unwrap();
    std::fs::write(e.proj.join("x/a.txt"), "A").unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "x/a.txt");
    e.h.ok("rename", json!({ "mount": m, "session": "s1", "from": "x/a.txt", "to": "y/b.txt", "basis": b }));
    assert!(!e.proj.join("x/a.txt").exists());
    assert_eq!(std::fs::read(e.proj.join("y/b.txt")).unwrap(), b"A");
    let b = e.basis(&m, "y/b.txt");
    let c = e.code("rename", json!({ "mount": m, "session": "s1", "from": "y/b.txt", "to": "y/.git/c", "basis": b }));
    assert_eq!(c, "Protected");
    e.h.close();
}

// --- git facts ---

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn a_committed_file_is_git_undoable_until_it_is_edited_and_an_ignored_one_is_ignored() {
    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("skipped: no git on PATH");
        return;
    }
    let mut e = Env::new();
    let p = e.proj.clone();
    git(&p, &["init", "-q"]);
    std::fs::write(p.join("tracked.txt"), "v1\n").unwrap();
    std::fs::write(p.join(".gitignore"), "*.log\n").unwrap();
    std::fs::write(p.join("noise.log"), "x").unwrap();
    git(&p, &["add", "tracked.txt", ".gitignore"]);
    git(&p, &["commit", "-q", "-m", "init"]);
    let m = e.mount("s1");
    let s = e.stat(&m, "tracked.txt");
    assert_eq!(s["gitUndoable"], json!(true), "{s}");
    assert_eq!(s["ignored"], json!(false));
    std::fs::write(p.join("tracked.txt"), "v2 edited\n").unwrap();
    let s = e.stat(&m, "tracked.txt");
    assert_eq!(s["gitUndoable"], json!(false), "{s}");
    let s = e.stat(&m, "noise.log");
    assert_eq!(s["ignored"], json!(true), "{s}");
    let s = e.stat(&m, "tracked.txt");
    assert_eq!(s["ignored"], json!(false));
    e.h.close();
}

/// The host's own queries use the repository found by `.git`. A directory in its work tree with a git directory's
/// contents is a directory of files: they have the repository's facts, and no program its config names is started.
#[test]
fn a_file_in_a_directory_shaped_like_a_git_directory_has_the_facts_of_the_repository_around_it() {
    let mut e = Env::new();
    let p = e.proj.clone();
    let (store, marker) = (p.join("store"), e.root.join("ran"));
    git(&p, &["init", "-q"]);
    std::fs::create_dir(&store).unwrap();
    git(&store, &["init", "-q", "--bare", "."]);
    let program = format!("touch '{}'; false", marker.display());
    for key in ["core.fsmonitor", "core.pager", "core.sshCommand"] {
        git(&store, &["--git-dir=.", "config", key, &program]);
    }
    std::fs::write(p.join(".gitignore"), "*.log\n").unwrap();
    std::fs::write(store.join("notes.txt"), "v1\n").unwrap();
    std::fs::write(store.join("noise.log"), "x").unwrap();
    git(&p, &["add", "store/notes.txt", ".gitignore"]);
    git(&p, &["commit", "-q", "-m", "init"]);
    let m = e.mount("s1");
    let s = e.stat(&m, "store/notes.txt");
    assert_eq!((&s["gitUndoable"], &s["ignored"]), (&json!(true), &json!(false)), "{s}");
    let s = e.stat(&m, "store/noise.log");
    assert_eq!((&s["gitUndoable"], &s["ignored"]), (&json!(false), &json!(true)), "{s}");
    assert!(!marker.exists(), "a program of the directory's config ran");
    e.h.close();
}

// --- reconfigure ---

#[test]
fn a_reconfigure_with_a_root_that_no_longer_holds_the_mount_drops_it() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "a").unwrap();
    let m = e.mount("s1");
    let kept = e.h.ok("configure", json!({ "roots": [e.root], "sandbox": false }));
    assert!(kept["roots"].is_array());
    assert_eq!(e.stat(&m, "a.txt")["exists"], json!(true), "a root that still holds it keeps the mount");
    let (_d, elsewhere) = tmp();
    e.h.ok("configure", json!({ "roots": [elsewhere], "sandbox": false }));
    assert_eq!(e.code("stat", st(&m, "a.txt")), "UnknownMount");
    e.h.close();
}

// --- red team (e3, through the coordinator, rule 10, 2026-11-13) ---
//
// Two properties the suite above leaves to the store path alone, or to a root that stops holding the mount at all.
// Each was red against its own weakened guard, named on the test.

/// The brief's "a write reaching a root's protected names or any path with a `.git` component (case variants, a
/// symlink or a rename that lands there, a path spelled two ways)": `store` is pinned by
/// `a_git_directory_and_a_roots_protected_name_are_protected` and a rename into `.git` by
/// `a_rename_across_subdirectories_moves_the_file`; a deletion and the other end of a rename are not. A case
/// variant of the component must refuse too, on a case-sensitive filesystem as well, since the rule is the name.
/// Red with `remove`'s `self.protected(rel)` check deleted: `.git/config` is removed. Red with `rename`'s
/// `[from, to].find(|r| self.protected(r))` deleted: `a.txt` lands in `.GIT/hooks/`.
#[test]
fn redteam_a_remove_or_a_rename_through_a_git_component_or_a_protected_name_is_refused() {
    let mut e = Env::new();
    std::fs::create_dir_all(e.proj.join(".git/hooks")).unwrap();
    std::fs::write(e.proj.join(".git/config"), "[core]").unwrap();
    std::fs::write(e.proj.join("a.txt"), "A").unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, ".git/config");
    let c = e.code("remove", json!({ "mount": m, "session": "s1", "path": ".git/config", "basis": b }));
    assert_eq!(c, "Protected", "a delete under .git");
    assert_eq!(std::fs::read(e.proj.join(".git/config")).unwrap(), b"[core]");
    let b = e.basis(&m, "a.txt");
    let to = ".GIT/hooks/pre-commit";
    let c = e.code("rename", json!({ "mount": m, "session": "s1", "from": "a.txt", "to": to, "basis": b }));
    assert_eq!(c, "Protected", "a rename into {to}");
    assert!(!e.proj.join(".git/hooks/pre-commit").exists(), "{to} was created");
    let b = e.basis(&m, ".git/config");
    let c = e.code("rename", json!({ "mount": m, "session": "s1", "from": ".git/config", "to": "config", "basis": b }));
    assert_eq!(c, "Protected", "a rename out of .git");
    assert_eq!(std::fs::read(e.proj.join(".git/config")).unwrap(), b"[core]");
    assert!(!e.proj.join("config").exists());
    e.h.close();
}

/// The brief's "a mount surviving a configure once its root is no longer the deepest root": the test above moves the
/// mount outside every root, so a retain that only asks "does SOME root hold it" passes it. Here a deeper root still
/// holds the mount, and the mount was checked against the shallower one (its protected names, its `root` field), so it
/// goes. Red with `configure`'s `put::root_of(&m.path, &roots) == Some(&m.root)` weakened to `.is_some()`: the mount
/// answers `stat` after the configure.
#[test]
fn redteam_a_mount_goes_when_a_reconfigure_makes_a_deeper_root_hold_it() {
    let mut e = Env::new();
    std::fs::create_dir_all(e.root.join("x")).unwrap();
    std::fs::write(e.root.join("x/a.txt"), "a").unwrap();
    let m = e.mount_at("s1", &e.root.join("x"), "rw", None);
    assert_eq!(e.stat(&m, "a.txt")["exists"], json!(true));
    e.h.ok("configure", json!({ "roots": [e.root, e.root.join("x")], "sandbox": false }));
    assert_eq!(
        e.code("stat", st(&m, "a.txt")),
        "UnknownMount",
        "a deeper root now holds the mount, so the one it was checked against is not its ceiling"
    );
    e.h.close();
}

// --- `/files` in a spawn's argv (window-ml FILE_ATTACHMENTS.md H9) ---

/// A spawn of `argv` in the project with `pathArgs`, naming the uploads mount `m` as `/files` when `files` is set.
fn spawn_args(e: &Env, m: &str, argv: &[&str], path_args: Value, files: bool) -> Value {
    let mut a = json!({ "argv": argv, "cwd": e.proj, "pathArgs": path_args });
    if files {
        a["files"] = json!({ "mount": m, "session": "s1" });
    }
    a
}

#[test]
fn hello_says_the_host_maps_files() {
    let mut h = Host::start(&tmp_home().1);
    assert_eq!(h.ok("hello", json!({}))["filesArgv"], json!(true));
    h.close();
}

#[test]
fn a_files_path_argument_and_the_cwd_are_mapped_to_the_uploads_folder_and_listed() {
    let (mut e, m) = uploads_env();
    let folder = e.proj.join("window-ml-files/s1");
    let argv = ["/bin/cp", "/files/attached/in.txt", "/files/copy.txt"];
    let a = spawn_args(&e, &m, &argv, json!([{ "arg": 1 }, { "arg": 2, "role": "write" }]), true);
    let f = e.h.ok("spawn", a);
    let to = |r: &str| folder.join(r).to_string_lossy().into_owned();
    assert_eq!(f["argv"], json!(["/bin/cp", to("attached/in.txt"), to("copy.txt")]), "{f}");
    assert_eq!(
        f["files"],
        json!([{ "index": 1, "from": "/files/attached/in.txt", "to": to("attached/in.txt") },
               { "index": 2, "from": "/files/copy.txt", "to": to("copy.txt") }])
    );
    assert_eq!(f["paths"][0]["path"], json!(to("attached/in.txt")), "the mapped path's facts are the real file's");
    assert_eq!(f["paths"][0]["exists"], json!(true));
    // The part after `split`, and the cwd.
    let mut a = spawn_args(&e, &m, &["/bin/cat", "--out=/files/o.txt"], json!([{ "arg": 1, "split": "=" }]), true);
    a["cwd"] = json!("/files");
    let f = e.h.ok("spawn", a);
    assert_eq!(f["argv"][1], json!(format!("--out={}", to("o.txt"))));
    assert_eq!(f["cwd"]["path"], json!(folder));
    assert_eq!(f["files"][1], json!({ "index": "cwd", "from": "/files", "to": folder }));
    e.h.close();
}

#[test]
fn an_argument_the_worker_does_not_mark_as_a_path_is_never_mapped() {
    let (mut e, m) = uploads_env();
    let a = spawn_args(&e, &m, &["/bin/cat", "/files/x", "/files/y"], json!([{ "arg": 2 }]), true);
    let f = e.h.ok("spawn", a);
    assert_eq!(f["argv"][1], json!("/files/x"), "a pattern or a value stays as written");
    assert_ne!(f["argv"][2], json!("/files/y"));
    for a in ["/filesystem/x", "/files.txt", "files/x", "x/files/y"] {
        let f = e.h.ok("spawn", spawn_args(&e, &m, &["/bin/cat", a], json!([{ "arg": 1 }]), true));
        assert_eq!(f["argv"][1], json!(a), "{a} is not /files");
    }
    e.h.close();
}

#[test]
fn without_files_a_host_path_named_files_is_left_alone() {
    let (mut e, m) = uploads_env();
    let f = e.h.ok("spawn", spawn_args(&e, &m, &["/bin/cat", "/files/x"], json!([{ "arg": 1 }]), false));
    assert_eq!(f["argv"][1], json!("/files/x"));
    assert_eq!(f["files"], json!([]));
    e.h.close();
}

#[test]
fn a_files_path_that_would_leave_the_folder_after_mapping_is_refused() {
    let (mut e, m) = uploads_env();
    for a in ["/files/../out.txt", "/files/attached/../../x", "/files//x", "/files/./x", "/files/a\\b", "/files/..."] {
        let c = e.code("spawn", spawn_args(&e, &m, &["/bin/cat", a], json!([{ "arg": 1 }]), true));
        assert_eq!(c, "BadRequest", "{a}");
    }
    let mut a = spawn_args(&e, &m, &["/bin/cat"], json!([]), true);
    a["cwd"] = json!("/files/..");
    assert_eq!(e.code("spawn", a), "BadRequest", "the cwd too");
    e.h.close();
}

#[test]
fn a_written_path_in_attached_is_refused_by_either_name_and_a_read_one_is_not() {
    let (mut e, m) = uploads_env();
    let real = e.proj.join("window-ml-files/s1/attached/new.txt").to_string_lossy().into_owned();
    for (to, files) in [("/files/attached/new.txt", true), (real.as_str(), false), (real.as_str(), true)] {
        let a = spawn_args(&e, &m, &["/bin/cp", "/x", to], json!([{ "arg": 1 }, { "arg": 2, "role": "write" }]), files);
        assert_eq!(e.code("spawn", a), "InAttached", "{to}");
    }
    let a = spawn_args(
        &e,
        &m,
        &["/bin/cp", "-R", "/files/attached", "/files/copy"],
        json!([{ "arg": 2, "walk": true }, { "arg": 3, "role": "write", "walk": true }]),
        true,
    );
    assert!(e.h.raw("spawn", a).is_ok(), "reading attached/ itself, recursively, is allowed");
    let out = e.proj.join("out.txt").to_string_lossy().into_owned();
    let a = spawn_args(
        &e,
        &m,
        &["/bin/cp", "/files/attached/in.txt", &out],
        json!([{ "arg": 1 }, { "arg": 2, "role": "write" }]),
        true,
    );
    assert!(e.h.raw("spawn", a).is_ok(), "a copy OUT of attached/ is allowed");
    let a = spawn_args(
        &e,
        &m,
        &["/bin/mv", "/files/attached/in.txt", &out],
        json!([{ "arg": 1, "role": "write" }, { "arg": 2, "role": "write" }]),
        true,
    );
    assert_eq!(e.code("spawn", a), "InAttached", "mv's source is written: it is removed");
    let a = spawn_args(&e, &m, &["/bin/rm", "/files/attached"], json!([{ "arg": 1, "role": "write" }]), true);
    assert_eq!(e.code("spawn", a), "InAttached", "attached/ itself");
    if e.proj.join("window-ml-files/s1/Attached").exists() {
        let a = spawn_args(
            &e,
            &m,
            &["/bin/cp", "/x", "/files/Attached/n"],
            json!([{ "arg": 1 }, { "arg": 2, "role": "write" }]),
            true,
        );
        assert_eq!(
            e.code("spawn", a),
            "InAttached",
            "a case-insensitive filesystem reaches attached/ by another spelling"
        );
    }
    e.h.close();
}

#[test]
fn a_role_that_is_neither_read_nor_write_is_a_bad_request_and_an_absent_one_reads() {
    let (mut e, m) = uploads_env();
    for r in [json!("w"), json!(true), json!(null)] {
        let a = spawn_args(&e, &m, &["/bin/rm", "/files/out.txt"], json!([{ "arg": 1, "role": r }]), true);
        assert_eq!(e.code("spawn", a), "BadRequest", "{r}");
    }
    let a = spawn_args(&e, &m, &["/bin/rm", "/files/attached/in.txt"], json!([{ "arg": 1 }]), true);
    assert!(e.h.raw("spawn", a).is_ok(), "an older worker sends no role: read, as before");
    e.h.close();
}

#[test]
fn files_names_only_this_sessions_uploads_mount_and_one_still_held() {
    let (mut e, m) = uploads_env();
    let mut a = spawn_args(&e, &m, &["/bin/cat", "/files/out.txt"], json!([{ "arg": 1 }]), true);
    a["files"]["session"] = json!("s2");
    assert_eq!(e.code("spawn", a), "UnknownMount", "another session's mount");
    let other = e.root.join("plain");
    std::fs::create_dir(&other).unwrap();
    let plain = e.mount_at("s2", &other, "rw", None);
    let mut a = spawn_args(&e, &plain, &["/bin/cat", "/files/out.txt"], json!([{ "arg": 1 }]), true);
    a["files"]["session"] = json!("s2");
    assert_eq!(e.code("spawn", a), "BadRequest", "a mount with no uploads folder has no /files");
    let folder = e.proj.join("window-ml-files/s1");
    std::fs::rename(&folder, e.proj.join("moved")).unwrap();
    std::fs::create_dir_all(folder.join("attached")).unwrap();
    let a = spawn_args(&e, &m, &["/bin/cat", "/files/out.txt"], json!([{ "arg": 1 }]), true);
    assert_eq!(e.code("spawn", a), "MountReplaced", "the uploads folder was replaced");
    e.h.close();
}

#[test]
fn a_recursive_write_on_a_folder_that_holds_attached_is_refused() {
    let (mut e, m) = uploads_env();
    let retry = "/files holds attached/, which a recursive write there could change: name the file instead, as in /files/notes.txt rather than /files/";
    let a =
        spawn_args(&e, &m, &["/bin/rm", "-r", "/files"], json!([{ "arg": 2, "role": "write", "walk": true }]), true);
    let r = e.h.raw("spawn", a).unwrap_err();
    assert_eq!(code_of(&r), "InAttached", "rm -r of the uploads folder removes attached/ with it");
    assert_eq!(
        r["message"],
        json!(retry),
        "the retry names paths only: a program's own shape would teach rm to delete the cwd's notes.txt"
    );
    let a = spawn_args(
        &e,
        &m,
        &["/bin/mv", "notes.txt", "/files/"],
        json!([{ "arg": 1, "role": "write", "walk": true }, { "arg": 2, "role": "write", "walk": true }]),
        true,
    );
    let r = e.h.raw("spawn", a).unwrap_err();
    assert_eq!(code_of(&r), "InAttached");
    assert_eq!(
        r["message"],
        json!(
            "/files/ holds attached/, which a recursive write there could change: name the file instead, as in /files/notes.txt rather than /files/"
        ),
        "the path as the call wrote it, and the same program-neutral retry"
    );
    let proj = e.proj.to_string_lossy().into_owned();
    let a = spawn_args(&e, &m, &["/bin/rm", "-r", &proj], json!([{ "arg": 2, "role": "write", "walk": true }]), false);
    assert_eq!(e.code("spawn", a), "InAttached", "by any name, and from further up");
    let a = spawn_args(
        &e,
        &m,
        &["/bin/cp", "-R", "/x/attached", "/files/"],
        json!([{ "arg": 2, "walk": true }, { "arg": 3, "role": "write", "walk": true }]),
        true,
    );
    assert_eq!(e.code("spawn", a), "InAttached", "cp -R of a folder named attached merges into attached/");
    let a =
        spawn_args(&e, &m, &["/bin/cp", "/x", "/files/"], json!([{ "arg": 1 }, { "arg": 2, "role": "write" }]), true);
    assert!(e.h.raw("spawn", a).is_ok(), "a plain copy into the folder creates one name beside attached/");
    let a = spawn_args(
        &e,
        &m,
        &["/bin/rm", "-r", "/files/sub"],
        json!([{ "arg": 2, "role": "write", "walk": true }]),
        true,
    );
    assert!(e.h.raw("spawn", a).is_ok(), "a folder beside attached/ holds nothing of it");
    e.h.close();
}

// --- the splice: a redacted value written back to its own file (window-ml SECRET_HANDLES.md, ruling 100) ---

/// The value P holds, which no answer or refusal may quote.
const SECRET: &str = "s3cr3t-value-0123456789";

/// A project file `p.env` holding [`SECRET`] on its first line, mounted; the mount id and P's basis.
fn splice_env() -> (Env, String, Value) {
    let mut e = Env::new();
    std::fs::write(e.proj.join("p.env"), format!("KEY={SECRET}\nother=1\n")).unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "p.env");
    (e, m, b)
}

/// The one part that puts P's value (bytes 4.. of P) in place of `drop` bytes at 4 of the sent content.
fn value_part(drop: usize) -> Value {
    json!([{ "at": 4, "drop": drop, "from": 4, "take": SECRET.len() }])
}

fn sha_hex(b: &[u8]) -> String {
    use sha2::Digest;
    hex_of(&sha2::Sha256::digest(b))
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A refusal that leaves P as it was, no temp file behind, and P's value in none of its text.
fn assert_refused_untouched(e: &Env, r: &Refused, code: &str, before: &[u8]) {
    assert_eq!(code_of(r), code, "{r}");
    assert!(!r.to_string().contains(SECRET), "a refusal quotes P: {r}");
    assert_eq!(std::fs::read(e.proj.join("p.env")).unwrap(), before);
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
}

#[test]
fn hello_offers_the_splice_with_its_cap() {
    let e = Env::new();
    let mut h = e.h;
    assert_eq!(h.ok("hello", json!({}))["splice"], json!({ "max": 1 << 20 }));
    h.close();
}

#[test]
fn a_fake_of_the_values_length_is_replaced_by_ps_own_bytes() {
    let (mut e, m, b) = splice_env();
    let fake = "RDCTabcdefghijklmnopqrs";
    assert_eq!(fake.len(), SECRET.len());
    let sent = format!("KEY={fake}\nother=2\n");
    let id = e.begin(&m, "p.env", &b, sent.as_bytes()).unwrap();
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(fake.len()) } })).unwrap();
    let landed = format!("KEY={SECRET}\nother=2\n");
    assert_eq!(std::fs::read(e.proj.join("p.env")).unwrap(), landed.as_bytes());
    assert_eq!((r["size"].clone(), r["sha256"].clone()), (json!(landed.len()), json!(sha_hex(landed.as_bytes()))));
    assert!(!r.to_string().contains(SECRET), "the answer carries P's bytes: {r}");
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
    e.h.close();
}

#[test]
fn a_marker_changes_the_length_and_the_answer_describes_the_bytes_that_landed() {
    let (mut e, m, b) = splice_env();
    let marker = "[REDACTED:KEY]";
    let sent = format!("KEY={marker}\nother=2\n");
    let id = e.begin(&m, "p.env", &b, sent.as_bytes()).unwrap();
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(marker.len()) } })).unwrap();
    let landed = format!("KEY={SECRET}\nother=2\n");
    assert_eq!(std::fs::read(e.proj.join("p.env")).unwrap(), landed.as_bytes());
    assert_eq!(r["size"], json!(landed.len()), "{r}");
    assert_eq!(r["sha256"], json!(sha_hex(landed.as_bytes())), "{r}");
    assert!(!r.to_string().contains(SECRET), "the answer carries P's bytes: {r}");
    e.h.close();
}

#[test]
fn several_parts_take_from_anywhere_in_p_and_keep_the_file_mode() {
    let (mut e, m, _) = splice_env();
    std::fs::set_permissions(e.proj.join("p.env"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let b = e.basis(&m, "p.env");
    // Two markers of the one value, and a part that restores "other" from P's second line.
    let sent = b"A=[R]\nB=[R]\nC=xxxxx\n";
    let parts = json!([
        { "at": 2, "drop": 3, "from": 4, "take": SECRET.len() },
        { "at": 8, "drop": 3, "from": 4, "take": SECRET.len() },
        { "at": 14, "drop": 5, "from": 5 + SECRET.len(), "take": 5 },
    ]);
    let id = e.begin(&m, "p.env", &b, sent).unwrap();
    e.h.ok("commit", json!({ "id": id, "splice": { "parts": parts } }));
    let landed = format!("A={SECRET}\nB={SECRET}\nC=other\n");
    assert_eq!(std::fs::read(e.proj.join("p.env")).unwrap(), landed.as_bytes());
    assert_eq!(std::fs::metadata(e.proj.join("p.env")).unwrap().permissions().mode() & 0o777, 0o600);
    e.h.close();
}

#[test]
fn an_empty_parts_list_lands_the_sent_bytes_as_a_plain_commit_does() {
    let (mut e, m, b) = splice_env();
    let id = e.begin(&m, "p.env", &b, b"plain\n").unwrap();
    let r = e.h.ok("commit", json!({ "id": id, "splice": { "parts": [] } }));
    assert_eq!(std::fs::read(e.proj.join("p.env")).unwrap(), b"plain\n");
    assert_eq!((r["size"].clone(), r["sha256"].clone()), (json!(6), json!(sha_hex(b"plain\n"))));
    e.h.close();
}

#[test]
fn p_edited_or_only_touched_after_the_store_is_changed_since_judged() {
    // Another content at the same size, and the same content with a new mtime: the basis compares both.
    for edit in ["other", "touch"] {
        let (mut e, m, b) = splice_env();
        let p = e.proj.join("p.env");
        let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
        let before = if edit == "other" {
            let t = format!("KEY={}\nother=1\n", "x".repeat(SECRET.len()));
            std::fs::write(&p, &t).unwrap();
            t.into_bytes()
        } else {
            let f = std::fs::File::options().write(true).open(&p).unwrap();
            f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5)).unwrap();
            std::fs::read(&p).unwrap()
        };
        let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(14) } })).unwrap_err();
        assert_refused_untouched(&e, &r, "ChangedSinceJudged", &before);
        e.h.close();
    }
}

#[test]
fn p_renamed_over_or_swapped_for_a_symlink_after_the_store_gives_none_of_its_bytes() {
    for swap in ["rename", "symlink"] {
        let (mut e, m, b) = splice_env();
        let p = e.proj.join("p.env");
        let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
        // The same bytes under a new inode, or a symlink to a copy elsewhere: neither is the file judged.
        let elsewhere = e.root.join("elsewhere.env");
        std::fs::copy(&p, &elsewhere).unwrap();
        let before = std::fs::read(&p).unwrap();
        if swap == "rename" {
            let twin = e.proj.join("twin");
            std::fs::copy(&p, &twin).unwrap();
            std::fs::rename(&twin, &p).unwrap();
        } else {
            std::fs::remove_file(&p).unwrap();
            symlink(&elsewhere, &p).unwrap();
        }
        let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(14) } })).unwrap_err();
        assert_eq!(code_of(&r), "ChangedSinceJudged", "{swap}: {r}");
        assert!(!r.to_string().contains(SECRET));
        assert_eq!(std::fs::read(&elsewhere).unwrap(), before, "{swap}: the symlink's target is untouched");
        assert_eq!(std::fs::read(&p).unwrap(), before, "{swap}");
        assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
        e.h.close();
    }
}

#[test]
fn p_hard_linked_after_the_store_is_refused() {
    let (mut e, m, b) = splice_env();
    let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
    std::fs::hard_link(e.proj.join("p.env"), e.proj.join("alias.env")).unwrap();
    let before = std::fs::read(e.proj.join("p.env")).unwrap();
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(14) } })).unwrap_err();
    assert_refused_untouched(&e, &r, "HardLinked", &before);
    e.h.close();
}

#[test]
fn p_over_the_diff_cap_is_too_big_to_splice_and_a_plain_commit_still_lands() {
    let mut e = Env::new();
    let p = e.proj.join("p.env");
    let mut big = format!("KEY={SECRET}\n").into_bytes();
    big.resize((1 << 20) + 1, b'.');
    std::fs::write(&p, &big).unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "p.env");
    assert!(b.get("sha256").is_none(), "{b}");
    let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(14) } })).unwrap_err();
    assert_refused_untouched(&e, &r, "EFBIG", &big);
    let b = e.basis(&m, "p.env");
    e.put(&m, "p.env", &b, b"replaced\n").unwrap();
    assert_eq!(std::fs::read(&p).unwrap(), b"replaced\n");
    e.h.close();
}

#[test]
fn a_splice_on_a_new_file_has_nothing_to_restore_from() {
    let mut e = Env::new();
    let m = e.mount("s1");
    let id = e.begin(&m, "new.env", &Value::Null, b"KEY=[REDACTED:KEY]\n").unwrap();
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(14) } })).unwrap_err();
    assert_eq!(code_of(&r), "BadRequest", "{r}");
    assert!(!e.proj.join("new.env").exists());
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
    e.h.close();
}

#[test]
fn a_malformed_splice_is_a_bad_request_and_writes_nothing() {
    let sent = b"KEY=[REDACTED:KEY]\nother=2\n";
    let n = SECRET.len();
    // Sorted and empty, so only their number is wrong.
    let many: Vec<Value> = (0..4097).map(|_| json!({ "at": 0, "drop": 0, "from": 0, "take": 0 })).collect();
    let bad = [
        ("not an object", json!([])),
        ("no parts", json!({})),
        ("parts not a list", json!({ "parts": {} })),
        ("a negative field", json!({ "parts": [{ "at": -1, "drop": 1, "from": 0, "take": 1 }] })),
        ("a missing field", json!({ "parts": [{ "at": 0, "drop": 1, "from": 0 }] })),
        ("a string field", json!({ "parts": [{ "at": "4", "drop": 14, "from": 4, "take": n }] })),
        (
            "unsorted",
            json!({ "parts": [{ "at": 10, "drop": 1, "from": 0, "take": 1 }, { "at": 2, "drop": 1, "from": 0, "take": 1 }] }),
        ),
        (
            "overlapping",
            json!({ "parts": [{ "at": 2, "drop": 4, "from": 0, "take": 1 }, { "at": 4, "drop": 1, "from": 0, "take": 1 }] }),
        ),
        ("past the sent content", json!({ "parts": [{ "at": 20, "drop": 20, "from": 4, "take": n }] })),
        ("past P", json!({ "parts": [{ "at": 4, "drop": 14, "from": 4, "take": 4096 }] })),
        ("too many parts", json!({ "parts": many })),
    ];
    for (what, splice) in bad {
        let (mut e, m, b) = splice_env();
        let before = std::fs::read(e.proj.join("p.env")).unwrap();
        let id = e.begin(&m, "p.env", &b, sent).unwrap();
        let r = e.h.raw("commit", json!({ "id": id, "splice": splice })).unwrap_err();
        assert_eq!(code_of(&r), "BadRequest", "{what}: {r}");
        assert_refused_untouched(&e, &r, "BadRequest", &before);
        e.h.close();
    }
}

#[test]
fn a_splice_that_would_land_over_the_stores_cap_is_too_big() {
    let (mut e, m, b) = splice_env();
    let sent = b"KEY=[R]\n";
    let before = std::fs::read(e.proj.join("p.env")).unwrap();
    let f = e.h.ok(
        "store",
        json!({ "mount": m, "session": "s1", "path": "p.env", "size": sent.len(), "basis": b, "cap": sent.len() }),
    );
    let id = f["id"].as_str().unwrap().to_string();
    e.h.ok("write", json!({ "id": id, "offset": 0, "bytes": b64(sent) }));
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(3) } })).unwrap_err();
    assert_refused_untouched(&e, &r, "EFBIG", &before);
    e.h.close();
}

#[test]
fn a_splice_on_a_puts_commit_is_a_bad_request() {
    let mut e = Env::new();
    let f = e.h.ok("put", json!({ "path": e.proj.join("new.txt"), "size": 3 }));
    let id = f["id"].as_str().unwrap().to_string();
    assert!(id.starts_with('p'), "{f}");
    e.h.ok("write", json!({ "id": id, "offset": 0, "bytes": b64(b"abc") }));
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": [] } })).unwrap_err();
    assert_eq!(code_of(&r), "BadRequest", "{r}");
    assert!(!e.proj.join("new.txt").exists());
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
    e.h.close();
}

// --- red team (e4): what a hostile or racing client must NOT get from a splice -----------------------------------

/// A project with the file in a SUBdirectory, so its parent can be swapped without touching the mount root.
fn splice_sub_env() -> (Env, String, Value) {
    let mut e = Env::new();
    std::fs::create_dir(e.proj.join("sub")).unwrap();
    std::fs::write(e.proj.join("sub/p.env"), format!("KEY={SECRET}\nother=1\n")).unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "sub/p.env");
    (e, m, b)
}

#[test]
fn two_stores_on_one_p_commit_in_either_order_and_the_second_is_changed_since_judged() {
    // Both were judged against the same P, so whichever lands first changes what the other judged.
    for first in ["a", "b"] {
        let (mut e, m, b) = splice_env();
        let sent = b"KEY=[REDACTED:KEY]\n";
        let a = e.begin(&m, "p.env", &b, sent).unwrap();
        let c = e.begin(&m, "p.env", &b, sent).unwrap();
        let (one, two) = if first == "a" { (a, c) } else { (c, a) };
        e.h.ok("commit", json!({ "id": one, "splice": { "parts": value_part(14) } }));
        let before = std::fs::read(e.proj.join("p.env")).unwrap();
        let r = e.h.raw("commit", json!({ "id": two, "splice": { "parts": value_part(14) } })).unwrap_err();
        assert_refused_untouched(&e, &r, "ChangedSinceJudged", &before);
        e.h.close();
    }
}

#[test]
fn p_parent_swapped_after_the_store_takes_none_of_the_new_files_bytes() {
    let (mut e, m, b) = splice_sub_env();
    let id = e.begin(&m, "sub/p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
    // The held parent is what was judged: move it aside and put a same-shaped decoy where the path now points.
    let old = e.proj.join("sub-old");
    std::fs::rename(e.proj.join("sub"), &old).unwrap();
    std::fs::create_dir(e.proj.join("sub")).unwrap();
    let decoy = format!("KEY={}\n", "x".repeat(SECRET.len()));
    std::fs::write(e.proj.join("sub/p.env"), &decoy).unwrap();
    let r = e.h.ok("commit", json!({ "id": id, "splice": { "parts": value_part(14) } }));
    let landed = format!("KEY={SECRET}\n");
    assert_eq!(std::fs::read(old.join("p.env")).unwrap(), landed.as_bytes(), "{r}");
    assert_eq!(std::fs::read(e.proj.join("sub/p.env")).unwrap(), decoy.as_bytes(), "{r}");
    assert!(!r.to_string().contains(SECRET), "{r}");
    e.h.close();
}

#[test]
fn p_removed_after_the_store_is_changed_since_judged_and_nothing_is_created() {
    let (mut e, m, b) = splice_env();
    let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
    std::fs::remove_file(e.proj.join("p.env")).unwrap();
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(14) } })).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged", "{r}");
    assert!(!r.to_string().contains(SECRET), "{r}");
    assert!(!e.proj.join("p.env").exists(), "a splice is not a create");
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
    e.h.close();
}

#[test]
fn p_replaced_by_a_directory_or_a_fifo_is_refused_without_blocking() {
    for kind in ["dir", "fifo"] {
        let (mut e, m, b) = splice_env();
        let p = e.proj.join("p.env");
        let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
        std::fs::remove_file(&p).unwrap();
        if kind == "dir" {
            std::fs::create_dir(&p).unwrap();
        } else {
            let ok = std::process::Command::new("mkfifo").arg(&p).status().map(|s| s.success()).unwrap_or(false);
            if !ok {
                e.h.close();
                continue;
            }
        }
        let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(14) } })).unwrap_err();
        assert_eq!(code_of(&r), "ChangedSinceJudged", "{kind}: {r}");
        assert!(!r.to_string().contains(SECRET), "{kind}: {r}");
        assert!(std::fs::symlink_metadata(&p).is_ok(), "{kind}: P is left as it was");
        assert!(leftovers(&e.proj).is_empty(), "{kind}: {:?}", leftovers(&e.proj));
        e.h.close();
    }
}

#[test]
fn a_part_with_an_extreme_offset_is_a_bad_request_and_never_panics() {
    let n = SECRET.len();
    let bad = [
        ("at", json!({ "parts": [{ "at": u64::MAX, "drop": 0, "from": 4, "take": 1 }] })),
        ("drop", json!({ "parts": [{ "at": 0, "drop": u64::MAX, "from": 4, "take": 1 }] })),
        ("from", json!({ "parts": [{ "at": 4, "drop": 14, "from": u64::MAX, "take": 1 }] })),
        ("take", json!({ "parts": [{ "at": 4, "drop": 14, "from": 4, "take": u64::MAX }] })),
        ("from and take", json!({ "parts": [{ "at": 4, "drop": 14, "from": u64::MAX - 1, "take": 2 }] })),
        (
            "a second part inside the first",
            json!({ "parts": [{ "at": 4, "drop": 14, "from": 4, "take": n }, { "at": 4, "drop": 0, "from": 0, "take": 0 }] }),
        ),
    ];
    for (_what, splice) in bad {
        let (mut e, m, b) = splice_env();
        let before = std::fs::read(e.proj.join("p.env")).unwrap();
        let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
        let r = e.h.raw("commit", json!({ "id": id, "splice": splice })).unwrap_err();
        assert_refused_untouched(&e, &r, "BadRequest", &before);
        e.h.close();
    }
}

#[test]
fn a_splice_short_of_the_sent_bytes_is_refused_and_the_store_still_commits() {
    let (mut e, m, b) = splice_env();
    let before = std::fs::read(e.proj.join("p.env")).unwrap();
    let sent = b"KEY=[REDACTED:KEY]\n";
    let f = e.h.ok("store", json!({ "mount": m, "session": "s1", "path": "p.env", "size": sent.len(), "basis": b }));
    let id = f["id"].as_str().unwrap().to_string();
    e.h.ok("write", json!({ "id": id, "offset": 0, "bytes": b64(&sent[..5]) }));
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(14) } })).unwrap_err();
    assert_eq!(code_of(&r), "BadRequest", "{r}");
    assert!(!r.to_string().contains(SECRET), "{r}");
    assert_eq!(std::fs::read(e.proj.join("p.env")).unwrap(), before, "a refused commit does not touch P");
    // The refusal is about the byte count, not the store: the rest arrives and the splice lands P's own bytes.
    e.h.ok("write", json!({ "id": id, "offset": 5, "bytes": b64(&sent[5..]) }));
    e.h.ok("commit", json!({ "id": id, "splice": { "parts": value_part(14) } }));
    assert_eq!(std::fs::read(e.proj.join("p.env")).unwrap(), format!("KEY={SECRET}\n").as_bytes());
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
    e.h.close();
}

#[test]
fn a_store_judged_against_another_files_basis_is_refused_and_stages_nothing() {
    let (mut e, m, _) = splice_env();
    std::fs::copy(e.proj.join("p.env"), e.proj.join("q.env")).unwrap();
    let q = e.basis(&m, "q.env");
    let before = std::fs::read(e.proj.join("p.env")).unwrap();
    // q holds the same bytes and is a different file. A basis names one file: a store against a sibling's stat must
    // never be accepted, or the splice would restore whatever that sibling held.
    let r =
        e.h.raw("store", json!({ "mount": m, "session": "s1", "path": "p.env", "size": 19, "basis": q })).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged", "{r}");
    assert!(!r.to_string().contains(SECRET), "{r}");
    assert_eq!(std::fs::read(e.proj.join("p.env")).unwrap(), before);
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
    e.h.close();
}

#[test]
fn a_splice_answer_carries_offsets_outcomes_and_a_hash_never_p_bytes() {
    let (mut e, m, b) = splice_env();
    let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
    let r = e.h.ok("commit", json!({ "id": id, "splice": { "parts": value_part(14) } }));
    let keys: Vec<&String> = r.as_object().unwrap().keys().collect();
    let mut want = vec!["id", "mount", "path", "sha256", "size"];
    let mut got: Vec<&String> = keys;
    want.sort();
    got.sort();
    assert_eq!(got, want, "{r}");
    assert!(!r.to_string().contains(SECRET), "the answer carries P's bytes: {r}");
    e.h.close();
}

#[test]
fn a_part_carrying_a_bytes_field_never_uses_it() {
    // The wire's part is offsets only. Whatever the parser does with an extra field, its bytes must not land: the
    // offsets alone decide the content.
    let (mut e, m, b) = splice_env();
    let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
    let mut part = value_part(14);
    part[0]["bytes"] = b64(b"AAAAAAAAAAAAAAAAAAAAAA");
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": part } }));
    let landed = std::fs::read(e.proj.join("p.env")).unwrap();
    match r {
        Ok(v) => assert_eq!(landed, format!("KEY={SECRET}\n").as_bytes(), "the offsets decide the bytes: {v}"),
        Err(e) => {
            assert_eq!(code_of(&e), "BadRequest", "{e}");
            assert_eq!(landed, format!("KEY={SECRET}\nother=1\n").as_bytes(), "a refusal leaves P as it was");
        }
    }
    e.h.close();
}

// --- the session folder's listing (window-ml FILE_ATTACHMENTS.md H14) ---

fn listed(v: &Value) -> Vec<&str> {
    v["entries"]
        .as_array()
        .unwrap_or_else(|| panic!("no entries: {v}"))
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect()
}

#[test]
fn hello_says_the_host_lists_the_session_folder() {
    let mut h = Host::start(&tmp_home().1);
    assert_eq!(h.ok("hello", json!({}))["listing"], json!(true));
    h.close();
}

#[test]
fn a_mount_with_uploads_answers_the_listing_and_one_without_does_not() {
    let mut e = Env::new();
    std::fs::create_dir_all(e.proj.join("window-ml-files/s1/attached")).unwrap();
    std::fs::write(e.proj.join("window-ml-files/s1/attached/in.txt"), "given").unwrap();
    std::fs::write(e.proj.join("window-ml-files/s1/out.txt"), "mine").unwrap();
    let p = e.proj.clone();
    let v = e.h.ok("mount", json!({ "session": "s1", "path": p, "mode": "rw", "uploads": "window-ml-files/s1" }));
    // agent/ is remade by the remount, before the walk.
    assert_eq!(listed(&v["listing"]), ["agent", "attached", "attached/in.txt", "out.txt"], "{v}");
    assert_eq!(v["listing"]["truncated"], json!(false));
    let m = v["id"].as_str().unwrap().to_string();
    let basis = e.basis(&m, "window-ml-files/s1/out.txt");
    let out = &v["listing"]["entries"][3];
    for k in ["dev", "ino", "size", "mtimeNs"] {
        assert_eq!(out[k], basis[k], "{k}: the listing's fields are a fetch basis's");
        assert_eq!(out[k].is_string(), k != "size", "{k}: {out}");
    }
    let v = e.h.ok("mount", json!({ "session": "s2", "path": p, "mode": "ro" }));
    assert!(v.get("listing").is_none(), "{v}");
    e.h.close();
}

#[test]
fn a_created_folder_is_listed_with_its_two_empty_folders() {
    let mut e = Env::new();
    let p = e.proj.clone();
    let v = e.h.ok(
        "mount",
        json!({ "session": "s1", "path": p, "mode": "rw", "uploads": "window-ml-files/s1", "create": true }),
    );
    assert_eq!(listed(&v["listing"]), ["agent", "attached"], "{v}");
    e.h.close();
}

#[test]
fn done_carries_the_listing_as_the_program_left_the_folder() {
    let (mut e, m) = uploads_env();
    let mut a = spawn_args(&e, &m, &["/usr/bin/touch", "made.txt"], json!([]), true);
    a["cwd"] = json!("/files");
    let f = e.h.ok("spawn", a);
    let id = f["id"].as_str().unwrap().to_string();
    e.h.ok("start", json!({ "id": id }));
    let d = e.h.done(&id);
    assert_eq!(d["ok"], json!(true), "{d}");
    assert_eq!(listed(&d["listing"]), ["agent", "attached", "attached/in.txt", "made.txt", "out.txt"], "{d}");
    e.h.close();
}

#[test]
fn done_of_a_call_without_files_carries_no_listing() {
    let (mut e, m) = uploads_env();
    let f = e.h.ok("spawn", spawn_args(&e, &m, &["/usr/bin/true"], json!([]), false));
    let id = f["id"].as_str().unwrap().to_string();
    e.h.ok("start", json!({ "id": id }));
    let d = e.h.done(&id);
    assert!(d.get("listing").is_none(), "{d}");
    e.h.close();
}

#[test]
fn a_program_that_moves_the_folder_away_gets_folder_gone_in_its_listing_and_done_otherwise_as_today() {
    let (mut e, m) = uploads_env();
    let folder = e.proj.join("window-ml-files/s1");
    let away = e.proj.join("away");
    let argv = ["/bin/mv", folder.to_str().unwrap(), away.to_str().unwrap()];
    let f = e.h.ok("spawn", spawn_args(&e, &m, &argv, json!([]), true));
    let id = f["id"].as_str().unwrap().to_string();
    e.h.ok("start", json!({ "id": id }));
    let d = e.h.done(&id);
    assert_eq!((d["ok"].clone(), d["listing"]["error"]["code"].clone()), (json!(true), json!("FolderGone")), "{d}");
    assert!(d["listing"].get("entries").is_none());
    e.h.close();
}

// --- the attach store (window-ml FILE_ATTACHMENTS.md H6) ---

/// store with `extra` merged in (`attach` among it), then write and commit `data`; the first refusal's code, or the
/// commit's value.
fn attach_put(e: &mut Env, m: &str, path: &str, data: &[u8], extra: Value) -> Result<Value, String> {
    let mut a = json!({ "mount": m, "session": "s1", "path": path, "size": data.len() });
    merge(&mut a, extra);
    let f = e.h.raw("store", a).map_err(|r| r["code"].as_str().unwrap().to_string())?;
    let id = f["id"].as_str().unwrap().to_string();
    e.h.ok("write", json!({ "id": id, "offset": 0, "bytes": b64(data) }));
    e.h.raw("commit", json!({ "id": id })).map_err(|r| r["code"].as_str().unwrap().to_string())
}

/// Every name in `dir`, sorted.
fn names_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> =
        std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}

fn attach(e: &mut Env, m: &str, path: &str, data: &[u8]) -> Result<Value, String> {
    attach_put(e, m, path, data, json!({ "attach": true }))
}

#[test]
fn an_attach_store_writes_into_a_new_handle_then_a_new_name_beside_it() {
    let (mut e, m) = uploads_env();
    let att = e.proj.join("window-ml-files/s1/attached");
    attach(&mut e, &m, "window-ml-files/s1/attached/h1/q3.csv", b"a,b\n").unwrap();
    assert_eq!(std::fs::read(att.join("h1/q3.csv")).unwrap(), b"a,b\n");
    attach(&mut e, &m, "window-ml-files/s1/attached/h1/notes.txt", b"n").unwrap();
    assert_eq!(std::fs::read(att.join("h1/notes.txt")).unwrap(), b"n");
    assert_eq!(leftovers(&att.join("h1")), Vec::<String>::new(), "no temp file left");
    e.h.close();
}

#[test]
fn an_attach_store_never_replaces() {
    let (mut e, m) = uploads_env();
    let p = "window-ml-files/s1/attached/h1/q3.csv";
    attach(&mut e, &m, p, b"first").unwrap();
    assert_eq!(attach(&mut e, &m, p, b"second").unwrap_err(), "Exists");
    assert_eq!(std::fs::read(e.proj.join(p)).unwrap(), b"first");
    e.h.close();
}

#[test]
fn an_attach_store_takes_only_the_one_shape() {
    let (mut e, m) = uploads_env();
    std::fs::create_dir_all(e.proj.join("window-ml-files/s2/attached")).unwrap();
    let long = "x".repeat(256);
    for p in [
        "window-ml-files/s1/attached/x".to_string(),
        "window-ml-files/s1/attached/a/b/c".to_string(),
        "window-ml-files/s1/attached/../out.txt".to_string(),
        "window-ml-files/s1/attached/h/..".to_string(),
        "window-ml-files/s1/new.txt".to_string(),
        "window-ml-files/s1/agent/h/n".to_string(),
        "window-ml-files/s2/attached/h/n".to_string(),
        "window-ml-files/s1/Attached/h/n".to_string(),
        "other/attached/h/n".to_string(),
        "window-ml-files/s1/attached/h\u{1}/n".to_string(),
        "window-ml-files/s1/attached/h/a\tb".to_string(),
        "window-ml-files/s1/attached/h/a\u{7f}".to_string(),
        "window-ml-files/s1/attached/h/a\u{85}".to_string(),
        format!("window-ml-files/s1/attached/{long}/n"),
        format!("window-ml-files/s1/attached/h/{long}"),
    ] {
        assert_eq!(attach(&mut e, &m, &p, b"x").unwrap_err(), "BadRequest", "{p:?}");
    }
    assert_eq!(names_in(&e.proj.join("window-ml-files/s1/attached")), ["in.txt"], "nothing was made");
    // At the bound, both names.
    let at = "y".repeat(255);
    attach(&mut e, &m, &format!("window-ml-files/s1/attached/{at}/{at}"), b"x").unwrap();
    e.h.close();
}

#[test]
fn an_attach_store_takes_a_boolean_and_no_basis() {
    let (mut e, m) = uploads_env();
    let p = "window-ml-files/s1/attached/h/n";
    for bad in [json!("true"), json!(1), json!({})] {
        assert_eq!(attach_put(&mut e, &m, p, b"x", json!({ "attach": bad })).unwrap_err(), "BadRequest", "{bad}");
    }
    let basis = e.basis(&m, "window-ml-files/s1/attached/in.txt");
    assert_eq!(attach_put(&mut e, &m, p, b"x", json!({ "attach": true, "basis": basis })).unwrap_err(), "BadRequest");
    assert!(!e.proj.join("window-ml-files/s1/attached/h").exists());
    e.h.close();
}

#[test]
fn without_attach_every_write_into_attached_stays_refused() {
    let (mut e, m) = uploads_env();
    for extra in [json!({}), json!({ "attach": false }), json!({ "attach": null })] {
        let r = attach_put(&mut e, &m, "window-ml-files/s1/attached/h/n", b"x", extra.clone());
        assert_eq!(r.unwrap_err(), "InAttached", "{extra}");
    }
    e.h.close();
}

#[test]
fn an_attach_store_needs_the_mounts_session_folder_and_a_writable_mount() {
    let mut e = Env::new();
    std::fs::create_dir_all(e.proj.join("window-ml-files/s1/attached")).unwrap();
    std::fs::create_dir_all(e.proj.join("window-ml-files/s1/agent")).unwrap();
    let p = e.proj.clone();
    let plain = e.mount_at("s1", &p, "rw", None);
    assert_eq!(attach(&mut e, &plain, "window-ml-files/s1/attached/h/n", b"x").unwrap_err(), "BadRequest");
    e.h.ok("unmount", json!({ "session": "s1", "mount": plain }));
    let ro = e.mount_at("s1", &p, "ro", Some("window-ml-files/s1"));
    assert_eq!(attach(&mut e, &ro, "window-ml-files/s1/attached/h/n", b"x").unwrap_err(), "EROFS");
    e.h.close();
}

#[test]
fn an_attach_store_is_refused_through_a_symlinked_attached_or_handle_or_a_replaced_attached() {
    let (mut e, m) = uploads_env();
    let folder = e.proj.join("window-ml-files/s1");
    let elsewhere = e.proj.join("elsewhere");
    std::fs::create_dir_all(elsewhere.join("h")).unwrap();
    // A handle that is a link.
    std::os::unix::fs::symlink(&elsewhere, folder.join("attached/lnk")).unwrap();
    assert_eq!(attach(&mut e, &m, "window-ml-files/s1/attached/lnk/n", b"x").unwrap_err(), "IsSymlink");
    // attached/ itself a link.
    std::fs::rename(folder.join("attached"), e.proj.join("held")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, folder.join("attached")).unwrap();
    assert_eq!(attach(&mut e, &m, "window-ml-files/s1/attached/h/n", b"x").unwrap_err(), "IsSymlink");
    // attached/ a new directory under the name.
    std::fs::remove_file(folder.join("attached")).unwrap();
    std::fs::create_dir(folder.join("attached")).unwrap();
    assert_eq!(attach(&mut e, &m, "window-ml-files/s1/attached/h/n", b"x").unwrap_err(), "MountReplaced");
    assert_eq!(names_in(&elsewhere), ["h"], "nothing written through a link");
    assert_eq!(names_in(&elsewhere.join("h")), Vec::<String>::new());
    assert_eq!(names_in(&folder.join("attached")), Vec::<String>::new());
    e.h.close();
}

#[test]
fn an_attach_store_over_its_cap_is_too_big_and_makes_no_handle() {
    let (mut e, m) = uploads_env();
    let r =
        attach_put(&mut e, &m, "window-ml-files/s1/attached/h1/a.bin", &[7; 10], json!({ "attach": true, "cap": 4 }));
    assert_eq!(r.unwrap_err(), "EFBIG");
    assert_eq!(names_in(&e.proj.join("window-ml-files/s1/attached")), ["in.txt"], "no h1");
    e.h.close();
}

#[test]
fn an_attach_store_onto_a_link_or_a_folder_at_the_name_is_exists() {
    let (mut e, m) = uploads_env();
    let att = e.proj.join("window-ml-files/s1/attached");
    let outside = e.proj.join("outside.txt");
    std::fs::write(&outside, b"keep").unwrap();
    std::fs::create_dir(att.join("h1")).unwrap();
    std::os::unix::fs::symlink(&outside, att.join("h1/n")).unwrap();
    assert_eq!(attach(&mut e, &m, "window-ml-files/s1/attached/h1/n", b"x").unwrap_err(), "Exists");
    assert_eq!(std::fs::read(&outside).unwrap(), b"keep");
    assert!(std::fs::symlink_metadata(att.join("h1/n")).unwrap().file_type().is_symlink());
    std::fs::create_dir_all(att.join("h2/n")).unwrap();
    assert_eq!(attach(&mut e, &m, "window-ml-files/s1/attached/h2/n", b"x").unwrap_err(), "Exists");
    assert_eq!(names_in(&att.join("h2/n")), Vec::<String>::new());
    e.h.close();
}

#[test]
fn a_new_handle_folder_has_the_mode_a_folder_made_in_this_process_gets() {
    use std::os::unix::fs::PermissionsExt;
    let (mut e, m) = uploads_env();
    let att = e.proj.join("window-ml-files/s1/attached");
    attach(&mut e, &m, "window-ml-files/s1/attached/h1/n", b"x").unwrap();
    std::fs::create_dir(e.proj.join("beside")).unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&att.join("h1")), mode(&e.proj.join("beside")));
    e.h.close();
}

#[test]
fn spawn_put_and_write_refuse_attach() {
    let (mut e, m) = uploads_env();
    let mut a = spawn_args(&e, &m, &["/usr/bin/true"], json!([]), true);
    a["attach"] = json!(true);
    assert_eq!(e.code("spawn", a), "BadRequest");
    let target = e.proj.join("p.txt");
    assert_eq!(e.code("put", json!({ "path": target, "size": 1, "attach": true })), "BadRequest");
    let f = e.h.ok("store", json!({ "mount": m, "session": "s1", "path": "window-ml-files/s1/o.txt", "size": 1 }));
    let id = f["id"].as_str().unwrap();
    assert_eq!(e.code("write", json!({ "id": id, "offset": 0, "bytes": b64(b"x"), "attach": true })), "BadRequest");
    e.h.close();
}

// --- the session folder's owner marker (window-ml FILE_ATTACHMENTS.md H19) ---

/// What the marker of `session` must hold: the SHA-256 of the id, lowercase hex, and a newline.
fn digest_line(session: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    format!("{}\n", hex::encode(Sha256::digest(session.as_bytes()))).into_bytes()
}

fn mount_u(e: &mut Env, s: &str, mode: &str, u: &str, create: bool) -> Result<Value, Value> {
    let p = e.proj.clone();
    e.h.raw("mount", json!({ "session": s, "path": p, "mode": mode, "uploads": u, "create": create }))
}

fn refused_code(r: Result<Value, Value>) -> String {
    r.expect_err("the mount should have been refused")["code"].as_str().unwrap().to_string()
}

/// Every name under `dir`, recursively, with each file's bytes: what a refusal must leave as it was.
fn snapshot(dir: &Path) -> Vec<(String, Option<Vec<u8>>)> {
    let mut v = Vec::new();
    for e in walkdir(dir) {
        let m = std::fs::symlink_metadata(&e).unwrap();
        let bytes = m.is_file().then(|| std::fs::read(&e).unwrap());
        v.push((e.strip_prefix(dir).unwrap().to_string_lossy().into_owned(), bytes));
    }
    v.sort();
    v
}

fn walkdir(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let is_dir = std::fs::symlink_metadata(&p).unwrap().is_dir();
        out.push(p.clone());
        if is_dir {
            out.extend(walkdir(&p));
        }
    }
    out
}

const F: &str = "window-ml-files/2026-12-07-q3-abc123";

#[test]
fn a_create_writes_the_digest_marker_beside_the_folder_and_never_the_id() {
    let mut e = Env::new();
    let session = "abc123-session-id-in-full";
    let v = mount_u(&mut e, session, "rw", F, true).unwrap();
    let marker = e.proj.join(format!("{F}.session"));
    let bytes = std::fs::read(&marker).unwrap();
    assert_eq!(bytes, digest_line(session));
    assert!(!String::from_utf8_lossy(&bytes).contains(session), "never the id in the clear");
    assert_eq!(names_in(&e.proj.join(F)), ["agent", "attached"], "nothing inside the folder");
    assert!(listed(&v["listing"]).iter().all(|p| !p.contains(".session")), "the listing never sees the marker");
    assert_eq!(leftovers(&e.proj.join("window-ml-files")), Vec::<String>::new(), "no temp file left");
    e.h.close();
}

#[test]
fn a_remount_by_the_same_session_holds_and_by_another_is_refused_and_writes_nothing() {
    let mut e = Env::new();
    let m = mount_u(&mut e, "s1", "rw", F, true).unwrap();
    e.h.ok("unmount", json!({ "session": "s1", "mount": m["id"] }));
    // agent/ missing: a remount that went on would remake it.
    std::fs::remove_dir(e.proj.join(F).join("agent")).unwrap();
    let before = snapshot(&e.proj);
    let err = mount_u(&mut e, "s2", "rw", F, false).unwrap_err();
    assert_eq!(err["code"], "FolderTaken");
    assert!(err["message"].as_str().unwrap().contains(&format!("{F} belongs to another session")), "{err}");
    assert_eq!(snapshot(&e.proj), before, "a refused remount wrote");
    mount_u(&mut e, "s1", "rw", F, false).unwrap();
    assert!(e.proj.join(F).join("agent").is_dir(), "the owner's remount goes on");
    e.h.close();
}

#[test]
fn a_folder_with_no_marker_is_adopted_by_its_first_rw_mount_and_refused_to_the_next_session() {
    let mut e = Env::new();
    std::fs::create_dir_all(e.proj.join(F).join("attached")).unwrap();
    std::fs::create_dir_all(e.proj.join(F).join("agent")).unwrap();
    mount_u(&mut e, "s1", "rw", F, false).unwrap();
    assert_eq!(std::fs::read(e.proj.join(format!("{F}.session"))).unwrap(), digest_line("s1"));
    assert_eq!(refused_code(mount_u(&mut e, "s2", "rw", F, false)), "FolderTaken");
    assert_eq!(refused_code(mount_u(&mut e, "s2", "ro", F, false)), "FolderTaken");
    e.h.close();
}

#[test]
fn a_read_only_mount_of_a_folder_with_no_marker_writes_none_and_leaves_it_to_the_next_rw_mount() {
    let mut e = Env::new();
    std::fs::create_dir_all(e.proj.join(F).join("attached")).unwrap();
    std::fs::create_dir_all(e.proj.join(F).join("agent")).unwrap();
    let before = snapshot(&e.proj);
    let m = mount_u(&mut e, "s1", "ro", F, false).unwrap();
    assert_eq!(snapshot(&e.proj), before, "a read-only mount wrote");
    e.h.ok("unmount", json!({ "session": "s1", "mount": m["id"] }));
    mount_u(&mut e, "s2", "rw", F, false).unwrap();
    assert_eq!(std::fs::read(e.proj.join(format!("{F}.session"))).unwrap(), digest_line("s2"));
    e.h.close();
}

#[test]
fn two_hosts_adopting_one_folder_at_once_leave_one_marker_and_refuse_the_other() {
    let mut a = Env::new();
    let (_home, mut b) = second_host(&a);
    let proj = a.proj.clone();
    for i in 0..20 {
        let u = format!("window-ml-files/race-{i}");
        std::fs::create_dir_all(proj.join(&u).join("attached")).unwrap();
        std::fs::create_dir_all(proj.join(&u).join("agent")).unwrap();
        let go = std::sync::Barrier::new(2);
        let args = |s: &str| json!({ "session": s, "path": proj, "mode": "rw", "uploads": u });
        let (ra, rb) = std::thread::scope(|t| {
            let ta = t.spawn(|| {
                go.wait();
                a.h.raw("mount", args("sa"))
            });
            let tb = t.spawn(|| {
                go.wait();
                b.raw("mount", args("sb"))
            });
            (ta.join().unwrap(), tb.join().unwrap())
        });
        let marker = std::fs::read(proj.join(format!("{u}.session")));
        match (ra, rb) {
            (Ok(m), Err(r)) => {
                assert_eq!(r["code"], "FolderTaken", "round {i}");
                assert_eq!(marker.unwrap(), digest_line("sa"), "round {i}");
                a.h.ok("unmount", json!({ "session": "sa", "mount": m["id"] }));
            }
            (Err(r), Ok(m)) => {
                assert_eq!(r["code"], "FolderTaken", "round {i}");
                assert_eq!(marker.unwrap(), digest_line("sb"), "round {i}");
                b.ok("unmount", json!({ "session": "sb", "mount": m["id"] }));
            }
            (ra, rb) => panic!("round {i}: exactly one adopts, got {ra:?} and {rb:?}"),
        }
        assert_eq!(leftovers(&proj.join("window-ml-files")), Vec::<String>::new(), "round {i}");
    }
    b.close();
    a.h.close();
}

/// A second host process over the same root as `a`, with its own home.
fn second_host(a: &Env) -> (tempfile::TempDir, Host) {
    let (home, home_p) = tmp_home();
    let mut b = Host::start(&home_p);
    b.ok("configure", json!({ "roots": [a.root], "sandbox": false }));
    (home, b)
}

#[test]
fn a_remount_from_a_stale_markers_session_never_mounts_the_folder_a_create_is_making() {
    // The stale marker names sb; while host A creates the folder as sa, host B remounts it as sb in a loop. B must
    // never mount A's folder: it finds no folder, or A's marker.
    let mut a = Env::new();
    let (_home, mut b) = second_host(&a);
    let proj = a.proj.clone();
    std::fs::create_dir_all(proj.join("window-ml-files")).unwrap();
    for i in 0..100 {
        let u = format!("window-ml-files/st-{i}");
        std::fs::write(proj.join(format!("{u}.session")), digest_line("sb")).unwrap();
        let done = std::sync::atomic::AtomicBool::new(false);
        let go = std::sync::Barrier::new(2);
        let args =
            |s: &str, create: bool| json!({ "session": s, "path": proj, "mode": "rw", "uploads": u, "create": create });
        let (ra, codes) = std::thread::scope(|t| {
            let ta = t.spawn(|| {
                go.wait();
                let r = a.h.raw("mount", args("sa", true));
                done.store(true, std::sync::atomic::Ordering::SeqCst);
                r
            });
            let tb = t.spawn(|| {
                go.wait();
                let mut codes = Vec::new();
                loop {
                    let finished = done.load(std::sync::atomic::Ordering::SeqCst);
                    match b.raw("mount", args("sb", false)) {
                        Ok(m) => panic!("round {i}: sb mounted the folder sa is creating: {m}"),
                        Err(r) => codes.push(r["code"].as_str().unwrap().to_string()),
                    }
                    if finished {
                        return codes;
                    }
                }
            });
            (ta.join().unwrap(), tb.join().unwrap())
        });
        let m = ra.unwrap_or_else(|r| panic!("round {i}: the create failed: {r}"));
        assert!(codes.iter().all(|c| c == "FolderGone" || c == "FolderTaken"), "round {i}: {codes:?}");
        assert_eq!(codes.last().unwrap(), "FolderTaken", "round {i}: after the create, the marker is sa's");
        assert_eq!(std::fs::read(proj.join(format!("{u}.session"))).unwrap(), digest_line("sa"), "round {i}");
        a.h.ok("unmount", json!({ "session": "sa", "mount": m["id"] }));
    }
    assert_eq!(leftovers(&proj.join("window-ml-files")), Vec::<String>::new());
    b.close();
    a.h.close();
}

#[test]
fn two_hosts_creating_one_name_at_once_leave_one_folder_with_the_winners_marker() {
    let mut a = Env::new();
    let (_home, mut b) = second_host(&a);
    let proj = a.proj.clone();
    for i in 0..30 {
        let u = format!("window-ml-files/cc-{i}");
        let go = std::sync::Barrier::new(2);
        let args = |s: &str| json!({ "session": s, "path": proj, "mode": "rw", "uploads": u, "create": true });
        let (ra, rb) = std::thread::scope(|t| {
            let ta = t.spawn(|| {
                go.wait();
                a.h.raw("mount", args("sa"))
            });
            let tb = t.spawn(|| {
                go.wait();
                b.raw("mount", args("sb"))
            });
            (ta.join().unwrap(), tb.join().unwrap())
        });
        let marker = std::fs::read(proj.join(format!("{u}.session")));
        match (ra, rb) {
            (Ok(m), Err(r)) => {
                assert_eq!(r["code"], "Exists", "round {i}");
                assert_eq!(marker.unwrap(), digest_line("sa"), "round {i}");
                a.h.ok("unmount", json!({ "session": "sa", "mount": m["id"] }));
            }
            (Err(r), Ok(m)) => {
                assert_eq!(r["code"], "Exists", "round {i}");
                assert_eq!(marker.unwrap(), digest_line("sb"), "round {i}");
                b.ok("unmount", json!({ "session": "sb", "mount": m["id"] }));
            }
            (ra, rb) => panic!("round {i}: exactly one creates, got {ra:?} and {rb:?}"),
        }
        assert_eq!(leftovers(&proj.join("window-ml-files")), Vec::<String>::new(), "round {i}");
    }
    b.close();
    a.h.close();
}

#[test]
fn two_hosts_adopting_one_folder_for_the_same_session_both_mount() {
    // The loser of the adoption race reads the winner's marker again, finds its own session, and mounts.
    let mut a = Env::new();
    let (_home, mut b) = second_host(&a);
    let proj = a.proj.clone();
    for i in 0..30 {
        let u = format!("window-ml-files/same-{i}");
        std::fs::create_dir_all(proj.join(&u).join("attached")).unwrap();
        std::fs::create_dir_all(proj.join(&u).join("agent")).unwrap();
        let go = std::sync::Barrier::new(2);
        let args = json!({ "session": "s1", "path": proj, "mode": "rw", "uploads": u });
        let (ra, rb) = std::thread::scope(|t| {
            let ta = t.spawn(|| {
                go.wait();
                a.h.raw("mount", args.clone())
            });
            let tb = t.spawn(|| {
                go.wait();
                b.raw("mount", args.clone())
            });
            (ta.join().unwrap(), tb.join().unwrap())
        });
        let (ma, mb) = match (ra, rb) {
            (Ok(ma), Ok(mb)) => (ma, mb),
            (ra, rb) => panic!("round {i}: both mount, got {ra:?} and {rb:?}"),
        };
        assert_eq!(std::fs::read(proj.join(format!("{u}.session"))).unwrap(), digest_line("s1"), "round {i}");
        a.h.ok("unmount", json!({ "session": "s1", "mount": ma["id"] }));
        b.ok("unmount", json!({ "session": "s1", "mount": mb["id"] }));
    }
    b.close();
    a.h.close();
}

#[test]
fn a_create_of_a_name_already_there_is_exists_and_leaves_its_marker_as_it_was() {
    let mut e = Env::new();
    let m = mount_u(&mut e, "s1", "rw", F, true).unwrap();
    e.h.ok("unmount", json!({ "session": "s1", "mount": m["id"] }));
    let before = snapshot(&e.proj);
    assert_eq!(refused_code(mount_u(&mut e, "s2", "rw", F, true)), "Exists");
    assert_eq!(snapshot(&e.proj), before, "the owner's marker and folder are untouched");
    mount_u(&mut e, "s1", "rw", F, false).unwrap();
    e.h.close();
}

#[test]
fn a_crash_part_way_through_a_create_leaves_nothing_a_session_mounts() {
    let mut e = Env::new();
    let sessions = e.proj.join("window-ml-files");
    // A temporary folder a crashed create left, whole, and a marker whose folder never took its name.
    let tmp = sessions.join(".wmlhost-put-dir-0a1b2c3d");
    std::fs::create_dir_all(tmp.join("attached")).unwrap();
    std::fs::create_dir_all(tmp.join("agent")).unwrap();
    std::fs::write(tmp.join("agent/x.txt"), b"kept").unwrap();
    std::fs::write(e.proj.join(format!("{F}.session")), digest_line("s-crashed")).unwrap();
    let left = snapshot(&tmp);
    // The crashed create's session finds no folder; another session's create replaces the marker.
    assert_eq!(refused_code(mount_u(&mut e, "s-crashed", "rw", F, false)), "FolderGone");
    let m = mount_u(&mut e, "s1", "rw", F, true).unwrap();
    assert_eq!(std::fs::read(e.proj.join(format!("{F}.session"))).unwrap(), digest_line("s1"));
    e.h.ok("unmount", json!({ "session": "s1", "mount": m["id"] }));
    assert_eq!(refused_code(mount_u(&mut e, "s-crashed", "rw", F, false)), "FolderTaken");
    mount_u(&mut e, "s1", "rw", F, false).unwrap();
    // The leftover is not a session's folder by its own name either: a rw remount of it is refused, nothing adopted.
    let leftover = "window-ml-files/.wmlhost-put-dir-0a1b2c3d";
    assert_eq!(refused_code(mount_u(&mut e, "s2", "rw", leftover, false)), "BadRequest");
    assert_eq!(snapshot(&tmp), left, "the temporary folder is left as it was");
    assert!(!sessions.join(".wmlhost-put-dir-0a1b2c3d.session").exists(), "no marker beside the leftover");
    e.h.close();
}

#[test]
fn a_name_with_a_character_a_volume_drops_or_rewrites_is_refused_before_the_filesystem() {
    // Case-insensitive HFS+ drops U+200C and its kin, and macOS exFAT stores U+F029 as `.`: each of these names lands on
    // a marker or a temporary name there. Refused before the filesystem, so the rows hold on any volume.
    let mut e = Env::new();
    let sessions = e.proj.join("window-ml-files");
    let tmp = sessions.join(".wmlhost-put-dir-0a1b2c3d");
    std::fs::create_dir_all(tmp.join("attached")).unwrap();
    std::fs::create_dir_all(tmp.join("agent")).unwrap();
    let before = snapshot(&e.proj);
    for (n, create) in [
        ("y.\u{200C}session", true),
        ("y\u{FEFF}.session", true),
        ("y\u{F029}session", true),
        (".\u{200C}wmlhost-put-dir-0a1b2c3d", true),
        (".\u{202A}wmlhost-put-dir-0a1b2c3d", false),
    ] {
        let u = format!("window-ml-files/{n}");
        assert_eq!(refused_code(mount_u(&mut e, "s1", "rw", &u, create)), "BadRequest", "{n:?} create={create}");
    }
    // Alone, at each end of each range, in a name no other rule refuses.
    for c in
        ['\u{200C}', '\u{200F}', '\u{202A}', '\u{202E}', '\u{206A}', '\u{206F}', '\u{FEFF}', '\u{F001}', '\u{F029}']
    {
        for create in [true, false] {
            let u = format!("window-ml-files/y{c}z");
            assert_eq!(refused_code(mount_u(&mut e, "s1", "rw", &u, create)), "BadRequest", "{c:?} create={create}");
        }
    }
    // Just outside each range, on both sides: refused too, now by the alphabet (ASCII only), before the filesystem.
    let outside = [
        "y\u{200B}",
        "y\u{2010}",
        "y\u{2029}",
        "y\u{202F}",
        "y\u{2069}",
        "y\u{2070}",
        "y\u{FEFE}",
        "y\u{FF00}",
        "y\u{F000}",
        "y\u{F02A}",
    ];
    for n in outside {
        for create in [true, false] {
            let u = format!("window-ml-files/{n}");
            assert_eq!(refused_code(mount_u(&mut e, "s1", "rw", &u, create)), "BadRequest", "{n:?} create={create}");
        }
    }
    assert_eq!(snapshot(&e.proj), before, "no entry made, nothing adopted");
    e.h.close();
}

#[test]
fn a_temporary_name_is_never_a_session_folder_on_a_create_or_a_remount() {
    // A create's in-flight temporary folder, or a crash's leftover, can never be mounted by name: the prefix is compared
    // as a case-insensitive volume compares it (on APFS each of these spellings reaches the same folder).
    let mut e = Env::new();
    let sessions = e.proj.join("window-ml-files");
    let tmp = sessions.join(".wmlhost-put-dir-0a1b2c3d");
    std::fs::create_dir_all(tmp.join("attached")).unwrap();
    std::fs::create_dir_all(tmp.join("agent")).unwrap();
    let before = snapshot(&e.proj);
    for n in [
        ".wmlhost-put-dir-0a1b2c3d",
        ".WMLHOST-PUT-DIR-0a1b2c3d",
        ".wmlho\u{17F}t-put-dir-0a1b2c3d",
        ".wmlho\u{FB05}-put-dir-0a1b2c3d",
        ".wmlho\u{FB06}-put-dir-0a1b2c3d",
        ".wmlhost-put-x",
        ".wmlhost-put-marker-00ff",
        ".Wmlhost-Put-ffff0000",
    ] {
        for create in [true, false] {
            let u = format!("window-ml-files/{n}");
            assert_eq!(refused_code(mount_u(&mut e, "s1", "rw", &u, create)), "BadRequest", "{n} create={create}");
        }
    }
    assert_eq!(snapshot(&e.proj), before, "nothing made, nothing adopted");
    // A name that stops short of the prefix still starts with `.`, which the alphabet refuses.
    assert_eq!(refused_code(mount_u(&mut e, "s1", "rw", "window-ml-files/.wmlhost-pu", true)), "BadRequest");
    // Only the prefix: a name that merely contains it is a folder like any other.
    for (i, n) in ["x.wmlhost-put-dir", "wmlhost-put-x"].into_iter().enumerate() {
        let u = format!("window-ml-files/{n}");
        mount_u(&mut e, &format!("s-ok-{i}"), "rw", &u, true).unwrap_or_else(|r| panic!("{n}: {r}"));
    }
    e.h.close();
}

#[test]
fn a_marker_that_is_not_this_sessions_digest_line_is_refused_and_nothing_is_written() {
    let digest = digest_line("s1");
    let hex = String::from_utf8(digest[..64].to_vec()).unwrap();
    let contents: Vec<(&str, Vec<u8>)> = vec![
        ("the id in the clear", b"s1\n".to_vec()),
        ("the id with no newline", b"s1".to_vec()),
        ("empty", Vec::new()),
        ("the digest without its newline", hex.clone().into_bytes()),
        ("the digest in upper case", format!("{}\n", hex.to_uppercase()).into_bytes()),
        ("the digest and more", [digest.clone(), b"x".to_vec()].concat()),
        ("the digest twice", [digest.clone(), digest.clone()].concat()),
        ("another session's digest", digest_line("s2")),
    ];
    for (what, bytes) in contents {
        let mut e = Env::new();
        std::fs::create_dir_all(e.proj.join(F).join("attached")).unwrap();
        let marker = e.proj.join(format!("{F}.session"));
        std::fs::write(&marker, &bytes).unwrap();
        let before = snapshot(&e.proj);
        assert_eq!(refused_code(mount_u(&mut e, "s1", "rw", F, false)), "FolderTaken", "{what}");
        assert_eq!(snapshot(&e.proj), before, "{what}: a refused remount wrote");
        e.h.close();
    }
}

#[test]
fn a_marker_that_is_a_link_a_folder_or_a_fifo_is_refused_without_following_or_blocking() {
    for shape in ["symlink", "dangling", "dir", "fifo"] {
        let mut e = Env::new();
        std::fs::create_dir_all(e.proj.join(F).join("attached")).unwrap();
        std::fs::create_dir_all(e.proj.join(F).join("agent")).unwrap();
        let marker = e.proj.join(format!("{F}.session"));
        // The link's target holds the right digest: a marker is never read through a link all the same.
        let target = e.proj.join("held.session");
        std::fs::write(&target, digest_line("s1")).unwrap();
        match shape {
            "symlink" => symlink(&target, &marker).unwrap(),
            "dangling" => symlink(e.proj.join("nowhere"), &marker).unwrap(),
            "dir" => std::fs::create_dir(&marker).unwrap(),
            _ => assert!(Command::new("mkfifo").arg(&marker).status().unwrap().success()),
        }
        let before = snapshot(&e.proj);
        // A bounded wait: a read that blocks on the FIFO is released after 10 s and reported, never hung on.
        let (tx, rx) = std::sync::mpsc::channel();
        let (r, blocked) = std::thread::scope(|t| {
            let h = t.spawn(|| {
                let r = mount_u(&mut e, "s1", "rw", F, false);
                let _ = tx.send(());
                r
            });
            let blocked = rx.recv_timeout(std::time::Duration::from_secs(10)).is_err();
            if blocked {
                use rustix::fs::{Mode, OFlags};
                let _ = rustix::fs::open(&marker, OFlags::WRONLY | OFlags::NONBLOCK, Mode::empty());
            }
            (h.join().unwrap(), blocked)
        });
        assert!(!blocked, "{shape}: reading the marker blocked");
        let err = r.unwrap_err();
        assert_eq!(err["code"], "FolderTaken", "{shape}");
        let why = if shape.ends_with("link") || shape == "dangling" { "is a symlink" } else { "is not a regular file" };
        assert!(err["message"].as_str().unwrap().ends_with(why), "{shape}: {err}");
        assert_eq!(snapshot(&e.proj), before, "{shape}: a refused remount wrote");
        e.h.close();
    }
}

#[test]
fn a_stale_marker_beside_a_new_folder_is_replaced_by_the_creates_own() {
    let mut e = Env::new();
    std::fs::create_dir_all(e.proj.join("window-ml-files")).unwrap();
    let marker = e.proj.join(format!("{F}.session"));
    std::fs::write(&marker, digest_line("s-old")).unwrap();
    mount_u(&mut e, "s1", "rw", F, true).unwrap();
    assert_eq!(std::fs::read(&marker).unwrap(), digest_line("s1"));
    e.h.close();
}

#[test]
fn a_create_whose_marker_cannot_be_written_leaves_no_folder() {
    let mut e = Env::new();
    let sessions = e.proj.join("window-ml-files");
    let marker_name = format!("{}.session", F.rsplit_once('/').unwrap().1);
    std::fs::create_dir_all(sessions.join(&marker_name).join("inside")).unwrap();
    let r = mount_u(&mut e, "s1", "rw", F, true);
    assert_eq!(refused_code(r), "Failed");
    assert_eq!(names_in(&sessions), std::slice::from_ref(&marker_name), "no folder and no temp file");
    assert_eq!(names_in(&sessions.join(&marker_name)), ["inside"], "what was there is untouched");
    e.h.close();
}

#[test]
fn a_folder_name_that_ends_in_dot_session_or_leaves_no_room_for_its_marker_is_a_bad_request() {
    let mut e = Env::new();
    let at = "n".repeat(247);
    let over = "n".repeat(248);
    // The suffix as a case-insensitive volume compares it: on APFS each of these is the marker of `x`.
    let suffixes =
        ["x.session", "x.SESSION", "x.Session", "x.\u{17F}ession", "x.se\u{DF}ion", "x.se\u{1E9E}ion", "x.SeSsIoN"];
    let names = suffixes.iter().map(|n| n.to_string()).chain([over]);
    for (u, create) in
        names.flat_map(|n| [(format!("window-ml-files/{n}"), true), (format!("window-ml-files/{n}"), false)])
    {
        assert_eq!(refused_code(mount_u(&mut e, "s1", "rw", &u, create)), "BadRequest", "{u} create={create}");
    }
    assert!(!e.proj.join("window-ml-files").exists(), "nothing was made");
    // At the bound: the folder and its 255-byte marker.
    mount_u(&mut e, "s1", "rw", &format!("window-ml-files/{at}"), true).unwrap();
    assert!(e.proj.join(format!("window-ml-files/{at}.session")).is_file());
    // A name that only looks like the suffix is a folder like any other, when it is in the alphabet.
    assert_eq!(refused_code(mount_u(&mut e, "s1", "rw", "window-ml-files/x.se\u{DF}\u{DF}ion", true)), "BadRequest");
    for (i, n) in ["x.sessions", "x.sessio", "xsession"].into_iter().enumerate() {
        let u = format!("window-ml-files/{n}");
        mount_u(&mut e, &format!("s-like-{i}"), "rw", &u, true).unwrap_or_else(|r| panic!("{n}: {r}"));
    }
    e.h.close();
}

#[test]
fn a_folder_named_like_another_folders_marker_cannot_lock_its_owner_out() {
    // y was made before H19 (no marker). Another session's create of y.Session, which on APFS is y's marker, is
    // refused, so y still mounts for its own session and is adopted by it.
    let mut e = Env::new();
    let y = "window-ml-files/y";
    std::fs::create_dir_all(e.proj.join(y).join("attached")).unwrap();
    std::fs::create_dir_all(e.proj.join(y).join("agent")).unwrap();
    let before = snapshot(&e.proj);
    for n in ["y.Session", "y.SESSION", "y.\u{17F}ession", "y.se\u{DF}ion"] {
        let u = format!("window-ml-files/{n}");
        assert_eq!(refused_code(mount_u(&mut e, "s3", "rw", &u, true)), "BadRequest", "{n}");
    }
    assert_eq!(snapshot(&e.proj), before, "nothing was made");
    mount_u(&mut e, "s1", "rw", y, false).unwrap();
    assert_eq!(std::fs::read(e.proj.join(format!("{y}.session"))).unwrap(), digest_line("s1"));
    e.h.close();
}

/// Every name made by putting one BMP character in place of one or two characters of `word` (beside `before` and
/// `after`) that reaches the file `before + word + after` in `probe`, on the volume the tests run on.
fn names_this_volume_folds_onto(probe: &Path, before: &str, word: &str, after: &str) -> Vec<String> {
    let exact = format!("{before}{word}{after}");
    std::fs::write(probe.join(&exact), b"").unwrap();
    let ino = std::fs::symlink_metadata(probe.join(&exact)).unwrap().ino();
    let word: Vec<char> = word.chars().collect();
    let mut found = Vec::new();
    for width in 1..=2 {
        for at in 0..=word.len() - width {
            for c in (1..=0xFFFFu32).filter_map(char::from_u32).filter(|c| *c != '/') {
                let mut v = word.clone();
                v.splice(at..at + width, [c]);
                let name = format!("{before}{}{after}", v.into_iter().collect::<String>());
                if name != exact && std::fs::symlink_metadata(probe.join(&name)).is_ok_and(|m| m.ino() == ino) {
                    found.push(name);
                }
            }
        }
    }
    found
}

#[test]
fn every_name_this_volume_reads_as_a_markers_or_a_temporary_name_is_refused_as_a_folder_name() {
    // Asks the filesystem the tests run on, not a list: every spelling of ".session" (as a folder's suffix) or of
    // ".wmlhost-put-" (as its prefix) that reaches the exact name's file here must be refused as a folder name. On a
    // case-sensitive volume nothing but the exact name reaches it, and the row checks only that.
    let mut e = Env::new();
    let probe = e.proj.join("probe");
    std::fs::create_dir(&probe).unwrap();
    let case_insensitive = {
        std::fs::write(probe.join("case"), b"").unwrap();
        probe.join("CASE").exists()
    };
    for (before, word, after) in [("x", ".session", ""), ("", ".wmlhost-put-", "x")] {
        let found = names_this_volume_folds_onto(&probe, before, word, after);
        assert_eq!(case_insensitive, !found.is_empty(), "the sweep sees what the volume folds: {found:?}");
        for name in &found {
            let u = format!("window-ml-files/{name}");
            let code = refused_code(mount_u(&mut e, "s1", "rw", &u, true));
            assert_eq!(code, "BadRequest", "{name:?} reaches {before}{word}{after}");
        }
    }
    e.h.close();
}

// --- the session folder's alphabet and read-back (after host#75) ---

#[test]
fn a_folder_name_outside_the_alphabet_is_a_bad_request_on_a_create_and_a_remount() {
    // ASCII letters, digits, `.`, `_` and `-`, starting with a letter or digit, not ending in `.`, at most 247 bytes.
    let mut e = Env::new();
    // A folder already there under each name a remount asks for, with its marker, so only the name rule refuses.
    let sessions = e.proj.join("window-ml-files");
    let bad = [
        "-x",
        ".x",
        "_x",
        "x.",
        "x..",
        "x y",
        "x\u{1}",
        "caf\u{E9}",
        "Notes \u{17F}",
        "x\u{301}",
        "\u{4E2D}",
        "x\u{1F600}",
        "x\u{200C}",
        "\u{FF21}",
        "x:y",
        "x~1",
    ];
    for n in bad {
        std::fs::create_dir_all(sessions.join(n).join("attached")).unwrap();
        std::fs::create_dir_all(sessions.join(n).join("agent")).unwrap();
        std::fs::write(sessions.join(format!("{n}.session")), digest_line("s1")).unwrap();
    }
    let before = snapshot(&e.proj);
    let shape = ["", ".", "..", "a\u{0}b", "a/b", "x.session"];
    let long = "n".repeat(248);
    for n in bad.into_iter().chain(shape).chain([long.as_str()]) {
        for create in [true, false] {
            let u = format!("window-ml-files/{n}");
            assert_eq!(refused_code(mount_u(&mut e, "s1", "rw", &u, create)), "BadRequest", "{n:?} create={create}");
        }
    }
    assert_eq!(snapshot(&e.proj), before, "nothing made, nothing adopted, nothing written");
    // In the alphabet: the worker's shape, the edges of each rule, and the bound.
    let at = "n".repeat(247);
    for (i, n) in
        ["2026-12-08-notes-a1b2c3-2", "9", "A", "x.y", "x_y", "x-", "a.b_c-D", at.as_str()].into_iter().enumerate()
    {
        let u = format!("window-ml-files/{n}");
        mount_u(&mut e, &format!("s-ok-{i}"), "rw", &u, true).unwrap_or_else(|r| panic!("{n}: {r}"));
        assert_eq!(std::fs::read(sessions.join(format!("{n}.session"))).unwrap(), digest_line(&format!("s-ok-{i}")));
    }
    e.h.close();
}

#[test]
fn upgrade_a_folder_the_previous_build_made_still_mounts_and_a_hand_made_one_outside_the_alphabet_does_not() {
    // A fixture of what host#75 left on disk: a worker-shaped folder, its two folders, a file in attached/, and its
    // marker. The new build remounts it for its session; another session is still refused by the marker.
    let mut e = Env::new();
    let u = "window-ml-files/2026-12-08-notes-a1b2c3-2";
    std::fs::create_dir_all(e.proj.join(u).join("attached/h1")).unwrap();
    std::fs::create_dir_all(e.proj.join(u).join("agent")).unwrap();
    std::fs::write(e.proj.join(u).join("attached/h1/a.txt"), b"a").unwrap();
    std::fs::write(e.proj.join(format!("{u}.session")), digest_line("s1")).unwrap();
    // A folder made by hand under a name the worker never sends, with a marker for the same session.
    let hand = "window-ml-files/Notes \u{17F}";
    std::fs::create_dir_all(e.proj.join(hand).join("attached")).unwrap();
    std::fs::write(e.proj.join(format!("{hand}.session")), digest_line("s1")).unwrap();
    let before = snapshot(&e.proj);
    let v = mount_u(&mut e, "s1", "rw", u, false).unwrap();
    assert_eq!(v["uploads"], u);
    assert_eq!(snapshot(&e.proj), before, "the remount wrote nothing");
    assert_eq!(refused_code(mount_u(&mut e, "s2", "rw", u, false)), "FolderTaken");
    assert_eq!(refused_code(mount_u(&mut e, "s1", "rw", hand, false)), "BadRequest");
    assert_eq!(snapshot(&e.proj), before, "the hand-made folder and its marker are untouched");
    // The default: a mount with no uploads is as it was.
    let p = e.proj.clone();
    let plain = e.h.raw("mount", json!({ "session": "s3", "path": p, "mode": "rw" })).unwrap();
    assert_eq!(plain["uploads"], Value::Null);
    assert_eq!(snapshot(&e.proj), before);
    e.h.close();
}

#[test]
fn a_remount_by_bytes_the_volume_shows_differently_is_name_rewritten_and_writes_nothing() {
    // On a case-insensitive volume `notes-1` opens the folder `Notes-1`, but a readdir shows it as `Notes-1`: the
    // remount is refused and no marker is adopted. On a case-sensitive volume nothing is at `notes-1`.
    let mut e = Env::new();
    let sessions = e.proj.join("window-ml-files");
    std::fs::create_dir_all(sessions.join("Notes-1/attached")).unwrap();
    std::fs::create_dir_all(sessions.join("Notes-1/agent")).unwrap();
    let case_insensitive = sessions.join("NOTES-1").exists();
    let before = snapshot(&e.proj);
    let want = if case_insensitive { "NameRewritten" } else { "FolderGone" };
    assert_eq!(refused_code(mount_u(&mut e, "s1", "rw", "window-ml-files/notes-1", false)), want);
    assert_eq!(snapshot(&e.proj), before, "no marker written, nothing adopted");
    // By its exact bytes it mounts, and is adopted.
    mount_u(&mut e, "s1", "rw", "window-ml-files/Notes-1", false).unwrap();
    assert_eq!(std::fs::read(sessions.join("Notes-1.session")).unwrap(), digest_line("s1"));
    e.h.close();
}

// --- beside a `git worktree remove` that runs alone (src/grant.rs) ---

#[test]
fn a_mount_changes_nothing_while_a_remove_with_the_grant_runs_on_its_root_on_macos() {
    let mut e = Env::new();
    let hello = e.h.ok("hello", json!({}));
    if !cfg!(target_os = "macos") || hello["grants"] != json!(["git-worktree"]) {
        return;
    }
    e.h.ok("configure", json!({ "roots": [e.proj] }));
    // A repository at the mount's folder with enough files that git is still at work when it is stopped.
    let r = e.proj.clone();
    for i in 0..3000 {
        std::fs::write(r.join(format!("f{i}")), "x").unwrap();
    }
    let git =
        |a: &[&str]| assert!(std::process::Command::new("git").args(a).current_dir(&r).status().unwrap().success());
    git(&["init", "-q"]);
    git(&["add", "-A"]);
    git(&["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "many"]);
    git(&["worktree", "add", "-q", "wt"]);
    let m = e.mount("s1");
    let basis = e.basis(&m, "f1");
    let second = e.basis(&m, "f2");
    let rename = json!({ "mount": m, "session": "s1", "from": "f2", "to": "g2", "basis": second });
    let staged = e.begin(&m, "new.txt", &Value::Null, b"new").unwrap();
    let f = e.h.ok("spawn", json!({ "argv": ["git", "worktree", "remove", "wt"], "cwd": r }));
    let pid = e.h.ok("start", json!({ "id": f["id"], "grant": { "kind": "git-worktree" } }))["pid"].clone();
    // By the syscall: procps 4.0.2's `kill` reads a group id that starts with 1 as every process.
    let group = pid.as_i64().and_then(|p| i32::try_from(p).ok()).and_then(rustix::process::Pid::from_raw).unwrap();
    let signal = |sig| rustix::process::kill_process_group(group, sig).unwrap();
    signal(rustix::process::Signal::STOP);
    let remove = json!({ "mount": m, "session": "s1", "path": "f1", "basis": basis });
    let store = json!({ "mount": m, "session": "s1", "path": "more.txt", "size": 1 });
    for (name, args) in
        [("remove", &remove), ("rename", &rename), ("store", &store), ("commit", &json!({ "id": staged }))]
    {
        let why = e.h.raw(name, args.clone()).unwrap_err();
        assert_eq!(
            (code_of(&why), why["message"].as_str()),
            ("Busy", Some("a git worktree remove is running in this folder: try again when it has ended")),
            "{name}"
        );
    }
    assert!(r.join("f1").exists() && r.join("f2").exists() && !r.join("new.txt").exists());
    signal(rustix::process::Signal::CONT);
    let d = e.h.done(f["id"].as_str().unwrap());
    assert_eq!(d["code"], 0, "{d}");
    e.h.ok("remove", remove);
    e.h.ok("rename", rename);
    e.h.ok("store", store);
    e.h.ok("commit", json!({ "id": staged }));
    assert_eq!(std::fs::read(r.join("new.txt")).unwrap(), b"new", "a commit answered with Busy is kept");
}

// --- a folder a `git worktree remove` takes away (docs/PROTOCOL.md, "A temporary grant") ---

/// A running call of another host whose row says it removes `folder`, as the row of a `remove` with the grant does on
/// Linux; it runs until the host is closed.
fn removes(owners: &Path, home: &Path, root: &Path, folder: &Path) -> Host {
    let mut h = Host::start_in(owners, home);
    h.ok("configure", json!({ "roots": [root], "sandbox": false }));
    let id = h.ok("spawn", json!({ "argv": ["sleep", "600"], "cwd": root }))["id"].clone();
    h.ok("start", json!({ "id": id }));
    let mut rows = std::fs::read_dir(owners).unwrap().map(|e| e.unwrap().path());
    let file = rows.find(|p| p.extension().is_some_and(|x| x == "json")).expect("the call's row");
    let mut v: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let m = std::fs::metadata(folder).unwrap();
    v[0]["removing"] = json!([m.dev(), m.ino()]);
    std::fs::write(&file, v.to_string()).unwrap();
    h
}

#[test]
fn no_file_goes_into_or_out_of_a_folder_while_it_is_removed_however_it_is_reached() {
    let (_t, root) = tmp();
    let (_s, state) = tmp();
    let (_h, home) = tmp_home();
    let owners = state.join("owners");
    let (proj, wt) = (root.join("proj"), root.join("proj/wt"));
    std::fs::create_dir_all(wt.join("sub")).unwrap();
    std::fs::create_dir(proj.join("wt2")).unwrap();
    for f in ["a.txt", "b.txt", "wt/in.txt", "wt2/c.txt"] {
        std::fs::write(proj.join(f), "x").unwrap();
    }
    symlink(&wt, root.join("link")).unwrap();
    let mut h = Host::start_in(&owners, &home);
    h.ok("configure", json!({ "roots": [root], "sandbox": false }));
    // The project, and the folder itself mounted by a symlink to it.
    let mount = |h: &mut Host, s: &str, p: &Path| {
        h.ok("mount", json!({ "session": s, "path": p, "mode": "rw" }))["id"].as_str().unwrap().to_string()
    };
    let m = mount(&mut h, "s1", &proj);
    let linked = mount(&mut h, "s2", &root.join("link"));
    let store = |s: &str, m: &str, p: &str| json!({ "session": s, "mount": m, "path": p, "size": 1, "basis": null });
    // Two stores from before: one with its bytes, one without any.
    let full = h.ok("store", store("s1", &m, "wt/early.txt"))["id"].clone();
    h.ok("write", json!({ "id": full, "offset": 0, "bytes": b64(b"1") }));
    let empty = h.ok("store", store("s1", &m, "wt/late.txt"))["id"].clone();
    let put = h.ok("put", json!({ "path": "proj/wt/put.txt", "cwd": root, "size": 0 }))["id"].clone();
    let later = h.ok("put", json!({ "path": "proj/wt/sub/later.txt", "cwd": root, "size": 1 }))["id"].clone();
    let basis = |h: &mut Host, p: &str| h.ok("stat", st(&m, p))["basis"].clone();
    let (a, b, i, c) =
        (basis(&mut h, "a.txt"), basis(&mut h, "b.txt"), basis(&mut h, "wt/in.txt"), basis(&mut h, "wt2/c.txt"));

    let remover = removes(&owners, &home, &root, &wt);
    let busy = |h: &mut Host, call: &str, args: Value| {
        let e = h.raw(call, args.clone()).expect_err(&format!("{call} {args}"));
        assert_eq!(e["code"], "Busy", "{call} {args}: {e}");
        assert_eq!(e["message"], "a git worktree remove is running in this folder: try again when it has ended");
    };
    let mv = |from: &str, to: &str, basis: &Value| json!({ "session": "s1", "mount": m, "from": from, "to": to, "basis": basis });
    busy(&mut h, "store", store("s1", &m, "wt/new.txt"));
    busy(&mut h, "store", store("s1", &m, "wt/sub/new.txt"));
    busy(&mut h, "store", store("s2", &linked, "sub/new.txt"));
    busy(&mut h, "rename", mv("a.txt", "wt/a.txt", &a));
    busy(&mut h, "rename", mv("wt/in.txt", "out.txt", &i));
    busy(&mut h, "remove", json!({ "session": "s1", "mount": m, "path": "wt/in.txt", "basis": i }));
    busy(&mut h, "commit", json!({ "id": full }));
    busy(&mut h, "write", json!({ "id": empty, "offset": 0, "bytes": b64(b"1") }));
    busy(&mut h, "write", json!({ "id": later, "offset": 0, "bytes": b64(b"1") }));
    assert_eq!(leftovers(&wt).len(), 1, "the early store's own, and none of a refused write");
    assert!(leftovers(&wt.join("sub")).is_empty());
    busy(&mut h, "commit", json!({ "id": put }));
    busy(
        &mut h,
        "mount",
        json!({ "session": "s3", "path": root.join("link/sub"), "mode": "rw", "uploads": "window-ml-files/s3", "create": true }),
    );
    // Where names are the same in either case, another spelling is the same folder.
    if proj.join("WT").exists() {
        busy(&mut h, "store", store("s1", &m, "WT/new.txt"));
    }
    assert_eq!(
        std::fs::read_dir(&wt)
            .unwrap()
            .filter(|e| !e.as_ref().unwrap().file_name().to_string_lossy().starts_with(".wmlhost-put-"))
            .count(),
        2,
        "sub and in.txt"
    );
    assert!(std::fs::read_dir(wt.join("sub")).unwrap().next().is_none());

    // Beside the folder, one whose name begins as its name does included, all four go through.
    let id = h.ok("store", store("s1", &m, "wt2/new.txt"))["id"].clone();
    h.ok("write", json!({ "id": id, "offset": 0, "bytes": b64(b"1") }));
    h.ok("commit", json!({ "id": id }));
    h.ok("rename", mv("a.txt", "wt2/a.txt", &a));
    h.ok("rename", mv("wt2/c.txt", "c.txt", &c));
    h.ok("remove", json!({ "session": "s1", "mount": m, "path": "b.txt", "basis": b }));

    // When the call has ended the refused ones go through, their bytes kept.
    remover.close();
    h.ok("commit", json!({ "id": full }));
    h.ok("write", json!({ "id": empty, "offset": 0, "bytes": b64(b"1") }));
    h.ok("commit", json!({ "id": empty }));
    h.ok("commit", json!({ "id": put }));
    for f in ["early.txt", "late.txt", "put.txt", "in.txt"] {
        assert!(wt.join(f).exists(), "{f}");
    }
    h.close();
}
