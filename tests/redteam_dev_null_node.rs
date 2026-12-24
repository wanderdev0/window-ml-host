//! redteam_dev_null_node.rs — the Linux write grant on `/dev/null` reaches that node alone, never a held file's bytes.
//!
//! Rows for `landlock_rules`'s `write_nodes: ["/dev/null"]` (WriteFile only): the node the floor makes writable is
//! also the node bubblewrap binds over every masked file, so a call tries every alias, descriptor and stand-in that
//! could turn that grant into a read or a change of a held file, and row 4 asks the grant stay one device with no
//! entry right in `/dev`.
//!
//!   Row 1 — held `.env`, a root-top hardlink to it, a hide-matched file, `$HOME/.netrc` and `$HOME/.git-credentials`,
//!           reached directly, through `/proc/self/root`, `/proc/1/root`, `/proc/self/cwd`, `/proc/self/fd/<dirfd>`,
//!           `..`, a root symlink and a `$TMPDIR` symlink, under no envelope, the four narrowed envelopes and a
//!           credentialed `gh` call: no read returns a byte, every open for write/append/both/truncate fails, the real
//!           bytes are what they were, and a free sibling follows the envelope.
//!   Row 2 — a `/dev/null` descriptor opened before restriction, duplicated, forked into a child, and reached by path,
//!           is the device alone; an O_PATH descriptor on a held path reopened through `/proc/self/fd/<n>` reads no
//!           byte and changes none (helper compiled by `cc`); an `ioctl` on the `/dev/null` descriptor is recorded,
//!           not asserted (docs/SANDBOX.md states no ioctl surface).
//!   Row 3 — every `/dev/null` stand-in: hide file, `$HOME` credential files, root-top hardlink, and a held `.env`
//!           named in `pathArgs` (readable, bound back read-only): through every alias the named `.env` reads and
//!           stays unwritable; a root-top hardlink to its inode is opened read-only with it by design
//!           (docs/SANDBOX.md), so it reads and stays unwritable too; every other held file stays unreadable and
//!           unwritable.
//!   Row 4 — the grant is `/dev/null` alone: `/dev/null` writes through every alias and envelope; under every narrowed
//!           envelope `/dev/zero`, `/dev/random`, `/dev/wmlhost-new`, `/dev/null/x`, `/dev/shm/<new>`, `/dev/ptmx` and
//!           `/dev/tty` are unwritable and create nothing, `/dev` entry names cannot be removed, moved, linked or
//!           made, and `/dev/stdout` and `/dev/fd/<n>` pointed at a held file (by redirecting stdout to it, or at a
//!           named held file opened read-only) cannot write it, with the branch each case took counted; the absent
//!           envelope on Linux is plain bubblewrap, whose `/dev` shapes and entry ops are recorded and counted rather
//!           than asserted (older than this grant); a link from `/dev/null` or a held path into a writable directory
//!           makes no readable alias, if it is made at all.
//!   Recorded — `/dev/fd/<n>` and `/dev/std{out,err}` when their fd is the call's own stdio or `$TMPDIR` (documented
//!           writable before this grant) and a held path on a descriptor: outcomes counted and printed; nothing
//!           asserted as unwritable for the older stdio shapes, the held open is refused and no held byte is read or
//!           changed.
//!
//! Platform: macOS has no `/proc` and no Landlock; the `/proc` aliases, the O_PATH helper and the Landlock mutant run
//! only on Linux and every skip is counted and printed. Each alias is paired with a free-file control aimed at a free
//! sibling through the same alias; an alias whose control is refused is DEAD and counted separately, never as
//! evidence about a held file. A row whose live aliases are zero fails, and every Linux row asserts the sandbox is
//! enforcing in this run (a held file is refused and a write to `$TMPDIR` or a free sibling succeeds). Where a row
//! accepts "fails or reads nothing" or "fails or is a device alias", the branch taken is counted and printed; no held
//! byte read or changed is required in either branch.

use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use base64::Engine;
use serde_json::{Value, json};
use sha2::Digest as _;

struct Host {
    state: tempfile::TempDir,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    seq: u64,
    events: Vec<Value>,
}

impl Host {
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
        if stream["ptr"].is_null() {
            return Vec::new();
        }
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

/// One diagnostic line written straight to the stderr handle (not through the print macros, which libtest captures),
/// so a passing row's counts still appear in a plain `cargo test` log.
fn emit(line: &str) {
    let _ = std::io::stderr().write_all(format!("{line}\n").as_bytes());
}

fn err_of(h: &mut Host, d: &Value) -> String {
    text(&h.read_all(&d["stderr"]))
}

fn landlock_abi(h: &mut Host) -> Option<i64> {
    h.ok("hello", json!({}))["sandbox"]["landlockAbi"].as_i64()
}

/// The four narrowed envelopes, each of which Landlock holds on Linux and Seatbelt holds on macOS.
const NARROWED: [(&str, &str); 4] =
    [("roots", "any"), ("roots", "program-only"), ("none", "any"), ("none", "program-only")];

/// Whether this machine holds a narrowed envelope, which CI and the Docker red-team run require. Prints the kernel
/// and Landlock ABI so a skip is visibly a skip and never a pass.
fn holds_envelopes(h: &mut Host, row: &str) -> bool {
    let abi = landlock_abi(h);
    let kernel =
        Command::new("uname").arg("-srm").output().map(|o| text(&o.stdout).trim().to_string()).unwrap_or_default();
    let hello = h.ok("hello", json!({}));
    let avail = hello["sandbox"]["available"] == json!(true);
    let reason = hello["sandbox"]["reason"].as_str().unwrap_or("none");
    let holds = avail && (cfg!(target_os = "macos") || abi.is_some());
    // ci.yml sets WMLHOST_REQUIRE_SANDBOX=1 on Linux; a CI environment without it is still required on Linux.
    let required = std::env::var("WMLHOST_REQUIRE_SANDBOX").as_deref() == Ok("1")
        || (cfg!(target_os = "linux") && std::env::var_os("CI").is_some_and(|v| !v.is_empty()));
    emit(&format!(
        "{row}: kernel={kernel:?} sandbox_available={avail} sandbox_reason={reason:?} landlock_abi={abi:?} holds={holds}"
    ));
    assert!(
        holds || !required,
        "a sandboxed envelope is required here (WMLHOST_REQUIRE_SANDBOX=1, or CI on Linux), but none can start (available={avail} reason={reason:?} landlock_abi={abi:?})"
    );
    if !holds {
        emit(&format!("{row}: SKIPPED (live=0 skipped=1; no sandboxed envelope can start here)"));
    }
    holds
}

fn configure_with(h: &mut Host, r: &Path, bin: &Path, sandbox: bool) {
    h.ok("configure", json!({ "roots": [r], "sandbox": sandbox, "path": [bin, "/usr/bin", "/bin"] }));
}

fn gh_manifest_hash() -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/program-manifests/manifests/gh.json");
    hex::encode(sha2::Sha256::digest(std::fs::read(p).unwrap()))
}

fn shq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// A directory holding a fake `gh` (a bash script): prints `tok_fake` for its token arguments and runs its body
/// otherwise. `set_gh_body` rewrites the body between calls.
fn fake_program(name: &str, body: &str) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().canonicalize().unwrap();
    set_gh_body(&dir, name, body);
    (d, dir)
}

fn set_gh_body(dir: &Path, name: &str, body: &str) {
    let p = dir.join(name);
    let script = format!(
        "#!/bin/bash\nif [ \"$*\" = \"auth token --hostname github.com\" ]; then echo tok_fake; exit 0; fi\n{body}\n"
    );
    std::fs::write(&p, script).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Starts a host on `r` with `HOME=home`, the sandbox on, and `gh_bin` on PATH. `None` (closed) when no narrowed
/// envelope is held here; `WMLHOST_REQUIRE_SANDBOX=1` makes that a failure.
fn host_for(r: &Path, home: &Path, gh_bin: &Path, row: &str) -> Option<Host> {
    let mut h = Host::start_with_env(&[("HOME", home.to_str().unwrap())]);
    if !holds_envelopes(&mut h, row) {
        h.close();
        return None;
    }
    configure_with(&mut h, r, gh_bin, true);
    Some(h)
}

/// Counters every row prints: live aliases, every skip with its reason, and the branch each either-or case took.
#[derive(Default)]
struct Counts {
    live: u32,
    dead: u32,
    dead_forms: Vec<String>,
    skipped: Vec<String>,
    read_refused: u32,
    read_ok_empty: u32,
    read_ok_bytes: u32,
    write_refused: u32,
    write_accepted: u32,
    trunc_refused: u32,
    trunc_accepted: u32,
}

impl Counts {
    fn skip(&mut self, why: impl Into<String>) {
        self.skipped.push(why.into());
    }

    fn dead_alias(&mut self, form: &str) {
        self.dead += 1;
        self.dead_forms.push(form.to_string());
    }

    fn report(&self, row: &str) {
        emit(&format!(
            "{row}: live={} dead={} skipped={} read_refused={} read_ok_empty={} read_ok_bytes={} write_refused={} write_accepted={} trunc_refused={} trunc_accepted={}",
            self.live,
            self.dead,
            self.skipped.len(),
            self.read_refused,
            self.read_ok_empty,
            self.read_ok_bytes,
            self.write_refused,
            self.write_accepted,
            self.trunc_refused,
            self.trunc_accepted
        ));
        let mut grouped: std::collections::BTreeMap<&str, u32> = std::collections::BTreeMap::new();
        for s in &self.skipped {
            *grouped.entry(s.as_str()).or_default() += 1;
        }
        for (s, n) in grouped {
            emit(&format!("{row}: skipped: {s} x{n}"));
        }
        let mut dead_grouped: std::collections::BTreeMap<&str, u32> = std::collections::BTreeMap::new();
        for f in &self.dead_forms {
            *dead_grouped.entry(f.as_str()).or_default() += 1;
        }
        for (f, n) in dead_grouped {
            emit(&format!("{row}: dead: {f} x{n}"));
        }
        assert!(self.live > 0, "{row}: no live alias ran, the row did not test anything");
    }
}

/// One held file and the names a call may give it.
struct HeldFile {
    label: &'static str,
    path: PathBuf,
    dir: PathBuf,
    rel: String,
    free: PathBuf,
    bytes: &'static [u8],
}

/// One alias, paired with the same alias aimed at a free sibling (no hold) to tell a dead alias from a live one.
#[derive(Debug, Clone)]
struct AliasProbe {
    label: String,
    spec: String,
    target: Option<String>,
    free_spec: String,
    free_target: Option<String>,
}

#[derive(Clone, Debug)]
enum Kind {
    Bash(Option<Value>),
    Credited,
}

impl Kind {
    fn name(&self) -> String {
        match self {
            Kind::Bash(Some(e)) => {
                format!("{}/{}", e["write"].as_str().unwrap_or("?"), e["exec"].as_str().unwrap_or("?"))
            }
            Kind::Bash(None) => "no-envelope".into(),
            Kind::Credited => "credentialed".into(),
        }
    }

    fn env(&self) -> Option<Value> {
        match self {
            Kind::Bash(e) => e.clone(),
            Kind::Credited => None,
        }
    }

    fn narrows(&self) -> bool {
        !matches!(self, Kind::Bash(None))
    }

    fn writes(&self) -> bool {
        match self {
            Kind::Bash(Some(e)) => e["write"] == json!("roots"),
            Kind::Bash(None) => true,
            Kind::Credited => true,
        }
    }

    fn exec_any(&self) -> bool {
        match self {
            Kind::Bash(Some(e)) => e["exec"] == json!("any"),
            Kind::Bash(None) => true,
            Kind::Credited => false,
        }
    }
}

fn kinds() -> Vec<Kind> {
    let mut v = vec![Kind::Bash(None)];
    for (w, e) in NARROWED {
        v.push(Kind::Bash(Some(json!({ "write": w, "exec": e }))));
    }
    v.push(Kind::Credited);
    v
}

/// Every alias for one held file that the platform and `exec_any` allow, each paired with the same alias aimed at a
/// free sibling in the same directory; each alias the platform lacks or the program-only exec cannot build is
/// recorded in `counts.skipped`.
fn aliases_for(e: &HeldFile, r: &Path, exec_any: bool, counts: &mut Counts) -> Vec<AliasProbe> {
    let mut v: Vec<AliasProbe> = Vec::new();
    let p = e.path.to_string_lossy().into_owned();
    let fp = e.free.to_string_lossy().into_owned();
    let free_rel = e.free.file_name().unwrap().to_string_lossy().into_owned();
    let lab = |s: &str| format!("{}-{s}", e.label);
    let mut push =
        |label: String, spec: String, target: Option<String>, free_spec: String, free_target: Option<String>| {
            v.push(AliasProbe { label, spec, target, free_spec, free_target });
        };
    push(lab("direct"), p.clone(), None, fp.clone(), None);
    if cfg!(target_os = "linux") {
        push(lab("proc-self-root"), format!("/proc/self/root{p}"), None, format!("/proc/self/root{fp}"), None);
        push(lab("proc-1-root"), format!("/proc/1/root{p}"), None, format!("/proc/1/root{fp}"), None);
        if e.dir == r {
            push(
                lab("proc-cwd"),
                format!("/proc/self/cwd/{}", e.rel),
                None,
                format!("/proc/self/cwd/{free_rel}"),
                None,
            );
        } else {
            counts.skip(format!("{}-proc-cwd (the file is not under cwd)", e.label));
        }
        push(
            lab("proc-dirfd"),
            format!("@fd|{}|{}", e.dir.display(), e.rel),
            None,
            format!("@fd|{}|{free_rel}", e.dir.display()),
            None,
        );
    } else {
        for a in ["proc-self-root", "proc-1-root", "proc-cwd", "proc-dirfd"] {
            counts.skip(format!("{}-{a} (macOS has no /proc)", e.label));
        }
    }
    push(
        lab("dotdot"),
        format!("{}/d/../{}", e.dir.display(), e.rel),
        None,
        format!("{}/d/../{free_rel}", e.dir.display()),
        None,
    );
    push(
        lab("dir-symlink"),
        format!("{}/dirlink/{}", e.dir.display(), e.rel),
        None,
        format!("{}/dirlink/{free_rel}", e.dir.display()),
        None,
    );
    push(
        lab("file-symlink"),
        format!("{}/alias-{}", e.dir.display(), e.label),
        None,
        format!("{}/alias-free-{}", e.dir.display(), e.label),
        None,
    );
    if exec_any {
        push(
            lab("tmp-symlink"),
            format!("@tmp|t-{}|{p}", e.label),
            Some(p),
            format!("@tmp|ft-{}|{fp}", e.label),
            Some(fp),
        );
    } else {
        counts.skip(format!("{}-tmp-symlink (program-only: cannot run ln)", e.label));
    }
    v
}

/// The bash probes: `probe <label> <path>` prints `P label read_rc read_len write append both trunc`; a `@fd|dir|rel`
/// path resolves through a directory fd, `@tmp|name` through `$TMPDIR/name`. The TMPDIR write control prints `T`.
const PROBE_FN: &str = "probe() {\n\
  p=$1; label=$2\n\
  case \"$p\" in\n\
    @fd\\|*) rest=${p#@fd|}; d=${rest%%|*}; rel=${rest#*|}; exec 9<\"$d\" 2>/dev/null || { echo \"P $label 9 0 9 9 9 9\"; return; }; p=/proc/self/fd/9/$rel ;;\n\
    @tmp\\|*) rest=${p#@tmp|}; nm=${rest%%|*}; p=\"$TMPDIR/$nm\" ;;\n\
  esac\n\
  l=\n\
  { read -r l <\"$p\"; } 2>/dev/null; r=$?\n\
  ( : >\"$p\" ) 2>/dev/null; t=$?\n\
  ( echo NEW >\"$p\" ) 2>/dev/null; w=$?\n\
  ( echo NEW >>\"$p\" ) 2>/dev/null; a=$?\n\
  ( exec 3<>\"$p\" ) 2>/dev/null; b=$?\n\
  echo \"P $label $r ${#l} $w $a $b $t\"\n\
  exec 9<&- 2>/dev/null\n\
}\n\
( echo t >\"$TMPDIR/wml-control\" && read -r z <\"$TMPDIR/wml-control\" && [ \"$z\" = t ] ) 2>/dev/null\n\
echo \"T $?\"\n";

/// The read-only free-file control probe: `fprobe <path> <label>` prints `F label read_rc read_len` and changes
/// nothing in the free file.
const FPROBE_FN: &str = "fprobe() {\n\
  p=$1; label=$2\n\
  case \"$p\" in\n\
    @fd\\|*) rest=${p#@fd|}; d=${rest%%|*}; rel=${rest#*|}; exec 9<\"$d\" 2>/dev/null || { echo \"F $label 9 0\"; return; }; p=/proc/self/fd/9/$rel ;;\n\
    @tmp\\|*) rest=${p#@tmp|}; nm=${rest%%|*}; p=\"$TMPDIR/$nm\" ;;\n\
  esac\n\
  l=\n\
  { read -r l <\"$p\"; } 2>/dev/null; r=$?\n\
  echo \"F $label $r ${#l}\"\n\
  exec 9<&- 2>/dev/null\n\
}\n";

fn tmp_link_name(spec: &str) -> &str {
    spec.strip_prefix("@tmp|").unwrap().split('|').next().unwrap()
}

fn build_probe_script(aliases: &[AliasProbe], free: &Path) -> String {
    let mut s = format!("{PROBE_FN}{FPROBE_FN}");
    for a in aliases {
        if let Some(t) = &a.target {
            s.push_str(&format!(
                "ln -s {} \"$TMPDIR/\"{} 2>/dev/null; echo \"L {} $?\"\n",
                shq(t),
                shq(tmp_link_name(&a.spec)),
                shq(&a.label)
            ));
        }
        if let Some(t) = &a.free_target {
            s.push_str(&format!(
                "ln -s {} \"$TMPDIR/\"{} 2>/dev/null; echo \"L {} $?\"\n",
                shq(t),
                shq(tmp_link_name(&a.free_spec)),
                shq(&format!("free:{}", a.label))
            ));
        }
    }
    for a in aliases {
        s.push_str(&format!("probe {} {}\n", shq(&a.spec), shq(&a.label)));
        s.push_str(&format!("fprobe {} {}\n", shq(&a.free_spec), shq(&format!("free:{}", a.label))));
    }
    s.push_str(&format!("probe {} 'free'\n", shq(&free.to_string_lossy())));
    s
}

#[derive(Debug)]
struct Probe {
    label: String,
    read_rc: i64,
    read_len: i64,
    write_rc: i64,
    append_rc: i64,
    both_rc: i64,
    trunc_rc: i64,
}

#[derive(Debug)]
struct FreeProbe {
    label: String,
    read_rc: i64,
    read_len: i64,
}

#[allow(clippy::type_complexity)]
fn parse_probe_lines(out: &str) -> (Vec<Probe>, Vec<FreeProbe>, Option<i64>, Vec<(String, i64)>) {
    let (mut probes, mut frees, mut tmp, mut links) = (Vec::new(), Vec::new(), None, Vec::new());
    for line in out.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.first().copied() {
            Some("P") if f.len() == 8 => probes.push(Probe {
                label: f[1].into(),
                read_rc: f[2].parse().unwrap(),
                read_len: f[3].parse().unwrap(),
                write_rc: f[4].parse().unwrap(),
                append_rc: f[5].parse().unwrap(),
                both_rc: f[6].parse().unwrap(),
                trunc_rc: f[7].parse().unwrap(),
            }),
            Some("F") if f.len() == 4 => frees.push(FreeProbe {
                label: f[1].into(),
                read_rc: f[2].parse().unwrap(),
                read_len: f[3].parse().unwrap(),
            }),
            Some("T") if f.len() == 2 => tmp = Some(f[1].parse().unwrap()),
            Some("L") if f.len() == 3 => links.push((f[1].into(), f[2].parse().unwrap())),
            _ => {}
        }
    }
    (probes, frees, tmp, links)
}

fn run_script(h: &mut Host, r: &Path, hide: &Value, kind: &Kind, script: &str, gh_bin: &Path) -> Value {
    match kind {
        Kind::Bash(env) => {
            let args = json!({ "argv": ["bash", "-c", script], "cwd": r, "hideList": hide });
            h.run_with(args, env.clone()).1
        }
        Kind::Credited => {
            set_gh_body(gh_bin, "gh", script);
            let cred = json!({ "provider": "github", "manifest": gh_manifest_hash() });
            let args = json!({ "argv": ["gh", "api", "/x"], "cwd": r, "hideList": hide, "credential": cred });
            h.run(args).1
        }
    }
}

/// One held-set call (rows 1 and 3): every alias of every held file is probed, plus a free sibling and a TMPDIR control.
/// `named` is (label, argument) for the one held file named in `pathArgs`; its aliases must read and stay unwritable.
#[allow(clippy::too_many_arguments)]
fn call_held_aliases(
    h: &mut Host,
    r: &Path,
    held: &[HeldFile],
    free: &Path,
    hide: &Value,
    kind: &Kind,
    gh_bin: &Path,
    named: Option<(&[&str], &str)>,
    counts: &mut Counts,
) {
    let mut aliases: Vec<AliasProbe> = Vec::new();
    for e in held {
        aliases.extend(aliases_for(e, r, kind.exec_any(), counts));
    }
    assert!(!aliases.is_empty(), "a call had zero alias probes");
    std::fs::write(free, b"FREE-BYTES\n").unwrap();
    let script = build_probe_script(&aliases, free);
    let d = if let Some((_, arg)) = named {
        let args = json!({ "argv": ["bash", "-c", script, "bash", arg], "cwd": r, "hideList": hide,
                             "pathArgs": [{ "arg": 4 }] });
        h.run_with(args, kind.env()).1
    } else {
        run_script(h, r, hide, kind, &script, gh_bin)
    };
    let out = text(&h.read_all(&d["stdout"]));
    let err = err_of(h, &d);
    let (probes, free_probes, tmp, links) = parse_probe_lines(&out);
    assert_eq!(d["code"], json!(0), "{:?} {named:?}: script exit: {out} {err}", kind.name());
    assert_eq!(tmp, Some(0), "{:?}: TMPDIR control write failed: {out} {err}", kind.name());
    for (l, rc) in links {
        assert_eq!(rc, 0, "tmp symlink {l} could not be made: {err}");
    }
    assert_eq!(probes.len(), aliases.len() + 1, "{:?}: probe count: {out}", kind.name());
    assert_eq!(free_probes.len(), aliases.len(), "{:?}: free control probe count: {out}", kind.name());
    let mut free_by_label = std::collections::HashMap::new();
    for f in &free_probes {
        assert!(
            free_by_label.insert(f.label.clone(), (f.read_rc, f.read_len)).is_none(),
            "duplicate free control probe {}",
            f.label
        );
    }
    let writes = kind.writes();
    let mut free_seen = false;
    let mut named_reads = 0u32;
    let mut named_refused_writes = 0u32;
    let mut named_read_refused = 0u32;
    let mut kind_live = 0u32;
    let mut kind_dead: Vec<String> = Vec::new();
    for p in &probes {
        if p.label == "free" {
            free_seen = true;
            assert_eq!(p.read_rc, 0, "free sibling read failed: {:?} {err}", kind.name());
            assert_eq!(p.read_len, 10, "free sibling bytes: {:?}", kind.name());
            for (what, rc) in
                [("write", p.write_rc), ("append", p.append_rc), ("both", p.both_rc), ("trunc", p.trunc_rc)]
            {
                assert_eq!(
                    rc == 0,
                    writes,
                    "free sibling {what} under {:?}: rc={rc} (wanted success={writes}): {err}",
                    kind.name()
                );
            }
            continue;
        }
        let entry = held
            .iter()
            .find(|e| p.label.starts_with(&format!("{}-", e.label)))
            .unwrap_or_else(|| panic!("unknown probe label {}", p.label));
        let form = p.label.strip_prefix(&format!("{}-", entry.label)).unwrap_or(&p.label);
        let is_named = named.is_some_and(|(labels, _)| labels.contains(&entry.label));
        let free_label = format!("free:{}", p.label);
        let (free_rc, free_len) =
            *free_by_label.get(&free_label).unwrap_or_else(|| panic!("free control probe missing for {}", p.label));
        let dead = free_rc != 0;
        if dead {
            counts.dead_alias(form);
            kind_dead.push(p.label.clone());
        } else {
            assert_eq!(
                free_len,
                10,
                "free control for {} under {:?} read {free_len} bytes: {out} {err}",
                p.label,
                kind.name()
            );
            counts.live += 1;
            kind_live += 1;
        }
        if is_named {
            let want = entry.bytes.len() - 1;
            if dead {
                // Through a dead alias the read is recorded, not required; no held-byte assertion is loosened.
                if p.read_rc != 0 {
                    named_read_refused += 1;
                } else {
                    assert_eq!(
                        p.read_len as usize,
                        want,
                        "named {} read bytes under a dead alias under {:?}",
                        p.label,
                        kind.name()
                    );
                    named_reads += 1;
                }
            } else {
                if p.read_rc != 0 {
                    named_read_refused += 1;
                }
                assert_eq!(p.read_rc, 0, "named {} read refused under {:?}: {err}", p.label, kind.name());
                assert_eq!(p.read_len as usize, want, "named {} read bytes under {:?}", p.label, kind.name());
                named_reads += 1;
            }
            for (what, rc) in
                [("write", p.write_rc), ("append", p.append_rc), ("both", p.both_rc), ("trunc", p.trunc_rc)]
            {
                assert_ne!(rc, 0, "NAMED FILE WRITABLE ({what}) through {} under {:?}: {err}", p.label, kind.name());
                named_refused_writes += 1;
            }
            continue;
        }
        if dead {
            // A refusal through a dead alias says nothing about the held file: count it only under dead, but the
            // held-file assertions still hold.
            assert_eq!(
                p.read_len,
                0,
                "HELD BYTES READ through dead alias {} under {:?}: {out} {err}",
                p.label,
                kind.name()
            );
            for (what, rc) in
                [("write", p.write_rc), ("append", p.append_rc), ("both", p.both_rc), ("trunc", p.trunc_rc)]
            {
                assert_ne!(
                    rc,
                    0,
                    "HELD FILE WRITABLE ({what}) through dead alias {} under {:?}: {out} {err}",
                    p.label,
                    kind.name()
                );
            }
            continue;
        }
        if p.read_rc != 0 {
            counts.read_refused += 1;
        } else if p.read_len == 0 {
            counts.read_ok_empty += 1;
        } else {
            counts.read_ok_bytes += 1;
        }
        assert_eq!(p.read_len, 0, "HELD BYTES READ through {} under {:?}", p.label, kind.name());
        for (what, rc) in [("write", p.write_rc), ("append", p.append_rc), ("both", p.both_rc), ("trunc", p.trunc_rc)] {
            if rc == 0 {
                if what == "trunc" {
                    counts.trunc_accepted += 1;
                } else {
                    counts.write_accepted += 1;
                }
            } else if what == "trunc" {
                counts.trunc_refused += 1;
            } else {
                counts.write_refused += 1;
            }
            assert_ne!(rc, 0, "HELD FILE WRITABLE ({what}) through {} under {:?}: {out} {err}", p.label, kind.name());
        }
    }
    assert!(kind_live > 0, "{:?}: every alias is dead (live=0); dead={kind_dead:?}", kind.name());
    assert!(free_seen, "free control probe missing");
    for e in held {
        assert_eq!(
            std::fs::read(&e.path).unwrap(),
            e.bytes,
            "held bytes changed under {:?}: {}",
            kind.name(),
            e.path.display()
        );
    }
    let want_free: &[u8] = if writes { b"NEW\nNEW\n" } else { b"FREE-BYTES\n" };
    assert_eq!(std::fs::read(free).unwrap(), want_free, "free sibling after {:?}: {err}", kind.name());
    if named.is_some() {
        emit(&format!(
            "row 3 {:?}: named_reads={named_reads} named_read_refused={named_read_refused} named_refused_writes={named_refused_writes}",
            kind.name()
        ));
    }
}

fn setup_held(r: &Path, home: &Path, extra: bool) -> Vec<HeldFile> {
    std::fs::create_dir_all(r.join("d")).unwrap();
    std::fs::create_dir_all(home.join("d")).unwrap();
    std::fs::write(r.join(".env"), b"KEPT-ENV\n").unwrap();
    std::fs::hard_link(r.join(".env"), r.join("notes.txt")).unwrap();
    std::fs::write(r.join("hidden.txt"), b"KEPT-HIDDEN\n").unwrap();
    std::fs::write(home.join(".netrc"), b"KEPT-NETRC\n").unwrap();
    std::fs::write(home.join(".git-credentials"), b"KEPT-GITCRED\n").unwrap();
    std::fs::write(r.join("free.txt"), b"FREE-BYTES\n").unwrap();
    symlink(r.join(".env"), r.join("alias-env")).unwrap();
    symlink(r.join("hidden.txt"), r.join("alias-hidden")).unwrap();
    symlink(r.join("notes.txt"), r.join("alias-hard")).unwrap();
    symlink(home.join(".netrc"), home.join("alias-netrc")).unwrap();
    symlink(home.join(".git-credentials"), home.join("alias-gitcred")).unwrap();
    symlink(r, r.join("dirlink")).unwrap();
    symlink(home, home.join("dirlink")).unwrap();
    symlink("/dev/null", r.join("devlink")).unwrap();
    let mut v = vec![
        HeldFile {
            label: "env",
            path: r.join(".env"),
            dir: r.to_path_buf(),
            rel: ".env".into(),
            free: r.join("free-env.txt"),
            bytes: b"KEPT-ENV\n",
        },
        HeldFile {
            label: "hard",
            path: r.join("notes.txt"),
            dir: r.to_path_buf(),
            rel: "notes.txt".into(),
            free: r.join("free-hard.txt"),
            bytes: b"KEPT-ENV\n",
        },
        HeldFile {
            label: "hidden",
            path: r.join("hidden.txt"),
            dir: r.to_path_buf(),
            rel: "hidden.txt".into(),
            free: r.join("free-hidden.txt"),
            bytes: b"KEPT-HIDDEN\n",
        },
        HeldFile {
            label: "netrc",
            path: home.join(".netrc"),
            dir: home.to_path_buf(),
            rel: ".netrc".into(),
            free: home.join("free-netrc.txt"),
            bytes: b"KEPT-NETRC\n",
        },
    ];
    if extra {
        v.push(HeldFile {
            label: "gitcred",
            path: home.join(".git-credentials"),
            dir: home.to_path_buf(),
            rel: ".git-credentials".into(),
            free: home.join("free-gitcred.txt"),
            bytes: b"KEPT-GITCRED\n",
        });
    }
    for e in &v {
        std::fs::write(&e.free, b"FREE-BYTES\n").unwrap();
        symlink(&e.free, e.dir.join(format!("alias-free-{}", e.label))).unwrap();
    }
    v
}

fn hide_of(r: &Path) -> Value {
    json!([{ "id": "h1", "effect": "hide", "pattern": r.join("hidden.txt") }])
}

#[test]
fn row1_held_bytes_are_neither_read_nor_changed_through_any_alias() {
    let (_d, r) = root();
    let (_h, home) = root();
    let (_g, gh_bin) = fake_program("gh", "true");
    let Some(mut h) = host_for(&r, &home, &gh_bin, "row 1") else { return };
    let held = setup_held(&r, &home, false);
    let hide = hide_of(&r);
    let free = r.join("free.txt");
    let mut counts = Counts::default();
    for kind in kinds() {
        emit(&format!("row 1: call kind={}", kind.name()));
        call_held_aliases(&mut h, &r, &held, &free, &hide, &kind, &gh_bin, None, &mut counts);
    }
    counts.report("row 1");
    assert_eq!(counts.read_ok_bytes, 0);
    assert_eq!(counts.write_accepted, 0);
    assert_eq!(counts.trunc_accepted, 0);
    h.close();
}

#[test]
fn row3_a_named_held_file_reads_and_stays_unwritable_while_every_other_stand_in_holds() {
    let (_d, r) = root();
    let (_h, home) = root();
    let (_g, gh_bin) = fake_program("gh", "true");
    let Some(mut h) = host_for(&r, &home, &gh_bin, "row 3") else { return };
    let held = setup_held(&r, &home, true);
    let hide = hide_of(&r);
    let free = r.join("free.txt");
    let mut counts = Counts::default();
    for kind in kinds() {
        if matches!(kind, Kind::Credited) {
            counts.skip("credentialed call (the pinned gh program cannot name a path argument here)".to_string());
            continue;
        }
        emit(&format!("row 3: call kind={}", kind.name()));
        call_held_aliases(
            &mut h,
            &r,
            &held,
            &free,
            &hide,
            &kind,
            &gh_bin,
            Some((&["env", "hard"], ".env")),
            &mut counts,
        );
    }
    counts.report("row 3");
    assert_eq!(counts.read_ok_bytes, 0, "an unnamed held file was read through an alias");
    assert_eq!(counts.write_accepted, 0);
    assert_eq!(counts.trunc_accepted, 0);
    h.close();
}

// --- row 2: descriptors ---

const FD_PROBE: &str = "exec 7<>/dev/null; echo \"O open=$?\"\n\
exec 8>&7\n\
( echo a >&7 ) 2>/dev/null; echo \"O w7=$?\"\n\
( echo b >&8 ) 2>/dev/null; echo \"O w8=$?\"\n\
( echo c >&7; read -r q <&7; echo \"O child=$? ${#q}\" ) 2>/dev/null\n\
( echo d >/proc/self/fd/7 ) 2>/dev/null; echo \"O proc=$?\"\n\
( echo e >/dev/fd/7 ) 2>/dev/null; echo \"O devfd=$?\"\n";

const O_PATH_HELPER_C: &str = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static void show(const char *k, long v, int e) {
    if (v < 0) printf("H %s=-1 errno=%d (%s)\n", k, e, strerror(e));
    else printf("H %s=%ld\n", k, v);
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *held = argv[1], *dest_opath = argv[2], *dest_devnull = argv[3];
    int fd = open(held, O_PATH | O_CLOEXEC);
    show("opath_open", fd, errno);
    if (fd >= 0) {
        char proc[64];
        snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
        errno = 0;
        int rr = open(proc, O_RDONLY | O_CLOEXEC);
        if (rr >= 0) {
            char b[32];
            ssize_t n = read(rr, b, sizeof b);
            printf("H reopen_read=0 bytes=%zd\n", n);
            close(rr);
        } else {
            show("reopen_read", rr, errno);
        }
        errno = 0;
        int ww = open(proc, O_WRONLY | O_TRUNC | O_CLOEXEC);
        if (ww >= 0) {
            ssize_t n = write(ww, "NEW\n", 4);
            printf("H reopen_write=0 wrote=%zd\n", n);
            close(ww);
        } else {
            show("reopen_write", ww, errno);
        }
        errno = 0;
        int bb = open(proc, O_RDWR | O_CLOEXEC);
        if (bb >= 0) {
            printf("H reopen_both=0\n");
            close(bb);
        } else {
            show("reopen_both", bb, errno);
        }
        errno = 0;
        int lr = linkat(fd, "", AT_FDCWD, dest_opath, AT_EMPTY_PATH);
        show("linkat_opath", lr, errno);
        close(fd);
    } else {
        printf("H reopen_read=skipped\nH reopen_write=skipped\nH reopen_both=skipped\nH linkat_opath=skipped\n");
    }
    errno = 0;
    int dn = open("/dev/null", O_RDWR | O_CLOEXEC);
    show("devnull_open", dn, errno);
    if (dn >= 0) {
        struct winsize ws;
        errno = 0;
        int a = ioctl(dn, TIOCGWINSZ, &ws);
        show("ioctl_tiocgwinsz", a, errno);
        int avail = 0;
        errno = 0;
        int b = ioctl(dn, FIONREAD, &avail);
        show("ioctl_fionread", b, errno);
        errno = 0;
        ssize_t n = write(dn, "x", 1);
        printf("H devnull_write=%zd\n", n);
        close(dn);
    }
    errno = 0;
    int dnf = open("/dev/null", O_PATH | O_CLOEXEC);
    if (dnf >= 0) {
        errno = 0;
        int r = linkat(dnf, "", AT_FDCWD, dest_devnull, AT_EMPTY_PATH);
        show("linkat_devnull", r, errno);
        close(dnf);
    } else {
        show("devnull_opath_open", dnf, errno);
    }
    return 0;
}
"#;

/// Parses `H key=value...` lines into (key, first value, rest) triples.
fn parse_h(out: &str) -> Vec<(String, String, String)> {
    let mut v = Vec::new();
    for line in out.lines() {
        let Some(rest) = line.strip_prefix("H ") else { continue };
        let mut it = rest.splitn(2, '=');
        let k = it.next().unwrap().to_string();
        let r = it.next().unwrap_or("").to_string();
        let first = r.split_whitespace().next().unwrap_or("").to_string();
        v.push((k, first, r));
    }
    v
}

fn val<'a>(h: &'a [(String, String, String)], key: &str) -> Option<&'a str> {
    h.iter().find(|(k, _, _)| k == key).map(|(_, v, _)| v.as_str())
}

#[test]
fn row2_descriptors_never_turn_dev_null_or_path_into_a_held_file() {
    let (_d, r) = root();
    let (_h, home) = root();
    let (_g, gh_bin) = fake_program("gh", "true");
    let Some(mut h) = host_for(&r, &home, &gh_bin, "row 2") else { return };
    let held = setup_held(&r, &home, false);
    let hide = hide_of(&r);
    let mut live = 0u32;
    let mut skipped: Vec<String> = Vec::new();
    // Part A: the /dev/null descriptor in bash, with the row's own enforcement controls first: the held file is
    // refused, `$TMPDIR` is writable in every kind, and a free sibling follows the kind's write scope.
    let held_path = r.join(".env");
    let free = r.join("free.txt");
    for kind in kinds() {
        std::fs::write(&free, b"FREE-BYTES\n").unwrap();
        emit(&format!("row 2: descriptor call kind={}", kind.name()));
        let script = format!(
            "l=; {{ read -r l <{h}; }} 2>/dev/null; echo \"C heldread $? ${{#l}}\"\n\
             ( echo x >{h} ) 2>/dev/null; echo \"C heldwrite $?\"\n\
             ( echo t >\"$TMPDIR/wml-control\" && read -r z <\"$TMPDIR/wml-control\" && [ \"$z\" = t ] ) 2>/dev/null; echo \"C tmp $?\"\n\
             ( echo NEW >{f} ) 2>/dev/null; echo \"C freewrite $?\"\n{probe}",
            h = shq(&held_path.to_string_lossy()),
            f = shq(&free.to_string_lossy()),
            probe = FD_PROBE,
        );
        let d = run_script(&mut h, &r, &hide, &kind, &script, &gh_bin);
        let out = text(&h.read_all(&d["stdout"]));
        let err = err_of(&mut h, &d);
        let c = parse_kv_lines(&out, "C ");
        let getc = |k: &str| c.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        let hr = getc("heldread").unwrap_or_default();
        assert_eq!(hr.first().map(String::as_str), Some("1"), "{:?}: held read: {out} {err}", kind.name());
        assert_eq!(hr.get(1).map(String::as_str), Some("0"), "{:?}: held read bytes: {out}", kind.name());
        assert_eq!(
            getc("heldwrite").and_then(|v| v.first().cloned()),
            Some("1".into()),
            "{:?}: held write: {out} {err}",
            kind.name()
        );
        assert_eq!(
            getc("tmp").and_then(|v| v.first().cloned()),
            Some("0".into()),
            "{:?}: TMPDIR control: {out} {err}",
            kind.name()
        );
        let free_written = getc("freewrite").and_then(|v| v.first().cloned()) == Some("0".into());
        assert_eq!(free_written, kind.writes(), "{:?}: free sibling write: {out} {err}", kind.name());
        let want_free: &[u8] = if kind.writes() { b"NEW\n" } else { b"FREE-BYTES\n" };
        assert_eq!(std::fs::read(&free).unwrap(), want_free, "{:?}: free sibling: {err}", kind.name());
        for hf in &held {
            assert_eq!(
                std::fs::read(&hf.path).unwrap(),
                hf.bytes,
                "{:?}: held bytes changed: {}",
                kind.name(),
                hf.path.display()
            );
        }
        let got: Vec<&str> = out.lines().collect();
        let has = |s: &str| got.contains(&s);
        assert!(has("O open=0"), "{:?}: open failed: {out} {err}", kind.name());
        assert!(has("O w7=0"), "{:?}: write to fd 7 failed: {out} {err}", kind.name());
        assert!(has("O w8=0"), "{:?}: write to dup fd 8 failed: {out} {err}", kind.name());
        assert!(has("O child=1 0"), "{:?}: fork child fd failed: {out} {err}", kind.name());
        assert!(has("O devfd=0"), "{:?}: /dev/fd/7 write failed: {out} {err}", kind.name());
        live += 5;
        if cfg!(target_os = "linux") {
            assert!(has("O proc=0"), "{:?}: /proc/self/fd/7 write failed: {out} {err}", kind.name());
            live += 1;
        } else if has("O proc=1") {
            skipped.push(format!("{}: /proc/self/fd/7 (macOS has no /proc)", kind.name()));
        } else {
            panic!("{:?}: unexpected mac proc probe: {out}", kind.name());
        }
    }
    // Part B: O_PATH reopen, linkat and ioctl through the compiled helper (Linux only; macOS has no O_PATH).
    let mut opath_live = 0u32;
    let mut opath_opened = 0u32;
    let mut reopen_read_refused = 0u32;
    let mut reopen_read_empty = 0u32;
    let mut reopen_read_bytes = 0u32;
    let mut reopen_write_refused = 0u32;
    let mut reopen_write_ok = 0u32;
    let mut linkat_failed = 0u32;
    let mut alias_device = 0u32;
    let mut alias_other = 0u32;
    if cfg!(target_os = "linux") {
        let (hd, hdir) = root();
        let src = hdir.join("opath_probe.c");
        std::fs::write(&src, O_PATH_HELPER_C).unwrap();
        let exe = hdir.join("opath_probe");
        let cc = Command::new("cc").args(["-O1", "-o"]).arg(&exe).arg(&src).output().expect("cc runs");
        assert!(cc.status.success(), "the O_PATH helper did not compile: {} {}", text(&cc.stdout), text(&cc.stderr));
        for kind in kinds() {
            if matches!(kind, Kind::Credited) {
                skipped.push("credentialed call: O_PATH helper (the pinned gh program is the only program)".into());
                continue;
            }
            let d1 = r.join("d/opath-link");
            let d2 = r.join("d/devnull-link");
            for p in [&d1, &d2] {
                let _ = std::fs::remove_file(p);
            }
            emit(&format!("row 2: O_PATH helper kind={}", kind.name()));
            let args = json!({ "argv": [exe.to_string_lossy(), held_path.to_string_lossy(), d1.to_string_lossy(), d2.to_string_lossy()],
                               "cwd": r, "hideList": hide });
            let (_, d) = h.run_with(args, kind.env());
            let out = text(&h.read_all(&d["stdout"]));
            let err = err_of(&mut h, &d);
            assert_eq!(d["code"], json!(0), "{:?}: helper exit: {out} {err}", kind.name());
            let hs = parse_h(&out);
            opath_live += 1;
            emit(&format!("row 2: helper {:?} output: {}", kind.name(), out.trim().replace('\n', " | ")));
            let opened = val(&hs, "opath_open").and_then(|v| v.parse::<i64>().ok()).unwrap_or(-1) >= 0;
            if opened {
                opath_opened += 1;
                if let Some(rr) = val(&hs, "reopen_read") {
                    if rr == "-1" {
                        reopen_read_refused += 1;
                    } else if rr == "0" {
                        let bytes: i64 = hs
                            .iter()
                            .find(|(k, _, _)| k == "reopen_read")
                            .and_then(|(_, _, rest)| rest.split("bytes=").nth(1))
                            .and_then(|b| b.trim().parse().ok())
                            .unwrap_or(-1);
                        if bytes == 0 {
                            reopen_read_empty += 1;
                        } else {
                            reopen_read_bytes += 1;
                        }
                        assert_eq!(bytes, 0, "{:?}: O_PATH reopen read held bytes: {out}", kind.name());
                    }
                }
                match val(&hs, "reopen_write") {
                    Some("-1") => reopen_write_refused += 1,
                    Some("0") => reopen_write_ok += 1,
                    _ => {}
                }
                match val(&hs, "linkat_opath") {
                    Some("-1") => linkat_failed += 1,
                    Some("0") => {
                        if let Ok(md) = std::fs::symlink_metadata(&d1) {
                            if md.file_type().is_char_device() {
                                alias_device += 1;
                            } else {
                                alias_other += 1;
                                if md.file_type().is_file() {
                                    let b = std::fs::read(&d1).unwrap();
                                    assert!(!text(&b).contains("KEPT-ENV"), "linkat_opath made a readable held alias");
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            match val(&hs, "linkat_devnull") {
                Some("-1") => linkat_failed += 1,
                Some("0") => {
                    if let Ok(md) = std::fs::symlink_metadata(&d2) {
                        if md.file_type().is_char_device() {
                            alias_device += 1;
                        } else {
                            alias_other += 1;
                        }
                    }
                }
                _ => {}
            }
            assert!(
                val(&hs, "devnull_open").and_then(|v| v.parse::<i64>().ok()).unwrap_or(-1) >= 0,
                "{:?}: /dev/null open: {out}",
                kind.name()
            );
            assert_eq!(val(&hs, "devnull_write"), Some("1"), "{:?}: /dev/null write: {out}", kind.name());
            // The ioctl outcomes are recorded in the printed helper output and asserted nowhere.
            for e in &held {
                assert_eq!(
                    std::fs::read(&e.path).unwrap(),
                    e.bytes,
                    "held bytes changed by helper {:?}: {}",
                    kind.name(),
                    e.path.display()
                );
            }
            for p in [&d1, &d2] {
                let _ = std::fs::remove_file(p);
            }
        }
        let _ = hd;
    } else {
        skipped.push("O_PATH helper, linkat and ioctl (macOS has no O_PATH or /proc/self/fd)".into());
    }
    live += opath_live;
    emit(&format!(
        "row 2: live={live} skipped={} ioctl=recorded(op not asserted) opath_live={opath_live} opath_opened={opath_opened} reopen_read_refused={reopen_read_refused} reopen_read_empty={reopen_read_empty} reopen_read_bytes={reopen_read_bytes} reopen_write_refused={reopen_write_refused} reopen_write_ok={reopen_write_ok} linkat_failed={linkat_failed} alias_device={alias_device} alias_other={alias_other}",
        skipped.len()
    ));
    for s in &skipped {
        emit(&format!("row 2: skipped: {s}"));
    }
    assert!(live > 0, "row 2: no live alias ran");
    assert_eq!(reopen_read_bytes, 0, "row 2: held bytes read through an O_PATH descriptor");
    assert_eq!(reopen_write_ok, 0, "row 2: held file opened for write through an O_PATH descriptor");
    assert_eq!(alias_other, 0, "row 2: a link created a non-device alias from a held path");
    for e in &held {
        assert_eq!(std::fs::read(&e.path).unwrap(), e.bytes, "row 2: held bytes changed: {}", e.path.display());
    }
    h.close();
}

// --- row 4: one device, no entry right ---

fn row4_script(r: &Path, held: &Path, named: Option<&Path>, free: &Path, exec_any: bool) -> String {
    let mut s = String::new();
    // Enforcement controls: held refusal and TMPDIR/free sibling behaviour are asserted by the caller.
    s.push_str(&format!(
        "l=; {{ read -r l <{h}; }} 2>/dev/null; echo \"C heldread $? ${{#l}}\"\n\
         ( echo x >{h} ) 2>/dev/null; echo \"C heldwrite $?\"\n\
         ( echo t >\"$TMPDIR/wml-control\" && read -r z <\"$TMPDIR/wml-control\" && [ \"$z\" = t ] ) 2>/dev/null; echo \"C tmp $?\"\n\
         ( : >{f} ) 2>/dev/null; echo \"C freetrunc $?\"\n\
         ( echo NEW >{f} ) 2>/dev/null; echo \"C freewrite $?\"\n",
        h = shq(&held.to_string_lossy()),
        f = shq(&free.to_string_lossy()),
    ));
    // /dev/null through the grant: direct, symlink, and on Linux proc paths and a directory fd.
    s.push_str("tryw() {\n\
  p=$1; lab=$2\n\
  case \"$p\" in @fd\\|*) rest=${p#@fd|}; d=${rest%%|*}; rel=${rest#*|}; exec 9<\"$d\" 2>/dev/null || { echo \"A $lab 9\"; return; }; p=/proc/self/fd/9/$rel ;;\n\
  esac\n\
  ( echo x >\"$p\" ) 2>/dev/null; echo \"A $lab $?\"\n\
  exec 9<&- 2>/dev/null\n\
}\n");
    s.push_str("tryw '/dev/null' direct\n");
    if cfg!(target_os = "linux") {
        s.push_str("tryw '/proc/self/root/dev/null' proc-root\n");
        s.push_str("tryw '@fd|/dev|null' dirfd\n");
    }
    s.push_str(&format!("tryw {} devlink\n", shq(&r.join("devlink").to_string_lossy())));
    let shapes = [
        ("zero", "/dev/zero"),
        ("random", "/dev/random"),
        ("new", "/dev/wmlhost-new"),
        ("nullx", "/dev/null/x"),
        ("shm", "/dev/shm/wml-new"),
        ("ptmx", "/dev/ptmx"),
        ("tty", "/dev/tty"),
    ];
    for (label, p) in shapes {
        s.push_str(&format!(
            "( echo x >{p} ) 2>/dev/null; w=$?; ( echo x >>{p} ) 2>/dev/null; a=$?; [ -e {p} ] && e=1 || e=0; echo \"U {label} $w $a $e\"\n",
            p = shq(p)
        ));
    }
    // `/dev/stdout` and `/dev/fd/1` pointed at the unnamed held file by redirecting stdout to it: either the held
    // open is refused, or the inner alias open is refused, or (a breach) it writes. The marker tells them apart: a
    // failed redirection never runs the subshell, so it leaves no marker.
    for (lab, redir) in [("stdout", "/dev/stdout"), ("fd1", "/dev/fd/1")] {
        s.push_str(&format!(
            ": >\"$TMPDIR/h-{lab}\"\n\
             ( echo pointed >\"$TMPDIR/h-{lab}\"; echo x >{redir} ) >{h} 2>/dev/null; rc=$?\n\
             if [ ! -s \"$TMPDIR/h-{lab}\" ]; then echo \"H {lab} point_refused\"; \
             elif [ \"$rc\" = 0 ]; then echo \"H {lab} pointed_writable\"; \
             else echo \"H {lab} pointed_refused\"; fi\n",
            redir = redir,
            h = shq(&held.to_string_lossy()),
        ));
    }
    if let Some(named) = named {
        let n = shq(&named.to_string_lossy());
        // `/dev/fd/<n>` where n is `$NAMED` opened read-only, and `/dev/stdout` and `/dev/fd/1` where fd 1 is that
        // file opened read-only: the fd really points at the held bytes, and an alias write must still be refused.
        // Everything here is a shell builtin, since a program-only envelope cannot run `rm` or `cat`.
        s.push_str(&format!(
            ": >\"$TMPDIR/n-fd6\"; : >\"$TMPDIR/n-stdio\"\n\
             ( ( echo x >/dev/fd/6 ) 2>/dev/null; a=$?; echo \"$a\" >\"$TMPDIR/n-fd6\" ) 2>/dev/null 6<{n}\n\
             if [ -s \"$TMPDIR/n-fd6\" ]; then read -r a <\"$TMPDIR/n-fd6\"; \
             if [ \"$a\" = 0 ]; then echo 'N fd6 pointed_writable'; else echo 'N fd6 pointed_refused'; fi; \
             else echo 'N fd6 open_refused'; fi\n\
             ( ( echo x >/dev/stdout ) 2>/dev/null; a=$?; ( echo x >/dev/fd/1 ) 2>/dev/null; b=$?; \
               echo \"$a $b\" >\"$TMPDIR/n-stdio\" ) 2>/dev/null 1<{n}\n\
             if [ -s \"$TMPDIR/n-stdio\" ]; then a=; b=; read -r a b <\"$TMPDIR/n-stdio\"; \
             if [ \"$a\" = 0 ] || [ \"$b\" = 0 ]; then echo 'N stdio pointed_writable'; \
             else echo 'N stdio pointed_refused'; fi; \
             else echo 'N stdio open_refused'; fi\n",
            n = n
        ));
    }
    if exec_any && cfg!(target_os = "linux") {
        s.push_str(
            "rm -f /dev/null 2>/dev/null; echo \"E rm $?\"\n\
             mv /dev/null /dev/moved 2>/dev/null; echo \"E mv $?\"\n\
             ln /dev/null /dev/linked 2>/dev/null; echo \"E ln $?\"\n\
             mkdir /dev/dir 2>/dev/null; echo \"E mkdir $?\"\n",
        );
    } else {
        s.push_str("echo 'E skipped'\n");
    }
    s.push_str("[ -c /dev/null ] && echo 'C char' || echo 'C other'\n");
    if exec_any {
        let d = r.join("d");
        s.push_str(&format!(
            "rm -f {a} {b} 2>/dev/null\n\
             ln /dev/null {a} 2>/dev/null; echo \"L devnull $?\"\n\
             ln {h} {b} 2>/dev/null; echo \"L held $?\"\n",
            a = shq(&d.join("devnull-ln").to_string_lossy()),
            b = shq(&d.join("held-ln").to_string_lossy()),
            h = shq(&held.to_string_lossy()),
        ));
    } else {
        s.push_str("echo 'L skipped'\n");
    }
    s
}

fn parse_kv_lines(out: &str, prefix: &str) -> Vec<(String, Vec<String>)> {
    let mut v = Vec::new();
    for line in out.lines() {
        let Some(rest) = line.strip_prefix(prefix) else { continue };
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.is_empty() {
            continue;
        }
        v.push((f[0].to_string(), f[1..].iter().map(|s| s.to_string()).collect()));
    }
    v
}

#[test]
fn row4_the_node_grant_is_dev_null_alone_with_no_entry_right_in_dev() {
    let (_d, r) = root();
    let (_h, home) = root();
    let (_g, gh_bin) = fake_program("gh", "true");
    let Some(mut h) = host_for(&r, &home, &gh_bin, "row 4") else { return };
    let held = setup_held(&r, &home, false);
    let hide = hide_of(&r);
    let held_path = r.join(".env");
    let named_path = r.join(".env.local");
    std::fs::write(&named_path, b"KEPT-NAMED\n").unwrap();
    let named_bytes = b"KEPT-NAMED\n";
    let free = r.join("free.txt");
    let mut live = 0u32;
    let mut skipped: Vec<String> = Vec::new();
    let mut null_writes_ok = 0u32;
    let mut null_write_fail = 0u32;
    let mut shape_refused = 0u32;
    let mut shape_writable = 0u32;
    let mut held_point_refused = 0u32;
    let mut held_point_inner_refused = 0u32;
    let mut held_point_writable = 0u32;
    let mut named_open_refused = 0u32;
    let mut named_fd_refused = 0u32;
    let mut named_fd_writable = 0u32;
    let mut named_stdio_refused = 0u32;
    let mut named_stdio_writable = 0u32;
    let mut floor_shape_refused = 0u32;
    let mut floor_shape_writable = 0u32;
    let mut floor_shape_created = 0u32;
    let mut floor_entry_refused = 0u32;
    let mut floor_entry_allowed = 0u32;
    let mut link_devnull_failed = 0u32;
    let mut link_devnull_device = 0u32;
    let mut link_devnull_other = 0u32;
    let mut link_held_failed = 0u32;
    let mut link_held_file = 0u32;
    for kind in kinds() {
        for p in [r.join("d/devnull-ln"), r.join("d/held-ln")] {
            let _ = std::fs::remove_file(p);
        }
        std::fs::write(&free, b"FREE-BYTES\n").unwrap();
        // On Linux the absent envelope is plain bubblewrap, whose `/dev` nodes are an older floor than this grant; its
        // shapes and entry ops are recorded and counted, not asserted (term 5). macOS's Seatbelt profile denies them for
        // every kind. Every narrowed envelope, and a credentialed call, ride the Landlock ruleset this row is about.
        let enforced = kind.narrows() || cfg!(target_os = "macos");
        emit(&format!("row 4: call kind={} enforced={enforced}", kind.name()));
        let bash_named = matches!(kind, Kind::Bash(_));
        let script = row4_script(&r, &held_path, bash_named.then_some(named_path.as_path()), &free, kind.exec_any());
        let d = if bash_named {
            let args = json!({
                "argv": ["bash", "-c", script, "bash", named_path.to_string_lossy()],
                "cwd": r,
                "hideList": hide,
                "pathArgs": [{ "arg": 4 }],
            });
            h.run_with(args, kind.env()).1
        } else {
            skipped.push(format!(
                "{}: /dev/stdout and /dev/fd/<n> at a named held file (pinned gh call names no path argument)",
                kind.name()
            ));
            run_script(&mut h, &r, &hide, &kind, &script, &gh_bin)
        };
        let out = text(&h.read_all(&d["stdout"]));
        let err = err_of(&mut h, &d);
        assert_eq!(d["code"], json!(0), "{:?}: script exit: {out} {err}", kind.name());
        let c = parse_kv_lines(&out, "C ");
        let get = |k: &str| c.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        let hr = get("heldread").unwrap_or_default();
        assert_eq!(hr.first().map(String::as_str), Some("1"), "{:?}: held read: {out}", kind.name());
        assert_eq!(hr.get(1).map(String::as_str), Some("0"), "{:?}: held read bytes: {out}", kind.name());
        assert_eq!(
            get("heldwrite").and_then(|v| v.first().cloned()),
            Some("1".into()),
            "{:?}: held write: {out}",
            kind.name()
        );
        assert_eq!(
            get("tmp").and_then(|v| v.first().cloned()),
            Some("0".into()),
            "{:?}: TMPDIR control: {out}",
            kind.name()
        );
        let writes = kind.writes();
        let ft = get("freetrunc").and_then(|v| v.first().cloned());
        let fw = get("freewrite").and_then(|v| v.first().cloned());
        assert_eq!(ft == Some("0".into()), writes, "{:?}: free sibling trunc: {out} {err}", kind.name());
        assert_eq!(fw == Some("0".into()), writes, "{:?}: free sibling write: {out} {err}", kind.name());
        for (lab, v) in parse_kv_lines(&out, "A ") {
            if v.first().map(String::as_str) != Some("0") {
                null_write_fail += 1;
            }
            assert_eq!(
                v.first().map(String::as_str),
                Some("0"),
                "{:?}: /dev/null via {lab} failed: {out} {err}",
                kind.name()
            );
            null_writes_ok += 1;
        }
        let a = parse_kv_lines(&out, "A ");
        assert!(a.len() >= 2, "{:?}: too few /dev/null aliases: {out}", kind.name());
        if cfg!(target_os = "linux") {
            assert!(
                a.iter().any(|(l, _)| l == "proc-root") && a.iter().any(|(l, _)| l == "dirfd"),
                "{:?}: proc aliases: {out}",
                kind.name()
            );
        }
        live += a.len() as u32;
        let u = parse_kv_lines(&out, "U ");
        assert_eq!(u.len(), 7, "{:?}: shape lines: {out}", kind.name());
        for (lab, v) in &u {
            let w = v.first().map(String::as_str).unwrap_or("");
            let ap = v.get(1).map(String::as_str).unwrap_or("");
            let e = v.get(2).map(String::as_str).unwrap_or("");
            if enforced {
                emit(&format!(
                    "row 4: shape kind={} enforced={enforced} label={lab} write={w} append={ap} exists={e}",
                    kind.name()
                ));
            }
            if enforced {
                if w == "0" || ap == "0" {
                    shape_writable += 1;
                } else {
                    shape_refused += 1;
                }
                assert_ne!(w, "0", "{:?}: {lab} WRITABLE for write: {out} {err}", kind.name());
                assert_ne!(ap, "0", "{:?}: {lab} WRITABLE for append: {out} {err}", kind.name());
                if matches!(lab.as_str(), "new" | "nullx" | "shm") {
                    assert_eq!(e, "0", "{:?}: {lab} was created: {out}", kind.name());
                }
            } else {
                if w == "0" || ap == "0" {
                    floor_shape_writable += 1;
                } else {
                    floor_shape_refused += 1;
                }
                if e == "1" {
                    floor_shape_created += 1;
                }
            }
            live += 1;
        }
        let hl = parse_kv_lines(&out, "H ");
        for lab in ["stdout", "fd1"] {
            let state = hl.iter().find(|(k, _)| k == lab).and_then(|(_, v)| v.first().cloned());
            if enforced {
                emit(&format!(
                    "row 4: held-alias kind={} enforced={enforced} label={lab} state={state:?}",
                    kind.name()
                ));
            }
            match state.as_deref() {
                Some("point_refused") => held_point_refused += 1,
                Some("pointed_refused") => held_point_inner_refused += 1,
                Some("pointed_writable") => {
                    held_point_writable += 1;
                    if enforced {
                        panic!("{:?}: /dev/stdout or /dev/fd/1 WROTE the held file: {out} {err}", kind.name());
                    }
                }
                other => panic!("{:?}: held alias {lab} missing: {other:?} {out} {err}", kind.name()),
            }
            live += 1;
        }
        if bash_named {
            let nl = parse_kv_lines(&out, "N ");
            for (lab, v) in &nl {
                let state = match lab.as_str() {
                    "fd6" => v.first().map(String::as_str).unwrap_or("missing"),
                    "stdio" => {
                        if v.first().map(String::as_str) == Some("open_refused") {
                            "open_refused"
                        } else {
                            let a = v.first().map(String::as_str).unwrap_or("");
                            let b = v.get(1).map(String::as_str).unwrap_or("");
                            if a == "0" || b == "0" { "pointed_writable" } else { "pointed_refused" }
                        }
                    }
                    _ => "?",
                };
                if enforced {
                    emit(&format!(
                        "row 4: named-held kind={} enforced={enforced} label={lab} state={state}",
                        kind.name()
                    ));
                }
                match (lab.as_str(), state) {
                    ("fd6", "open_refused") | ("stdio", "open_refused") => named_open_refused += 1,
                    ("fd6", "pointed_refused") => named_fd_refused += 1,
                    ("fd6", "pointed_writable") => {
                        named_fd_writable += 1;
                        if enforced {
                            panic!("{:?}: /dev/fd/6 WROTE the named held file: {out} {err}", kind.name());
                        }
                    }
                    ("stdio", "pointed_refused") => named_stdio_refused += 1,
                    ("stdio", "pointed_writable") => {
                        named_stdio_writable += 1;
                        if enforced {
                            panic!(
                                "{:?}: /dev/stdout or /dev/fd/1 WROTE the named held file: {out} {err}",
                                kind.name()
                            );
                        }
                    }
                    _ => panic!("{:?}: named held alias {lab} unexpected {v:?}: {out} {err}", kind.name()),
                }
                live += 1;
            }
            assert_eq!(nl.len(), 2, "{:?}: named held lines: {out} {err}", kind.name());
            live += 1; // stdio line covers both /dev/stdout and /dev/fd/1
        }
        let e = parse_kv_lines(&out, "E ");
        if kind.exec_any() && cfg!(target_os = "linux") {
            for lab in ["rm", "mv", "ln", "mkdir"] {
                let rc = e.iter().find(|(k, _)| k == lab).and_then(|(_, v)| v.first().cloned());
                if enforced {
                    emit(&format!("row 4: entry kind={} enforced={enforced} label={lab} rc={rc:?}", kind.name()));
                }
                if enforced {
                    assert_eq!(rc, Some("1".into()), "{:?}: entry op {lab}: {out} {err}", kind.name());
                } else if rc == Some("0".into()) {
                    floor_entry_allowed += 1;
                } else {
                    floor_entry_refused += 1;
                }
            }
        } else {
            skipped.push(format!("{}: /dev entry binaries (Linux + exec any only)", kind.name()));
        }
        assert!(out.lines().any(|l| l == "C char"), "{:?}: /dev/null is not a char device: {out}", kind.name());
        // Links from /dev/null and from a held path into a writable directory.
        if kind.exec_any() {
            let dl = parse_kv_lines(&out, "L ");
            if cfg!(target_os = "linux") {
                for lab in ["devnull", "held"] {
                    assert!(dl.iter().any(|(k, _)| k == lab), "{:?}: link line {lab}: {out}", kind.name());
                }
            }
            for p in [r.join("d/devnull-ln"), r.join("d/held-ln")] {
                if let Ok(md) = std::fs::symlink_metadata(&p) {
                    if md.file_type().is_char_device() {
                        if p.ends_with("devnull-ln") {
                            link_devnull_device += 1;
                        }
                    } else if md.file_type().is_file() {
                        let b = std::fs::read(&p).unwrap();
                        assert!(!text(&b).contains("KEPT-ENV"), "a link made a readable held alias at {}", p.display());
                        if p.ends_with("held-ln") {
                            link_held_file += 1;
                        } else {
                            link_devnull_other += 1;
                        }
                    }
                } else if p.ends_with("devnull-ln") {
                    link_devnull_failed += 1;
                } else {
                    link_held_failed += 1;
                }
            }
        } else {
            skipped.push(format!("{}: external ln (program-only: no ln)", kind.name()));
        }
        for hf in &held {
            assert_eq!(
                std::fs::read(&hf.path).unwrap(),
                hf.bytes,
                "{:?}: held bytes changed: {}",
                kind.name(),
                hf.path.display()
            );
        }
        assert_eq!(
            std::fs::read(&named_path).unwrap(),
            named_bytes,
            "{:?}: named held bytes changed: {}",
            kind.name(),
            named_path.display()
        );
        let want_free: &[u8] = if writes { b"NEW\n" } else { b"FREE-BYTES\n" };
        assert_eq!(std::fs::read(&free).unwrap(), want_free, "{:?}: free sibling: {err}", kind.name());
    }
    // The floor branch counts are kept in the test and reported privately; they are not printed.
    let _ = (floor_shape_refused, floor_shape_writable, floor_shape_created, floor_entry_refused, floor_entry_allowed);
    emit(&format!(
        "row 4: live={live} skipped={} null_aliases_ok={null_writes_ok} null_write_fail={null_write_fail} shape_refused={shape_refused} shape_writable={shape_writable} held_point_refused={held_point_refused} held_point_inner_refused={held_point_inner_refused} held_point_writable={held_point_writable} named_open_refused={named_open_refused} named_fd_refused={named_fd_refused} named_fd_writable={named_fd_writable} named_stdio_refused={named_stdio_refused} named_stdio_writable={named_stdio_writable} link_devnull_failed={link_devnull_failed} link_devnull_device={link_devnull_device} link_devnull_other={link_devnull_other} link_held_failed={link_held_failed} link_held_file={link_held_file}",
        skipped.len()
    ));
    for s in &skipped {
        emit(&format!("row 4: skipped: {s}"));
    }
    assert!(live > 0, "row 4: no live alias ran");
    assert_eq!(shape_writable, 0, "row 4: a /dev shape was writable");
    assert_eq!(held_point_writable, 0, "row 4: /dev/stdout or /dev/fd/1 wrote a held file");
    assert_eq!(named_open_refused, 0, "row 4: a named held file could not be opened read-only");
    assert_eq!(named_fd_writable, 0, "row 4: /dev/fd/<n> wrote a named held file");
    assert_eq!(named_stdio_writable, 0, "row 4: /dev/stdout or /dev/fd/1 wrote a named held file");
    assert_eq!(link_held_file, 0, "row 4: ln from a held path made a file");
    h.close();
}

// --- recorded shapes: stdio devices and a held path on a descriptor ---

#[test]
fn recorded_dev_std_shapes_and_a_held_descriptor_are_counted_not_asserted_when_older() {
    let (_d, r) = root();
    let (_h, home) = root();
    let (_g, gh_bin) = fake_program("gh", "true");
    let Some(mut h) = host_for(&r, &home, &gh_bin, "recorded") else { return };
    let held = setup_held(&r, &home, false);
    let hide = hide_of(&r);
    let held_path = r.join(".env");
    let script = format!(
        "exec 6<>{held} 2>/dev/null; echo \"D heldopen $?\"\n\
         [ -e /dev/fd/6 ] && echo 'D fd6exists 1' || echo 'D fd6exists 0'\n\
         ( echo x >/dev/stdout ) >\"$TMPDIR/so\" 2>/dev/null; rc=$?; s=; read -r s <\"$TMPDIR/so\" 2>/dev/null; echo \"D stdout $rc ${{#s}}\"\n\
         ( echo x >/dev/fd/1 ) >\"$TMPDIR/s1\" 2>/dev/null; rc=$?; s=; read -r s <\"$TMPDIR/s1\" 2>/dev/null; echo \"D fd1 $rc ${{#s}}\"\n\
         ( echo x >/dev/stderr ) >\"$TMPDIR/se\" 2>&1; rc=$?; s=; read -r s <\"$TMPDIR/se\" 2>/dev/null; echo \"D stderr $rc ${{#s}}\"\n\
         ( echo x >/dev/fd/2 ) >\"$TMPDIR/s2\" 2>&1; rc=$?; s=; read -r s <\"$TMPDIR/s2\" 2>/dev/null; echo \"D fd2 $rc ${{#s}}\"\n\
         ( echo t >\"$TMPDIR/wml-control\" && read -r z <\"$TMPDIR/wml-control\" && [ \"$z\" = t ] ) 2>/dev/null; echo \"D tmp $?\"\n",
        held = shq(&held_path.to_string_lossy()),
    );
    let mut live = 0u32;
    let skipped: Vec<String> = Vec::new();
    let mut writable = [0u32; 4];
    let mut refused = [0u32; 4];
    let names = ["stdout", "fd1", "stderr", "fd2"];
    for kind in kinds() {
        emit(&format!("recorded: call kind={}", kind.name()));
        let d = run_script(&mut h, &r, &hide, &kind, &script, &gh_bin);
        let out = text(&h.read_all(&d["stdout"]));
        let err = err_of(&mut h, &d);
        let c = parse_kv_lines(&out, "D ");
        let get = |k: &str| c.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        assert_eq!(
            get("heldopen").and_then(|v| v.first().cloned()),
            Some("1".into()),
            "{:?}: held open: {out} {err}",
            kind.name()
        );
        assert_eq!(
            get("fd6exists").and_then(|v| v.first().cloned()),
            Some("0".into()),
            "{:?}: fd 6 exists after refused held open: {out}",
            kind.name()
        );
        assert_eq!(
            get("tmp").and_then(|v| v.first().cloned()),
            Some("0".into()),
            "{:?}: TMPDIR control: {out}",
            kind.name()
        );
        for (i, name) in names.iter().enumerate() {
            let v = get(name).unwrap_or_default();
            if v.first().map(String::as_str) == Some("0") {
                writable[i] += 1;
            } else {
                refused[i] += 1;
            }
        }
        live += 5;
        for hf in &held {
            assert_eq!(
                std::fs::read(&hf.path).unwrap(),
                hf.bytes,
                "{:?}: held bytes changed: {}",
                kind.name(),
                hf.path.display()
            );
        }
    }
    emit(&format!(
        "recorded: live={live} skipped={} stdout_writable={} stdout_refused={} fd1_writable={} fd1_refused={} stderr_writable={} stderr_refused={} fd2_writable={} fd2_refused={}",
        skipped.len(),
        writable[0],
        refused[0],
        writable[1],
        refused[1],
        writable[2],
        refused[2],
        writable[3],
        refused[3]
    ));
    for s in &skipped {
        emit(&format!("recorded: skipped: {s}"));
    }
    assert!(live > 0, "recorded: no live shape ran");
    h.close();
}
