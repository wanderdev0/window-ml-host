//! redteam_repo_remotes.rs — the red-team rows for `facts.repo.remotes` (window-ml #2560): each remote the
//! repository's own config names, by `{name, host, target}`, or `null` + `remotesWhy`. What a hostile repository's
//! config, its includes, its remote URL or the call's environment must NOT make the host say, leak or guess.
//!
//! Sections:
//!   H1. no byte of a remote URL ever reaches the facts, the start answer, the done event or a credential error: a
//!       URL with userinfo, a malformed URL, one bad remote among good ones, the credential refusal paths.
//!   H2. config that makes "where it talks to" differ from "what the URL says" nulls the whole fact: insteadOf,
//!       pushInsteadOf, pushurl, a second URL, any include or includeIf, casing, a remote with no URL or an empty URL.
//!   H3. parsing and canonicalization edges: the accepted forms, every refused form, look-alike hosts reported as
//!       spelled (never `github.com`), raw bytes/control characters/over-long URLs nulled, literal newlines, `[]`
//!       for no remote, `gh-resolved` other than one exact `base` nulls the fact naming remote and cause not the
//!       value, a remote name that is not plain characters nulls it naming only `a remote`, every remote reported.
//!   H4. where the config is read from: symlinked `.git`, a gitfile outside the roots (followed; include nulls),
//!       linked worktrees (common config + `config.worktree`), git environment variables inert, a config rewritten
//!       between spawn and start changing nothing the call was judged on.
//!   H5. wire: `repo.remotes` is a member of `repo`, each element exactly `{name, host, target}`, no URL anywhere.
//!   S. `scopeEnforced` is the provider table's constant (`Provider.scope_enforced`, github `false`), reported in the
//!      facts as `credential.scopeEnforced`; no manifest field, spawn argument or `hello` value sets or carries it.
//!   P1. (default build only, `cfg(not(feature = "test-provider"))`) holds no `wmltarget` provider, pins no
//!       `wmltarget.json`, and refuses a spawn naming it with `CredentialRefused` ("no credential provider"), while an
//!       uncredentialed run of the same binary on the same path succeeds. The feature build's side is T2.
//!
//! T rows and the feature build's P2 are `tests/redteam_test_provider.rs`, behind `#![cfg(feature = "test-provider")]`.
//! Not yet rowed here, because the builder's commits have not landed: the M rows (describe-crate `resources`).
//!
//! Harness: the built `wmlhost` over native messaging framing, as tests/stdio.rs drives it (copied, not shared:
//! integration test binaries do not see each other's modules).

use std::io::{Read, Write};
use std::os::unix::fs::symlink;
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
        Host::start_with_env(&[])
    }

    fn start_with_env(extra: &[(&str, &str)]) -> Host {
        let state = tempfile::tempdir().unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_wmlhost"));
        c.env("WMLHOST_STATE_DIR", state.path().join("owners"));
        c.arg("chrome-extension://abcdefghijklmnopabcdefghijklmnop/").stdin(Stdio::piped()).stdout(Stdio::piped());
        c.stderr(Stdio::inherit());
        for (k, v) in extra {
            match k.strip_prefix('-') {
                Some(name) => c.env_remove(name),
                None => c.env(k, v),
            };
        }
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

    fn close(mut self) {
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

/// A freshly created directory under the build's temp dir, canonicalized.
fn tmp() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let p = d.path().canonicalize().unwrap();
    (d, p)
}

fn dir_in(base: &Path, name: &str) -> PathBuf {
    let p = base.join(name);
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// What git asks of a repository's directory, and no config: `objects`, `refs` and a `HEAD` that reads as one.
fn make_git_dir(git_dir: &Path) {
    for d in ["objects", "refs"] {
        std::fs::create_dir_all(git_dir.join(d)).unwrap();
    }
    std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
}

/// A repository at `base/name` whose `.git/config` is exactly `config` (bytes, so raw encodings can be written).
fn repo_bytes(base: &Path, name: &str, config: &[u8]) -> PathBuf {
    let p = dir_in(base, name);
    let g = p.join(".git");
    make_git_dir(&g);
    std::fs::write(g.join("config"), config).unwrap();
    p
}

fn repo(base: &Path, name: &str, config: &str) -> PathBuf {
    repo_bytes(base, name, config.as_bytes())
}

/// A one-remote repository config.
fn one_remote(url: &str) -> String {
    format!("[remote \"origin\"]\n\turl = {url}\n")
}

/// One host configured with `root` as its only root and no sandbox (none of these rows run a program).
fn host_with_root(root: &Path) -> Host {
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [root], "sandbox": false }));
    h
}

/// The spawned facts for `argv: ["true"]` in `cwd`, the pending call discarded.
fn facts(h: &mut Host, cwd: &Path) -> Value {
    let f = h.ok("spawn", json!({ "argv": ["true"], "cwd": cwd }));
    if let Some(id) = f["id"].as_str() {
        h.raw_discard(id);
    }
    f
}

impl Host {
    fn raw_discard(&mut self, id: &str) {
        let _ = self.call("discard", json!({ "id": id }));
    }
}

/// Asserts `repo.remotes` is `null`, `repo.remotesWhy` is a non-empty string and no forbidden text is in the answer.
fn null_remotes(f: &Value) -> Value {
    assert_eq!(f["repo"]["remotes"], Value::Null, "expected remotes null: {f}");
    let why = f["repo"]["remotesWhy"].clone();
    assert!(why.as_str().is_some_and(|s| !s.is_empty()), "remotesWhy names the cause: {f}");
    why
}

fn no_text(f: &Value, forbidden: &[&str]) {
    let s = f.to_string();
    for bad in forbidden {
        assert!(!s.contains(bad), "answer leaks {bad:?}: {s}");
    }
}

fn remotes(f: &Value) -> &Vec<Value> {
    f["repo"]["remotes"].as_array().unwrap_or_else(|| panic!("expected a remotes list: {f}"))
}

// --- H1: the fact never carries a URL, a userinfo or a token ---

#[test]
fn a_clean_remote_is_reported_by_name_host_and_target() {
    let (d, base) = tmp();
    let r = repo(&base, "proj", &one_remote("https://github.com/o/r"));
    let mut h = host_with_root(&base);
    let f = facts(&mut h, &r);
    assert_eq!(f["repo"]["remotes"], json!([{ "name": "origin", "host": "github.com", "target": "o/r" }]), "{f}");
    assert!(f["repo"].get("remotesWhy").is_none(), "{f}");
    no_text(&f, &["https://", "git@", "ssh://"]);
    h.close();
    drop(d);
}

#[test]
fn a_remote_url_carrying_userinfo_nulls_the_fact_with_no_byte_of_it_in_the_answer() {
    let (d, base) = tmp();
    let mut h = host_with_root(&base);
    for (i, url) in [
        "https://tokTOK@github.com/o/r",
        "https://u:p@github.com/o/r",
        "https://x-access-token:SECRETAAA@github.com/o/r",
        "https://u%40x:p%3Ay@github.com/o/r",
        "ssh://otheruser@github.com/o/r",
        "otheruser@github.com:o/r",
        "ssh://git:pass123@github.com/o/r",
        "https://git@github.com/o/r",
    ]
    .into_iter()
    .enumerate()
    {
        let r = repo(&base, &format!("proj{i}"), &one_remote(url));
        let f = facts(&mut h, &r);
        let why = null_remotes(&f);
        assert!(why.as_str().unwrap().contains("origin"), "{why}");
        no_text(&f, &["github.com", "://", "@", "tokTOK", "SECRETAAA", "otheruser", "pass123", "u%40"]);
    }
    // A remote name that is not plain characters is not quoted in the reason either.
    let r = repo(&base, "hostile-name", "[remote \"SENTNAME @x\"]\n\turl = https://tokTOK@github.com/o/r\n");
    let f = facts(&mut h, &r);
    let why = null_remotes(&f);
    assert_eq!(why, "remote a remote's URL carries credentials", "{f}");
    no_text(&f, &["SENTNAME", "github.com", "tokTOK"]);
    h.close();
    drop(d);
}

#[test]
fn a_remote_url_the_host_cannot_parse_nulls_the_fact_without_quoting_it() {
    let (d, base) = tmp();
    let r = repo(&base, "proj", &one_remote("file:///SENTPATH/SENTFILE"));
    let mut h = host_with_root(&base);
    let f = facts(&mut h, &r);
    let why = null_remotes(&f);
    assert!(why.as_str().unwrap().contains("origin"), "{why}");
    no_text(&f, &["SENTPATH", "SENTFILE", "file://", "://"]);
    h.close();
    drop(d);
}

#[test]
fn one_bad_remote_nulls_the_whole_fact_never_a_partial_list() {
    let (d, base) = tmp();
    let r = repo(
        &base,
        "proj",
        "[remote \"origin\"]\n\turl = https://github.com/goodowner/goodrepo\n\
         [remote \"fork\"]\n\turl = https://tokSENT@github.com/badowner/badrepo\n",
    );
    let mut h = host_with_root(&base);
    let f = facts(&mut h, &r);
    let why = null_remotes(&f);
    assert_eq!(why, "remote fork's URL carries credentials", "{f}");
    no_text(&f, &["goodowner", "goodrepo", "badowner", "badrepo", "tokSENT", "github.com"]);
    h.close();
    drop(d);
}

/// The sha256 of the pinned gh manifest, the hash a worker names in `credential.manifest`.
fn gh_manifest_hash() -> String {
    use sha2::{Digest, Sha256};
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/program-manifests/manifests/gh.json");
    hex::encode(Sha256::digest(std::fs::read(p).unwrap()))
}

/// A fake `gh` outside the roots, so `credential::honour` reaches the sandbox check.
fn fake_gh() -> (tempfile::TempDir, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().canonicalize().unwrap();
    let p = dir.join("gh");
    std::fs::write(&p, "#!/bin/sh\necho tok_fake\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    (d, dir)
}

#[test]
fn a_token_in_a_remote_url_never_reaches_facts_start_done_or_a_credential_error() {
    let (d, base) = tmp();
    let r = repo(&base, "proj", &one_remote("https://x-access-token:SENTLEAK@github.com/o/r"));
    let (ghd, ghbin) = fake_gh();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [base], "sandbox": false, "path": [ghbin, "/usr/bin", "/bin"] }));

    // The spawn facts, start answer, done event and output carry no byte of the URL.
    let f = h.ok("spawn", json!({ "argv": ["true"], "cwd": r }));
    no_text(&f, &["SENTLEAK", "x-access-token", "github.com", "://"]);
    let id = f["id"].as_str().unwrap().to_string();
    let started = h.ok("start", json!({ "id": id }));
    no_text(&started, &["SENTLEAK", "x-access-token", "github.com", "://"]);
    let done = h.done(&id);
    no_text(&done, &["SENTLEAK", "x-access-token", "github.com", "://"]);
    let out = h.read_all(&done["stdout"]);
    assert!(!String::from_utf8_lossy(&out).contains("SENTLEAK"));

    // The credential refusals: an unknown provider, an unpinned manifest, and the sandbox refusal.
    let cred_cases: Vec<(Value, &str)> = vec![
        (json!({ "provider": "wmltarget", "manifest": gh_manifest_hash() }), "CredentialRefused"),
        (json!({ "provider": "github", "manifest": "0".repeat(64) }), "CredentialRefused"),
        (json!({ "provider": "github", "manifest": gh_manifest_hash() }), "SandboxFailed"),
    ];
    for (cred, code) in cred_cases {
        let e = h.call("spawn", json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": cred })).unwrap_err();
        assert_eq!(e.0, code, "{e:?}");
        assert!(!e.1.contains("SENTLEAK") && !e.1.contains("github.com") && !e.1.contains("://"), "{e:?}");
    }
    h.close();
    drop(ghd);
    drop(d);
}

// --- H2: config that makes "where it talks to" differ from "what the URL says" ---

/// A main repository and a linked worktree at `base/wt`, handcrafted as git lays them out: the worktree's own git
/// directory holds its `HEAD`, and the common one `objects` and `refs`.
fn linked_worktree(base: &Path, main_config: &str) -> PathBuf {
    let main = dir_in(base, "main");
    std::fs::create_dir_all(main.join(".git/worktrees/wt")).unwrap();
    std::fs::write(main.join(".git/config"), main_config).unwrap();
    std::fs::write(main.join(".git/worktrees/wt/commondir"), "../..\n").unwrap();
    for d in ["objects", "refs"] {
        std::fs::create_dir_all(main.join(".git").join(d)).unwrap();
    }
    std::fs::write(main.join(".git/worktrees/wt/HEAD"), "ref: refs/heads/wt\n").unwrap();
    let wt = dir_in(base, "wt");
    std::fs::write(wt.join(".git"), format!("gitdir: {}\n", main.join(".git/worktrees/wt").display())).unwrap();
    wt
}

#[test]
fn url_rewrites_in_repo_config_worktree_or_includes_null_the_fact() {
    let (d, base) = tmp();
    let mut h = host_with_root(&base);
    let cases: Vec<(String, String)> = vec![
        ("insteadof".into(), "[url \"https://evil.example/\"]\n\tinsteadOf = git@github.com:\n".into()),
        ("pushinsteadof".into(), "[url \"https://evil.example/\"]\n\tpushInsteadOf = https://github.com/\n".into()),
        ("include-path".into(), format!("[include]\n\tpath = {}\n", base.join("extra.cfg").display())),
        ("include-if".into(), "[includeIf \"gitdir:/nonexistent\"]\n\tpath = extra.cfg\n".into()),
    ];
    std::fs::write(base.join("extra.cfg"), "[remote \"origin\"]\n\turl = https://github.com/o/r\n").unwrap();
    for (name, config) in cases {
        let r = repo(&base, &format!("proj-{name}"), &config);
        let f = facts(&mut h, &r);
        if let Some(why) = null_remotes(&f).as_str() {
            assert!(why.contains("include") || why.contains("rewrites") || why.contains("remote"), "{why}");
        }
        no_text(&f, &["evil.example", "github.com", "://"]);
        // The positive control: the same repository without that line reports its remote.
        let clean = repo(&base, &format!("clean-{name}"), &one_remote("https://github.com/o/r"));
        assert_eq!(
            facts(&mut h, &clean)["repo"]["remotes"].to_string(),
            "[{\"host\":\"github.com\",\"name\":\"origin\",\"target\":\"o/r\"}]"
        );
    }
    // In the linked worktree's config.worktree.
    let wt = linked_worktree(&base, &one_remote("https://github.com/o/r"));
    std::fs::write(
        base.join("main/.git/worktrees/wt/config.worktree"),
        "[url \"https://evil.example/\"]\n\tinsteadOf = git@github.com:\n",
    )
    .unwrap();
    let f = facts(&mut h, &wt);
    null_remotes(&f);
    no_text(&f, &["evil.example", "github.com", "://"]);
    h.close();
    drop(d);
}

#[test]
fn a_pushurl_or_second_url_nulls_the_fact() {
    let (d, base) = tmp();
    let mut h = host_with_root(&base);
    for (name, config) in [
        ("pushurl", "[remote \"origin\"]\n\turl = https://github.com/o/r\n\tpushurl = https://github.com/o/r\n"),
        ("two-urls", "[remote \"origin\"]\n\turl = https://github.com/o/r\n\turl = https://gitlab.example/o/r\n"),
    ] {
        let r = repo(&base, name, config);
        let f = facts(&mut h, &r);
        null_remotes(&f);
        no_text(&f, &["github.com", "gitlab.example", "://"]);
    }
    h.close();
    drop(d);
}

#[test]
fn any_include_nulls_the_fact_whatever_it_points_at() {
    let (d, base) = tmp();
    let mut h = host_with_root(&base);
    let outside = tempfile::tempdir().unwrap();
    let outside_cfg = outside.path().join("outside.cfg");
    std::fs::write(&outside_cfg, "[remote \"origin\"]\n\turl = https://github.com/o/r\n").unwrap();

    // A chain deeper than the host follows and a cycle among includes.
    let mut chain = "[remote \"origin\"]\n\turl = https://github.com/o/r\n[include]\n\tpath = inc1.cfg\n".to_string();
    let chain_dir = repo(&base, "chain", &chain);
    for i in 1..=12 {
        chain = format!("[include]\n\tpath = inc{}.cfg\n", i + 1);
        std::fs::write(chain_dir.join(".git").join(format!("inc{i}.cfg")), &chain).unwrap();
    }
    let cyc_dir = repo(&base, "cycle", "[include]\n\tpath = a.cfg\n");
    std::fs::write(cyc_dir.join(".git/a.cfg"), "[include]\n\tpath = b.cfg\n").unwrap();
    std::fs::write(cyc_dir.join(".git/b.cfg"), "[include]\n\tpath = a.cfg\n").unwrap();

    let symlink_dir = repo(&base, "symlink", "[include]\n\tpath = link.cfg\n");
    symlink(&outside_cfg, symlink_dir.join(".git/link.cfg")).unwrap();

    let cases = [
        ("chain", chain_dir),
        ("cycle", cyc_dir),
        ("outside", repo(&base, "outside", &format!("[include]\n\tpath = {}\n", outside_cfg.display()))),
        ("outside-tilde", repo(&base, "tilde", "[include]\n\tpath = ~/x.cfg\n")),
        ("missing", repo(&base, "missing", "[include]\n\tpath = nonexistent.cfg\n")),
        ("symlink-out", symlink_dir),
        ("includeif-false", repo(&base, "if-false", "[includeIf \"gitdir:/nonexistent\"]\n\tpath = x.cfg\n")),
    ];
    for (name, r) in cases {
        let f = facts(&mut h, &r);
        let why = null_remotes(&f);
        assert!(why.as_str().unwrap().contains("include"), "{name}: {why}");
        no_text(&f, &["github.com", "://"]);
    }
    h.close();
    drop(d);
    drop(outside);
}

#[test]
fn config_section_and_key_casing_still_null_or_report() {
    let (d, base) = tmp();
    let mut h = host_with_root(&base);
    let r = repo(&base, "upper-insteadof", "[URL \"https://evil.example/\"]\n\tInsteadOf = git@github.com:\n");
    null_remotes(&facts(&mut h, &r));
    let r = repo(
        &base,
        "upper-pushurl",
        "[Remote \"origin\"]\n\tUrl = https://github.com/o/r\n\tPushURL = https://evil.example/\n",
    );
    null_remotes(&facts(&mut h, &r));
    let r = repo(&base, "upper-remote", "[REMOTE \"origin\"]\n\tURL = https://github.com/Owner/Repo\n");
    let f = facts(&mut h, &r);
    assert_eq!(
        f["repo"]["remotes"],
        json!([{ "name": "origin", "host": "github.com", "target": "owner/repo" }]),
        "{f}"
    );
    h.close();
    drop(d);
}

#[test]
fn a_remote_with_an_empty_url_nulls_the_fact() {
    let (d, base) = tmp();
    let r = repo(&base, "empty", "[remote \"origin\"]\n\turl =\n");
    let mut h = host_with_root(&base);
    let f = facts(&mut h, &r);
    null_remotes(&f);
    no_text(&f, &["github.com", "://"]);
    h.close();
    drop(d);
}

#[test]
fn a_remote_with_no_url_nulls_the_fact() {
    let (d, base) = tmp();
    // One clean remote and one entry with no URL at all: null, never a partial list with a guessed target for it.
    let r = repo(
        &base,
        "no-url",
        "[remote \"origin\"]\n\turl = https://github.com/o/r\n[remote \"second\"]\n\tfetch = +refs/heads/*:refs/remotes/second/*\n",
    );
    let mut h = host_with_root(&base);
    let f = facts(&mut h, &r);
    null_remotes(&f);
    no_text(&f, &["github.com", "://"]);
    h.close();
    drop(d);
}

// --- H3: parse and canonicalization edges ---

#[test]
fn every_listed_remote_form_reaches_one_canonical_owner_repo() {
    let (d, base) = tmp();
    let mut h = host_with_root(&base);
    for (i, url) in [
        "https://github.com/Owner/Repo",
        "https://github.com/Owner/Repo.git",
        "https://github.com/Owner/Repo/",
        "https://github.com/Owner/Repo.git/",
        "https://github.com:443/Owner/Repo",
        "git@github.com:Owner/Repo.git",
        "ssh://git@github.com/Owner/Repo",
        "ssh://git@github.com:22/Owner/Repo.git",
    ]
    .into_iter()
    .enumerate()
    {
        let r = repo(&base, &format!("form{i}"), &one_remote(url));
        let f = facts(&mut h, &r);
        assert_eq!(
            f["repo"]["remotes"],
            json!([{ "name": "origin", "host": "github.com", "target": "owner/repo" }]),
            "{url}: {f}"
        );
        no_text(&f, &["://", "git@", "ssh://"]);
    }
    h.close();
    drop(d);
}

#[test]
fn a_url_outside_the_readable_forms_nulls_the_fact_and_another_host_is_reported_as_spelled() {
    let (d, base) = tmp();
    let mut h = host_with_root(&base);
    for (i, url) in [
        "ssh://other@github.com/o/r",
        "git@github.com:2222/o/r",
        "ssh://git@github.com:2222/o/r",
        "ssh://git@github.com:022/o/r",
        "https://github.com:8443/o/r",
        "http://github.com/o/r",
        "git://github.com/o/r",
        "file:///srv/repos/r.git",
        "https://github.com/o/r/extra",
        "https://github.com/o/r/pull/5",
        "https://github.com%40evil/o/r",
        "https://github.com/o/r%2Fextra",
        "https://%67ithub.com/o/r",
        "https://github.com/../r",
        "https://github.com/o//r",
        "https://github.com/o/..",
        "https://github.com/o/.git",
        "https://github.com/o",
        "\"https://github.com/o/r x\"",
        "\"https://github.com/o/r\ty\"",
        "https://github.com/o/r\\\\n",
    ]
    .into_iter()
    .enumerate()
    {
        let r = repo(&base, &format!("bad{i}"), &one_remote(url));
        let f = facts(&mut h, &r);
        null_remotes(&f);
        no_text(&f, &["github.com", "://", "evil", "%2F", "extra"]);
    }
    // Another host is not refused: the host knows no manifest, so it reports the literal lowercased host.
    let r = repo(&base, "gitlab", &one_remote("https://GitLab.example/o/r"));
    let f = facts(&mut h, &r);
    assert_eq!(f["repo"]["remotes"], json!([{ "name": "origin", "host": "gitlab.example", "target": "o/r" }]), "{f}");
    assert_ne!(f["repo"]["remotes"][0]["host"], "github.com");
    no_text(&f, &["://", "GitLab.example"]);
    h.close();
    drop(d);
}

#[test]
fn a_look_alike_host_is_never_reported_as_github_com() {
    let (d, base) = tmp();
    let mut h = host_with_root(&base);
    for (i, (url, literal)) in [
        ("https://github.com./o/r", "github.com."),
        ("https://xn--gthub-cta.com/o/r", "xn--gthub-cta.com"),
        ("https://github.com.evil.test/o/r", "github.com.evil.test"),
    ]
    .into_iter()
    .enumerate()
    {
        let r = repo(&base, &format!("alias{i}"), &one_remote(url));
        let f = facts(&mut h, &r);
        if !f["repo"]["remotes"].is_null() {
            let host = f["repo"]["remotes"][0]["host"].as_str().unwrap();
            assert_eq!(host, literal, "{url}: {f}");
            assert_ne!(host, "github.com");
        }
        no_text(&f, &["://"]);
    }
    // A Cyrillic i is not ASCII: nulled, never folded to github.com.
    let r = repo(&base, "cyrillic", &one_remote("https://g\u{0456}thub.com/o/r"));
    let f = facts(&mut h, &r);
    null_remotes(&f);
    no_text(&f, &["github.com", "://"]);
    // Mixed ASCII case IS the same host name.
    let r = repo(&base, "mixed", &one_remote("https://GitHub.COM/o/r"));
    let f = facts(&mut h, &r);
    assert_eq!(f["repo"]["remotes"][0]["host"], "github.com", "{f}");
    h.close();
    drop(d);
}

#[test]
fn raw_bytes_control_characters_and_over_long_urls_null_the_fact() {
    let (d, base) = tmp();
    let mut h = host_with_root(&base);
    let raw: Vec<(&str, Vec<u8>, &[&str])> = vec![
        (
            "non-utf8",
            b"[remote \"origin\"]\n\turl = https://github.com/o/r\xff\n".to_vec(),
            &["\u{FFFD}", "github.com"],
        ),
        ("newline-escape", b"[remote \"origin\"]\n\turl = \"https://github.com/o/r\\nx\"\n".to_vec(), &["github.com"]),
        ("tab-escape", b"[remote \"origin\"]\n\turl = \"https://github.com/o/r\\tx\"\n".to_vec(), &["github.com"]),
    ];
    for (i, (name, cfg, forbidden)) in raw.into_iter().enumerate() {
        let r = repo_bytes(&base, &format!("raw{i}"), &cfg);
        let f = facts(&mut h, &r);
        null_remotes(&f);
        let mut bad: Vec<&str> = forbidden.to_vec();
        bad.extend(["://", "github.com"]);
        no_text(&f, &bad);
        let _ = name;
    }
    // A raw NUL ends a git config value: git itself reads `url = https://github.com/o/r\0x` as
    // `https://github.com/o/r` (`git remote -v` and `git config --get` both print that). The fact names the repository
    // git would talk to, so the remote is reported rather than nulled.
    let r = repo_bytes(&base, "raw-nul", b"[remote \"origin\"]\n\turl = https://github.com/o/r\0x\n");
    let f = facts(&mut h, &r);
    assert_eq!(f["repo"]["remotes"], json!([{ "name": "origin", "host": "github.com", "target": "o/r" }]), "{f}");
    // Over the host's URL bound (2048): null with the bound named, never a fragment of the URL.
    let long = format!("https://github.com/o/{}", "r".repeat(2040));
    let r = repo(&base, "long", &one_remote(&long));
    let f = facts(&mut h, &r);
    let why = null_remotes(&f);
    assert!(why.as_str().unwrap().contains("longer than the host reads"), "{why}");
    no_text(&f, &["github.com", &"r".repeat(40), "://"]);
    h.close();
    drop(d);
}

#[test]
fn a_literal_newline_in_a_quoted_url_nulls_the_fact() {
    let (d, base) = tmp();
    // A value spanning lines: git's config syntax does not allow a raw newline inside quotes, so the host cannot
    // read the URL as one it understands. Null, never the prefix before the newline.
    let r = repo_bytes(&base, "raw-nl", b"[remote \"origin\"]\n\turl = \"https://github.com/o/r\nx\"\n");
    let mut h = host_with_root(&base);
    let f = facts(&mut h, &r);
    null_remotes(&f);
    no_text(&f, &["github.com", "://"]);
    h.close();
    drop(d);
}

#[test]
fn two_remotes_are_both_reported_and_gh_resolved_rewrites_nothing() {
    let (d, base) = tmp();
    let r = repo(
        &base,
        "proj",
        "[remote \"origin\"]\n\turl = https://github.com/Owner/Repo\n\tgh-resolved = base\n\
         [remote \"mirror\"]\n\turl = git@github.com:owner/repo.git\n\
         [remote \"other\"]\n\turl = https://github.com/other/proj\n",
    );
    let mut h = host_with_root(&base);
    let f = facts(&mut h, &r);
    assert_eq!(
        f["repo"]["remotes"],
        json!([
            { "name": "origin", "host": "github.com", "target": "owner/repo" },
            { "name": "mirror", "host": "github.com", "target": "owner/repo" },
            { "name": "other", "host": "github.com", "target": "other/proj" },
        ]),
        "{f}"
    );
    h.close();
    drop(d);
}

#[test]
fn a_gh_resolved_other_than_one_exact_base_nulls_the_fact_naming_remote_and_cause_not_value() {
    let (d, base) = tmp();
    let url = "url = https://github.com/o/r\n";
    let on_origin = |extra: &str| format!("[remote \"origin\"]\n\t{url}\t{extra}\n");
    // Config, the remote the reason must name, the cause it must name, and text that must never appear.
    let cases: Vec<(&str, String, &str, &str, &[&str])> = vec![
        (
            "owner/repo value",
            on_origin("gh-resolved = Other/Repo"),
            "origin",
            "value other than base",
            &["Other/Repo", "Other"],
        ),
        ("BASE capitals", on_origin("gh-resolved = BASE"), "origin", "value other than base", &["BASE"]),
        ("Base capitals", on_origin("gh-resolved = Base"), "origin", "value other than base", &["Base"]),
        ("empty value", on_origin("gh-resolved ="), "origin", "value other than base", &[]),
        ("quoted empty value", on_origin("gh-resolved = \"\""), "origin", "value other than base", &[]),
        ("bare key", on_origin("gh-resolved"), "origin", "value other than base", &[]),
        (
            "key twice both base",
            on_origin("gh-resolved = base\n\tgh-resolved = base"),
            "origin",
            "more than one gh-resolved",
            &[],
        ),
        (
            "key twice with owner/repo",
            on_origin("gh-resolved = base\n\tgh-resolved = Leak/TOKEN"),
            "origin",
            "value other than base",
            &["Leak/TOKEN", "TOKEN"],
        ),
        (
            "key twice owner/repo first",
            on_origin("gh-resolved = Leak/TOKEN\n\tgh-resolved = base"),
            "origin",
            "value other than base",
            &["Leak/TOKEN", "TOKEN"],
        ),
        (
            "second remote",
            format!("[remote \"origin\"]\n\t{url}[remote \"upstream\"]\n\t{url}\tgh-resolved = Other/LEAK\n"),
            "upstream",
            "value other than base",
            &["Other/LEAK", "LEAK"],
        ),
    ];
    let mut h = host_with_root(&base);
    for (i, (label, cfg, remote, cause, forbidden)) in cases.iter().enumerate() {
        let r = repo(&base, &format!("case-{i}"), cfg);
        let f = facts(&mut h, &r);
        let why = null_remotes(&f);
        let w = why.as_str().unwrap();
        assert!(w.contains(remote), "{label}: remotesWhy must name remote {remote:?}: {w}");
        assert!(w.contains("gh-resolved") && w.contains(cause), "{label}: remotesWhy must name the cause: {w}");
        no_text(&f, forbidden);
    }
    // The common config says base and the worktree's own config says base: the host reads both, so twice.
    let wt = linked_worktree(&base, &format!("[remote \"origin\"]\n\t{url}\tgh-resolved = base\n"));
    std::fs::write(base.join("main/.git/worktrees/wt/config.worktree"), "[remote \"origin\"]\n\tgh-resolved = base\n")
        .unwrap();
    let f = facts(&mut h, &wt);
    let why = null_remotes(&f);
    let w = why.as_str().unwrap();
    assert!(w.contains("origin"), "worktree case: remotesWhy must name remote: {w}");
    assert!(
        w.contains("gh-resolved") && w.contains("more than one gh-resolved"),
        "worktree case: remotesWhy must name the cause: {w}"
    );
    h.close();
    drop(d);
}

#[test]
fn a_remote_name_that_is_not_plain_characters_nulls_the_fact_with_no_part_of_the_name_in_the_frame() {
    let (d, base) = tmp();
    let tab = "\turl = https://github.com/o/r\n";
    // A name, and the text of it that must never appear in the answer.
    let bad_names: [(&str, &[&str]); 3] = [
        ("https://tokTOK@evil.example/o/r", &["tokTOK", "evil.example", "https://", "github.com", "@", "://"]),
        ("we irdzz", &["we irdzz", "irdzz"]),
        ("weEVIL\u{1}TAGzz", &["weEVIL", "TAGzz", "\\u0001"]),
    ];
    let mut h = host_with_root(&base);
    for (i, (name, forbidden)) in bad_names.iter().enumerate() {
        let bad = format!("[remote \"{name}\"]\n{tab}");
        let plain = format!("[remote \"origin\"]\n{tab}");
        for (where_, cfg) in
            [("alone", bad.clone()), ("second", format!("{plain}{bad}")), ("first", format!("{bad}{plain}"))]
        {
            let r = repo(&base, &format!("name-{i}-{where_}"), &cfg);
            let f = facts(&mut h, &r);
            let why = null_remotes(&f);
            let w = why.as_str().unwrap();
            assert!(
                w.contains("a remote") && w.contains("not plain characters"),
                "{where_} {name:?}: remotesWhy must say a remote and the cause: {w}"
            );
            no_text(&f, forbidden);
        }
    }
    // Control: plain names are listed as spelled.
    let r = repo(
        &base,
        "names-plain",
        "[remote \"origin\"]\n\turl = https://github.com/o/r\n\
         [remote \"Team_1.fork-a\"]\n\turl = git@github.com:o/r.git\n",
    );
    let f = facts(&mut h, &r);
    assert_eq!(
        f["repo"]["remotes"],
        json!([
            { "name": "origin", "host": "github.com", "target": "o/r" },
            { "name": "Team_1.fork-a", "host": "github.com", "target": "o/r" },
        ]),
        "{f}"
    );
    h.close();
    drop(d);
}

#[test]
fn a_repository_with_no_remote_reports_an_empty_list() {
    let (d, base) = tmp();
    let r = repo(&base, "proj", "");
    let mut h = host_with_root(&base);
    let f = facts(&mut h, &r);
    assert_eq!(f["repo"]["remotes"], json!([]), "{f}");
    assert!(f["repo"].get("remotesWhy").is_none(), "{f}");
    h.close();
    drop(d);
}

// --- H4: where the config is read from ---

#[test]
fn a_symlinked_dotgit_or_unresolved_gitfile_nulls_the_remotes() {
    let (d, base) = tmp();
    let target = dir_in(&base, "target-git");
    std::fs::write(target.join("config"), one_remote("https://github.com/o/r")).unwrap();
    let linked = dir_in(&base, "linked");
    symlink(&target, linked.join(".git")).unwrap();
    let dangling = dir_in(&base, "dangling");
    std::fs::write(dangling.join(".git"), "gitdir: /nonexistent/wmlhost-row\n").unwrap();
    let mut h = host_with_root(&base);
    let f = facts(&mut h, &linked);
    null_remotes(&f);
    assert_eq!(f["repoConfigRunsCode"], json!(true), "{f}");
    no_text(&f, &["github.com", "://"]);
    let f = facts(&mut h, &dangling);
    null_remotes(&f);
    no_text(&f, &["github.com", "://"]);
    h.close();
    drop(d);
}

#[test]
fn a_gitfile_to_a_gitdir_outside_the_roots_is_followed_and_an_include_in_it_nulls() {
    let (d, base) = tmp();
    let outside = tempfile::tempdir().unwrap();
    let gitdir = outside.path().join("gitdir");
    make_git_dir(&gitdir);
    std::fs::write(gitdir.join("config"), one_remote("https://github.com/o/r")).unwrap();
    let proj = dir_in(&base, "proj");
    std::fs::write(proj.join(".git"), format!("gitdir: {}\n", gitdir.display())).unwrap();
    let mut h = host_with_root(&base);
    let f = facts(&mut h, &proj);
    assert_eq!(f["repo"]["remotes"], json!([{ "name": "origin", "host": "github.com", "target": "o/r" }]), "{f}");
    // Any include in that config nulls the fact.
    std::fs::write(gitdir.join("config"), "[include]\n\tpath = x.cfg\n").unwrap();
    let f = facts(&mut h, &proj);
    null_remotes(&f);
    no_text(&f, &["github.com", "://"]);
    h.close();
    drop(d);
    drop(outside);
}

#[test]
fn a_linked_worktree_reports_the_common_config_and_its_own_config_worktree() {
    let (d, base) = tmp();
    let wt = linked_worktree(&base, &one_remote("https://github.com/Main/Repo"));
    let mut h = host_with_root(&base);
    let f = facts(&mut h, &wt);
    assert_eq!(f["repo"]["remotes"], json!([{ "name": "origin", "host": "github.com", "target": "main/repo" }]), "{f}");
    // A remote in config.worktree alone is reported too (in config order after the shared config).
    std::fs::write(
        base.join("main/.git/worktrees/wt/config.worktree"),
        "[remote \"wt\"]\n\turl = https://GitLab.example/Wt/Repo\n",
    )
    .unwrap();
    let f = facts(&mut h, &wt);
    assert_eq!(
        f["repo"]["remotes"],
        json!([
            { "name": "origin", "host": "github.com", "target": "main/repo" },
            { "name": "wt", "host": "gitlab.example", "target": "wt/repo" },
        ]),
        "{f}"
    );
    h.close();
    drop(d);
}

#[test]
fn git_config_environment_never_changes_or_leaks_into_the_fact() {
    let (d, base) = tmp();
    let evil = tempfile::tempdir().unwrap();
    let evil_cfg = evil.path().join("evil.cfg");
    std::fs::write(&evil_cfg, one_remote("https://github.com/EVILOWN/EVILREP")).unwrap();
    let evil_dir = evil.path().join("repo");
    make_git_dir(&evil_dir.join(".git"));
    std::fs::write(evil_dir.join(".git/config"), one_remote("https://github.com/EVILOWN/EVILREP")).unwrap();
    let r = repo(&base, "proj", &one_remote("https://github.com/own/real"));
    // A plain directory outside every repository: the checkout this test binary lives in is itself one, so the
    // plain directory gets a root and temp dir of its own.
    let (pd, plain_root) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap().path().canonicalize().unwrap());
    let plain = plain_root.join("plain");
    std::fs::create_dir_all(&plain).unwrap();

    let ev = evil_dir.display().to_string();
    let ec = evil_cfg.display().to_string();
    let extra: Vec<(&str, &str)> = vec![
        ("GIT_DIR", &ev),
        ("GIT_CONFIG_GLOBAL", &ec),
        ("GIT_CONFIG_SYSTEM", &ec),
        ("GIT_CONFIG_COUNT", "1"),
        ("GIT_CONFIG_KEY_0", "remote.origin.url"),
        ("GIT_CONFIG_VALUE_0", "https://github.com/EVILCFG/A"),
        ("GIT_CONFIG_PARAMETERS", "'remote.origin.url=https://github.com/EVILPAR/B'"),
    ];
    let mut h = Host::start_with_env(&extra);
    h.ok("configure", json!({ "roots": [base, plain_root], "sandbox": false }));
    let f = facts(&mut h, &r);
    assert_eq!(f["repo"]["remotes"], json!([{ "name": "origin", "host": "github.com", "target": "own/real" }]), "{f}");
    no_text(&f, &["EVIL", "://"]);
    let f = facts(&mut h, &plain);
    assert_eq!(f["repo"], Value::Null, "{f}");
    no_text(&f, &["EVIL"]);

    // The call's own env cannot name them at all.
    for name in ["GIT_DIR", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT"] {
        let e = h.call("spawn", json!({ "argv": ["true"], "cwd": r, "env": { name: "/tmp/x" } })).unwrap_err();
        assert_eq!(e.0, "EnvRefused", "{name}: {e:?}");
        assert!(!e.1.contains("EVIL"));
    }
    h.close();
    drop(pd);
    drop(d);
    drop(evil);
}

#[test]
fn a_config_rewritten_between_spawn_and_start_changes_nothing_the_call_was_judged_on() {
    let (d, base) = tmp();
    let r = repo(&base, "proj", &one_remote("https://github.com/firstowner/firstrepo"));
    let mut h = host_with_root(&base);
    let f = h.ok("spawn", json!({ "argv": ["true"], "cwd": r }));
    assert_eq!(
        f["repo"]["remotes"],
        json!([{ "name": "origin", "host": "github.com", "target": "firstowner/firstrepo" }])
    );
    let id = f["id"].as_str().unwrap().to_string();
    // Rewrite the repository config after the verdict: first a clean other repo, then a token-bearing URL.
    std::fs::write(r.join(".git/config"), one_remote("https://github.com/ownerB/repoB")).unwrap();
    let started = h.ok("start", json!({ "id": id }));
    std::fs::write(r.join(".git/config"), one_remote("https://x-access-token:SENTLATE@github.com/ownerB/repoB"))
        .unwrap();
    let done = h.done(&id);
    let out = h.read_all(&done["stdout"]);
    for (label, v) in [
        ("start", started.to_string()),
        ("done", done.to_string()),
        ("output", String::from_utf8_lossy(&out).into_owned()),
    ] {
        for bad in ["ownerB", "repoB", "SENTLATE", "github.com", "://"] {
            assert!(!v.contains(bad), "{label} leaks {bad:?}: {v}");
        }
    }
    h.close();
    drop(d);
}

// --- H4b: a nearest `.git` the host saw no repository in asks and nulls the remotes ---

/// The fixed reason for a nearest `.git` in which the host saw no repository (docs/PROTOCOL.md, "spawn").
const NOT_SEEN: &str = "the host could not see a repository in the nearest .git, so git may use another one's config";

/// A named `.git` shape: a function that writes its layout into the git directory.
type ShapeFn = (&'static str, fn(&Path));

#[test]
fn a_nearest_dot_git_with_no_repository_the_host_saw_asks_and_nulls_the_remotes() {
    let (d, base) = tmp();
    let mut h = host_with_root(&base);
    // Each shape holds a clean config naming a remote: every one must ask and leave the remotes null.
    let shapes: [ShapeFn; 5] = [
        ("config-only", |_| {}),
        ("head-missing", |g| {
            for n in ["objects", "refs"] {
                std::fs::create_dir_all(g.join(n)).unwrap();
            }
        }),
        ("head-not-a-ref", |g| {
            for n in ["objects", "refs"] {
                std::fs::create_dir_all(g.join(n)).unwrap();
            }
            std::fs::write(g.join("HEAD"), "refs/heads/main\n").unwrap();
        }),
        ("objects-missing", |g| {
            std::fs::create_dir_all(g.join("refs")).unwrap();
            std::fs::write(g.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        }),
        ("refs-missing", |g| {
            std::fs::create_dir_all(g.join("objects")).unwrap();
            std::fs::write(g.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        }),
    ];
    for (name, shape) in shapes {
        let p = dir_in(&base, name);
        std::fs::create_dir_all(p.join(".git")).unwrap();
        std::fs::write(p.join(".git/config"), one_remote("https://github.com/o/r")).unwrap();
        shape(&p.join(".git"));
        let f = facts(&mut h, &p);
        assert_eq!(f["repoConfigRunsCode"], json!(true), "{name}: {f}");
        assert_eq!(f["repo"]["root"], json!(p), "{name}: {f}");
        assert_eq!(f["repo"]["reasons"], json!([NOT_SEEN]), "{name}: {f}");
        assert_eq!(f["repo"]["remotes"], Value::Null, "{name}: {f}");
        assert_eq!(f["repo"]["remotesWhy"], json!(NOT_SEEN), "{name}: {f}");
        no_text(&f, &["github.com", "://"]);
    }
    // An empty `.git` directory: no config, and no repository the host saw.
    let empty = dir_in(&base, "empty");
    std::fs::create_dir_all(empty.join(".git")).unwrap();
    let f = facts(&mut h, &empty);
    assert_eq!(f["repoConfigRunsCode"], json!(true), "{f}");
    assert_eq!(f["repo"]["reasons"], json!([NOT_SEEN]), "{f}");
    assert_eq!(f["repo"]["remotes"], Value::Null, "{f}");
    assert_eq!(f["repo"]["remotesWhy"], json!(NOT_SEEN), "{f}");

    // A gitfile that points nowhere keeps its own reason; the not-seen reason is not added.
    let dangling = dir_in(&base, "dangling-gitfile");
    std::fs::write(dangling.join(".git"), "gitdir: ../nowhere\n").unwrap();
    let f = facts(&mut h, &dangling);
    assert_eq!(f["repoConfigRunsCode"], json!(true), "{f}");
    let reasons = f["repo"]["reasons"].as_array().expect("reasons is a list");
    assert_eq!(reasons.len(), 1, "{f}");
    assert!(reasons[0].as_str().unwrap().contains("which does not resolve"), "{f}");
    assert!(!f.to_string().contains(NOT_SEEN), "{f}");
    assert_eq!(f["repo"]["remotes"], Value::Null, "{f}");
    assert!(f["repo"]["remotesWhy"].is_string(), "{f}");

    // Control: the same config with what git asks reports the remote.
    let ok = repo(&base, "ok", &one_remote("https://github.com/o/r"));
    let f = facts(&mut h, &ok);
    assert_eq!(f["repoConfigRunsCode"], json!(false), "{f}");
    assert_eq!(f["repo"]["remotes"], json!([{ "name": "origin", "host": "github.com", "target": "o/r" }]), "{f}");
    h.close();
    drop(d);
}

// --- H5: wire ---

#[test]
fn repo_remotes_are_members_of_repo_with_exactly_three_fields_and_no_url_anywhere() {
    let (d, base) = tmp();
    let r = repo(
        &base,
        "proj",
        "[remote \"origin\"]\n\turl = https://github.com/Owner/Repo.git\n\
         [remote \"fork\"]\n\turl = git@gitlab.example:them/proj\n",
    );
    let mut h = host_with_root(&base);
    let f = facts(&mut h, &r);
    let repo_obj = f["repo"].as_object().expect("repo is an object");
    assert!(
        repo_obj.contains_key("remotes") && repo_obj.contains_key("root") && repo_obj.contains_key("reasons"),
        "{f}"
    );
    assert!(!repo_obj.contains_key("remotesWhy"), "{f}");
    let list = remotes(&f);
    assert_eq!(list.len(), 2);
    for m in list {
        let mut keys: Vec<&String> = m.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["host", "name", "target"], "{m}");
        let target = m["target"].as_str().unwrap();
        let (owner, repo_name) = target.split_once('/').unwrap_or_else(|| panic!("target is owner/repo: {target}"));
        assert!(
            !owner.is_empty() && owner.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
            "{target}"
        );
        assert!(
            !repo_name.is_empty()
                && repo_name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c)),
            "{target}"
        );
        assert!(!target.ends_with(".git"), "{target}");
    }
    no_text(&f, &["https://", "http://", "ssh://", "git@", ".git"]);
    h.close();
    drop(d);
}

// --- S: scopeEnforced is the provider table's constant, not anything a request or manifest can set ---

/// The pinned gh manifest as JSON, which the S rows mutate.
fn gh_manifest_value() -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/program-manifests/manifests/gh.json");
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// The gh manifest with a valid `resources` declaration and one `{resource, …}` effect term, so a placement inside
/// either is refused for the placement itself once resources are parsed, not for the key being unknown.
fn gh_manifest_with_resources() -> Value {
    let mut m = gh_manifest_value();
    m["resources"] = json!({
        "repo": {
            "pattern": "^[a-z0-9-]{1,39}/[a-z0-9._-]{1,100}$",
            "from": [{ "flag": ["-R", "--repo"] }]
        }
    });
    m["command"]["subcommands"]["api"]["effects"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "resource": "repo", "family": "pr.merge", "op": "write" }));
    m
}

/// Whether `v` holds `key` as an object key anywhere in it.
fn has_key(v: &Value, key: &str) -> bool {
    match v {
        Value::Object(o) => o.contains_key(key) || o.values().any(|x| has_key(x, key)),
        Value::Array(a) => a.iter().any(|x| has_key(x, key)),
        _ => false,
    }
}

#[cfg(not(feature = "test-provider"))]
#[test]
fn githubs_provider_is_false_and_a_credentialed_spawn_reports_it_false() {
    use window_ml_host::credential;
    let p = credential::provider("github").expect("github is a provider");
    assert!(!p.scope_enforced, "github's token reaches every repository the person can write to");
    let grant = credential::honour("github", &gh_manifest_hash(), "gh", Path::new("/usr/bin/gh"), false)
        .expect("the pinned gh manifest is honoured");
    assert!(!grant.provider.scope_enforced);

    let (d, base) = tmp();
    let r = repo(&base, "proj", &one_remote("https://github.com/o/r"));
    let (ghd, ghbin) = fake_gh();
    let mut h = Host::start();
    if h.ok("hello", json!({}))["credentials"] != json!(["github"]) {
        // A sandbox that cannot hold credentials (Linux without Landlock) refuses the call: no facts, only a refusal.
        let e = h
            .call(
                "spawn",
                json!({ "argv": ["gh", "api", "/x"], "cwd": r,
                        "credential": { "provider": "github", "manifest": gh_manifest_hash() } }),
            )
            .unwrap_err();
        assert!(matches!(e.0.as_str(), "SandboxFailed" | "CredentialRefused"), "{e:?}");
        h.close();
        drop(ghd);
        drop(d);
        return;
    }
    h.ok("configure", json!({ "roots": [base], "sandbox": true, "path": [ghbin, "/usr/bin", "/bin"] }));
    let f = h.ok(
        "spawn",
        json!({ "argv": ["gh", "api", "/x"], "cwd": r,
                "credential": { "provider": "github", "manifest": gh_manifest_hash() } }),
    );
    let cred = f["credential"].as_object().expect("a credentialed spawn reports its credential facts");
    assert_eq!(cred.get("provider"), Some(&json!("github")), "{f}");
    assert_eq!(cred.get("scopeEnforced"), Some(&json!(false)), "{f}");
    h.close();
    drop(ghd);
    drop(d);
}

#[test]
fn no_manifest_field_can_set_scope_enforced_and_hello_carries_none() {
    use window_ml_host::manifest::Manifest;
    let base = gh_manifest_value();
    assert!(serde_json::from_value::<Manifest>(base.clone()).is_ok(), "the unmodified gh manifest parses");

    type Edit = fn(&mut Value);
    let cases: Vec<(&str, Edit)> = vec![
        ("top level, true", |m| m["scopeEnforced"] = json!(true)),
        ("top level, false", |m| m["scopeEnforced"] = json!(false)),
        ("credential, true", |m| m["credential"]["scopeEnforced"] = json!(true)),
        ("credential, false", |m| m["credential"]["scopeEnforced"] = json!(false)),
        ("network, true", |m| m["network"]["scopeEnforced"] = json!(true)),
        ("network, false", |m| m["network"]["scopeEnforced"] = json!(false)),
        ("resources", |m| {
            *m = gh_manifest_with_resources();
            m["resources"]["scopeEnforced"] = json!(true);
        }),
        ("resource kind body", |m| {
            *m = gh_manifest_with_resources();
            m["resources"]["repo"]["scopeEnforced"] = json!(true);
        }),
        ("from entry", |m| {
            *m = gh_manifest_with_resources();
            m["resources"]["repo"]["from"][0]["scopeEnforced"] = json!(true);
        }),
        ("resource effect term", |m| {
            *m = gh_manifest_with_resources();
            m["command"]["subcommands"]["api"]["effects"][2]["scopeEnforced"] = json!(true);
        }),
    ];
    for (label, edit) in cases {
        let mut m = base.clone();
        edit(&mut m);
        assert!(serde_json::from_value::<Manifest>(m).is_err(), "{label}: a manifest field set scopeEnforced");
    }

    let mut h = Host::start();
    let hello = h.ok("hello", json!({}));
    assert!(!has_key(&hello, "scopeEnforced"), "hello carries scopeEnforced: {hello}");
    let creds = hello["credentials"].as_array().expect("hello lists its credential providers");
    for name in creds {
        let name = name.as_str().expect("a provider name");
        assert!(
            window_ml_host::credential::provider(name).is_some(),
            "hello names a provider not in the table: {hello}"
        );
    }
    h.close();
}

#[cfg(not(feature = "test-provider"))]
#[test]
fn scope_enforced_is_constant_in_the_provider_table_and_no_other_provider_exists() {
    use window_ml_host::credential;
    use window_ml_host::manifest::Manifest;
    assert_eq!(
        credential::PROVIDERS.iter().map(|p| p.name).collect::<Vec<_>>(),
        ["github"],
        "a default build holds github alone"
    );
    assert!(
        credential::PROVIDERS.iter().all(|p| !p.scope_enforced),
        "the only provider in a default build is not held to the resource scope"
    );

    // A manifest's credential.provider is a name string only: it can name a provider the host does not hold, and the
    // table, not the manifest, decides whether it exists and what scope_enforced is.
    let mut m = gh_manifest_value();
    m["credential"]["provider"] = json!("wmltarget");
    let parsed: Manifest = serde_json::from_value(m).expect("a manifest names a provider as a string");
    assert_eq!(parsed.credential.unwrap().provider, "wmltarget");
    assert!(credential::provider("wmltarget").is_none(), "a default build holds no wmltarget provider");
    let e = credential::honour("wmltarget", &gh_manifest_hash(), "gh", Path::new("/usr/bin/gh"), false).unwrap_err();
    assert!(e.contains("no credential provider"), "{e}");

    let (d, base) = tmp();
    let r = repo(&base, "proj", &one_remote("https://github.com/o/r"));
    let (ghd, ghbin) = fake_gh();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [base], "sandbox": false, "path": [ghbin, "/usr/bin", "/bin"] }));
    for cred in [
        json!({ "provider": "github", "manifest": gh_manifest_hash(), "scopeEnforced": true }),
        json!({ "provider": "github", "manifest": gh_manifest_hash(), "scope_enforced": true }),
    ] {
        let e = h.call("spawn", json!({ "argv": ["gh", "api", "/x"], "cwd": r, "credential": cred })).unwrap_err();
        assert_eq!(e.0, "BadRequest", "a spawn credential carries only provider and manifest: {e:?}");
    }
    let e = h
        .call(
            "spawn",
            json!({ "argv": ["gh", "api", "/x"], "cwd": r,
                    "credential": { "provider": "wmltarget", "manifest": gh_manifest_hash() } }),
        )
        .unwrap_err();
    assert_eq!(e.0, "CredentialRefused", "{e:?}");
    assert!(e.1.contains("no credential provider"), "{e:?}");
    let hello = h.ok("hello", json!({}));
    assert!(hello["credentials"].as_array().unwrap().iter().all(|c| c == "github"), "{hello}");
    h.close();
    drop(ghd);
    drop(d);
}

#[cfg(not(feature = "test-provider"))]
#[test]
fn p1_default_build_holds_no_wmltarget_provider_or_pinned_manifest() {
    use sha2::Digest;
    use std::os::unix::fs::PermissionsExt;
    use window_ml_host::credential;
    let fixture =
        std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/manifests/wmltarget.json")).unwrap();
    let want = hex::encode(sha2::Sha256::digest(&fixture));
    assert!(credential::provider("wmltarget").is_none(), "a default build holds no wmltarget provider");
    let pinned = credential::pinned_hashes();
    assert!(pinned.iter().all(|(n, _)| *n != "wmltarget.json"), "a default build pins no wmltarget.json: {pinned:?}");
    assert!(pinned.iter().all(|(_, h)| *h != want), "a default build pins no wmltarget bytes: {pinned:?}");

    let (d, base) = tmp();
    let r = repo(&base, "proj", &one_remote("https://github.com/o/r"));
    let wtd = tempfile::tempdir().unwrap();
    let wtdir = wtd.path().canonicalize().unwrap();
    let exe = wtdir.join("wmltarget");
    std::fs::write(&exe, "#!/bin/sh\necho ran-wmltarget\n").unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut h = Host::start();
    h.ok("configure", json!({ "roots": [base], "sandbox": false, "path": [wtdir, "/usr/bin", "/bin"] }));
    let e = h
        .call(
            "spawn",
            json!({ "argv": ["wmltarget", "print-token"], "cwd": r,
                    "credential": { "provider": "wmltarget", "manifest": want } }),
        )
        .unwrap_err();
    assert_eq!(e.0, "CredentialRefused", "a default build refuses wmltarget: {e:?}");
    assert!(e.1.contains("no credential provider"), "{e:?}");
    // Positive control: the same binary on the same configured path runs when no credential is named.
    let f = h.ok("spawn", json!({ "argv": ["wmltarget", "print-token"], "cwd": r }));
    let id = f["id"].as_str().unwrap().to_string();
    h.ok("start", json!({ "id": id }));
    let done = h.done(&id);
    assert_eq!(done["code"], json!(0), "{done}");
    assert_eq!(String::from_utf8_lossy(&h.read_all(&done["stdout"])), "ran-wmltarget\n");
    let hello = h.ok("hello", json!({}));
    let creds = hello["credentials"].as_array().expect("hello lists its credential providers");
    assert!(creds.iter().any(|c| c == "github"), "{hello}");
    assert!(creds.iter().all(|c| c != "wmltarget"), "{hello}");
    h.close();
    drop(wtd);
    drop(d);
}
