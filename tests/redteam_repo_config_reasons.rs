//! redteam_repo_config_reasons.rs — what a repository's own config may make a reason say, and what it must never say.
//!
//! The property: `RepoConfig::reasons` names a key by its section, subsection and name, each plain (ASCII letters,
//! digits, `. _ - /`, nonempty, at most 64 bytes) or `*`, and never a config value or an included file's path. A path a
//! gitfile or `commondir` names is shown bounded (256 characters, a cut one ending in `…`, controls as `?`). A
//! repository whose config cannot be read asks.

use std::path::Path;
use std::process::{Command, Stdio};

use window_ml_host::gitconfig::{RepoConfig, inspect};

const MARKER: &str = "ZXQMARKER";

/// What git asks of a repository's directory, and no config: `objects`, `refs` and a `HEAD` that reads as one.
fn make_git_dir(git_dir: &Path) {
    for d in ["objects", "refs"] {
        std::fs::create_dir_all(git_dir.join(d)).unwrap();
    }
    std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
}

/// What git asks of a linked worktree's repository: a `HEAD` in its own git directory, `objects` and `refs` in the
/// common one.
fn make_worktree_repository(root: &Path, gitdir: &Path) {
    for d in ["objects", "refs"] {
        std::fs::create_dir_all(root.join(".git").join(d)).unwrap();
    }
    std::fs::write(gitdir.join("HEAD"), "ref: refs/heads/wt\n").unwrap();
}

fn repo_at(root: &Path, cfg: &[u8], files: &[(&str, &[u8])]) {
    make_git_dir(&root.join(".git"));
    std::fs::write(root.join(".git/config"), cfg).unwrap();
    for (rel, body) in files {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, body).unwrap();
    }
}

fn inspect_cfg(cfg: &[u8]) -> (tempfile::TempDir, RepoConfig) {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    repo_at(&root, cfg, &[]);
    let r = inspect(&root).expect("a repository");
    (d, r)
}

fn asks(cfg: &[u8]) -> (tempfile::TempDir, RepoConfig) {
    let (d, r) = inspect_cfg(cfg);
    assert!(r.runs_code, "expected an ask for {:?}; reasons: {:?}", String::from_utf8_lossy(cfg), r.reasons);
    assert!(!r.reasons.is_empty(), "runs_code with no reason");
    (d, r)
}

fn clean(cfg: &[u8]) -> (tempfile::TempDir, RepoConfig) {
    let (d, r) = inspect_cfg(cfg);
    assert!(!r.runs_code, "expected no ask for {:?}; reasons: {:?}", String::from_utf8_lossy(cfg), r.reasons);
    assert!(r.reasons.is_empty(), "clean repository has reasons: {:?}", r.reasons);
    (d, r)
}

fn assert_no_marker(r: &RepoConfig, marker: &str) {
    for w in &r.reasons {
        assert!(!w.contains(marker), "reason {w:?} carries the marker {marker:?}");
    }
}

fn is_plain(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c))
}

/// Every key a reason names (the part before " runs a program (" or ": ") has only plain characters and `*`, and no
/// component is longer than 64 bytes. Returns whether the reason had a key shape this check reads.
fn assert_key_shown(reason: &str) -> bool {
    assert!(!reason.contains('\0'), "reason carries a NUL: {reason:?}");
    assert!(!reason.contains('\n') && !reason.contains('\r'), "reason spans lines: {reason:?}");
    let shown = if let Some((k, _)) = reason.split_once(" runs a program (") {
        k
    } else if reason.starts_with("include.path: ") || reason.starts_with("includeif.") {
        reason.split_once(": ").map(|(k, _)| k).unwrap_or(reason)
    } else {
        return false;
    };
    for token in shown.split('.') {
        assert!(token == "*" || is_plain(token), "reason {reason:?} shows component {token:?}, not plain or *");
    }
    for run in shown.split(['.', '*']) {
        assert!(run.len() <= 64, "reason {reason:?} shows a component longer than 64: {run:?}");
    }
    true
}

fn assert_all_reasons_safe(r: &RepoConfig) {
    let mut checked = 0usize;
    for w in &r.reasons {
        if assert_key_shown(w) {
            checked += 1;
        }
    }
    assert!(checked >= 1, "no reason had a key shape to check: {:?}", r.reasons);
}

fn assert_reasons_safe_for(cfg: &str, r: &RepoConfig) {
    assert!(!r.runs_code || !r.reasons.is_empty(), "{cfg:?}: runs_code with no reason");
    let mut checked = 0usize;
    for w in &r.reasons {
        assert!(!w.contains('\0'), "{cfg:?}: reason carries a NUL: {w:?}");
        assert!(!w.contains('\n') && !w.contains('\r'), "{cfg:?}: reason spans lines: {w:?}");
        let shown = if let Some((k, _)) = w.split_once(" runs a program (") {
            k
        } else if w.starts_with("include.path: ") || w.starts_with("includeif.") {
            w.split_once(": ").map(|(k, _)| k).unwrap_or(w)
        } else {
            continue;
        };
        checked += 1;
        for token in shown.split('.') {
            assert!(token == "*" || is_plain(token), "{cfg:?}: reason {w:?} shows component {token:?}, not plain or *");
        }
        for run in shown.split(['.', '*']) {
            assert!(run.len() <= 64, "{cfg:?}: reason {w:?} shows a component longer than 64: {run:?}");
        }
    }
    assert!(checked >= 1, "{cfg:?}: no reason had a key shape to check: {:?}", r.reasons);
}

fn reason_for(cfg: &str) -> (tempfile::TempDir, RepoConfig) {
    let (d, r) = asks(cfg.as_bytes());
    assert_reasons_safe_for(cfg, &r);
    (d, r)
}

// --- 1. a config value never appears in a reason ---

#[test]
fn a_reason_never_carries_a_config_value() {
    let m = MARKER;
    // A marker in a value never reaches the reason, for each program-key family the protocol names.
    let value_cases: Vec<String> = vec![
        format!("[core]\nfsmonitor = {m}\n"),
        format!("[core]\npager = {m}\n"),
        format!("[pager]\ndiff = {m}\n"),
        format!("[core]\nhooksPath = {m}\n"),
        format!("[core]\nsshCommand = {m}\n"),
        format!("[diff \"d\"]\ntextconv = {m}\n"),
        format!("[filter \"f\"]\nsmudge = {m}\n"),
        format!("[credential]\nhelper = {m}\n"),
        format!("[alias]\nst = {m}\n"),
        format!("[gpg]\nprogram = {m}\n"),
        format!("[remote \"origin\"]\nuploadpack = {m}\n"),
        format!("[remote \"origin\"]\nurl = ext::{m}\n"),
    ];
    for cfg in value_cases {
        let (_d, r) = asks(cfg.as_bytes());
        assert_all_reasons_safe(&r);
        assert_no_marker(&r, m);
        for piece in ["ZXQ", "MARKER"] {
            assert!(!r.reasons.iter().any(|w| w.contains(piece)), "{cfg:?}: {piece} in {:?}", r.reasons);
        }
    }

    // A marker inside a component that fails the plain test is replaced whole by *.
    let hidden = [
        (
            format!("[url \"https://u:{m}@h.example/\"]\ninsteadOf = https://x/\n"),
            "url.*.insteadof runs a program (transport enabler)",
        ),
        (
            format!("[credential \"https://u:{m}@h.example/\"]\nhelper = x\n"),
            "credential.*.helper runs a program (credential helper)",
        ),
        (
            format!("[remote \"https://u:{m}@h.example/\"]\nuploadpack = x\n"),
            "remote.*.uploadpack runs a program (remote program)",
        ),
        (format!("[filter \"https://u:{m}@h.example/\"]\nsmudge = x\n"), "filter.*.* runs a program (filter)"),
        (format!("[alias \"https://u:{m}@h.example/\"]\nk = x\n"), "alias.*.* runs a program (alias)"),
    ];
    for (cfg, shown) in hidden {
        let (_d, r) = reason_for(&cfg);
        assert_eq!(r.reasons, [shown], "{cfg:?}");
        assert_no_marker(&r, m);
        assert!(
            !r.reasons.iter().any(|w| w.contains("https://") || w.contains("u:") || w.contains("h.example")),
            "{cfg:?}: {:?}",
            r.reasons
        );
    }

    // Control: a plain short marker as a subsection is shown whole.
    let (_d, r) = reason_for(&format!("[url \"{m}\"]\ninsteadOf = https://x/\n"));
    assert_eq!(r.reasons, [format!("url.{m}.insteadof runs a program (transport enabler)")]);
    let (_d, r) = reason_for(&format!("[credential \"{m}\"]\nhelper = x\n"));
    assert_eq!(r.reasons, [format!("credential.{m}.helper runs a program (credential helper)")]);

    // The same harness names the plain key it flagged and never its value.
    let (_d, r) = asks(b"[core]\nfsmonitor = /x\n");
    assert!(r.reasons.iter().any(|w| w.contains("core.fsmonitor")), "{:?}", r.reasons);
    assert!(!r.reasons.iter().any(|w| w.contains("/x")), "{:?}", r.reasons);
}

// --- 2. section, subsection and key are plain and bounded, else * ---

#[test]
fn a_plain_component_is_shown_and_anything_else_is_a_star() {
    let k64 = "k".repeat(64);
    let sub64 = "s".repeat(64);
    let sub65 = "s".repeat(65);
    let long_name = "n".repeat(300);

    let exact: Vec<(String, String)> = vec![
        // Plain shapes stay verbatim, at 64 bytes and with the allowed marks.
        ("[alias]\nst = v".into(), "alias.st runs a program (alias)".into()),
        ("[alias \"a/b.c_d-e\"]\nk = v".into(), "alias.a/b.c_d-e.k runs a program (alias)".into()),
        (format!("[alias]\n{} = v", k64), format!("alias.{} runs a program (alias)", k64)),
        (format!("[alias]\n{} = v", "k".repeat(65)), "alias.* runs a program (alias)".into()),
        (format!("[alias]\n{} = v", long_name), "alias.* runs a program (alias)".into()),
        (format!("[alias \"{}\"]\nk = v", sub64), format!("alias.{}.k runs a program (alias)", sub64)),
        (format!("[alias \"{}\"]\nk = v", sub65), "alias.*.* runs a program (alias)".into()),
        // 65 bytes with a dot inside is one component, so it is hidden whole.
        (
            format!("[alias \"{}.{}\"]\nk = v", "a".repeat(40), "b".repeat(40)),
            "alias.*.* runs a program (alias)".into(),
        ),
        // Non-ASCII and other marks are not plain.
        ("[alias \"naïve\"]\nk = v".into(), "alias.*.* runs a program (alias)".into()),
        ("[alias \"a b\"]\nk = v".into(), "alias.*.* runs a program (alias)".into()),
        ("[alias \"a@b\"]\nk = v".into(), "alias.*.* runs a program (alias)".into()),
        ("[alias \"a:b\"]\nk = v".into(), "alias.*.* runs a program (alias)".into()),
        ("[alias \"a\tb\"]\nk = v".into(), "alias.*.* runs a program (alias)".into()),
        (format!("[filter \"lfs\"]\n{} = v", long_name), "filter.lfs.* runs a program (filter)".into()),
        (format!("[pager]\n{} = v", long_name), "pager.* runs a program (pager)".into()),
        (format!("[pager]\n{} = v", "p".repeat(64)), format!("pager.{} runs a program (pager)", "p".repeat(64))),
        // A hidden subsection hides the matched name too when the pattern matches any name.
        ("[alias \"https://u:VALUE@h/\"]\nk = v".into(), "alias.*.* runs a program (alias)".into()),
        ("[filter \"https://u:VALUE@h/\"]\nsmudge = v".into(), "filter.*.* runs a program (filter)".into()),
        ("[pager \"https://u:VALUE@h.example/\0x\"]\nk = v".into(), "pager.*.* runs a program (pager)".into()),
        // NUL in the subsection: git cuts the name at the NUL and splits it again as a key.
        ("[alias \"https://u:VALUE@h\0x\"]\nk = v".into(), "alias.* runs a program (alias)".into()),
        ("[alias \"https://u:VALUE@h.example\0x\"]\nk = v".into(), "alias.*.* runs a program (alias)".into()),
        ("[filter \"a.https://u:VALUE@h\0x\"]\nk = v".into(), "filter.a.* runs a program (filter)".into()),
        // A NUL-cut subsection that lands as a plain key is named by that key alone.
        ("[credential \"helper\0junk\"]\nx = v".into(), "credential.helper runs a program (credential helper)".into()),
        ("[diff \"external\0junk\"]\nx = v".into(), "diff.external runs a program (diff and merge driver)".into()),
    ];
    for (cfg, shown) in exact {
        let (_d, r) = reason_for(&cfg);
        assert_eq!(r.reasons, [shown], "{cfg:?}");
    }

    // Every one of the exact reasons also passes the generic plain-component check.
    for cfg in [
        "[alias \"https://u:VALUE@h.example\0x\"]\nk = v",
        "[filter \"a.https://u:VALUE@h\0x\"]\nk = v",
        "[pager \"https://u:VALUE@h.example/\0x\"]\nk = v",
        "[alias \"a\tb\"]\nk = v",
        "[alias \"word\0x\"]\nk = v",
        "[core \"sshcommand\0junk\"]\nanything = v",
    ] {
        let (_d, r) = reason_for(cfg);
        for piece in ["VALUE", "h.example", "junk", "https://", "u:"] {
            assert!(!r.reasons.iter().any(|w| w.contains(piece)), "{cfg}: {piece} in {:?}", r.reasons);
        }
    }

    // A section is shown only when plain (through the public parser where a section carries the reason).
    let (_d, r) = reason_for("[includeIf \"https://u:VALUE@h\"]\npath = ~/x\n");
    assert!(r.reasons.iter().any(|w| w.starts_with("includeif.*.path:")), "{:?}", r.reasons);
    assert!(
        !r.reasons.iter().any(|w| w.contains("VALUE") || w.contains("https://") || w.contains("u:")),
        "{:?}",
        r.reasons
    );

    // A section with a control byte is refused by the parser before any entry is read; a section over 64 bytes parses
    // but matches no program key.
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    repo_at(&root, b"[alias\x01]\nk = v\n", &[]);
    let r = inspect(&root).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert_eq!(r.reasons, [format!("{} is not a config git reads (line 1)", root.join(".git/config").display())]);
    drop(d);
    let long_section = "s".repeat(65);
    let (_d, r) = clean(format!("[{long_section}]\nk = v\n").as_bytes());
    assert_eq!(r.reasons, Vec::<String>::new());
}

// --- 3. quoting and escapes never smuggle text into a reason ---

#[test]
fn quoted_and_escaped_text_never_reaches_a_reason() {
    let m = MARKER;
    let configs = [
        format!("[alias \"a\\\"{m}b\"]\nk = v\n"),
        format!("[alias \"a\\\\{m}\"]\nk = v\n"),
        format!("[alias]\nst = \"a\\\n{m}\"\n"),
        format!("[core]\npager = \"{m}\\tmore\"\n"),
        format!("[core]\neditor = \"{m}\\n\"\n"),
        format!("[alias]\nst = \"!{m}\"\n"),
        format!("[remote \"origin\"]\nurl = \"ext::{m}\"\n"),
        format!("[url \"https://u:{m}@h.example/\"]\ninsteadOf = https://x/\n"),
        format!("[includeIf \"hasconfig:remote.*.url:https://u:{m}@h.example/**\"]\npath = ~/x\n"),
    ];
    for cfg in configs {
        let (_d, r) = reason_for(&cfg);
        assert_no_marker(&r, m);
        assert_no_marker(&r, "h.example");
        for w in &r.reasons {
            assert!(!w.contains("more") && !w.contains("x/"), "reason {w:?} for {cfg:?}");
        }
    }

    // A malformed escape is refused by the parser before any value is read, and names no text from the line.
    let (d, r) = asks(b"[filter \"f\"]\nsmudge = \"ZXQMARKER\\\t\"\n");
    assert!(r.reasons.iter().any(|w| w.ends_with(" is not a config git reads (line 2)")), "{:?}", r.reasons);
    assert_no_marker(&r, m);
    drop(d);

    // A quoted include path outside the repository is still only its key.
    let outer = tempfile::tempdir().unwrap();
    let outer_root = outer.path().canonicalize().unwrap();
    let root = outer_root.join("repo");
    repo_at(&root, format!("[include]\npath = \"../../{m}\"\n").as_bytes(), &[]);
    std::fs::write(outer_root.join(m), "[core]\nfsmonitor = /x\n").unwrap();
    let r = inspect(&root).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w == "include.path: an include outside the repository"), "{:?}", r.reasons);
    assert_no_marker(&r, m);
    drop(outer);
}

// --- 4. an included file is never named ---

#[test]
fn an_included_file_is_never_named_in_a_reason() {
    let m = MARKER;

    // Outside the repository: the include path is a config value.
    let outer = tempfile::tempdir().unwrap();
    let outer_root = outer.path().canonicalize().unwrap();
    let root = outer_root.join("repo");
    repo_at(&root, format!("[include]\npath = ../../{m}.cfg\n").as_bytes(), &[]);
    std::fs::write(outer_root.join(format!("{m}.cfg")), "[core]\nfsmonitor = /x\n").unwrap();
    let r = inspect(&root).unwrap();
    assert_reasons_safe_for("outside include", &r);
    assert!(
        r.reasons.iter().any(|w| w.contains("include.path") && w.contains("outside the repository")),
        "{:?}",
        r.reasons
    );
    assert_no_marker(&r, m);
    drop(outer);

    // Broken syntax in an included file.
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    repo_at(&root, b"[include]\npath = inc.cfg\n", &[(".git/inc.cfg", format!("[core\n{m}\n").as_bytes())]);
    let r = inspect(&root).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(
        r.reasons.iter().any(|w| w.starts_with("a config the repository includes is not a config git reads (line ")),
        "{:?}",
        r.reasons
    );
    assert_no_marker(&r, m);
    assert!(!r.reasons.iter().any(|w| w.contains("inc.cfg")), "{:?}", r.reasons);
    drop(d);

    // Non-UTF-8 included file.
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    let mut bad = format!("[core]\n# {m}\n").into_bytes();
    bad.push(0xff);
    repo_at(&root, b"[include]\npath = inc.cfg\n", &[(".git/inc.cfg", &bad)]);
    let r = inspect(&root).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w.contains("a config the repository includes is not UTF-8")), "{:?}", r.reasons);
    assert_no_marker(&r, m);
    drop(d);

    // Oversized included file.
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    let mut big = format!("[core]\n# {m}\n").into_bytes();
    big.extend(std::iter::repeat_n(b'x', (1 << 20) + 1));
    repo_at(&root, b"[include]\npath = inc.cfg\n", &[(".git/inc.cfg", &big)]);
    let r = inspect(&root).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(
        r.reasons.iter().any(|w| w.contains("a config the repository includes is larger than the host reads")),
        "{:?}",
        r.reasons
    );
    assert_no_marker(&r, m);
    drop(d);

    // Nested includes: a dangerous key reached through a chain names neither file.
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    repo_at(
        &root,
        b"[include]\npath = inc.cfg\n",
        &[(".git/inc.cfg", b"[include]\npath = inner.cfg\n"), (".git/inner.cfg", b"[core]\nfsmonitor = /x\n")],
    );
    let r = inspect(&root).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w.starts_with("core.fsmonitor runs a program")), "{:?}", r.reasons);
    assert_no_marker(&r, "inc.cfg");
    assert_no_marker(&r, "inner.cfg");
    assert!(!r.reasons.iter().any(|w| w.contains("inc.cfg") || w.contains("inner.cfg")), "{:?}", r.reasons);
    drop(d);

    // A cycle asks without naming the files.
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    repo_at(
        &root,
        b"[include]\npath = a.cfg\n",
        &[(".git/a.cfg", b"[include]\npath = b.cfg\n"), (".git/b.cfg", b"[include]\npath = a.cfg\n")],
    );
    let r = inspect(&root).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w.contains("nest deeper than the host follows")), "{:?}", r.reasons);
    assert!(!r.reasons.iter().any(|w| w.contains("a.cfg") || w.contains("b.cfg")), "{:?}", r.reasons);
    drop(d);
}

#[cfg(unix)]
#[test]
fn a_fifo_include_is_not_a_regular_file_and_is_not_named() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    repo_at(&root, b"[include]\npath = pipe.cfg\n", &[]);
    let fifo = root.join(".git/pipe.cfg");
    assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    // A writer is open so a host that does open the FIFO reads and returns rather than blocking the suite.
    let mut writer = Command::new("sh")
        .arg("-c")
        .arg(format!("printf '[core]\\nfsmonitor = /x\\n' > '{}'", fifo.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let r = inspect(&root).unwrap();
    let _ = writer.kill();
    let _ = writer.wait();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w == "a config the repository includes is not a regular file"), "{:?}", r.reasons);
    assert!(!r.reasons.iter().any(|w| w.contains("pipe.cfg")), "{:?}", r.reasons);
    drop(d);
}

// --- 5. a gitfile or commondir path is bounded, and a linked worktree reads both configs ---

#[test]
fn a_gitfile_or_commondir_path_is_bounded_and_controls_are_question_marks() {
    // An unresolved absolute gitfile path: 256 characters shown, cut with an ellipsis, marker gone.
    let long = format!("/{}{}", "a".repeat(300), "TAILMARKER");
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join(".git"), format!("gitdir: {long}\n")).unwrap();
    let r = inspect(&root).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    let shown = format!("/{}…", "a".repeat(255));
    assert!(r.reasons.iter().any(|w| w.contains(&shown)), "{:?} lacks {shown:?}", r.reasons);
    for w in &r.reasons {
        assert!(!w.contains("TAILMARKER"), "{w:?}");
        assert!(!w.contains(&"a".repeat(257)), "path not cut at 256: {w:?}");
    }
    drop(d);

    // Exactly 256 characters is shown whole; 257 keeps the first 256 and ends with the ellipsis.
    let exactly = format!("/{}", "b".repeat(255));
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    std::fs::write(root.join(".git"), format!("gitdir: {exactly}\n")).unwrap();
    let r = inspect(&root).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w.contains(&format!("{exactly}, which does not resolve"))), "{:?}", r.reasons);
    assert!(!r.reasons.iter().any(|w| w.contains('…')), "{:?}", r.reasons);
    drop(d);

    let over = format!("/{}", "d".repeat(256));
    let cut = format!("/{}…", "d".repeat(255));
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    std::fs::write(root.join(".git"), format!("gitdir: {over}\n")).unwrap();
    let r = inspect(&root).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w.contains(&format!("{cut}, which does not resolve"))), "{:?}", r.reasons);
    assert!(!r.reasons.iter().any(|w| w.contains(&"d".repeat(256))), "{:?}", r.reasons);
    drop(d);

    // A control character in a gitfile path becomes ? and no reason spans lines.
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    std::fs::write(root.join(".git"), "gitdir: /nonexistent/a\nb\ta\r\n").unwrap();
    let r = inspect(&root).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w.contains("/nonexistent/a?b?")), "{:?}", r.reasons);
    for w in &r.reasons {
        assert!(!w.contains('\0') && !w.contains('\n') && !w.contains('\r') && !w.contains('\t'), "{w:?}");
    }
    drop(d);

    // A commondir path that does not resolve: same bound and control handling.
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    let wt = root.join("wt");
    let gitdir = root.join(".git/worktrees/wt");
    std::fs::create_dir_all(&wt).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    std::fs::write(wt.join(".git"), format!("gitdir: {}\n", gitdir.display())).unwrap();
    let long_common = format!("/{}{}", "c".repeat(300), "COMMONMARKER");
    std::fs::write(gitdir.join("commondir"), format!("{long_common}\n")).unwrap();
    let r = inspect(&wt).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    let shown = format!("/{}…", "c".repeat(255));
    assert!(r.reasons.iter().any(|w| w.contains(&shown)), "{:?} lacks {shown:?}", r.reasons);
    for w in &r.reasons {
        assert!(!w.contains("COMMONMARKER"), "{w:?}");
        assert!(!w.contains(&"c".repeat(257)), "path not cut: {w:?}");
    }
    drop(d);

    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    let wt = root.join("wt");
    let gitdir = root.join(".git/worktrees/wt");
    std::fs::create_dir_all(&wt).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    std::fs::write(wt.join(".git"), format!("gitdir: {}\n", gitdir.display())).unwrap();
    std::fs::write(gitdir.join("commondir"), "/nonexistent/c\nc\r\n").unwrap();
    let r = inspect(&wt).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(
        r.reasons.iter().any(|w| w == "commondir points at /nonexistent/c?c, which does not resolve"),
        "{:?}",
        r.reasons
    );
    for w in &r.reasons {
        assert!(!w.contains('\0') && !w.contains('\n') && !w.contains('\r') && !w.contains('\t'), "{w:?}");
    }
    drop(d);

    // A linked worktree reads the common config and its own config.worktree.
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    let wt = root.join("wt");
    let gitdir = root.join(".git/worktrees/wt");
    std::fs::create_dir_all(&wt).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    std::fs::write(root.join(".git/config"), "[core]\nfsmonitor = /x\n").unwrap();
    std::fs::write(gitdir.join("config.worktree"), "[core]\nhooksPath = /x\n").unwrap();
    std::fs::write(wt.join(".git"), format!("gitdir: {}\n", gitdir.display())).unwrap();
    std::fs::write(gitdir.join("commondir"), "../..\n").unwrap();
    make_worktree_repository(&root, &gitdir);
    let r = inspect(&wt).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w.starts_with("core.fsmonitor runs a program")), "{:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w.starts_with("core.hookspath runs a program")), "{:?}", r.reasons);
    assert_all_reasons_safe(&r);
    assert_eq!(r.common_dir, Some(root.join(".git").canonicalize().unwrap()));
    assert_eq!(r.git_dir, Some(gitdir.canonicalize().unwrap()));
    drop(d);

    // Both configs are inspected even when the worktree's gitfile points at a relative gitdir.
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    let wt = root.join("wt");
    let gitdir = root.join(".git/worktrees/wt");
    std::fs::create_dir_all(&wt).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    std::fs::write(root.join(".git/config"), "[core]\nfsmonitor = /x\n").unwrap();
    std::fs::write(wt.join(".git"), "gitdir: ../.git/worktrees/wt\n").unwrap();
    std::fs::write(gitdir.join("commondir"), "../..\n").unwrap();
    make_worktree_repository(&root, &gitdir);
    let r = inspect(&wt).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w.starts_with("core.fsmonitor")), "{:?}", r.reasons);
    drop(d);
}

#[cfg(unix)]
#[test]
fn a_git_symlink_asks_without_showing_its_target_and_unreadable_files_ask() {
    use std::os::unix::fs::PermissionsExt;

    // `.git` as a symlink: asks, and the reason names no target path.
    let elsewhere = tempfile::tempdir().unwrap();
    let target_marker = MARKER;
    let target = elsewhere.path().join(format!("{target_marker}.git"));
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("config"), "[core]\nfsmonitor = /x\n").unwrap();
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    std::os::unix::fs::symlink(&target, root.join(".git")).unwrap();
    let r = inspect(&root).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w.contains(".git is a symlink")), "{:?}", r.reasons);
    assert_no_marker(&r, target_marker);
    assert!(!r.reasons.iter().any(|w| w.contains(&target.display().to_string())), "{:?}", r.reasons);
    drop((d, elsewhere));

    // An unreadable commondir asks rather than falling back to the gitdir.
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    let wt = root.join("wt");
    let gitdir = root.join(".git/worktrees/wt");
    std::fs::create_dir_all(&wt).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    std::fs::write(wt.join(".git"), format!("gitdir: {}\n", gitdir.display())).unwrap();
    std::fs::write(gitdir.join("commondir"), "../..\n").unwrap();
    std::fs::set_permissions(gitdir.join("commondir"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let r = inspect(&wt);
    std::fs::set_permissions(gitdir.join("commondir"), std::fs::Permissions::from_mode(0o644)).unwrap();
    let r = r.unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w.contains("commondir") && w.contains("cannot be read")), "{:?}", r.reasons);
    drop(d);

    // An unreadable own config asks rather than passing as clean.
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    make_git_dir(&root.join(".git"));
    std::fs::write(root.join(".git/config"), format!("[core]\nfsmonitor = /{MARKER}\n")).unwrap();
    std::fs::set_permissions(root.join(".git/config"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let r = inspect(&root);
    std::fs::set_permissions(root.join(".git/config"), std::fs::Permissions::from_mode(0o644)).unwrap();
    let r = r.unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(!r.reasons.is_empty());
    assert_no_marker(&r, MARKER);
    assert!(!r.reasons.iter().any(|w| w.contains(&format!("/{MARKER}"))), "{:?}", r.reasons);
    drop(d);
}

// --- 6. remote URLs and include paths are config values, not reasons ---

#[test]
fn remote_urls_and_include_paths_never_appear_in_reasons() {
    let m = MARKER;
    let outer = tempfile::tempdir().unwrap();
    let outer_root = outer.path().canonicalize().unwrap();
    let root = outer_root.join("repo");
    std::fs::write(outer_root.join(m), "[core]\nfsmonitor = /x\n").unwrap();
    let cfg = format!(
        "[remote \"origin\"]\nurl = ext::https://user:{m}@host.example/r.git\n[url \"https://u:{m}@h.example/\"]\ninsteadOf = https://{m}/\n[include]\npath = ../../{m}\n"
    );
    repo_at(&root, cfg.as_bytes(), &[]);
    let r = inspect(&root).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert_reasons_safe_for(&cfg, &r);
    assert_no_marker(&r, m);
    for piece in ["host.example", "h.example", "user:", "https://", m] {
        assert!(!r.reasons.iter().any(|w| w.contains(piece)), "{piece} in {:?}", r.reasons);
    }
    assert!(r.reasons.iter().any(|w| w == "remote.origin.url runs a program (remote helper)"), "{:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w == "url.*.insteadof runs a program (transport enabler)"), "{:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w == "include.path: an include outside the repository"), "{:?}", r.reasons);
    drop(outer);

    // An include with a long path outside does not name the path either.
    let long = format!("~/{}/x.cfg", "q".repeat(300));
    let (_d, r) = reason_for(&format!("[include]\npath = {long}\n"));
    assert!(r.reasons.iter().any(|w| w == "include.path: an include outside the repository"), "{:?}", r.reasons);
    assert!(!r.reasons.iter().any(|w| w.contains("x.cfg") || w.contains(&"q".repeat(20))), "{:?}", r.reasons);
}

// --- 7. default controls: inert configs stay clean ---

#[test]
fn ordinary_configs_stay_clean() {
    for cfg in [
        "[user]\nname = x\n",
        "[core]\nrepositoryformatversion = 0\nfilemode = true\nbranch = main\n",
        "[core]\nfsmonitor = false\npager = cat\n",
        "[pager]\ndiff = true\nlog = false\n",
        "[diff \"x\"]\nrenames = true\n",
        "[credential]\nusername = u\n",
        "[remote \"origin\"]\nurl = https://example.com/r.git\n",
        "[remote \"origin\"]\nurl = git@host:path\n",
        "[submodule \"s\"]\nupdate = checkout\n",
        "[sendemail]\nsmtpServer = smtp.example.com\n",
        "[mail]\nsmtpserver = smtp.example.com\n",
        "[filter \"f\"]\nrequired = false\n", // still asks: any filter key is a program
    ] {
        if cfg.starts_with("[filter") {
            let (_d, r) = asks(cfg.as_bytes());
            assert_all_reasons_safe(&r);
            continue;
        }
        let (_d, r) = clean(cfg.as_bytes());
        assert_eq!(r.reasons, Vec::<String>::new(), "{cfg}");
    }

    // No repository at all.
    let d = tempfile::tempdir().unwrap();
    assert!(inspect(d.path()).is_none());
}

// --- 8. negative controls: inert lookalikes and unreadable configs ask only when they should ---

#[test]
fn lookalikes_and_unreadable_configs_do_not_false_assure() {
    // Keys that look dangerous but are not program keys.
    for cfg in [
        "[diff \"x\"]\ncmd = /x\n",
        "[uploadpack]\npackObjectsHook = /x\n",
        "[custom]\ncmd = /x\n",
        "[credential]\nhelpers = /x\n",
        "[core]\nfsmonitor=false # comment\n",
        "[pager]\nlog = 1\n",
        "[remote \"origin\"]\nurl = HTTPS://example.com/r.git\n",
    ] {
        let (_d, r) = clean(cfg.as_bytes());
        assert!(r.reasons.is_empty(), "{cfg}: {:?}", r.reasons);
    }

    // A non-UTF-8 own config asks rather than reading as empty or passing.
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    let mut bad = b"[user]\nname = x\n".to_vec();
    bad.push(0xff);
    repo_at(&root, &bad, &[]);
    let r = inspect(&root).unwrap();
    assert!(r.runs_code, "{:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w.contains("is not UTF-8 text the host reads")), "{:?}", r.reasons);
    drop(d);

    // A repository with no `.git/config` is clean, not an error.
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    make_git_dir(&root.join(".git"));
    let r = inspect(&root).unwrap();
    assert!(!r.runs_code, "{:?}", r.reasons);
    assert!(r.reasons.is_empty(), "{:?}", r.reasons);
    drop(d);

    // The marker never appears in a clean reason set either (empty by definition).
    let (_d, r) = clean(b"[user]\nname = x\n");
    assert_no_marker(&r, MARKER);
}
