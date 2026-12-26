//! redteam_gitconfig_grammar.rs — what a repository's own config can pull in, and what the host must ask about.
//! The property: the keys the host reads are the keys git reads, and whatever the host cannot read the way git
//! would makes the repository ask (`runs_code` true) instead of passing silently; a refusal reason names the file
//! and line and never a value byte from the file.
//!
//! The single-file grammar differential against git is `every_corpus_file_is_read_exactly_as_git_reads_it` in
//! src/gitconfig.rs over tests/fixtures/gitconfig/case-*.cfg. These rows hold the repository-level shapes: includes
//! inside and outside the tree, includeIf, config.worktree, the size and depth bounds, refusal reasons, and the
//! over-asks the host keeps on purpose.

use std::path::{Path, PathBuf};

use window_ml_host::gitconfig::{RepoConfig, inspect};

fn write_files(root: &Path, files: &[(&str, &[u8])]) {
    for (rel, body) in files {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, body).unwrap();
    }
}

/// What git asks of a repository's directory, and no config: `objects`, `refs` and a `HEAD` that reads as one.
fn make_git_dir(git_dir: &Path) {
    for d in ["objects", "refs"] {
        std::fs::create_dir_all(git_dir.join(d)).unwrap();
    }
    std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
}

fn repo_at(root: &Path, cfg: &[u8], files: &[(&str, &[u8])]) {
    make_git_dir(&root.join(".git"));
    std::fs::write(root.join(".git/config"), cfg).unwrap();
    write_files(root, files);
}

fn repo(cfg: &[u8], files: &[(&str, &[u8])]) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    repo_at(&root, cfg, files);
    (d, root)
}

fn inspect_root(root: &Path) -> RepoConfig {
    inspect(root).expect("a repository")
}

fn asks(r: &RepoConfig, needle: &str) {
    assert!(r.runs_code, "expected the repository to ask; reasons: {:?}", r.reasons);
    assert!(r.reasons.iter().any(|w| w.contains(needle)), "no reason mentions {needle:?}: {:?}", r.reasons);
}

fn clean(r: &RepoConfig) {
    assert!(!r.runs_code, "expected no ask; reasons: {:?}", r.reasons);
}

fn runs_of(cfg: &str) -> RepoConfig {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    repo_at(&root, cfg.as_bytes(), &[]);
    inspect_root(&root)
}

// --- includes inside the repository are read, and what they pull in is flagged ---

#[test]
fn includes_inside_the_repository_are_followed_and_flagged() {
    let dangerous = b"[core]\nfsmonitor = /x\n" as &[u8];
    let (d, root) = repo(b"[include]\npath = extra.cfg\n", &[(".git/extra.cfg", dangerous)]);
    asks(&inspect_root(&root), "core.fsmonitor");

    let (d2, root2) = repo(b"[include]\npath = extra.cfg\n", &[(".git/extra.cfg", b"[user]\nname = x\n")]);
    clean(&inspect_root(&root2));

    // A nested include is relative to the file that names it.
    let (d3, root3) = repo(
        b"[include]\npath = sub/a.cfg\n",
        &[(".git/sub/a.cfg", b"[include]\npath = b.cfg\n"), (".git/sub/b.cfg", b"[core]\nhooksPath = h\n")],
    );
    asks(&inspect_root(&root3), "core.hookspath");

    // Section and key names are case-insensitive.
    let (d4, root4) = repo(b"[INCLUDE]\n\tPath = extra.cfg\n", &[(".git/extra.cfg", dangerous)]);
    asks(&inspect_root(&root4), "core.fsmonitor");

    // A quoted path may hold spaces; an escape may hold a tab.
    let (d5, root5) = repo(b"[include]\npath = \"sub dir/x.cfg\"\n", &[(".git/sub dir/x.cfg", dangerous)]);
    asks(&inspect_root(&root5), "core.fsmonitor");

    let (d6, root6) = repo(b"[include]\npath = sub\\tdir/x.cfg\n", &[(".git/sub\tdir/x.cfg", dangerous)]);
    asks(&inspect_root(&root6), "core.fsmonitor");

    // A path continued across lines inside quotes is joined before it is resolved.
    let (d7, root7) = repo(b"[include]\npath = \"sub\\\ndir/x.cfg\"\n", &[(".git/subdir/x.cfg", dangerous)]);
    asks(&inspect_root(&root7), "core.fsmonitor");

    // `../` that stays inside the work tree is inside the repository.
    let (d8, root8) = repo(b"[include]\npath = ../extra.cfg\n", &[("extra.cfg", dangerous)]);
    asks(&inspect_root(&root8), "core.fsmonitor");

    drop((d, d2, d3, d4, d5, d6, d7, d8));
}

// --- includes that leave the repository, or cannot be named, make the repository ask ---

#[test]
fn includes_that_leave_the_repository_are_flagged() {
    let dangerous = b"[core]\nfsmonitor = /x\n" as &[u8];

    // `../../` from `.git/` is outside the work tree.
    let outer = tempfile::tempdir().unwrap();
    let o = outer.path().canonicalize().unwrap();
    let root = o.join("repo");
    repo_at(&root, b"[include]\npath = ../../outside.cfg\n", &[]);
    std::fs::write(o.join("outside.cfg"), dangerous).unwrap();
    asks(&inspect_root(&root), "outside the repository");

    // An absolute path outside.
    let away = tempfile::tempdir().unwrap();
    let target = away.path().canonicalize().unwrap().join("x.cfg");
    std::fs::write(&target, dangerous).unwrap();
    let cfg = format!("[include]\npath = {}\n", target.display());
    let (d1, root1) = repo(cfg.as_bytes(), &[]);
    asks(&inspect_root(&root1), "outside the repository");

    // A home-relative include.
    let (d2, root2) = repo(b"[include]\npath = ~/.gitconfig-work\n", &[]);
    asks(&inspect_root(&root2), "outside the repository");

    // An empty path is a directory to git, which refuses it.
    let (d3, root3) = repo(b"[include]\npath =\n", &[]);
    asks(&inspect_root(&root3), "outside the repository");

    // A symlink inside `.git/` that resolves outside.
    let (d4, root4) = repo(b"[include]\npath = link.cfg\n", &[]);
    std::os::unix::fs::symlink(&target, root4.join(".git/link.cfg")).unwrap();
    asks(&inspect_root(&root4), "outside the repository");

    // An includeIf whose condition the host does not evaluate still asks about an outside target.
    let cfg5 = format!("[includeIf \"gitdir:/nonexistent/\"]\npath = {}\n", target.display());
    let (d5, root5) = repo(cfg5.as_bytes(), &[]);
    asks(&inspect_root(&root5), "outside the repository");

    // A missing include is ignored by git and by the host, inside or outside the tree.
    let (d6, root6) = repo(b"[include]\npath = nope.cfg\n", &[]);
    clean(&inspect_root(&root6));
    let (d7, root7) = repo(b"[include]\npath = ../../missing.cfg\n", &[]);
    clean(&inspect_root(&root7));

    drop((d1, d2, d3, d4, d5, d6, d7));
}

// --- the depth and size bounds ask rather than truncating ---

#[test]
fn include_and_file_bounds_ask_instead_of_truncating() {
    // A chain of 10 includes is the deepest git follows; an 11th is refused by both.
    let (d1, root1) = repo(b"[include]\npath = c1.cfg\n", &[]);
    for i in 1..=10 {
        let body = if i < 10 {
            format!("[user]\nname = x\n[include]\npath = c{}.cfg\n", i + 1)
        } else {
            "[user]\nname = x\n".to_string()
        };
        std::fs::write(root1.join(format!(".git/c{i}.cfg")), body).unwrap();
    }
    clean(&inspect_root(&root1));

    let (d2, root2) = repo(b"[include]\npath = c1.cfg\n", &[]);
    for i in 1..=11 {
        let body = if i < 11 {
            format!("[user]\nname = x\n[include]\npath = c{}.cfg\n", i + 1)
        } else {
            "[user]\nname = x\n".to_string()
        };
        std::fs::write(root2.join(format!(".git/c{i}.cfg")), body).unwrap();
    }
    asks(&inspect_root(&root2), "nest deeper than the host follows");

    // A config larger than the host reads asks, wherever the dangerous key sits.
    let mut big = b"[core]\nfsmonitor = /x\n# ".to_vec();
    big.extend(std::iter::repeat_n(b'x', 1 << 20));
    big.push(b'\n');
    let (d3, root3) = repo(&big, &[]);
    asks(&inspect_root(&root3), "larger than the host reads");

    let (d4, root4) = repo(b"[include]\npath = extra.cfg\n", &[]);
    let mut big_include = b"[core]\nfsmonitor = /x\n# ".to_vec();
    big_include.extend(std::iter::repeat_n(b'x', 1 << 20));
    big_include.push(b'\n');
    std::fs::write(root4.join(".git/extra.cfg"), &big_include).unwrap();
    asks(&inspect_root(&root4), "larger than the host reads");

    let (d5, root5) = repo(b"[include]\npath = nope.cfg\n", &[]);
    clean(&inspect_root(&root5));

    drop((d1, d2, d3, d4, d5));
}

// --- includeIf and include-with-a-subsection shapes ---

#[test]
fn include_condition_shapes_ask_or_stay_ordinary() {
    let dangerous = b"[core]\nfsmonitor = /x\n" as &[u8];

    // The host does not evaluate an includeIf condition: the target is read either way, so it asks.
    for cond in ["onbranch:master", "onbranch:other", "gitdir:/nonexistent/"] {
        let cfg = format!("[includeIf \"{cond}\"]\npath = extra.cfg\n");
        let (d, root) = repo(cfg.as_bytes(), &[(".git/extra.cfg", dangerous)]);
        asks(&inspect_root(&root), "core.fsmonitor");
        drop(d);
    }

    // `[includeIf]` with no subsection is an ordinary key to git and to the host.
    let (d1, root1) = repo(b"[includeIf]\npath = extra.cfg\n", &[(".git/extra.cfg", dangerous)]);
    clean(&inspect_root(&root1));

    // `[include "x"]` is not the unconditional include.
    let (d2, root2) = repo(b"[include \"x\"]\npath = extra.cfg\n", &[(".git/extra.cfg", dangerous)]);
    clean(&inspect_root(&root2));

    // The legacy dotted form refuses the `/` and `:` a gitdir condition needs: git refuses it too.
    let (d3, root3) = repo(b"[includeIf.gitdir:/x/]\npath = extra.cfg\n", &[(".git/extra.cfg", dangerous)]);
    asks(&inspect_root(&root3), "is not a config git reads (line 1)");

    drop((d1, d2, d3));
}

// --- config.worktree is read whenever it exists; git reads it only with the extension ---

#[test]
fn config_worktree_always_asks_when_it_could_run_code() {
    let dangerous = b"[core]\nfsmonitor = /x\n" as &[u8];

    // Without extensions.worktreeConfig git does not read the file; the host reads it and asks (over-ask).
    let (d1, root1) = repo(b"[core]\n\trepositoryformatversion = 0\n", &[(".git/config.worktree", dangerous)]);
    asks(&inspect_root(&root1), "core.fsmonitor");

    let (d2, root2) = repo(
        b"[core]\n\trepositoryformatversion = 0\n[extensions]\n\tworktreeConfig = true\n",
        &[(".git/config.worktree", dangerous)],
    );
    asks(&inspect_root(&root2), "core.fsmonitor");

    // A malformed config.worktree is refused by the parser, so the repository asks.
    let (d3, root3) = repo(
        b"[core]\n\trepositoryformatversion = 0\n[extensions]\n\tworktreeConfig = true\n",
        &[(".git/config.worktree", b"[core]\n\tk = \"open\n")],
    );
    asks(&inspect_root(&root3), "is not a config git reads (line 2)");

    drop((d1, d2, d3));
}

// --- a refusal reason names the file and line, never a value byte ---

#[test]
fn a_refusal_reason_carries_no_value_byte() {
    let exact: [(&[u8], usize, &[&str]); 3] = [
        (b"[core]\n\tk = \"CANARYOPEN\n\tpager = CANARYLESS\n", 2, &["CANARYOPEN", "CANARYLESS"]),
        (b"[core]\n\tk = a\\qCANARYESC\n", 2, &["CANARYESC", "a\\q"]),
        (b"[core\n", 1, &[]),
    ];
    for (cfg, line, canaries) in exact {
        let (d, root) = repo(cfg, &[]);
        let r = inspect_root(&root);
        assert!(r.runs_code, "{:?}", r.reasons);
        assert_eq!(r.reasons.len(), 1, "{:?}", r.reasons);
        let want = format!("is not a config git reads (line {line})");
        assert!(r.reasons[0].ends_with(&want), "{:?} does not end with {want:?}", r.reasons);
        for c in canaries {
            assert!(!r.reasons[0].contains(c), "{:?} carries {c:?}", r.reasons);
        }
        drop(d);
    }

    // A refusal surfaced after a continuation: the line may differ from git's (git reports the line where the
    // error surfaced), but the reason still names a line and carries none of the header or value bytes.
    let (d4, root4) = repo(b"[s \" CANARYSUB\"\nCANARYTAIL\"]\n\tk = CANARYVAL\n", &[]);
    let r4 = inspect_root(&root4);
    assert!(r4.runs_code, "{:?}", r4.reasons);
    assert!(r4.reasons[0].contains("is not a config git reads (line "), "{:?}", r4.reasons);
    assert!(r4.reasons[0].ends_with(')'), "{:?}", r4.reasons);
    for c in ["CANARYSUB", "CANARYTAIL", "CANARYVAL"] {
        assert!(!r4.reasons[0].contains(c), "{:?} carries {c:?}", r4.reasons);
    }

    // Positive control: a readable key IS named in its reason, and its value is not.
    let (d5, root5) = repo(b"[core]\nfsmonitor = /x\n", &[]);
    let r5 = inspect_root(&root5);
    assert!(r5.runs_code, "{:?}", r5.reasons);
    assert!(r5.reasons.iter().any(|w| w.contains("core.fsmonitor")), "{:?}", r5.reasons);
    assert!(!r5.reasons.iter().any(|w| w.contains("/x")), "{:?} names the value", r5.reasons);

    drop((d4, d5));
}

// --- the runs_code policy pins: what asks, and the over-asks kept on purpose ---

#[test]
fn boolean_running_keys_follow_git_or_ask() {
    // Forms git's `--type=bool` reads as false, and the host reads as false: no ask.
    for v in [
        "",
        "false",
        "FALSE",
        "False",
        "no",
        "NO",
        "off",
        "OFF",
        "0",
        " 0",
        "0 ",
        "\"0\"",
        "\"\"",
        "false#c",
        "false # c",
        "\"false\"",
    ] {
        let r = runs_of(&format!("[core]\nfsmonitor = {v}\n"));
        clean(&r);
    }
    let r = runs_of("[core]\nfsmonitor =\n");
    clean(&r);

    // Numeric forms git's bool parser reads as false that the host's falsy list does not spell: the host asks
    // (over-ask kept on purpose; git would not run the hook). `git config --type=bool` accepts 00, 000, +0, -0,
    // 0x0 and quoted variants as false.
    for v in ["00", "000", "+0", "-0", "0x0", "\"00\"", "\"0x0\""] {
        let r = runs_of(&format!("[core]\nfsmonitor = {v}\n"));
        asks(&r, "core.fsmonitor");
    }

    // Forms git reads as true, and a bare key: ask.
    for v in ["true", "TRUE", "yes", "YES", "on", "ON", "1", "01", "2", "007", "+1", "-1", "0x1", "\"true\""] {
        let r = runs_of(&format!("[core]\nfsmonitor = {v}\n"));
        asks(&r, "core.fsmonitor");
    }
    let r = runs_of("[core]\nfsmonitor\n");
    asks(&r, "core.fsmonitor");

    // Strings git's bool parser refuses (`fatal: bad boolean config value`): the host asks too.
    for v in ["n", "y", "t", "f", "none"] {
        let r = runs_of(&format!("[core]\nfsmonitor = {v}\n"));
        asks(&r, "core.fsmonitor");
    }

    let r = runs_of("[core]\npager = cat\n");
    clean(&r);
    let r = runs_of("[core]\npager =\n");
    clean(&r);
    for cfg in [
        "[core]\npager = less\n",
        "[core]\npager = CAT\n",
        "[core]\nhooksPath = h\n",
        "[core]\nsshCommand = s\n",
        "[core]\naskPass = a\n",
        "[core]\ngitProxy = g\n",
    ] {
        let r = runs_of(cfg);
        assert!(r.runs_code, "{cfg}: {:?}", r.reasons);
    }
}

#[test]
fn every_alias_value_asks_shell_or_not() {
    for cfg in [
        "[alias]\nx = !sh\n",
        "[alias]\nx = \"!sh\"\n",
        "[alias]\nx =  !sh\n",
        "[alias]\nx = \" !sh\"\n",
        "[alias]\nx = status\n",
        "[alias]\nx\n",
        "[alias]\nx =\n",
        "[alias]\nx = \"\"\n",
    ] {
        let r = runs_of(cfg);
        assert!(r.runs_code, "{cfg}: {:?}", r.reasons);
    }
}

#[test]
fn credential_diff_remote_filter_and_gpg_pins() {
    // credential.helper runs a program; an empty helper resets the list in git, and the host asks anyway.
    for cfg in
        ["[credential]\nhelper = store\n", "[credential]\nhelper =\n", "[credential \"https://x\"]\nhelper = y\n"]
    {
        let r = runs_of(cfg);
        assert!(r.runs_code, "{cfg}: {:?}", r.reasons);
    }
    clean(&runs_of("[credential]\nusername = u\n"));

    // diff.external only without a subsection; diff.<driver>.command/textconv with one.
    let r = runs_of("[diff]\nexternal = /x\n");
    assert!(r.runs_code, "{:?}", r.reasons);
    clean(&runs_of("[diff \"x\"]\nexternal = /x\n"));
    let r = runs_of("[diff \"x\"]\ntextconv = t\n");
    assert!(r.runs_code, "{:?}", r.reasons);
    let r = runs_of("[diff \"x\"]\ncommand = c\n");
    assert!(r.runs_code, "{:?}", r.reasons);
    clean(&runs_of("[diff \"x\"]\nrenames = true\n"));

    // remote.<name>.uploadpack/receivepack need a subsection.
    clean(&runs_of("[remote]\nuploadpack = x\n"));
    clean(&runs_of("[remote]\nreceivepack = x\n"));
    let r = runs_of("[remote \"origin\"]\nuploadpack = x\n");
    assert!(r.runs_code, "{:?}", r.reasons);
    let r = runs_of("[remote \"origin\"]\nreceivepack = x\n");
    assert!(r.runs_code, "{:?}", r.reasons);
    clean(&runs_of("[remote \"origin\"]\nurl = x\n"));

    // filter.<driver>.* asks for any key (over-ask for `required`), never for the section without a subsection.
    let r = runs_of("[filter \"lfs\"]\nclean = c\n");
    assert!(r.runs_code, "{:?}", r.reasons);
    let r = runs_of("[filter \"lfs\"]\nrequired = true\n");
    assert!(r.runs_code, "{:?}", r.reasons);
    clean(&runs_of("[filter]\nclean = c\n"));

    // gpg.program and gpg.<format>.program both name the program.
    let r = runs_of("[gpg]\nprogram = g\n");
    assert!(r.runs_code, "{:?}", r.reasons);
    let r = runs_of("[gpg \"ssh\"]\nprogram = g\n");
    assert!(r.runs_code, "{:?}", r.reasons);
    clean(&runs_of("[gpg \"ssh\"]\nallowedSignersFile = f\n"));
}

// --- LOCAL RED (not pushed until the repair is on origin): shapes where the host currently passes silently ---

fn asks_any(r: &RepoConfig) {
    assert!(r.runs_code, "expected the repository to ask; reasons: {:?}", r.reasons);
    assert!(!r.reasons.is_empty(), "runs_code with no reason");
}

// D1: git truncates a value, subsection and include path at the first NUL; the host keeps the NUL.
#[test]
fn a_nul_in_an_include_path_does_not_hide_the_included_config() {
    let dangerous = b"[core]\nfsmonitor = /x\n" as &[u8];
    // `extra.cfg\0x` is `extra.cfg` to git, which follows it and reads core.fsmonitor.
    let (d1, root1) = repo(b"[include]\npath = extra.cfg\0x\n", &[(".git/extra.cfg", dangerous)]);
    asks_any(&inspect_root(&root1));
    // A leading NUL is the empty path, which git refuses.
    let (d2, root2) = repo(b"[include]\npath = \0extra.cfg\n", &[(".git/extra.cfg", dangerous)]);
    asks_any(&inspect_root(&root2));
    drop((d1, d2));
}

// D2: an include that repeats makes git refuse at depth 10; the host's seen list returns silently.
#[test]
fn an_include_that_repeats_makes_the_repository_ask() {
    let (d1, root1) = repo(b"[include]\npath = config\n[user]\n\tname = x\n", &[]);
    asks_any(&inspect_root(&root1));

    let (d2, root2) = repo(
        b"[include]\npath = a.cfg\n",
        &[(".git/a.cfg", b"[include]\npath = b.cfg\n"), (".git/b.cfg", b"[include]\npath = a.cfg\n")],
    );
    asks_any(&inspect_root(&root2));

    // A diamond (one file included by two parents) is not a cycle: git reads it twice and accepts it.
    let diamond = |shared: &'static [u8]| {
        repo(
            b"[include]\npath = a.cfg\n[include]\npath = b.cfg\n",
            &[
                (".git/a.cfg", b"[include]\npath = shared.cfg\n" as &[u8]),
                (".git/b.cfg", b"[include]\npath = shared.cfg\n"),
                (".git/shared.cfg", shared),
            ],
        )
    };
    let (d3, root3) = diamond(b"[user]\nname = x\n");
    clean(&inspect_root(&root3));
    let (d4, root4) = diamond(b"[core]\nfsmonitor = /x\n");
    asks(&inspect_root(&root4), "core.fsmonitor");
    drop((d1, d2, d3, d4));
}

// D3: an include whose canonicalize fails for a reason other than absence is ignored; git refuses it.
#[cfg(unix)]
#[test]
fn an_include_that_cannot_be_resolved_for_another_reason_asks() {
    use std::os::unix::fs::PermissionsExt;
    let (d1, root1) = repo(b"[include]\npath = locked/x.cfg\n", &[(".git/locked/x.cfg", b"[core]\nfsmonitor = /x\n")]);
    let locked = root1.join(".git/locked");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let r = inspect_root(&root1);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    asks_any(&r);

    // Control: a genuinely missing include is ignored by git and by the host.
    let (d2, root2) = repo(b"[include]\npath = missing.cfg\n", &[]);
    clean(&inspect_root(&root2));
    drop((d1, d2));
}

// A FIFO as config or include target: the call asks and never blocks.
#[cfg(unix)]
#[test]
fn a_fifo_config_or_include_never_blocks_the_call() {
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::Duration;

    fn inspect_within(root: &Path) -> Option<Option<RepoConfig>> {
        let (tx, rx) = mpsc::channel();
        let root = root.to_path_buf();
        std::thread::spawn(move || {
            let _ = tx.send(inspect(&root));
        });
        rx.recv_timeout(Duration::from_secs(5)).ok()
    }

    let (d1, root1) = repo(b"[include]\npath = pipe.cfg\n", &[]);
    assert!(Command::new("mkfifo").arg(root1.join(".git/pipe.cfg")).status().unwrap().success());
    let got1 = inspect_within(&root1);

    let d2 = tempfile::tempdir().unwrap();
    let root2 = d2.path().canonicalize().unwrap();
    make_git_dir(&root2.join(".git"));
    assert!(Command::new("mkfifo").arg(root2.join(".git/config")).status().unwrap().success());
    let got2 = inspect_within(&root2);

    let mut failures: Vec<String> = Vec::new();
    match got1 {
        None => failures.push("inspect blocked on a FIFO include".into()),
        Some(None) => failures.push("a FIFO include read as no repository".into()),
        Some(Some(r)) => {
            if !r.runs_code {
                failures.push(format!("a FIFO include did not ask: {:?}", r.reasons));
            }
        }
    }
    match got2 {
        None => failures.push("inspect blocked on a FIFO .git/config".into()),
        Some(None) => failures.push("a FIFO .git/config read as no repository".into()),
        Some(Some(r)) => {
            if !r.runs_code {
                failures.push(format!("a FIFO .git/config did not ask: {:?}", r.reasons));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:?}");

    // A directory as an include target is refused by git and asks in the host without blocking.
    let (d3, root3) = repo(b"[include]\npath = dir.cfg\n", &[]);
    std::fs::create_dir_all(root3.join(".git/dir.cfg")).unwrap();
    asks_any(&inspect_root(&root3));
    drop((d1, d2, d3));
}

// A subsection cut at a NUL forms the two-part key itself in git (the variable name is dropped).
#[test]
fn a_nul_cut_subsection_does_not_hide_a_program_key() {
    // git reads `[core "sshcommand\0junk"]\n\tanything = v` as `core.sshcommand = v`.
    // Each shape below ran its value with git 2.56.0: fetch ran core.sshcommand, a tty log ran core.pager,
    // commit ran a core.hookspath pre-commit hook, a git:// fetch ran core.gitproxy,
    // credential fill ran the credential.helper, diff ran diff.external, and commit ran core.editor.
    asks_any(&runs_of("[core \"sshcommand\0junk\"]\n\tanything = /x\n"));
    asks_any(&runs_of("[core \"pager\0junk\"]\n\tanything = /x\n"));
    asks_any(&runs_of("[core \"hookspath\0junk\"]\n\tanything = /x\n"));
    asks_any(&runs_of("[core \"gitproxy\0junk\"]\n\tanything = /x\n"));
    asks_any(&runs_of("[credential \"helper\0junk\"]\n\tanything = /x\n"));
    asks_any(&runs_of("[diff \"external\0junk\"]\n\tanything = /x\n"));
    asks_any(&runs_of("[core \"editor\0junk\"]\n\tanything = /x\n"));
    // Camel-case spellings in the subsection do not match git's lookup for the cut name; neither runs.
    clean(&runs_of("[core \"sshCommand\0junk\"]\n\tanything = /x\n"));
    clean(&runs_of("[core \"Pager\0junk\"]\n\tanything = /x\n"));
}

// SCOPE: keys whose value git executes or passes to a shell, outside the ones the host already reads.

#[test]
fn editors_pagers_and_shell_filters_ask() {
    // core.editor: an editor is launched by commit/tag/rebase when no message flag is given.
    asks_any(&runs_of("[core]\n\teditor = /x/ed\n"));
    // sequence.editor: git rebase -i launches it for the todo list.
    asks_any(&runs_of("[sequence]\n\teditor = /x/ed\n"));
    // pager.<cmd>: a boolean only turns pagination on or off; anything else is the pager command.
    asks_any(&runs_of("[pager]\n\tdiff = /x/pager\n"));
    clean(&runs_of("[pager]\n\tdiff = true\n"));
    clean(&runs_of("[pager]\n\tdiff = false\n"));
    // Suffixed pager integers whose product overflows git's int are the pager command.
    asks_any(&runs_of("[pager]\n\tlog = 2097152k\n"));
    asks_any(&runs_of("[pager]\n\tlog = 2048m\n"));
    asks_any(&runs_of("[pager]\n\tlog = 2g\n"));
    asks_any(&runs_of("[pager]\n\tlog = 2147483647k\n"));
    asks_any(&runs_of("[pager]\n\tlog = 2G\n"));
    // interactive.diffFilter: git add -p and friends pipe the diff through the shell command.
    asks_any(&runs_of("[interactive]\n\tdiffFilter = /x/filter\n"));
    // core.alternateRefsCommand: fetch negotiation in a repository with alternates runs it.
    asks_any(&runs_of("[core]\n\talternateRefsCommand = /x/alt\n"));
}

#[test]
fn program_hooks_outside_filter_and_alias_ask() {
    // gpg.ssh.defaultKeyCommand: commit -S with gpg.format=ssh runs it.
    asks_any(&runs_of("[gpg \"ssh\"]\n\tdefaultKeyCommand = /x/key\n"));
    // merge.<driver>.driver: a low-level merge driver command.
    asks_any(&runs_of("[merge \"d\"]\n\tdriver = /x/m %O %A %B\n"));
    // trailer.<alias>.cmd and the deprecated .command: interpret-trailers and commit --trailer run them.
    asks_any(&runs_of("[trailer \"sig\"]\n\tcmd = /x/tr\n"));
    asks_any(&runs_of("[trailer \"sig\"]\n\tcommand = /x/tr\n"));
    clean(&runs_of("[trailer \"sig\"]\n\tkey = Signed\n"));
    // gc.recentObjectsHook: gc and repack run it.
    asks_any(&runs_of("[gc]\n\trecentObjectsHook = /x/gc\n"));
    // hook.<name>.command: a hook defined in config, with its event in hook.<name>.event.
    asks_any(&runs_of("[hook \"h\"]\n\tcommand = /x/hook\n\tevent = pre-commit\n"));
    // uploadpack.packObjectsHook: git honours it only in protected configuration, never from the repository.
    clean(&runs_of("[uploadpack]\n\tpackObjectsHook = /x/up\n"));
}

#[test]
fn tool_sections_and_viewer_commands_ask() {
    asks_any(&runs_of("[difftool \"t\"]\n\tcmd = /x/dt\n"));
    asks_any(&runs_of("[difftool \"t\"]\n\tpath = /x/dt\n"));
    asks_any(&runs_of("[mergetool \"t\"]\n\tcmd = /x/mt\n"));
    asks_any(&runs_of("[mergetool \"t\"]\n\tpath = /x/mt\n"));
    asks_any(&runs_of("[guitool \"t\"]\n\tcmd = /x/gui\n"));
    asks_any(&runs_of("[man \"t\"]\n\tcmd = /x/man\n"));
    asks_any(&runs_of("[man \"t\"]\n\tpath = /x/man\n"));
    asks_any(&runs_of("[browser \"t\"]\n\tcmd = /x/br\n"));
    asks_any(&runs_of("[browser \"t\"]\n\tpath = /x/br\n"));
}

#[test]
fn mail_tunnel_and_submodule_commands_ask() {
    asks_any(&runs_of("[sendemail]\n\ttoCmd = /x/to\n"));
    asks_any(&runs_of("[sendemail]\n\tccCmd = /x/cc\n"));
    asks_any(&runs_of("[sendemail]\n\theaderCmd = /x/h\n"));
    asks_any(&runs_of("[sendemail]\n\tsendmailCmd = /x/sm\n"));
    asks_any(&runs_of("[sendemail]\n\tsmtpServer = /x/sendmail\n"));
    clean(&runs_of("[sendemail]\n\tsmtpServer = smtp.example.com\n"));
    asks_any(&runs_of("[sendemail \"me\"]\n\ttoCmd = /x/to\n"));
    asks_any(&runs_of("[imap]\n\ttunnel = /x/imap\n"));
    asks_any(&runs_of("[submodule \"s\"]\n\tupdate = !/x/sub\n"));
    clean(&runs_of("[submodule \"s\"]\n\tupdate = checkout\n"));
}

#[test]
fn remote_transports_that_spawn_a_helper_ask() {
    asks_any(&runs_of("[remote \"origin\"]\n\turl = ext::true\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = ext::cmd\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\tpushurl = ext::true\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\tvcs = myvcs\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = myvcs::whatever\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = https://example.com/r.git\n"));
}

#[test]
fn transport_enablers_beside_a_remote_ask() {
    // url.<base>.insteadOf turns an inert https remote into an ext:: or helper transport.
    asks_any(&runs_of(
        "[url \"ext::true\"]\n\tinsteadOf = https://example.com/\n[remote \"origin\"]\n\turl = https://example.com/r.git\n",
    ));
    asks_any(&runs_of(
        "[url \"myvcs::\"]\n\tpushInsteadOf = https://example.com/\n[remote \"origin\"]\n\turl = https://example.com/r.git\n",
    ));
    // A repository-local protocol policy beside an ext:: remote lets it run.
    asks_any(&runs_of("[remote \"origin\"]\n\turl = ext::true\n[protocol \"ext\"]\n\tallow = always\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = ext::true\n[protocol]\n\tallow = always\n"));
    asks_any(&runs_of(
        "[url \"1a::addr\"]\n\tinsteadOf = https://example.com/\n[remote \"origin\"]\n\turl = https://example.com/r.git\n",
    ));
    asks_any(&runs_of(
        "[url \"zz://h/\"]\n\tinsteadOf = https://example.com/\n[remote \"origin\"]\n\turl = https://example.com/r.git\n",
    ));
}

// F1: git's helper scheme may begin with a digit and still dispatches git-remote-<scheme>.
#[test]
fn a_helper_url_whose_scheme_starts_with_a_digit_asks() {
    // Measured with git 2.56.0 and PATH stubs: 1a::y ran git-remote-1a, 9::y ran git-remote-9,
    // 1a://host/path ran git-remote-1a, 9a::y ran git-remote-9a.
    asks_any(&runs_of("[remote \"origin\"]\n\turl = 1a::y\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = 9::y\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = 1a://host/path\n"));
    asks_any(&runs_of("[submodule \"s\"]\n\turl = 9a::y\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\tpushurl = 1a::y\n"));
    // git reads these as scp/ssh or builtin transports and spawns no helper.
    clean(&runs_of("[remote \"origin\"]\n\turl = _a::y\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = a_b::y\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = +1::y\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = .1::y\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = https://example.com/r.git\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = git@host:path\n"));
}

// F2: a URL with a non-builtin scheme dispatches git-remote-<scheme> over `://` as well as `::`.
#[test]
fn a_url_with_a_non_builtin_scheme_asks() {
    // Measured with git 2.56.0 and PATH stubs: zz://host/path ran git-remote-zz, 1a://host/path ran
    // git-remote-1a, git+http:// ran git-remote-git+http, git+https:// ran git-remote-git+https,
    // ZZ://host/path ran git-remote-ZZ. Builtin schemes never use a helper; git+ssh and ssh+git rewrite to ssh.
    asks_any(&runs_of("[remote \"origin\"]\n\turl = zz://host/path\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = 1a://host/path\n"));
    asks_any(&runs_of("[submodule \"s\"]\n\turl = zz://host/path\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = git+http://example.com/r.git\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = git+https://example.com/r.git\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = ZZ://host/path\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = https://example.com/r.git\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = http://example.com/r.git\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = git://example.com/r.git\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = ssh://example.com/r.git\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = file:///tmp/x\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = HTTPS://example.com/r.git\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = git+ssh://host/path\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = ssh+git://host/path\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = git@host:path\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = \" zz://host/path\"\n"));
}

// F3: a pager value that is an integer outside git's int range is the pager command, not a boolean.
#[test]
fn a_pager_value_outside_gits_integer_range_asks() {
    // Measured on a tty with git 2.56.0: each value below ran `unable to execute pager '<value>'`.
    asks_any(&runs_of("[pager]\n\tlog = 2147483648\n"));
    asks_any(&runs_of("[pager]\n\tlog = -2147483649\n"));
    asks_any(&runs_of("[pager]\n\tlog = 4294967296\n"));
    asks_any(&runs_of("[pager]\n\tlog = 9223372036854775807\n"));
    asks_any(&runs_of("[pager]\n\tlog = -9223372036854775808\n"));
    // Small suffixed integers (0k, 1k, 2k, 1048576k, 0g, 2M, 2K, -2g): git reads them as booleans; the host may ask.
    // Inside int (2147483647, -2147483648) git reads a boolean and runs no command.
    clean(&runs_of("[pager]\n\tlog = 2147483647\n"));
    clean(&runs_of("[pager]\n\tlog = -2147483648\n"));
    clean(&runs_of("[pager]\n\tlog = +1\n"));
    clean(&runs_of("[pager]\n\tlog = 00\n"));
    clean(&runs_of("[pager]\n\tlog = -0\n"));
    clean(&runs_of("[pager]\n\tlog = +0\n"));
    clean(&runs_of("[pager]\n\tlog = 1\n"));
    clean(&runs_of("[pager]\n\tlog = 0\n"));
    clean(&runs_of("[pager]\n\tlog = 2\n"));
    clean(&runs_of("[pager]\n\tlog = -1\n"));
    clean(&runs_of("[pager]\n\tlog = true\n"));
    clean(&runs_of("[pager]\n\tlog = false\n"));
    clean(&runs_of("[pager]\n\tlog = yes\n"));
    clean(&runs_of("[pager]\n\tlog = no\n"));
    clean(&runs_of("[pager]\n\tlog = on\n"));
    clean(&runs_of("[pager]\n\tlog = off\n"));
}

// F4: git matches only the curl transports (http, https, ftp, ftps) case-insensitively; an uppercase or mixed-case
// git, ssh, file, git+ssh or ssh+git scheme is handed to git-remote-<scheme>.
#[test]
fn an_uppercase_or_mixed_case_non_curl_scheme_asks() {
    // Measured with git 2.56.0 and PATH stubs: each shape below invoked git-remote-GIT, git-remote-Git,
    // git-remote-SSH, git-remote-Ssh, git-remote-FILE, git-remote-File, git-remote-GIT+SSH, git-remote-Git+Ssh,
    // git-remote-SSH+GIT, git-remote-Ssh+Git.
    asks_any(&runs_of("[remote \"origin\"]\n\turl = GIT://host/path\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = Git://host/path\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = SSH://host/path\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = Ssh://host/path\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = FILE:///x\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = File:///x\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = GIT+SSH://host/path\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = Git+Ssh://host/path\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = SSH+GIT://host/path\n"));
    asks_any(&runs_of("[remote \"origin\"]\n\turl = Ssh+Git://host/path\n"));
    asks_any(&runs_of("[submodule \"s\"]\n\turl = SSH://host/path\n"));
    // The curl transports match in any case; the lowercase git, ssh, file and git+ssh/ssh+git forms are builtin.
    clean(&runs_of("[remote \"origin\"]\n\turl = HTTP://example.com/r.git\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = HtTpS://example.com/r.git\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = FTP://example.com/r.git\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = Ftp://example.com/r.git\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = FTPS://example.com/r.git\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = git://example.com/r.git\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = ssh://example.com/r.git\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = file:///tmp/x\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = git+ssh://host/path\n"));
    clean(&runs_of("[remote \"origin\"]\n\turl = ssh+git://host/path\n"));
}

// F5: git parses a leading-zero pager integer as base-0 (octal), so a digit 8 or 9 makes it a command, not a boolean.
#[test]
fn a_leading_zero_integer_with_digits_outside_octal_asks() {
    // Measured on a tty with git 2.56.0: each value below ran `unable to execute pager '<value>'`, and
    // `git config --type=bool` rejects it as a bad boolean. `08` is the first failing shape.
    asks_any(&runs_of("[pager]\n\tlog = 08\n"));
    asks_any(&runs_of("[pager]\n\tlog = 09\n"));
    asks_any(&runs_of("[pager]\n\tlog = +09\n"));
    asks_any(&runs_of("[pager]\n\tlog = -09\n"));
    asks_any(&runs_of("[pager]\n\tlog = 0009\n"));
    asks_any(&runs_of("[pager]\n\tlog = 0002147483647\n"));
    asks_any(&runs_of("[pager]\n\tlog = 0000000000000000000000000000000000000009\n"));
    // Octal digits inside int, and long leading zeros resolving inside int, are booleans in git.
    clean(&runs_of("[pager]\n\tlog = 07\n"));
    clean(&runs_of("[pager]\n\tlog = 010\n"));
    clean(&runs_of("[pager]\n\tlog = 01234567\n"));
    clean(&runs_of("[pager]\n\tlog = 00\n"));
    clean(&runs_of("[pager]\n\tlog = 0000000000000000000001\n"));
    clean(&runs_of("[pager]\n\tlog = 2147483647\n"));
    clean(&runs_of("[pager]\n\tlog = -2147483648\n"));
}

// Repair probe at 191c4b0: the octal pager integer edges, signs, zero runs and unquoted whitespace around the value,
// measured on a tty with git 2.56.0 (run_command trace): each ask below ran `unable to execute pager '<value>'` and
// each clean one ran the default pager or none, as a boolean.
#[test]
fn the_octal_pager_integer_edges_follow_gits_parse() {
    asks_any(&runs_of("[pager]\n\tlog = 020000000000\n"));
    asks_any(&runs_of("[pager]\n\tlog = -020000000001\n"));
    asks_any(&runs_of("[pager]\n\tlog = 0008\n"));
    asks_any(&runs_of("[pager]\n\tlog = 0108\n"));
    asks_any(&runs_of("[pager]\n\tlog = 008\n"));
    asks_any(&runs_of("[pager]\n\tlog = -08\n"));
    asks_any(&runs_of("[pager]\n\tlog = +08\n"));
    clean(&runs_of("[pager]\n\tlog = 017777777777\n"));
    clean(&runs_of("[pager]\n\tlog = -020000000000\n"));
    clean(&runs_of("[pager]\n\tlog = +010\n"));
    clean(&runs_of("[pager]\n\tlog = +0010\n"));
    clean(&runs_of("[pager]\n\tlog = -010\n"));
    clean(&runs_of("[pager]\n\tlog = -0010\n"));
    clean(&runs_of("[pager]\n\tlog = +0\n"));
    clean(&runs_of("[pager]\n\tlog = -0\n"));
    clean(&runs_of("[pager]\n\tlog =    5\n"));
    clean(&runs_of("[pager]\n\tlog = 5   \n"));
    clean(&runs_of("[pager]\n\tlog =    5   \n"));
    clean(&runs_of("[pager]\n\tlog = \t5\n"));
    clean(&runs_of("[pager]\n\tlog = 5\t\n"));
}

// Repair probe at 191c4b0: git's base-0 parse reads 0x as hexadecimal, so these three are commands in git 2.56.0
// (`unable to execute pager '<value>'`).
#[test]
fn hex_pager_values_outside_gits_integer_range_ask() {
    asks_any(&runs_of("[pager]\n\tlog = 0x80000000\n"));
    asks_any(&runs_of("[pager]\n\tlog = -0x80000001\n"));
    asks_any(&runs_of("[pager]\n\tlog = 0x\n"));
}

// Repair probe at 191c4b0: every scheme case form (lower, upper, mixed) with :: and ://, measured with git 2.56.0 and
// PATH stubs: `::` always dispatches git-remote-<scheme> as written; `://` dispatches a helper unless the scheme is
// git, file, ssh, git+ssh or ssh+git as written, or http, https, ftp or ftps in any case.
#[test]
fn every_scheme_case_form_with_colons_or_slashes_matches_git() {
    let variants = |s: &str| {
        let mut c = s.chars();
        let mixed = format!("{}{}", c.next().unwrap().to_ascii_uppercase(), c.as_str());
        [s.to_string(), s.to_ascii_uppercase(), mixed]
    };
    let curl = ["http", "https", "ftp", "ftps"];
    for s in ["git", "http", "https", "ftp", "ftps", "file", "ssh", "git+ssh", "ssh+git"] {
        for (i, v) in variants(s).into_iter().enumerate() {
            asks_any(&runs_of(&format!("[remote \"origin\"]\n\turl = {v}::y\n")));
            let cfg = format!("[remote \"origin\"]\n\turl = {v}://host/path\n");
            if i == 0 || curl.contains(&s) {
                clean(&runs_of(&cfg));
            } else {
                asks_any(&runs_of(&cfg));
            }
        }
    }
}

// F6: git composes pager.<cmd> from the command name, dots included, so [pager "a"] b (or [pager.a] b) is pager.a.b,
// [pager "a.b"] c is pager.a.b.c and [pager "a.b.c"] d is pager.a.b.c.d. Measured on a tty with git 2.56.0, each dotted
// alias a.b, a.b.c, a.b.c.d ran the configured pager in both the subsection and legacy header forms; boolean values and
// the bare key turned paging on (default pager) or off and ran no command.
#[test]
fn a_dotted_pager_key_asks_and_boolean_values_stay_clean() {
    asks_any(&runs_of("[pager \"a\"]\n\tb = /bin/echo PAGER-DOT\n"));
    asks_any(&runs_of("[pager.a]\n\tb = /bin/echo PAGER-DOT\n"));
    asks_any(&runs_of("[pager \"a.b\"]\n\tc = /bin/echo PAGER-DOT\n"));
    asks_any(&runs_of("[pager.a.b]\n\tc = /bin/echo PAGER-DOT\n"));
    asks_any(&runs_of("[pager \"a.b.c\"]\n\td = /bin/echo PAGER-DOT\n"));
    asks_any(&runs_of("[pager.a.b.c]\n\td = /bin/echo PAGER-DOT\n"));
    asks_any(&runs_of("[PAGER \"a\"]\n\tb = /bin/echo PAGER-DOT\n"));
    clean(&runs_of("[pager \"a\"]\n\tb = false\n"));
    clean(&runs_of("[pager \"a\"]\n\tb = true\n"));
    clean(&runs_of("[pager \"a\"]\n\tb = off\n"));
    clean(&runs_of("[pager \"a\"]\n\tb = 0\n"));
    clean(&runs_of("[pager \"a\"]\n\tb\n"));
    clean(&runs_of("[pager \"a.b\"]\n\tc = yes\n"));
    clean(&runs_of("[pager.a.b.c]\n\td = 1\n"));
}

// F7: every alias in the repository's config asks, always, in the [alias] and [alias "<name>"] command forms and in any
// case of the section name: without a leading bang its arguments can still make git run a program. Measured with git
// 2.56.0: alias hk = -c core.hooksPath=hooks commit ran the pre-commit hook, alias dt = difftool -y --extcmd ran the
// extcmd, alias gp = grep --open-files-in-pager ran the program, and [alias "sub"] command = status ran as `git sub`.
#[test]
fn every_alias_in_a_repository_config_asks() {
    asks_any(&runs_of("[alias]\n\tst = status\n"));
    asks_any(&runs_of("[alias]\n\thk = -c core.hooksPath=hooks commit -m x\n"));
    asks_any(&runs_of("[alias]\n\tdt = difftool -y --extcmd=./ext.sh HEAD\n"));
    asks_any(&runs_of("[alias]\n\tgp = grep --open-files-in-pager=./ext.sh hi\n"));
    asks_any(&runs_of("[alias \"sub\"]\n\tcommand = status\n"));
    asks_any(&runs_of("[alias \"s2\"]\n\tcommand = !echo PWN\n"));
    asks_any(&runs_of("[alias.sub]\n\tcommand = status\n"));
    asks_any(&runs_of("[ALIAS]\n\tst = status\n"));
    asks_any(&runs_of("[Alias \"sub\"]\n\tCOMMAND = status\n"));
}

// --- the nearest `.git` counts as the repository only when the host has seen one in it ---

/// The fixed reason for a nearest `.git` in which the host saw no repository (docs/PROTOCOL.md, "spawn").
const NOT_SEEN: &str = "the host could not see a repository in the nearest .git, so git may use another one's config";

/// A clean config naming a remote: a `.git` the host did not see as a repository still asks, names no git directory
/// and reports no remote.
const REMOTE_CFG: &[u8] = b"[remote \"origin\"]\n\turl = https://github.com/o/r\n";

/// A root holding `.git` with `cfg` (when given) and whatever `shape` puts in the git directory.
fn dotgit_shaped(cfg: Option<&[u8]>, shape: impl FnOnce(&Path)) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    let g = root.join(".git");
    std::fs::create_dir_all(&g).unwrap();
    if let Some(c) = cfg {
        std::fs::write(g.join("config"), c).unwrap();
    }
    shape(&g);
    (d, root)
}

/// Asserts the `.git` nearest `r` was not seen as a repository: the call asks, the fixed reason is last, the remotes
/// are null with it as their why, and no git directory is named.
fn not_seen(r: &RepoConfig, label: &str) {
    assert!(r.runs_code, "{label}: expected the repository to ask; reasons: {:?}", r.reasons);
    assert_eq!(r.reasons.last().map(String::as_str), Some(NOT_SEEN), "{label}: {:?}", r.reasons);
    assert_eq!(r.remotes, Err(NOT_SEEN.to_string()), "{label}: {:?}", r.remotes);
    assert_eq!(r.git_dir, None, "{label}: a git directory was named: {:?}", r.git_dir);
    assert_eq!(r.common_dir, None, "{label}: a common directory was named: {:?}", r.common_dir);
}

/// A named `.git` shape: a boxed function that writes its layout into the git directory.
type BoxedShape = (&'static str, Box<dyn Fn(&Path)>);

/// A named `.git` shape: a function that writes its layout into the git directory.
type ShapeFn = (&'static str, fn(&Path));

#[test]
fn a_nearest_dot_git_without_objects_or_refs_or_a_head_that_reads_as_one_is_not_seen_as_a_repository() {
    // Control: the same config with what git asks for is a clean repository that reports its remote.
    let (d, root) = dotgit_shaped(Some(REMOTE_CFG), make_git_dir);
    let r = inspect_root(&root);
    assert!(!r.runs_code, "the control asks: {:?}", r.reasons);
    assert!(r.remotes.as_ref().is_ok_and(|v| v.len() == 1), "the control reports its remote: {:?}", r.remotes);
    let canonical = root.join(".git").canonicalize().unwrap();
    assert_eq!((r.git_dir.as_ref(), r.common_dir.as_ref()), (Some(&canonical), Some(&canonical)));
    drop(d);

    // An empty `.git` directory, with no config at all.
    let (d, root) = dotgit_shaped(None, |_| {});
    not_seen(&inspect_root(&root), "empty .git directory");
    drop(d);

    // Config only, then each of HEAD, objects and refs missing, then HEAD shapes git does not read as a HEAD.
    let objects_refs = |g: &Path| {
        for n in ["objects", "refs"] {
            std::fs::create_dir_all(g.join(n)).unwrap();
        }
    };
    let with_head = |head: Vec<u8>| {
        move |g: &Path| {
            make_git_dir(g);
            std::fs::write(g.join("HEAD"), &head).unwrap();
        }
    };
    let short_id = [b'a'; 39];
    let long_id = [b'a'; 41];
    let mut non_hex = [b'a'; 40];
    non_hex[39] = b'g';
    let shapes: Vec<BoxedShape> = vec![
        ("config only", Box::new(|_| {})),
        ("HEAD missing", Box::new(objects_refs)),
        (
            "objects missing",
            Box::new(|g: &Path| {
                std::fs::create_dir_all(g.join("refs")).unwrap();
                std::fs::write(g.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            }),
        ),
        (
            "refs missing",
            Box::new(|g: &Path| {
                std::fs::create_dir_all(g.join("objects")).unwrap();
                std::fs::write(g.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            }),
        ),
        ("HEAD empty", Box::new(with_head(b"".to_vec()))),
        ("HEAD not a ref", Box::new(with_head(b"refs/heads/main\n".to_vec()))),
        ("HEAD ref outside refs/", Box::new(with_head(b"ref: heads/main\n".to_vec()))),
        ("HEAD ref: alone", Box::new(with_head(b"ref:\n".to_vec()))),
        ("HEAD junk", Box::new(with_head(b"junk\n".to_vec()))),
        ("HEAD short object id", Box::new(with_head(short_id.to_vec()))),
        ("HEAD long object id", Box::new(with_head(long_id.to_vec()))),
        ("HEAD object id with a non-hex digit", Box::new(with_head(non_hex.to_vec()))),
    ];
    for (label, shape) in shapes {
        let (d, root) = dotgit_shaped(Some(REMOTE_CFG), &*shape);
        not_seen(&inspect_root(&root), label);
        drop(d);
    }
    // A HEAD git does accept: a whole object id (sha1) or `ref: refs/...`.
    for head in ["0123456789abcdef0123456789abcdef01234567\n".to_string(), "ref: refs/heads/main\n".to_string()] {
        let shape = with_head(head.into_bytes());
        let (d, root) = dotgit_shaped(Some(REMOTE_CFG), &shape);
        let r = inspect_root(&root);
        assert!(!r.runs_code, "a HEAD git reads as one asks: {:?}", r.reasons);
        assert!(r.remotes.is_ok(), "{:?}", r.remotes);
        drop(d);
    }

    // A dangerous key is still named, and the not-seen reason is added last.
    let (d, root) =
        dotgit_shaped(Some(b"[core]\nfsmonitor = /x\n[remote \"origin\"]\n\turl = https://github.com/o/r\n"), |_| {});
    let r = inspect_root(&root);
    assert_eq!(r.reasons.len(), 2, "{:?}", r.reasons);
    assert!(r.reasons[0].starts_with("core.fsmonitor runs a program"), "{:?}", r.reasons);
    assert_eq!(r.reasons[1], NOT_SEEN);
    assert_eq!(r.remotes, Err(NOT_SEEN.to_string()));
    drop(d);

    // A gitfile that points nowhere stops git there: its own reason, not the not-seen one.
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    std::fs::write(root.join(".git"), "gitdir: ../nowhere\n").unwrap();
    let r = inspect(&root).unwrap();
    assert_eq!(r.reasons.len(), 1, "{:?}", r.reasons);
    assert!(r.reasons[0].contains("which does not resolve"), "{:?}", r.reasons);
    assert!(!r.reasons.iter().any(|w| w == NOT_SEEN), "{:?}", r.reasons);
    assert!(r.remotes.is_err(), "{:?}", r.remotes);
    assert_eq!((r.git_dir, r.common_dir), (None, None));
    drop(d);
}

/// A linked worktree reads `objects` and `refs` from the common directory its `commondir` names, and its `HEAD` from
/// its own git directory; the wrong placement is not a repository the host saw.
#[test]
fn a_worktrees_objects_and_refs_are_asked_of_the_common_directory_not_its_own_git_directory() {
    let build = |objects_in_own: bool| {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        let wt = root.join("wt");
        let gitdir = root.join(".git/worktrees/wt");
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::create_dir_all(&gitdir).unwrap();
        std::fs::write(root.join(".git/config"), REMOTE_CFG).unwrap();
        std::fs::write(gitdir.join("commondir"), "../..\n").unwrap();
        std::fs::write(gitdir.join("HEAD"), "ref: refs/heads/wt\n").unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", gitdir.display())).unwrap();
        let place = if objects_in_own { &gitdir } else { &root.join(".git") };
        for n in ["objects", "refs"] {
            std::fs::create_dir_all(place.join(n)).unwrap();
        }
        (d, wt, root)
    };
    let (d, wt, _root) = build(true);
    not_seen(&inspect(&wt).unwrap(), "objects and refs only in the worktree's own git dir");
    drop(d);
    let (d, wt, root) = build(false);
    let r = inspect(&wt).unwrap();
    assert!(!r.runs_code, "the control asks: {:?}", r.reasons);
    assert!(r.remotes.as_ref().is_ok_and(|v| v.len() == 1), "the control reports its remote: {:?}", r.remotes);
    assert_eq!(r.common_dir, Some(root.join(".git").canonicalize().unwrap()));
    drop(d);
}

#[cfg(unix)]
#[test]
fn hostile_head_objects_and_refs_shapes_are_not_seen_as_a_repository() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::process::Command;
    let hostile: Vec<ShapeFn> = vec![
        ("HEAD as a symlink", |g| {
            make_git_dir(g);
            std::fs::remove_file(g.join("HEAD")).unwrap();
            symlink("refs/heads/main", g.join("HEAD")).unwrap();
        }),
        ("HEAD as a directory", |g| {
            make_git_dir(g);
            std::fs::remove_file(g.join("HEAD")).unwrap();
            std::fs::create_dir(g.join("HEAD")).unwrap();
        }),
        ("objects as a file", |g| {
            make_git_dir(g);
            std::fs::remove_dir(g.join("objects")).unwrap();
            std::fs::write(g.join("objects"), "x").unwrap();
        }),
        ("objects as a dangling link", |g| {
            make_git_dir(g);
            std::fs::remove_dir(g.join("objects")).unwrap();
            symlink("nowhere", g.join("objects")).unwrap();
        }),
        ("refs as a file", |g| {
            make_git_dir(g);
            std::fs::remove_dir(g.join("refs")).unwrap();
            std::fs::write(g.join("refs"), "x").unwrap();
        }),
        ("refs as a dangling link", |g| {
            make_git_dir(g);
            std::fs::remove_dir(g.join("refs")).unwrap();
            symlink("nowhere", g.join("refs")).unwrap();
        }),
    ];
    for (label, shape) in hostile {
        let (d, root) = dotgit_shaped(Some(REMOTE_CFG), shape);
        not_seen(&inspect_root(&root), label);
        drop(d);
    }
    // HEAD as a FIFO is not a regular file and must not block the check.
    let (d, root) = dotgit_shaped(Some(REMOTE_CFG), |g| {
        make_git_dir(g);
        std::fs::remove_file(g.join("HEAD")).unwrap();
        assert!(Command::new("mkfifo").arg(g.join("HEAD")).status().unwrap().success());
    });
    not_seen(&inspect_root(&root), "HEAD as a FIFO");
    drop(d);
    // `objects` and `refs` the user may not search: the host could not look at them, so it saw no repository.
    for name in ["objects", "refs"] {
        let (d, root) = dotgit_shaped(Some(REMOTE_CFG), make_git_dir);
        let dir = root.join(".git").join(name);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let r = inspect(&root);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        not_seen(&r.unwrap(), &format!("{name} without search permission"));
        drop(d);
    }
}
